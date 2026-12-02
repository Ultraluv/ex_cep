defmodule ExCEP.Model.IcdParser do
  @moduledoc """
  DL/T 860 (IEC 61850) `.icd` XML model parser per CSG CEP **TS2.1** Section 8.2 & 9.1.

  Uses Erlang's built-in `:xmerl` (zero external XML dependencies) to parse `<SCL>` files
  into the unified `%ExCEP.Model{}` representation so `.icd` and `.json` models share the
  same query API and can be checked for consistency via `ExCEP.Model.Consistency`.
  """

  require Record
  alias ExCEP.Model
  alias ExCEP.Model.{Point, Service}

  Record.defrecordp(:xmlElement, Record.extract(:xmlElement, from_lib: "xmerl/include/xmerl.hrl"))

  Record.defrecordp(
    :xmlAttribute,
    Record.extract(:xmlAttribute, from_lib: "xmerl/include/xmerl.hrl")
  )

  @doc """
  Parses a TS2.1 `.icd` file from disk into `%ExCEP.Model{}`.

  ## Options
  - `:check_filename` - verify filename matches `<model>.icd` with `_I_` marker (default `true`)
  """
  @spec parse_file(Path.t(), keyword()) :: {:ok, Model.t()} | {:error, term()}
  def parse_file(path, opts \\ []) when is_binary(path) do
    check_filename? = Keyword.get(opts, :check_filename, true)

    with :ok <- if(check_filename?, do: Model.validate_filename(path), else: :ok),
         {:ok, xml} <- File.read(path) do
      model_name = Path.basename(path, ".icd")
      parse_xml(xml, Keyword.put_new(opts, :model_name, model_name))
    end
  end

  @doc "Parses an `.icd` XML binary into `%ExCEP.Model{}`."
  @spec parse_xml(binary(), keyword()) :: {:ok, Model.t()} | {:error, term()}
  def parse_xml(xml, opts \\ []) when is_binary(xml) do
    with {:ok, doc} <- scan_xml(xml),
         {:ok, ied} <- find_first_element(doc, :IED) do
      templates = parse_templates(doc)
      model_name = Keyword.get(opts, :model_name) || attr(ied, :name) || "UNKNOWN_ICD_I_V1.00"
      mfg = attr(ied, :manufacturer) || ""
      dev_type = attr(ied, :type) || ""
      desc = attr(ied, :desc) || ""
      version = attr(ied, :configVersion) || extract_version(model_name)

      points = extract_points(ied, templates)
      services = group_services(points)

      {:ok,
       %Model{
         schema: "DL/T 860 ICD",
         model: model_name,
         model_desc: desc,
         version: version,
         manufacturer_id: mfg,
         manufacturer_desc: mfg,
         dev_type: dev_type,
         services: services
       }}
    end
  end

  # ---------------------------------------------------------------------------
  # XML Scanning & Traversal
  # ---------------------------------------------------------------------------

  defp scan_xml(xml) do
    cond do
      not String.valid?(xml) ->
        {:error, :invalid_utf8_encoding}

      Regex.match?(~r/<!\s*(DOCTYPE|ENTITY)\b/i, xml) ->
        {:error, :xxe_not_allowed}

      true ->
        try do
          # :xmerl_scan expects raw UTF-8 byte list when XML declares encoding="UTF-8".
          # Disallow all external DTD/entity fetches to prevent XXE/SSRF.
          fetch_fun = fn _dt, _state -> throw(:xxe_not_allowed) end

          {doc, _rest} =
            :xmerl_scan.string(:binary.bin_to_list(xml),
              quiet: true,
              namespace_conformant: false,
              fetch_fun: fetch_fun
            )

          {:ok, doc}
        rescue
          e -> {:error, {:invalid_icd_xml, e}}
        catch
          :throw, :xxe_not_allowed -> {:error, :xxe_not_allowed}
          :exit, reason -> {:error, {:invalid_icd_xml, reason}}
        end
    end
  end

  defp parse_templates(doc) do
    case find_first_element(doc, :DataTypeTemplates) do
      {:ok, dtt} ->
        do_types =
          dtt
          |> child_elements(:DOType)
          |> Map.new(fn el ->
            {attr(el, :id) || "", %{cdc: attr(el, :cdc) || ""}}
          end)

        ln_types =
          dtt
          |> child_elements(:LNodeType)
          |> Map.new(fn el ->
            dos =
              el
              |> child_elements(:DO)
              |> Enum.map(fn d ->
                type_id = attr(d, :type) || ""
                cdc = get_in(do_types, [type_id, :cdc]) || type_id

                %{
                  name: attr(d, :name) || "",
                  type: type_id,
                  cdc: cdc,
                  desc: attr(d, :desc) || ""
                }
              end)

            {attr(el, :id) || "", dos}
          end)

        %{ln_types: ln_types, do_types: do_types}

      {:error, _} ->
        %{ln_types: %{}, do_types: %{}}
    end
  end

  defp extract_points(ied, templates) do
    ied
    |> descendant_elements(:LDevice)
    |> Enum.flat_map(fn ld ->
      ld_name = attr(ld, :inst) || ""
      lns = child_elements(ld, :LN0) ++ child_elements(ld, :LN)

      Enum.flat_map(lns, fn ln ->
        prefix = attr(ln, :prefix) || ""
        ln_class = attr(ln, :lnClass) || ""
        ln_inst = normalize_inst(attr(ln, :inst))
        ln_type_id = attr(ln, :lnType) || ""
        ln_type_name = prefix <> ln_class

        doi_map =
          ln
          |> child_elements(:DOI)
          |> Map.new(fn doi -> {attr(doi, :name) || "", attr(doi, :desc) || ""} end)

        case Map.get(templates.ln_types, ln_type_id, []) do
          [] ->
            # Fallback if DataTypeTemplates omits LNodeType: build directly from DOI elements
            Enum.map(doi_map, fn {do_name, desc} ->
              %Point{
                ld_name: ld_name,
                ln_type: ln_type_name,
                ln_inst: ln_inst,
                do_name: do_name,
                description: desc,
                do_type: "",
                datatype: "String",
                service_id: "analog"
              }
            end)

          template_dos ->
            # Include all DOs declared in LNodeType (preferring DOI desc override if present)
            Enum.map(template_dos, fn tdo ->
              desc =
                case Map.get(doi_map, tdo.name) do
                  d when is_binary(d) and d != "" -> d
                  _ -> tdo.desc
                end

              svc_id = infer_service_id(tdo.cdc, ln_class)

              %Point{
                ld_name: ld_name,
                ln_type: ln_type_name,
                ln_inst: ln_inst,
                do_name: tdo.name,
                description: desc,
                do_type: tdo.cdc,
                datatype: infer_datatype(tdo.cdc),
                service_id: svc_id
              }
            end)
        end
      end)
    end)
  end

  defp group_services(points) do
    grouped = Enum.group_by(points, & &1.service_id)

    for svc_id <- Model.standard_services(),
        dos = Map.get(grouped, svc_id, []),
        dos != [] do
      %Service{service_id: svc_id, description: service_desc(svc_id), dos: dos}
    end
  end

  defp infer_service_id("DPL", _), do: "parameter"
  defp infer_service_id("LPL", _), do: "parameter"
  defp infer_service_id("SPG", _), do: "parameter"
  defp infer_service_id("ING", _), do: "parameter"
  defp infer_service_id("DPC", _), do: "control"
  defp infer_service_id("SPC", _), do: "control"
  defp infer_service_id("APC", _), do: "control"
  defp infer_service_id("ASG", _), do: "control"
  defp infer_service_id("INC", _), do: "control"
  defp infer_service_id("SPS", _), do: "discrete"
  defp infer_service_id("DPS", _), do: "discrete"
  defp infer_service_id("INS", _), do: "discrete"
  defp infer_service_id("ACT", _), do: "discrete"
  defp infer_service_id("BCR", _), do: "accumulator"
  defp infer_service_id("MV", "MMTR"), do: "accumulator"
  defp infer_service_id("MV", _), do: "analog"
  defp infer_service_id("CMV", _), do: "analog"
  defp infer_service_id("WYE", _), do: "analog"
  defp infer_service_id("DEL", _), do: "analog"
  defp infer_service_id(_, _), do: "analog"

  defp infer_datatype("SPS"), do: "Boolean"
  defp infer_datatype("SPC"), do: "Boolean"
  defp infer_datatype("DPS"), do: "DBool"
  defp infer_datatype("DPC"), do: "DBool"
  defp infer_datatype("MV"), do: "Float"
  defp infer_datatype("CMV"), do: "Float"
  defp infer_datatype("ASG"), do: "Float"
  defp infer_datatype("APC"), do: "Float"
  defp infer_datatype("BCR"), do: "Double"
  defp infer_datatype("INS"), do: "Int"
  defp infer_datatype("INC"), do: "Int"
  defp infer_datatype("ING"), do: "Int"
  defp infer_datatype(_), do: "String"

  defp service_desc("parameter"), do: "参数"
  defp service_desc("analog"), do: "遥测"
  defp service_desc("discrete"), do: "遥信"
  defp service_desc("control"), do: "控制"
  defp service_desc("accumulator"), do: "累加量"

  defp normalize_inst(nil), do: "1"
  defp normalize_inst(""), do: "1"
  defp normalize_inst(inst), do: inst

  defp extract_version(model_name) do
    case Regex.run(~r/(V\d+\.\d{2})$/, model_name) do
      [_, v] -> v
      _ -> "V1.00"
    end
  end

  defp attr(el, name) do
    attrs = xmlElement(el, :attributes)

    case Enum.find(attrs, fn a -> xmlAttribute(a, :name) == name end) do
      nil -> nil
      a -> a |> xmlAttribute(:value) |> :unicode.characters_to_binary()
    end
  end

  defp child_elements(el, tag_name) do
    expected = Atom.to_string(tag_name)

    el
    |> xmlElement(:content)
    |> Enum.filter(fn
      child when Record.is_record(child, :xmlElement) ->
        local_name_str(xmlElement(child, :name)) == expected

      _ ->
        false
    end)
  end

  defp descendant_elements(el, tag_name) do
    expected = Atom.to_string(tag_name)

    children =
      el
      |> xmlElement(:content)
      |> Enum.filter(&Record.is_record(&1, :xmlElement))

    direct = Enum.filter(children, fn c -> local_name_str(xmlElement(c, :name)) == expected end)
    nested = Enum.flat_map(children, &descendant_elements(&1, tag_name))
    direct ++ nested
  end

  defp find_first_element(el, tag_name) do
    case descendant_elements(el, tag_name) do
      [first | _] -> {:ok, first}
      [] -> {:error, {:missing_xml_element, tag_name}}
    end
  end

  defp local_name_str(atom) when is_atom(atom) do
    atom |> Atom.to_string() |> String.split(":") |> List.last()
  end
end
