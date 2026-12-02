defmodule ExCEP.Model.Parser do
  @moduledoc """
  Strict JSON parser, semantic validator, and serializer for CSG CEP **TS2.1**
  Simplified Device Model files (Section 8.3, Tables 27–28, Section 9.2, Appendix B).

  ## Validation Rules Enforced (TS2.1 Section 9.2)
  1. **Syntax**: valid UTF-8 JSON object with exact hierarchy (`schema`, `profile`, `services`).
  2. **Key Whitelist**: rejects unknown keys or keys placed at the wrong nesting level across
     root, `profile`, `services[]`, and `DOs[]`.
  3. **Naming & Constraints**:
     - `profile.model` matches `<mfg(1..6)>_<devType(1..12)>_<I|J>_V<x.xx>`
     - `serviceId` is one of `parameter | analog | discrete | control | accumulator`
     - `LDname` is 1..6 ASCII characters; `LNinst` is a positive integer string (`"1"`, `"2"`, ...)
     - `datatype` is a valid TS2.1 Table 27 datatype
     - `deadzonetype` is `""`, `"0"`, or `"1"`
     - Computed `DataRefer` (`LDname.LNtype.LNinst.DOname`) is unique within each service
  4. **Filename Check** (`parse_file/2`): when `check_filename: true` (default), verifies the
     filename matches `<profile.model>.json`.
  """

  alias ExCEP.Model
  alias ExCEP.Model.{Point, Service}

  @root_keys ~w(schema profile services)
  @profile_keys ~w(model modelDesc version manufacturerId manufacturerDesc devType)
  @service_keys ~w(serviceId description DOs)
  @do_keys ~w(LDname LNtype LNinst DOname description DOtype datatype max min maxlength step unit deadzonetype deadzoneval)

  @doc """
  Parses and validates a TS2.1 simplified model `.json` file from disk.

  ## Options
  - `:check_filename` - verify filename matches `<profile.model>.json` (default `true`)
  - `:strict_keys` - reject undefined keys per TS2.1 Section 9.2.2 (default `true`)
  """
  @spec parse_file(Path.t(), keyword()) :: {:ok, Model.t()} | {:error, term()}
  def parse_file(path, opts \\ []) when is_binary(path) do
    check_filename? = Keyword.get(opts, :check_filename, true)

    with :ok <- if(check_filename?, do: Model.validate_filename(path), else: :ok),
         {:ok, content} <- File.read(path),
         {:ok, model} <- parse_json(content, opts),
         :ok <-
           if(check_filename? and Path.basename(path) != "#{model.model}.json",
             do: {:error, {:filename_model_mismatch, Path.basename(path), "#{model.model}.json"}},
             else: :ok
           ) do
      {:ok, model}
    end
  end

  @doc """
  Parses and validates a TS2.1 simplified model JSON binary into `%ExCEP.Model{}`.

  ## Options
  - `:strict_keys` - reject undefined keys per TS2.1 Section 9.2.2 (default `true`)
  """
  @spec parse_json(binary(), keyword()) :: {:ok, Model.t()} | {:error, term()}
  def parse_json(json, opts \\ []) when is_binary(json) do
    strict? = Keyword.get(opts, :strict_keys, true)

    with true <- String.valid?(json) || {:error, :invalid_utf8_encoding},
         {:ok, root} when is_map(root) <- Jason.decode(json),
         :ok <- check_keys(root, @root_keys, :root, strict?),
         {:ok, schema} <- fetch_non_empty_str(root, "schema"),
         {:ok, profile} <- parse_profile(Map.get(root, "profile"), strict?),
         {:ok, services} <- parse_services(Map.get(root, "services"), strict?) do
      model = %Model{
        schema: schema,
        model: profile.model,
        model_desc: profile.model_desc,
        version: profile.version,
        manufacturer_id: profile.manufacturer_id,
        manufacturer_desc: profile.manufacturer_desc,
        dev_type: profile.dev_type,
        services: services
      }

      with :ok <- validate(model) do
        {:ok, model}
      end
    else
      {:ok, _} -> {:error, :invalid_model_json}
      {:error, _} = err -> err
    end
  end

  @doc "Performs TS2.1 Section 9.2.2 semantic validation on `%ExCEP.Model{}`."
  @spec validate(Model.t()) :: :ok | {:error, term()}
  def validate(%Model{} = model) do
    with :ok <- Model.validate_model_name(model.model) do
      model.services
      |> Enum.reduce_while({:ok, MapSet.new()}, fn %Service{service_id: svc_id, dos: dos},
                                                   {:ok, seen} ->
        cond do
          MapSet.member?(seen, svc_id) ->
            {:halt, {:error, {:duplicate_service_id, svc_id}}}

          true ->
            with :ok <- validate_service_id(svc_id),
                 :ok <- validate_points(svc_id, dos) do
              {:cont, {:ok, MapSet.put(seen, svc_id)}}
            else
              {:error, _} = err -> {:halt, err}
            end
        end
      end)
      |> case do
        {:ok, _seen} -> :ok
        {:error, _} = err -> err
      end
    end
  end

  @doc "Serializes `%ExCEP.Model{}` into a TS2.1 Appendix B compliant JSON binary."
  @spec to_json(Model.t(), keyword()) :: {:ok, binary()} | {:error, term()}
  def to_json(%Model{} = model, opts \\ []) do
    payload = %{
      "schema" => model.schema || "Q/CSG XXXXXXX.1-202X simplified model",
      "profile" => %{
        "model" => model.model,
        "modelDesc" => model.model_desc || "",
        "version" => model.version || "",
        "manufacturerId" => model.manufacturer_id || "",
        "manufacturerDesc" => model.manufacturer_desc || "",
        "devType" => model.dev_type || ""
      },
      "services" => Enum.map(model.services, &encode_service/1)
    }

    Jason.encode(payload, opts)
  end

  # ---------------------------------------------------------------------------
  # Parsing Internals
  # ---------------------------------------------------------------------------

  defp parse_profile(profile, strict?) when is_map(profile) do
    with :ok <- check_keys(profile, @profile_keys, :profile, strict?),
         {:ok, model} <- fetch_non_empty_str(profile, "model"),
         {:ok, version} <- fetch_non_empty_str(profile, "version"),
         {:ok, mfg_id} <- fetch_non_empty_str(profile, "manufacturerId"),
         {:ok, dev_type} <- fetch_non_empty_str(profile, "devType") do
      {:ok,
       %{
         model: model,
         model_desc: to_str(Map.get(profile, "modelDesc", "")),
         version: version,
         manufacturer_id: mfg_id,
         manufacturer_desc: to_str(Map.get(profile, "manufacturerDesc", "")),
         dev_type: dev_type
       }}
    end
  end

  defp parse_profile(_, _), do: {:error, {:missing_or_invalid_section, "profile"}}

  defp parse_services(services, strict?) when is_list(services) do
    Enum.reduce_while(services, {:ok, []}, fn entry, {:ok, acc} ->
      case parse_service(entry, strict?) do
        {:ok, svc} -> {:cont, {:ok, [svc | acc]}}
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, list} -> {:ok, Enum.reverse(list)}
      err -> err
    end
  end

  defp parse_services(_, _), do: {:error, {:missing_or_invalid_section, "services"}}

  defp parse_service(entry, strict?) when is_map(entry) do
    with :ok <- check_keys(entry, @service_keys, :service, strict?),
         {:ok, svc_id} <- fetch_non_empty_str(entry, "serviceId"),
         dos_raw when is_list(dos_raw) <- Map.get(entry, "DOs"),
         {:ok, dos} <- parse_dos(svc_id, dos_raw, strict?) do
      {:ok,
       %Service{
         service_id: svc_id,
         description: to_str(Map.get(entry, "description", "")),
         dos: dos
       }}
    else
      {:error, _} = err -> err
      _ -> {:error, {:invalid_service_dos, Map.get(entry, "serviceId")}}
    end
  end

  defp parse_service(_, _), do: {:error, :invalid_service_entry}

  defp parse_dos(svc_id, dos_raw, strict?) do
    Enum.reduce_while(dos_raw, {:ok, []}, fn item, {:ok, acc} ->
      case parse_do(svc_id, item, strict?) do
        {:ok, pt} -> {:cont, {:ok, [pt | acc]}}
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, list} -> {:ok, Enum.reverse(list)}
      err -> err
    end
  end

  defp parse_do(svc_id, map, strict?) when is_map(map) do
    with :ok <- check_keys(map, @do_keys, {:do, svc_id}, strict?),
         {:ok, ld_name} <- fetch_non_empty_str(map, "LDname"),
         {:ok, ln_type} <- fetch_non_empty_str(map, "LNtype"),
         {:ok, ln_inst} <- fetch_non_empty_str(map, "LNinst"),
         {:ok, do_name} <- fetch_non_empty_str(map, "DOname"),
         {:ok, do_type} <- fetch_non_empty_str(map, "DOtype"),
         {:ok, datatype} <- fetch_non_empty_str(map, "datatype") do
      {:ok,
       %Point{
         ld_name: ld_name,
         ln_type: ln_type,
         ln_inst: ln_inst,
         do_name: do_name,
         description: to_str(Map.get(map, "description", "")),
         do_type: do_type,
         datatype: datatype,
         service_id: svc_id,
         max: to_str(Map.get(map, "max", "")),
         min: to_str(Map.get(map, "min", "")),
         maxlength: to_str(Map.get(map, "maxlength", "")),
         step: to_str(Map.get(map, "step", "")),
         unit: to_str(Map.get(map, "unit", "")),
         deadzonetype: to_str(Map.get(map, "deadzonetype", "")),
         deadzoneval: to_str(Map.get(map, "deadzoneval", ""))
       }}
    end
  end

  defp parse_do(_, _, _), do: {:error, :invalid_do_entry}

  # ---------------------------------------------------------------------------
  # Semantic Validation
  # ---------------------------------------------------------------------------

  defp validate_service_id(svc_id) do
    if svc_id in Model.standard_services() do
      :ok
    else
      {:error, {:invalid_service_id, svc_id}}
    end
  end

  defp validate_points(svc_id, dos) do
    Enum.reduce_while(dos, {:ok, MapSet.new()}, fn %Point{} = pt, {:ok, seen} ->
      ref = Point.data_refer(pt)

      with :ok <- validate_ld_name(pt.ld_name),
           :ok <- validate_ln_inst(pt.ln_inst),
           :ok <- validate_datatype(pt.datatype),
           :ok <- validate_deadzone(pt.deadzonetype),
           false <- MapSet.member?(seen, ref) do
        {:cont, {:ok, MapSet.put(seen, ref)}}
      else
        true -> {:halt, {:error, {:duplicate_data_refer, svc_id, ref}}}
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, _} -> :ok
      {:error, _} = err -> err
    end
  end

  defp validate_ld_name(ld) do
    if Regex.match?(~r/^[A-Za-z0-9]{1,6}$/, ld),
      do: :ok,
      else: {:error, {:invalid_ld_name, ld}}
  end

  defp validate_ln_inst(inst) do
    case Integer.parse(inst) do
      {n, ""} when n >= 1 -> :ok
      _ -> {:error, {:invalid_ln_inst, inst}}
    end
  end

  defp validate_datatype(dt) do
    if dt in Point.valid_datatypes(),
      do: :ok,
      else: {:error, {:invalid_datatype, dt}}
  end

  defp validate_deadzone(dz) when dz in ["", "0", "1"], do: :ok
  defp validate_deadzone(dz), do: {:error, {:invalid_deadzone_type, dz}}

  # ---------------------------------------------------------------------------
  # Encoding & Key Helpers
  # ---------------------------------------------------------------------------

  defp encode_service(%Service{service_id: svc_id, description: desc, dos: dos}) do
    %{
      "serviceId" => svc_id,
      "description" => desc,
      "DOs" => Enum.map(dos, &encode_do/1)
    }
  end

  defp encode_do(%Point{} = pt) do
    %{
      "LDname" => pt.ld_name,
      "LNtype" => pt.ln_type,
      "LNinst" => pt.ln_inst,
      "DOname" => pt.do_name,
      "description" => pt.description,
      "DOtype" => pt.do_type,
      "datatype" => pt.datatype,
      "max" => pt.max,
      "min" => pt.min,
      "maxlength" => pt.maxlength,
      "step" => pt.step,
      "unit" => pt.unit,
      "deadzonetype" => pt.deadzonetype,
      "deadzoneval" => pt.deadzoneval
    }
  end

  defp check_keys(_map, _allowed, _scope, false), do: :ok

  defp check_keys(map, allowed, scope, true) do
    unknown =
      map
      |> Map.keys()
      |> Enum.reject(&(&1 in allowed))

    if unknown == [], do: :ok, else: {:error, {:unknown_keys, scope, unknown}}
  end

  defp fetch_non_empty_str(map, key) do
    case Map.get(map, key) do
      val when is_binary(val) and byte_size(val) > 0 -> {:ok, val}
      _ -> {:error, {:missing_field, key}}
    end
  end

  defp to_str(nil), do: ""
  defp to_str(v) when is_binary(v), do: v
  defp to_str(v), do: to_string(v)
end
