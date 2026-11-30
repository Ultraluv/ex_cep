defmodule ExCEP.Model.Catalog do
  @moduledoc """
  Built-in standard device modeling catalog from CSG CEP **TS2.1**
  (Chapter 6 Tables 1–26 & Appendix A).

  Covers all **5 domains**, **26 standard device models**, **168 logical nodes**
  (e.g. `SlrBrkMMXU`, `SlrInvMMXU`, `StoBatMMXU`, `ChgPilZBAT`, `WndFanMMXU`, `TtuLinMMXU`),
  and **1,395 standard Data Objects (DOs)** with CDC types, mandatory/optional (`M`/`O`) flags,
  and Chinese semantic descriptions.

  Loaded lazily from `priv/ts21_catalog.json` and cached in `:persistent_term` for O(1) reads.
  """

  alias ExCEP.Model
  alias ExCEP.Model.{Point, Service}

  @pt_key {__MODULE__, :catalog}
  @domains [:solar, :storage, :charging, :wind, :distribution]

  @type domain :: :solar | :storage | :charging | :wind | :distribution

  @doc "Returns the 5 standard TS2.1 domains."
  @spec domains() :: [domain()]
  def domains, do: @domains

  @doc "Lists all 26 standard TS2.1 device model definitions (optionally filtered by `domain`)."
  @spec list_devices(domain() | String.t() | nil) :: [map()]
  def list_devices(domain \\ nil)

  def list_devices(nil), do: Map.fetch!(load(), "devices")

  def list_devices(domain) do
    d_str = to_string(domain)
    Enum.filter(Map.fetch!(load(), "devices"), &(&1["domain"] == d_str))
  end

  @doc "Fetches a device model definition by `{domain, device}` (e.g. `:solar, :grid_breaker`)."
  @spec get_device(domain() | String.t(), atom() | String.t()) ::
          {:ok, map()} | {:error, :not_found}
  def get_device(domain, device) do
    d_str = to_string(domain)
    dev_str = to_string(device)

    case Enum.find(list_devices(d_str), &(&1["device"] == dev_str)) do
      nil -> {:error, :not_found}
      entry -> {:ok, entry}
    end
  end

  @doc """
  Fetches a standard TS2.1 Logical Node definition and all its Appendix A Data Objects
  by LN name (e.g. `"SlrBrkMMXU"`, `"StoBatMMXU"`, `"TtuLinMMXU"`).
  """
  @spec get_logical_node(String.t()) :: {:ok, map()} | {:error, :not_found}
  def get_logical_node(ln_name) when is_binary(ln_name) do
    case Map.fetch(Map.fetch!(load(), "logical_nodes"), ln_name) do
      {:ok, ln} -> {:ok, ln}
      :error -> {:error, :not_found}
    end
  end

  @doc "Returns all 168 logical node names in the TS2.1 catalog."
  @spec list_logical_nodes() :: [String.t()]
  def list_logical_nodes do
    load() |> Map.fetch!("logical_nodes") |> Map.keys() |> Enum.sort()
  end

  @doc "Returns the logical node maps belonging to `{domain, device}`."
  @spec list_logical_nodes(domain() | String.t(), atom() | String.t()) ::
          {:ok, [map()]} | {:error, :not_found}
  def list_logical_nodes(domain, device) do
    with {:ok, dev} <- get_device(domain, device) do
      lns =
        dev["logical_nodes"]
        |> Enum.flat_map(fn %{"ln_name" => name} ->
          case get_logical_node(name) do
            {:ok, ln} -> [ln]
            {:error, :not_found} -> []
          end
        end)

      {:ok, lns}
    end
  end

  @doc """
  Searches all 1,395 standard TS2.1 Data Objects by substring match against `do_name`,
  `full_name`, `description` (Chinese), or `ln_name`.
  """
  @spec search_dos(String.t()) :: [map()]
  def search_dos(query) when is_binary(query) do
    q = String.downcase(query)

    load()
    |> Map.fetch!("logical_nodes")
    |> Enum.flat_map(fn {ln_name, ln} ->
      ln["dos"]
      |> Enum.filter(fn d ->
        String.contains?(String.downcase(ln_name), q) or
          String.contains?(String.downcase(d["do_name"]), q) or
          String.contains?(String.downcase(d["full_name"]), q) or
          String.contains?(String.downcase(d["description"]), q)
      end)
      |> Enum.map(&Map.put(&1, "ln_name", ln_name))
    end)
  end

  @doc """
  Generates a TS2.1-compliant `%ExCEP.Model{}` directly from a standard catalog device template
  (e.g. `Catalog.build_model(:solar, :grid_breaker, model: "CSG_BRK01_J_V1.00")`).

  ## Options
  - `:model` - TS2.1 model name (default `"CSG_<DEV>_J_V1.00"`)
  - `:manufacturer_id` - 1..6 char vendor code (default `"CSG"`)
  - `:manufacturer_desc` - vendor description (default `"南方电网"`)
  - `:dev_type` - 1..12 char device type (default derived from `device`)
  - `:version` - version string (default `"V1.00"`)
  - `:ld_name` - Logical Device name, 1..6 chars (default `"MEAS"`)
  - `:mandatory_only` - include only `M` (mandatory) DOs (default `false`)
  """
  @spec build_model(domain() | String.t(), atom() | String.t(), keyword()) ::
          {:ok, Model.t()} | {:error, term()}
  def build_model(domain, device, opts \\ []) do
    with {:ok, dev} <- get_device(domain, device),
         {:ok, lns} <- list_logical_nodes(domain, device) do
      mfg_id = Keyword.get(opts, :manufacturer_id, "CSG")
      dev_type = Keyword.get(opts, :dev_type, default_dev_type(device))
      version = Keyword.get(opts, :version, "V1.00")
      model_name = Keyword.get(opts, :model, "#{mfg_id}_#{dev_type}_J_#{version}")
      ld_name = Keyword.get(opts, :ld_name, "MEAS")
      mandatory_only? = Keyword.get(opts, :mandatory_only, false)

      points =
        lns
        |> Enum.flat_map(fn ln ->
          ln_name = ln["ln_name"]
          cat = ln["category"]

          ln["dos"]
          |> Enum.filter(fn d -> not mandatory_only? or d["mandatory"] end)
          |> Enum.map(fn d ->
            cdc = d["do_type"]
            svc_id = infer_service_id(cat, cdc, ln_name)

            %Point{
              ld_name: ld_name,
              ln_type: ln_name,
              ln_inst: "1",
              do_name: d["do_name"],
              description: d["description"],
              do_type: cdc,
              datatype: infer_datatype(cdc),
              service_id: svc_id,
              deadzonetype: if(svc_id in ["analog", "accumulator"], do: "0", else: ""),
              deadzoneval: if(svc_id in ["analog", "accumulator"], do: "0.01", else: "")
            }
          end)
        end)
        |> Enum.uniq_by(fn pt -> {pt.service_id, Point.data_refer(pt)} end)

      grouped = Enum.group_by(points, & &1.service_id)

      services =
        for svc_id <- Model.standard_services(),
            dos = Map.get(grouped, svc_id, []),
            dos != [] do
          %Service{service_id: svc_id, description: service_desc(svc_id), dos: dos}
        end

      {:ok,
       %Model{
         schema: "Q/CSG XXXXXXX.1-202X simplified model",
         model: model_name,
         model_desc: dev["name_zh"],
         version: version,
         manufacturer_id: mfg_id,
         manufacturer_desc: Keyword.get(opts, :manufacturer_desc, "南方电网"),
         dev_type: dev_type,
         services: services
       }}
    end
  end

  @doc """
  Checks whether `%ExCEP.Model{}` includes all mandatory (`M`) Data Objects specified by
  TS2.1 Appendix A for `{domain, device}`.

  Returns `:ok` or `{:error, {:missing_mandatory_dos, [{ln_name, do_name, description}]}}`.
  """
  @spec check_mandatory_points(Model.t(), domain() | String.t(), atom() | String.t()) ::
          :ok | {:error, term()}
  def check_mandatory_points(%Model{} = model, domain, device) do
    with {:ok, lns} <- list_logical_nodes(domain, device) do
      present =
        model
        |> Model.list_points(nil)
        |> MapSet.new(& &1.do_name)

      missing =
        for ln <- lns,
            d <- ln["dos"],
            d["mandatory"] == true,
            not MapSet.member?(present, d["do_name"]) do
          {ln["ln_name"], d["do_name"], d["description"]}
        end

      if missing == [], do: :ok, else: {:error, {:missing_mandatory_dos, missing}}
    end
  end

  # ---------------------------------------------------------------------------
  # Internals
  # ---------------------------------------------------------------------------

  defp load do
    case :persistent_term.get(@pt_key, :not_loaded) do
      :not_loaded ->
        path = Application.app_dir(:ex_cep, "priv/ts21_catalog.json")
        data = path |> File.read!() |> Jason.decode!()
        :persistent_term.put(@pt_key, data)
        data

      data ->
        data
    end
  end

  defp default_dev_type(device) do
    device
    |> to_string()
    |> String.replace("_", "-")
    |> String.upcase()
    |> String.slice(0, 12)
  end

  defp infer_service_id("本体", _cdc, _ln), do: "parameter"
  defp infer_service_id("公用", _cdc, _ln), do: "parameter"
  defp infer_service_id("控制", _cdc, _ln), do: "control"
  defp infer_service_id("遥控", _cdc, _ln), do: "control"
  defp infer_service_id("计量", _cdc, _ln), do: "accumulator"

  defp infer_service_id(_cat, cdc, ln_name) do
    cond do
      cdc in ~w(DPL LPL SPG ING) -> "parameter"
      cdc in ~w(DPC SPC APC ASG INC) -> "control"
      cdc in ~w(SPS DPS INS ACT) -> "discrete"
      cdc == "BCR" or String.ends_with?(ln_name, "MMTR") -> "accumulator"
      true -> "analog"
    end
  end

  defp infer_datatype("SPS"), do: "Boolean"
  defp infer_datatype("SPC"), do: "Boolean"
  defp infer_datatype("DPS"), do: "DBool"
  defp infer_datatype("DPC"), do: "DBool"
  defp infer_datatype("MV"), do: "Float"
  defp infer_datatype("CMV"), do: "Float"
  defp infer_datatype("WYE"), do: "Float"
  defp infer_datatype("DEL"), do: "Float"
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
end
