defmodule ExCEP.Model.Point do
  @moduledoc """
  Represents a single Data Object (`DO`) entry inside a CSG CEP TS2.1 simplified JSON model
  (Table 27).

  Each point's protocol `DataRefer` (TS2.1 Section 8.1) is:
  `"<LDname>.<LNtype>.<LNinst>.<DOname>"` (e.g. `"PROT.WndGGIO1.1.Fan_Stop"`).
  """

  defstruct [
    :ld_name,
    :ln_type,
    :ln_inst,
    :do_name,
    :description,
    :do_type,
    :datatype,
    :service_id,
    max: "",
    min: "",
    maxlength: "",
    step: "",
    unit: "",
    deadzonetype: "",
    deadzoneval: ""
  ]

  @type t :: %__MODULE__{
          ld_name: String.t(),
          ln_type: String.t(),
          ln_inst: String.t(),
          do_name: String.t(),
          description: String.t(),
          do_type: String.t(),
          datatype: String.t(),
          service_id: String.t() | nil,
          max: String.t(),
          min: String.t(),
          maxlength: String.t(),
          step: String.t(),
          unit: String.t(),
          deadzonetype: String.t(),
          deadzoneval: String.t()
        }

  @valid_datatypes ~w(Boolean DBool Int Uint Long ULong Float Double String OcterString OctetString Hex)

  @doc "Returns the list of TS2.1 Table 27 standard `datatype` values."
  @spec valid_datatypes() :: [String.t()]
  def valid_datatypes, do: @valid_datatypes

  @doc """
  Computes the TS2.1 Section 8.1 `DataRefer` string: `LDname.LNtype.LNinst.DOname`.
  """
  @spec data_refer(t()) :: String.t()
  def data_refer(%__MODULE__{ld_name: ld, ln_type: lnt, ln_inst: lni, do_name: don}) do
    "#{ld}.#{lnt}.#{lni}.#{don}"
  end

  @doc """
  Evaluates whether a numeric change from `old_val` to `new_val` exceeds the point's
  configured deadband (`deadzonetype` `"0"` = relative percentage, `"1"` = absolute value).
  """
  @spec exceeds_deadband?(t(), number(), number()) :: boolean()
  def exceeds_deadband?(%__MODULE__{deadzonetype: dz_type, deadzoneval: dz_val}, old_val, new_val)
      when is_number(old_val) and is_number(new_val) do
    case Float.parse(to_string(dz_val)) do
      {threshold, _} when threshold > 0 ->
        diff = abs(new_val - old_val)

        case dz_type do
          "0" ->
            if old_val == 0, do: diff >= threshold, else: diff / abs(old_val) >= threshold

          "1" ->
            diff >= threshold

          _ ->
            old_val != new_val
        end

      _ ->
        old_val != new_val
    end
  end
end

defmodule ExCEP.Model.Service do
  @moduledoc """
  Represents one service group (`parameter`, `analog`, `discrete`, `control`, `accumulator`)
  inside a CSG CEP TS2.1 simplified JSON model (Table 28).
  """

  alias ExCEP.Model.Point

  defstruct [:service_id, description: "", dos: []]

  @type t :: %__MODULE__{
          service_id: String.t(),
          description: String.t(),
          dos: [Point.t()]
        }
end

defmodule ExCEP.Model do
  @moduledoc """
  CSG CEP Plug-and-Play Device Model structure aligned with **TS2.1**
  (Section 8, Tables 27–28, Section 9, Appendix B).

  ## Model Naming Convention (TS2.1 Section 8.1)
  `<manufacturerId>_<devType>_<fileType>_<version>`
  - `manufacturerId`: 1..6 ASCII alphanumeric/hyphen characters (no `_`)
  - `devType`: 1..12 ASCII alphanumeric/hyphen characters (no `_`)
  - `fileType`: `"I"` (DL/T 860 ICD) or `"J"` (simplified JSON)
  - `version`: `"Vx.xx"` (e.g. `"V1.00"`)
  - Example: `"AABB_ABC-1122C_J_V1.00"` -> file `"/data/app/model/AABB_ABC-1122C_J_V1.00.json"`
  """

  alias ExCEP.Common.{Timestamp, Types}
  alias ExCEP.Model.{Point, Service}

  defstruct [
    :schema,
    :model,
    :model_desc,
    :version,
    :manufacturer_id,
    :manufacturer_desc,
    :dev_type,
    :modify_time,
    services: []
  ]

  @type t :: %__MODULE__{
          schema: String.t(),
          model: String.t(),
          model_desc: String.t(),
          version: String.t(),
          manufacturer_id: String.t(),
          manufacturer_desc: String.t(),
          dev_type: String.t(),
          modify_time: String.t() | nil,
          services: [Service.t()]
        }

  @standard_services ~w(parameter analog discrete control accumulator)
  @default_model_dir "/data/app/model"

  @doc "Returns the 5 standard TS2.1 `serviceId` values."
  @spec standard_services() :: [String.t()]
  def standard_services, do: @standard_services

  @doc "Returns the default TS2.1 gateway model directory `\"/data/app/model\"`."
  @spec default_model_dir() :: String.t()
  def default_model_dir, do: @default_model_dir

  @doc """
  Validates a model name against TS2.1 Section 8.1:
  `<mfg(1..6)>_<devType(1..12)>_<I|J>_V<x.xx>`.
  """
  @spec validate_model_name(String.t()) :: :ok | {:error, :invalid_model_name}
  def validate_model_name(name) when is_binary(name) do
    if Regex.match?(~r/\A[A-Za-z0-9\-]{1,6}_[A-Za-z0-9\-]{1,12}_[IJ]_V\d+\.\d{2}\z/, name) do
      :ok
    else
      {:error, :invalid_model_name}
    end
  end

  def validate_model_name(_), do: {:error, :invalid_model_name}

  @doc """
  Validates a TS2.1 simplified model filename (`"<model>.json"`) or ICD filename (`"<model>.icd"`).
  """
  @spec validate_filename(String.t()) :: :ok | {:error, :invalid_model_filename}
  def validate_filename(filename) when is_binary(filename) do
    base = Path.basename(filename)

    cond do
      String.ends_with?(base, ".json") ->
        name = String.trim_trailing(base, ".json")

        if match?(:ok, validate_model_name(name)) and String.contains?(name, "_J_"),
          do: :ok,
          else: {:error, :invalid_model_filename}

      String.ends_with?(base, ".icd") ->
        name = String.trim_trailing(base, ".icd")

        if match?(:ok, validate_model_name(name)) and String.contains?(name, "_I_"),
          do: :ok,
          else: {:error, :invalid_model_filename}

      true ->
        {:error, :invalid_model_filename}
    end
  end

  def validate_filename(_), do: {:error, :invalid_model_filename}

  @doc "Lists all `%Point{}` entries for `service_id` (or across all services if `nil`)."
  @spec list_points(t(), String.t() | nil) :: [Point.t()]
  def list_points(%__MODULE__{services: services}, nil) do
    Enum.flat_map(services, & &1.dos)
  end

  def list_points(%__MODULE__{services: services}, service_id) when is_binary(service_id) do
    case Enum.find(services, &(&1.service_id == service_id)) do
      %Service{dos: dos} -> dos
      nil -> []
    end
  end

  @doc """
  Finds a `%Point{}` by `service_id` and its `DataRefer` (`"LDname.LNtype.LNinst.DOname"`)
  or bare `DOname`.
  """
  @spec find_point(t(), String.t(), String.t()) :: {:ok, Point.t()} | {:error, :not_found}
  def find_point(%__MODULE__{} = model, service_id, ref_or_doname) do
    pts = list_points(model, service_id)

    case Enum.find(pts, fn p ->
           Point.data_refer(p) == ref_or_doname or p.do_name == ref_or_doname
         end) do
      %Point{} = pt -> {:ok, pt}
      nil -> {:error, :not_found}
    end
  end

  @doc """
  Builds the TS2.2 `GetModelResp` / `ModelChange` metadata map (`ModelName`, `ModifyTime`,
  `FullPathFileName`, `FileCrc`) for a model and its serialized file binary.
  """
  @spec build_model_meta(t(), String.t(), binary()) :: map()
  def build_model_meta(%__MODULE__{} = model, full_path_file_name, file_binary)
      when is_binary(full_path_file_name) and is_binary(file_binary) do
    %{
      "ModelName" => model.model,
      "ModifyTime" => model.modify_time || Timestamp.now(),
      "FullPathFileName" => full_path_file_name,
      "FileCrc" => Types.crc32_hex(file_binary)
    }
  end
end
