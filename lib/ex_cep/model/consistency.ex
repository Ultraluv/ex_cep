defmodule ExCEP.Model.Consistency do
  @moduledoc """
  ICD ↔ Simplified JSON Model consistency verifier per CSG CEP **TS2.1** Section 9.3:

  > "设备的ICD模型和简化模型如果同时提供，二者的数据项应具备对应关系一致性。
  > 数据对象的数量、数据对象名、中文语义和数据对象类型应完全一致。"
  """

  alias ExCEP.Model
  alias ExCEP.Model.Point

  @type mismatch ::
          {:count_mismatch, non_neg_integer(), non_neg_integer()}
          | {:missing_in_json, String.t()}
          | {:missing_in_icd, String.t()}
          | {:description_mismatch, String.t(), String.t(), String.t()}
          | {:do_type_mismatch, String.t(), String.t(), String.t()}

  @doc """
  Verifies consistency between an ICD `%ExCEP.Model{}` and a simplified JSON `%ExCEP.Model{}`.

  Checks:
  1. Total number of Data Objects (`DO`) matches.
  2. Every DO matches on `DOname` (scoped by `LDname.LNinst.DOname` or `DOname`),
     Chinese semantic `description`, and `DOtype` (CDC).

  Returns `:ok` or `{:error, [mismatch()]}`.
  """
  @spec verify(Model.t(), Model.t()) :: :ok | {:error, [mismatch()]}
  def verify(%Model{} = icd_model, %Model{} = json_model) do
    icd_pts = Model.list_points(icd_model, nil)
    json_pts = Model.list_points(json_model, nil)

    count_err =
      if length(icd_pts) == length(json_pts),
        do: [],
        else: [{:count_mismatch, length(icd_pts), length(json_pts)}]

    icd_map = index_points(icd_pts)
    json_map = index_points(json_pts)

    missing_in_json =
      icd_map
      |> Map.keys()
      |> Enum.reject(&Map.has_key?(json_map, &1))
      |> Enum.map(&{:missing_in_json, &1})

    missing_in_icd =
      json_map
      |> Map.keys()
      |> Enum.reject(&Map.has_key?(icd_map, &1))
      |> Enum.map(&{:missing_in_icd, &1})

    field_errs =
      Enum.flat_map(icd_map, fn {key, icd_pt} ->
        case Map.get(json_map, key) do
          nil ->
            []

          json_pt ->
            desc_err =
              if icd_pt.description == json_pt.description,
                do: [],
                else: [{:description_mismatch, key, icd_pt.description, json_pt.description}]

            type_err =
              if icd_pt.do_type == json_pt.do_type,
                do: [],
                else: [{:do_type_mismatch, key, icd_pt.do_type, json_pt.do_type}]

            desc_err ++ type_err
        end
      end)

    case count_err ++ missing_in_json ++ missing_in_icd ++ field_errs do
      [] -> :ok
      errors -> {:error, errors}
    end
  end

  defp index_points(points) do
    Map.new(points, fn %Point{} = pt ->
      key = "#{pt.ld_name}.#{pt.do_name}"
      {key, pt}
    end)
  end
end
