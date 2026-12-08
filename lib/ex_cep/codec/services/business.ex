defmodule ExCEP.Codec.Services.Business do
  @moduledoc """
  Builders for all Business Channel (TCP 9902) ASDUs per CSG CEP TS2.2 Section 8:
  - 8.2 Model Discovery (`GetModel`, `GetModelResp`)
  - 8.3 Model Change (`ModelChange`, `ModelChangeResp`)
  - 8.4–8.6 Sub-device Lifecycle (`DevAdd/Resp`, `DevUpdate/Resp`, `DevDel/Resp`)
  - 8.7–8.8 Data Subscription (`DataSubs/Resp`, `GetDataSubs/Resp`)
  - 8.9 Spontaneous/Periodic Reporting (`DataSpont`, `DataSpontResp`)
  - 8.10 Data Read (`DataRead`, `DataReadResp`)
  - 8.11 Parameter/Setting Read (`ParaRead`, `ParaReadResp`)
  - 8.12 Topology File Query (`GetTopoFile`, `GetTopoFileResp`)
  - 8.13 Message File Query (`GetMessage`, `GetMessageResp`)
  - 8.14 Remote Control & Regulation (`CtrlCmd`, `CtrlCmdResp`)
  - 8.15 Parameter/Setting Preset, Activate, Cancel (`ParaSet*`, `ParaActivate*`, `ParaCancel*`)
  - 8.16 Historical Data Query (`GetHisData`, `GetHisDataResp`)
  """

  alias ExCEP.Codec.DataAsdu
  alias ExCEP.Codec.Services.Common
  alias ExCEP.Common.Types

  # ---------------------------------------------------------------------------
  # 8.2 / 8.3 Device Models
  # ---------------------------------------------------------------------------

  def get_model(node_id, opts \\ []) do
    DataAsdu.new("GetModel", node_id, :request, %{}, opts)
  end

  def get_model_resp(%DataAsdu{} = req, models) when is_list(models) do
    DataAsdu.reply(req, "GetModelResp", %{"Models" => models})
  end

  def model_change(node_id, models, opts \\ []) when is_list(models) do
    DataAsdu.new("ModelChange", node_id, :spontaneous, %{"Models" => models}, opts)
  end

  def model_change_resp(%DataAsdu{} = req, models_results) when is_list(models_results) do
    DataAsdu.reply(req, "ModelChangeResp", %{"Models" => models_results}, cot: :confirm)
  end

  # ---------------------------------------------------------------------------
  # 8.4–8.6 Sub-devices
  # ---------------------------------------------------------------------------

  def dev_add(node_id, devices, opts \\ []) when is_list(devices) do
    DataAsdu.new("DevAdd", node_id, :spontaneous, %{"Devices" => devices}, opts)
  end

  def dev_add_resp(%DataAsdu{} = req, device_results) when is_list(device_results) do
    DataAsdu.reply(req, "DevAddResp", %{"Devices" => device_results}, cot: :confirm)
  end

  def dev_update(node_id, devices, opts \\ []) when is_list(devices) do
    DataAsdu.new("DevUpdate", node_id, :spontaneous, %{"Devices" => devices}, opts)
  end

  def dev_update_resp(%DataAsdu{} = req, device_results) when is_list(device_results) do
    DataAsdu.reply(req, "DevUpdateResp", %{"Devices" => device_results}, cot: :confirm)
  end

  def dev_del(node_id, devices, opts \\ []) when is_list(devices) do
    DataAsdu.new("DevDel", node_id, :spontaneous, %{"Devices" => devices}, opts)
  end

  @doc """
  Builds a `DevDelResp` (respects `compat: %ExCEP.Compat{dev_del_resp_name: ...}` or `legacy_typo: true`).
  """
  def dev_del_resp(%DataAsdu{} = req, device_results, opts \\ []) when is_list(device_results) do
    fun_name =
      case Keyword.get(opts, :compat) do
        %ExCEP.Compat{dev_del_resp_name: name} -> name
        _ -> if Keyword.get(opts, :legacy_typo, false), do: "DevDelRsep", else: "DevDelResp"
      end

    DataAsdu.reply(req, fun_name, %{"Devices" => device_results}, cot: :confirm)
  end

  # ---------------------------------------------------------------------------
  # 8.7 / 8.8 Data Subscription
  # ---------------------------------------------------------------------------

  def data_subs(node_id, subs, opts \\ []) when is_list(subs) do
    DataAsdu.new("DataSubs", node_id, :request, %{"Subs" => subs}, opts)
  end

  def data_subs_resp(%DataAsdu{} = req, subs_results) when is_list(subs_results) do
    DataAsdu.reply(req, "DataSubsResp", %{"Subs" => subs_results})
  end

  def get_data_subs(node_id, subs, opts \\ []) when is_list(subs) do
    DataAsdu.new("GetDataSubs", node_id, :request, %{"Subs" => subs}, opts)
  end

  def get_data_subs_resp(%DataAsdu{} = req, subs) when is_list(subs) do
    DataAsdu.reply(req, "GetDataSubsResp", %{"Subs" => subs})
  end

  # ---------------------------------------------------------------------------
  # 8.9 Data Spontaneous / Periodic Upload
  # ---------------------------------------------------------------------------

  def data_spont(node_id, devices, opts \\ []) when is_list(devices) do
    cot = Keyword.get(opts, :cot, :spontaneous)
    DataAsdu.new("DataSpont", node_id, cot, %{"Devices" => devices}, opts)
  end

  def data_spont_resp(%DataAsdu{} = req, device_results) when is_list(device_results) do
    DataAsdu.reply(req, "DataSpontResp", %{"Devices" => device_results}, cot: :confirm)
  end

  # ---------------------------------------------------------------------------
  # 8.10 / 8.11 Data Read & Parameter Read
  # ---------------------------------------------------------------------------

  def data_read(node_id, devices, opts \\ []) when is_list(devices) do
    DataAsdu.new("DataRead", node_id, :request, %{"Devices" => devices}, opts)
  end

  def data_read_resp(%DataAsdu{} = req, devices) when is_list(devices) do
    DataAsdu.reply(req, "DataReadResp", %{"Devices" => devices})
  end

  def para_read(node_id, devices, opts \\ []) when is_list(devices) do
    all_key =
      case Keyword.get(opts, :compat) do
        %ExCEP.Compat{para_read_all_key: key} -> key
        _ -> Keyword.get(opts, :all_key)
      end

    normalized_devices =
      if is_binary(all_key) do
        Enum.map(devices, &normalize_para_read_device(&1, all_key))
      else
        devices
      end

    DataAsdu.new("ParaRead", node_id, :request, %{"Devices" => normalized_devices}, opts)
  end

  defp normalize_para_read_device(%{"Services" => svcs} = dev, all_key) when is_list(svcs) do
    mapped =
      Enum.map(svcs, fn
        %{} = svc ->
          case Map.get(svc, "DataAll") || Map.get(svc, "All") do
            nil ->
              svc

            val ->
              svc
              |> Map.delete("DataAll")
              |> Map.delete("All")
              |> Map.put(all_key, val)
          end

        other ->
          other
      end)

    Map.put(dev, "Services", mapped)
  end

  defp normalize_para_read_device(other, _all_key), do: other

  def para_read_resp(%DataAsdu{} = req, devices) when is_list(devices) do
    DataAsdu.reply(req, "ParaReadResp", %{"Devices" => devices})
  end

  # ---------------------------------------------------------------------------
  # 8.12 / 8.13 Topology & Message File Queries
  # ---------------------------------------------------------------------------

  def get_topo_file(node_id, opts \\ []) do
    DataAsdu.new("GetTopoFile", node_id, :request, %{}, opts)
  end

  def get_topo_file_resp(%DataAsdu{} = req, file_list) when is_list(file_list) do
    DataAsdu.reply(req, "GetTopoFileResp", %{"FileList" => file_list})
  end

  def get_message(node_id, start_time, end_time, max_number, opts \\ []) do
    data = %{
      "StartTime" => start_time,
      "EndTime" => end_time,
      "MaxNumber" => to_string(max_number)
    }

    DataAsdu.new("GetMessage", node_id, :request, data, opts)
  end

  def get_message_resp(%DataAsdu{} = req, file_list, has_more? \\ false)
      when is_list(file_list) do
    DataAsdu.reply(req, "GetMessageResp", %{
      "Continue" => if(has_more?, do: "1", else: "0"),
      "FileList" => file_list
    })
  end

  # ---------------------------------------------------------------------------
  # 8.14 Remote Control & Regulation (遥控 / 遥调)
  # ---------------------------------------------------------------------------

  def ctrl_cmd(node_id, device_id, data_refer, ctrl_type, ctrl_val, opts \\ []) do
    data = %{
      "DeviceId" => device_id,
      "DataRefer" => data_refer,
      "CtrlType" => Types.encode_ctrl_type(ctrl_type),
      "CtrlVal" => to_string(ctrl_val)
    }

    DataAsdu.new("CtrlCmd", node_id, :request, data, opts)
  end

  def ctrl_cmd_resp(%DataAsdu{} = req, result, opts \\ []) do
    DataAsdu.reply(req, "CtrlCmdResp", Common.status_payload(%{}, result, opts))
  end

  # ---------------------------------------------------------------------------
  # 8.15 Parameter / Setting Preset, Activate, Cancel
  # ---------------------------------------------------------------------------

  def para_set(node_id, device_id, set_id, para_list, opts \\ []) when is_list(para_list) do
    data = %{
      "DeviceId" => device_id,
      "SetId" => to_string(set_id),
      "ParaList" => para_list
    }

    DataAsdu.new("ParaSet", node_id, :request, data, opts)
  end

  def para_set_resp(%DataAsdu{} = req, result, opts \\ []) do
    base = %{"DeviceId" => Map.get(req.data, "DeviceId", "")}
    DataAsdu.reply(req, "ParaSetResp", Common.status_payload(base, result, opts))
  end

  def para_activate(node_id, device_id, set_id, opts \\ []) do
    data = %{"DeviceId" => device_id, "SetId" => to_string(set_id)}
    DataAsdu.new("ParaActivate", node_id, :request, data, opts)
  end

  def para_activate_resp(%DataAsdu{} = req, result, opts \\ []) do
    base = %{"DeviceId" => Map.get(req.data, "DeviceId", "")}
    DataAsdu.reply(req, "ParaActivateResp", Common.status_payload(base, result, opts))
  end

  def para_cancel(node_id, device_id, set_id, opts \\ []) do
    data = %{"DeviceId" => device_id, "SetId" => to_string(set_id)}
    DataAsdu.new("ParaCancel", node_id, :request, data, opts)
  end

  def para_cancel_resp(%DataAsdu{} = req, result, opts \\ []) do
    base = %{"DeviceId" => Map.get(req.data, "DeviceId", "")}
    DataAsdu.reply(req, "ParaCancelResp", Common.status_payload(base, result, opts))
  end

  # ---------------------------------------------------------------------------
  # 8.16 Historical Data Query
  # ---------------------------------------------------------------------------

  def get_his_data(node_id, devices, opts \\ []) when is_list(devices) do
    DataAsdu.new("GetHisData", node_id, :request, %{"Devices" => devices}, opts)
  end

  def get_his_data_resp(%DataAsdu{} = req, devices, has_more? \\ false) when is_list(devices) do
    DataAsdu.reply(req, "GetHisDataResp", %{
      "Continue" => if(has_more?, do: "1", else: "0"),
      "Devices" => devices
    })
  end
end
