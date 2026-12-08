defmodule ExCEP.Codec.Services.Management do
  @moduledoc """
  Builders for all Management Channel (TCP 9901) ASDUs per CSG CEP TS2.2 Section 7:
  - 7.2 / 7.3 Time Sync & Time Read (`TimeSyncReq/Resp`, `TimeReadReq/Resp`)
  - 7.4 Device Management (`DeviceUpdate*`, `DeviceCtrl*`, `DeviceInfo*`, `DeviceStatus*`, `DeviceConfig*`, `SysAlarm`)
  - 7.5 Container Management (`ConInstall*`, `ConStatus*`, `ConStart*`, `ConStop*`, `ConRestart*`, `ConRemove*`, `ConGetConfig*`, `ConSetConfig*`, `ConAlarm`)
  - 7.6 Application Management (`AppInstall*`, `AppStatus*`, `AppStart*`, `AppStop*`, `AppRemove*`, `AppEnable*`, `AppDisable*`, `AppGetConfig*`, `AppSetConfig*`, `AppAlarm`)
  - 7.7 Log Management (`DeviceGetLog*`, `ContGetLog*`, `AppGetLog*`)
  """

  alias ExCEP.Codec.DataAsdu
  alias ExCEP.Codec.Services.Common
  alias ExCEP.Common.{AlarmEvent, Timestamp}

  # ---------------------------------------------------------------------------
  # 7.2 / 7.3 Time Sync & Time Read
  # ---------------------------------------------------------------------------

  def time_sync_req(node_id, time \\ nil, opts \\ []) do
    DataAsdu.new("TimeSyncReq", node_id, :request, %{"Time" => time || Timestamp.now()}, opts)
  end

  def time_sync_resp(%DataAsdu{} = req, result, opts \\ []) do
    DataAsdu.reply(req, "TimeSyncResp", Common.status_payload(%{}, result, opts))
  end

  def time_read_req(node_id, opts \\ []) do
    DataAsdu.new("TimeReadReq", node_id, :request, %{}, opts)
  end

  def time_read_resp(%DataAsdu{} = req, time \\ nil) do
    DataAsdu.reply(req, "TimeReadResp", %{"Time" => time || Timestamp.now()})
  end

  # ---------------------------------------------------------------------------
  # 7.4 Device Management
  # ---------------------------------------------------------------------------

  def device_update_req(node_id, job_id, version, upgrade_type, file_map, opts \\ []) do
    data =
      %{
        "JobId" => to_string(job_id),
        "Version" => to_string(version),
        "UpgradeType" => to_string(upgrade_type),
        "File" => file_map
      }
      |> maybe_put("Policy", Keyword.get(opts, :policy))

    DataAsdu.new("DeviceUpdateReq", node_id, :request, data, opts)
  end

  def device_update_resp(%DataAsdu{} = req, result, opts \\ []) do
    job_id = Map.get(req.data, "JobId", Keyword.get(opts, :job_id, ""))

    DataAsdu.reply(
      req,
      "DeviceUpdateResp",
      Common.status_payload(%{"JobId" => to_string(job_id)}, result, opts)
    )
  end

  def device_update_status_req(node_id, job_id, opts \\ []) do
    DataAsdu.new(
      "DeviceUpdateStatusReq",
      node_id,
      :request,
      %{"JobId" => to_string(job_id)},
      opts
    )
  end

  @doc """
  Note: Table 35 in TS2.2 uses `"DeviceUpdateResp"` for the upgrade status response FunName.
  """
  def device_update_status_resp(%DataAsdu{} = req, progress, state) do
    job_id = Map.get(req.data, "JobId", "")

    DataAsdu.reply(req, "DeviceUpdateResp", %{
      "JobId" => to_string(job_id),
      "Progress" => to_string(progress),
      "State" => to_string(state)
    })
  end

  def device_update_result(node_id, job_id, result, opts \\ []) do
    data = Common.status_payload(%{"JobId" => to_string(job_id)}, result, opts)
    DataAsdu.new("DeviceUpdateResult", node_id, :spontaneous, data, opts)
  end

  def device_ctrl_req(node_id, action, opts \\ []) do
    DataAsdu.new("DeviceCtrlReq", node_id, :request, %{"Action" => to_string(action)}, opts)
  end

  def device_ctrl_resp(%DataAsdu{} = req, result, opts \\ []) do
    DataAsdu.reply(req, "DeviceCtrlResp", Common.status_payload(%{}, result, opts))
  end

  def device_info_req(node_id, opts \\ []) do
    DataAsdu.new("DeviceInfoReq", node_id, :request, %{}, opts)
  end

  def device_info_resp(%DataAsdu{} = req, info_map) when is_map(info_map) do
    DataAsdu.reply(req, "DeviceInfoResp", info_map)
  end

  def device_status_req(node_id, opts \\ []) do
    DataAsdu.new("DeviceStatusReq", node_id, :request, %{}, opts)
  end

  def device_status_resp(%DataAsdu{} = req, status_map) when is_map(status_map) do
    DataAsdu.reply(req, "DeviceStatusResp", status_map)
  end

  def device_config_req(node_id, config_map, opts \\ []) when is_map(config_map) do
    DataAsdu.new("DeviceConfigReq", node_id, :request, config_map, opts)
  end

  def device_config_resp(%DataAsdu{} = req, result, opts \\ []) do
    DataAsdu.reply(req, "DeviceConfigResp", Common.status_payload(%{}, result, opts))
  end

  def sys_alarm(node_id, event_code, msg \\ nil, opts \\ []) do
    {code, resolved_msg} = resolve_alarm(event_code, msg)
    data = %{"Event" => code} |> maybe_put("Msg", resolved_msg)
    DataAsdu.new("SysAlarm", node_id, :spontaneous, data, opts)
  end

  # ---------------------------------------------------------------------------
  # 7.5 Container Management
  # ---------------------------------------------------------------------------

  def con_install_req(node_id, container, params \\ %{}, opts \\ []) do
    data = Map.put(params, "Container", container)
    DataAsdu.new("ConInstallReq", node_id, :request, data, opts)
  end

  def con_install_resp(%DataAsdu{} = req, result, opts \\ []) do
    DataAsdu.reply(req, "ConInstallResp", Common.status_payload(%{}, result, opts))
  end

  def con_status_req(node_id, container \\ nil, opts \\ []) do
    data = if container, do: %{"Container" => container}, else: %{}
    DataAsdu.new("ConStatusReq", node_id, :request, data, opts)
  end

  def con_status_resp(%DataAsdu{} = req, cont_status_list) when is_list(cont_status_list) do
    DataAsdu.reply(req, "ConStatusResp", %{"ContStatus" => cont_status_list})
  end

  def con_start_req(node_id, container, opts \\ []),
    do: DataAsdu.new("ConStartReq", node_id, :request, %{"Container" => container}, opts)

  def con_start_resp(%DataAsdu{} = req, result, opts \\ []),
    do: DataAsdu.reply(req, "ConStartResp", Common.status_payload(%{}, result, opts))

  def con_stop_req(node_id, container, opts \\ []),
    do: DataAsdu.new("ConStopReq", node_id, :request, %{"Container" => container}, opts)

  def con_stop_resp(%DataAsdu{} = req, result, opts \\ []),
    do: DataAsdu.reply(req, "ConStopResp", Common.status_payload(%{}, result, opts))

  def con_restart_req(node_id, container, opts \\ []),
    do: DataAsdu.new("ConRestartReq", node_id, :request, %{"Container" => container}, opts)

  def con_restart_resp(%DataAsdu{} = req, result, opts \\ []),
    do: DataAsdu.reply(req, "ConRestartResp", Common.status_payload(%{}, result, opts))

  def con_remove_req(node_id, container, opts \\ []),
    do: DataAsdu.new("ConRemoveReq", node_id, :request, %{"Container" => container}, opts)

  def con_remove_resp(%DataAsdu{} = req, result, opts \\ []),
    do: DataAsdu.reply(req, "ConRemoveResp", Common.status_payload(%{}, result, opts))

  def con_get_config_req(node_id, container \\ nil, opts \\ []) do
    data = if container, do: %{"Container" => container}, else: %{}
    DataAsdu.new("ConGetConfigReq", node_id, :request, data, opts)
  end

  def con_get_config_resp(%DataAsdu{} = req, cont_cfgs) when is_list(cont_cfgs) do
    DataAsdu.reply(req, "ConGetConfigResp", %{"ContCfgs" => cont_cfgs})
  end

  def con_set_config_req(node_id, container, cfg_map, opts \\ []) when is_map(cfg_map) do
    DataAsdu.new(
      "ConSetConfigReq",
      node_id,
      :request,
      Map.put(cfg_map, "Container", container),
      opts
    )
  end

  def con_set_config_resp(%DataAsdu{} = req, result, opts \\ []),
    do: DataAsdu.reply(req, "ConSetConfigResp", Common.status_payload(%{}, result, opts))

  def con_alarm(node_id, container, event_code, msg \\ nil, opts \\ []) do
    {code, resolved_msg} = resolve_alarm(event_code, msg)

    data =
      %{"Container" => container, "Event" => code}
      |> maybe_put("Msg", resolved_msg)

    DataAsdu.new("ConAlarm", node_id, :spontaneous, data, opts)
  end

  # ---------------------------------------------------------------------------
  # 7.6 Application Management
  # ---------------------------------------------------------------------------

  def app_install_req(node_id, job_id, container, app, version, file_map, opts \\ []) do
    data =
      %{
        "JobId" => to_string(job_id),
        "Container" => container,
        "App" => app,
        "Version" => to_string(version),
        "File" => file_map
      }
      |> maybe_put("Policy", Keyword.get(opts, :policy))
      |> maybe_put("CfgCpu", Keyword.get(opts, :cfg_cpu))
      |> maybe_put("CfgMem", Keyword.get(opts, :cfg_mem))
      |> maybe_put("Enable", Keyword.get(opts, :enable))

    DataAsdu.new("AppInstallReq", node_id, :request, data, opts)
  end

  def app_install_resp(%DataAsdu{} = req, result, opts \\ []) do
    job_id = Map.get(req.data, "JobId", "")

    DataAsdu.reply(
      req,
      "AppInstallResp",
      Common.status_payload(%{"JobId" => to_string(job_id)}, result, opts)
    )
  end

  def app_install_status_req(node_id, job_id, opts \\ []) do
    DataAsdu.new("AppInstallStatusReq", node_id, :request, %{"JobId" => to_string(job_id)}, opts)
  end

  def app_install_status_resp(%DataAsdu{} = req, progress, state) do
    job_id = Map.get(req.data, "JobId", "")

    DataAsdu.reply(req, "AppInstallStatusResp", %{
      "JobId" => to_string(job_id),
      "Progress" => to_string(progress),
      "State" => to_string(state)
    })
  end

  def app_install_result(node_id, job_id, result, opts \\ []) do
    data = Common.status_payload(%{"JobId" => to_string(job_id)}, result, opts)
    DataAsdu.new("AppInstallResult", node_id, :spontaneous, data, opts)
  end

  def app_status_req(node_id, container, app \\ nil, opts \\ []) do
    data = %{"Container" => container} |> maybe_put("App", app)
    DataAsdu.new("AppStatusReq", node_id, :request, data, opts)
  end

  def app_status_resp(%DataAsdu{} = req, container, app_status_list) do
    DataAsdu.reply(req, "AppStatusResp", %{
      "Container" => container,
      "AppStatus" => app_status_list
    })
  end

  def app_start_req(node_id, container, app, opts \\ []),
    do:
      DataAsdu.new(
        "AppStartReq",
        node_id,
        :request,
        %{"Container" => container, "App" => app},
        opts
      )

  def app_start_resp(%DataAsdu{} = req, result, opts \\ []),
    do: DataAsdu.reply(req, "AppStartResp", Common.status_payload(%{}, result, opts))

  def app_stop_req(node_id, container, app, opts \\ []),
    do:
      DataAsdu.new(
        "AppStopReq",
        node_id,
        :request,
        %{"Container" => container, "App" => app},
        opts
      )

  def app_stop_resp(%DataAsdu{} = req, result, opts \\ []),
    do: DataAsdu.reply(req, "AppStopResp", Common.status_payload(%{}, result, opts))

  def app_remove_req(node_id, container, app, opts \\ []),
    do:
      DataAsdu.new(
        "AppRemoveReq",
        node_id,
        :request,
        %{"Container" => container, "App" => app},
        opts
      )

  def app_remove_resp(%DataAsdu{} = req, result, opts \\ []),
    do: DataAsdu.reply(req, "AppRemoveResp", Common.status_payload(%{}, result, opts))

  def app_enable_req(node_id, container, app, opts \\ []),
    do:
      DataAsdu.new(
        "AppEnableReq",
        node_id,
        :request,
        %{"Container" => container, "App" => app},
        opts
      )

  def app_enable_resp(%DataAsdu{} = req, result, opts \\ []),
    do: DataAsdu.reply(req, "AppEnableResp", Common.status_payload(%{}, result, opts))

  def app_disable_req(node_id, container, app, opts \\ []),
    do:
      DataAsdu.new(
        "AppDisableReq",
        node_id,
        :request,
        %{"Container" => container, "App" => app},
        opts
      )

  def app_disable_resp(%DataAsdu{} = req, result, opts \\ []),
    do: DataAsdu.reply(req, "AppDisableResp", Common.status_payload(%{}, result, opts))

  def app_get_config_req(node_id, container, app \\ nil, opts \\ []) do
    data = %{"Container" => container} |> maybe_put("App", app)
    DataAsdu.new("AppGetConfigReq", node_id, :request, data, opts)
  end

  def app_get_config_resp(%DataAsdu{} = req, app_cfgs) when is_list(app_cfgs) do
    DataAsdu.reply(req, "AppGetConfigResp", %{"AppCfgs" => app_cfgs})
  end

  def app_set_config_req(node_id, container, app, cfg_cpu, cfg_mem, opts \\ []) do
    data = %{
      "Container" => container,
      "App" => app,
      "CfgCpu" => cfg_cpu,
      "CfgMem" => cfg_mem
    }

    DataAsdu.new("AppSetConfigReq", node_id, :request, data, opts)
  end

  def app_set_config_resp(%DataAsdu{} = req, result, opts \\ []),
    do: DataAsdu.reply(req, "AppSetConfigResp", Common.status_payload(%{}, result, opts))

  def app_alarm(node_id, container, app, event_code, msg \\ nil, opts \\ []) do
    {code, resolved_msg} = resolve_alarm(event_code, msg)

    data =
      %{"Container" => container, "App" => app, "Event" => code}
      |> maybe_put("Msg", resolved_msg)

    DataAsdu.new("AppAlarm", node_id, :spontaneous, data, opts)
  end

  # ---------------------------------------------------------------------------
  # 7.7 Log Management
  # ---------------------------------------------------------------------------

  def device_get_log_req(node_id, opts \\ []),
    do: DataAsdu.new("DeviceGetLogReq", node_id, :request, %{}, opts)

  def device_get_log_resp(%DataAsdu{} = req, result, opts \\ []) do
    base = maybe_put(%{}, "File", Keyword.get(opts, :file))
    DataAsdu.reply(req, "DeviceGetLogResp", Common.status_payload(base, result, opts))
  end

  def cont_get_log_req(node_id, container, opts \\ []),
    do: DataAsdu.new("ContGetLogReq", node_id, :request, %{"Container" => container}, opts)

  def cont_get_log_resp(%DataAsdu{} = req, result, opts \\ []) do
    base = maybe_put(%{}, "File", Keyword.get(opts, :file))
    DataAsdu.reply(req, "ContGetLogResp", Common.status_payload(base, result, opts))
  end

  def app_get_log_req(node_id, container, app, opts \\ []),
    do:
      DataAsdu.new(
        "AppGetLogReq",
        node_id,
        :request,
        %{"Container" => container, "App" => app},
        opts
      )

  def app_get_log_resp(%DataAsdu{} = req, result, opts \\ []) do
    base = maybe_put(%{}, "File", Keyword.get(opts, :file))
    DataAsdu.reply(req, "AppGetLogResp", Common.status_payload(base, result, opts))
  end

  defp resolve_alarm(event_code, msg) do
    code = AlarmEvent.encode(event_code)

    resolved_msg =
      cond do
        is_binary(msg) and msg != "" ->
          String.slice(msg, 0, 256)

        true ->
          case AlarmEvent.decode(code) do
            {:ok, %{description: desc}} -> String.slice(desc, 0, 256)
            {:error, :unknown_alarm_code} -> nil
          end
      end

    {code, resolved_msg}
  end

  defp maybe_put(map, _k, nil), do: map
  defp maybe_put(map, k, v), do: Map.put(map, k, v)
end
