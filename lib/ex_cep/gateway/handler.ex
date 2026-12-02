defmodule ExCEP.Gateway.Handler do
  @moduledoc """
  Callback behaviour for handling incoming Cluster (Master) commands on an Edge Gateway.

  A handler receives decoded `%ExCEP.Codec.DataAsdu{}` requests and returns:
  - `{:reply, %DataAsdu{}, new_state}` to send a response back to the Cluster
  - `{:noreply, new_state}` when no response is required (e.g. confirmations)
  """

  alias ExCEP.Codec.DataAsdu

  @type state :: term()

  @callback init(opts :: term()) :: {:ok, state()}

  @callback handle_asdu(
              asdu :: DataAsdu.t(),
              channel :: :management | :business,
              state :: state()
            ) ::
              {:reply, DataAsdu.t(), state()}
              | {:noreply, state()}
end

defmodule ExCEP.Gateway.DefaultHandler do
  @moduledoc """
  Reference in-memory `ExCEP.Gateway.Handler` implementation supporting:
  - Management channel: `TimeReadReq`, `TimeSyncReq`, `DeviceInfoReq`, `DeviceStatusReq`,
    `DeviceConfigReq`, `DeviceCtrlReq`, `DeviceUpdateReq`, `DeviceUpdateStatusReq`,
    Container/App/Log commands.
  - Business channel: `GetModel`, `DataSubs`, `GetDataSubs`, `DataRead`, `ParaRead`,
    `GetTopoFile`, `GetMessage`, `GetHisData`,
    SBO/Direct `CtrlCmd` state machine (Section 8.14),
    and Preset/Activate/Cancel `ParaSet`/`ParaActivate`/`ParaCancel` state machine (Section 8.15).
  """

  @behaviour ExCEP.Gateway.Handler

  alias ExCEP.Codec.DataAsdu
  alias ExCEP.Codec.Services.{Business, Common, Management}
  alias ExCEP.Common.{Timestamp, Types}
  alias ExCEP.Gateway.{Client, FileTransfer, SubscriptionManager}

  defstruct [
    :gateway_id,
    device_info: %{},
    device_status: %{},
    device_config: %{},
    containers: %{},
    apps: %{},
    models: [],
    topo_files: [],
    message_files: [],
    data_values: %{},
    parameters: %{},
    history_records: %{},
    subscriptions: nil,
    # Section 8.14: per-device pending select %{device_id => %{data_refer, ctrl_type, ctrl_val}}
    pending_selects: %{},
    # Section 8.15: per-device pending preset %{device_id => %{set_id, para_list}}
    pending_presets: %{},
    # Upgrade / install jobs %{job_id => %{progress, state}}
    jobs: %{},
    # Virtual file store %{full_path => binary()} for FileGet / FileSend
    files: %{},
    # Log file path mapping: %{:device | {:container, c} | {:app, c, a} => path}
    log_files: %{},
    file_transfers: %{},
    on_file_received: nil,
    on_asdu: nil
  ]

  @impl true
  def init(opts) do
    opts = if is_list(opts), do: opts, else: []

    state = %__MODULE__{
      gateway_id: Keyword.get(opts, :gateway_id, "GW-001"),
      device_info: Keyword.get(opts, :device_info, default_device_info()),
      device_status: Keyword.get(opts, :device_status, default_device_status()),
      device_config: Keyword.get(opts, :device_config, %{}),
      containers: Keyword.get(opts, :containers, %{}),
      apps: Keyword.get(opts, :apps, %{}),
      models: Keyword.get(opts, :models, []),
      topo_files: Keyword.get(opts, :topo_files, []),
      message_files: Keyword.get(opts, :message_files, []),
      data_values: Keyword.get(opts, :data_values, %{}),
      parameters: Keyword.get(opts, :parameters, %{}),
      history_records: Keyword.get(opts, :history_records, %{}),
      subscriptions: SubscriptionManager.new(),
      files: Keyword.get(opts, :files, %{}),
      log_files: Keyword.get(opts, :log_files, %{}),
      on_file_received: Keyword.get(opts, :on_file_received),
      on_asdu: Keyword.get(opts, :on_asdu)
    }

    {:ok, state}
  end

  @impl true
  def handle_asdu(%DataAsdu{} = asdu, channel, state) do
    if is_function(state.on_asdu, 2), do: state.on_asdu.(asdu, channel)
    dispatch(asdu, state)
  end

  # ---------------------------------------------------------------------------
  # Management Channel Handlers
  # ---------------------------------------------------------------------------

  defp dispatch(%DataAsdu{head: %{fun_name: "TimeSyncReq"}} = req, state) do
    {:reply, Management.time_sync_resp(req, :ok), state}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "TimeReadReq"}} = req, state) do
    {:reply, Management.time_read_resp(req, Timestamp.now()), state}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "DeviceInfoReq"}} = req, state) do
    {:reply, Management.device_info_resp(req, state.device_info), state}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "DeviceStatusReq"}} = req, state) do
    status = Map.put(state.device_status, "DevDateTime", Timestamp.now())
    {:reply, Management.device_status_resp(req, status), state}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "DeviceConfigReq"}} = req, state) do
    new_cfg = Map.merge(state.device_config, req.data)
    new_info = apply_device_config_to_info(state.device_info, req.data)

    {:reply, Management.device_config_resp(req, :ok),
     %{state | device_config: new_cfg, device_info: new_info}}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "DeviceCtrlReq"}} = req, state) do
    {:reply, Management.device_ctrl_resp(req, :ok, note: "accepted"), state}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "DeviceUpdateReq"}} = req, state) do
    job_id = Map.get(req.data, "JobId", "0")
    jobs = Map.put(state.jobs, job_id, %{progress: 100, state: 5})
    {:reply, Management.device_update_resp(req, :ok), %{state | jobs: jobs}}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "DeviceUpdateStatusReq"}} = req, state) do
    job_id = Map.get(req.data, "JobId", "0")

    case Map.get(state.jobs, job_id) do
      nil -> {:reply, Management.device_update_status_resp(req, 0, 0), state}
      %{progress: p, state: s} -> {:reply, Management.device_update_status_resp(req, p, s), state}
    end
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "ConInstallReq"}} = req, state) do
    name = Map.get(req.data, "Container", "default")

    con =
      Map.merge(
        %{"State" => "running", "Created" => Timestamp.now(), "Started" => Timestamp.now()},
        req.data
      )

    {:reply, Management.con_install_resp(req, :ok),
     %{state | containers: Map.put(state.containers, name, con)}}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "ConStatusReq"}} = req, state) do
    list =
      case Map.get(req.data, "Container") do
        nil -> Map.values(state.containers)
        name -> List.wrap(Map.get(state.containers, name))
      end

    {:reply, Management.con_status_resp(req, list), state}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "ConStartReq"}} = req, state),
    do: update_container_state(req, "running", &Management.con_start_resp/2, state)

  defp dispatch(%DataAsdu{head: %{fun_name: "ConStopReq"}} = req, state),
    do: update_container_state(req, "stopped", &Management.con_stop_resp/2, state)

  defp dispatch(%DataAsdu{head: %{fun_name: "ConRestartReq"}} = req, state),
    do: update_container_state(req, "running", &Management.con_restart_resp/2, state)

  defp dispatch(%DataAsdu{head: %{fun_name: "ConRemoveReq"}} = req, state) do
    name = Map.get(req.data, "Container")

    {:reply, Management.con_remove_resp(req, :ok),
     %{state | containers: Map.delete(state.containers, name)}}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "ConGetConfigReq"}} = req, state) do
    list =
      case Map.get(req.data, "Container") do
        nil -> Map.values(state.containers)
        name -> List.wrap(Map.get(state.containers, name))
      end

    {:reply, Management.con_get_config_resp(req, list), state}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "ConSetConfigReq"}} = req, state) do
    name = Map.get(req.data, "Container")
    updated = Map.update(state.containers, name, req.data, &Map.merge(&1, req.data))
    {:reply, Management.con_set_config_resp(req, :ok), %{state | containers: updated}}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "AppInstallReq"}} = req, state) do
    job_id = Map.get(req.data, "JobId", "0")
    key = {Map.get(req.data, "Container"), Map.get(req.data, "App")}
    jobs = Map.put(state.jobs, job_id, %{progress: 100, state: 5})
    apps = Map.put(state.apps, key, req.data)
    {:reply, Management.app_install_resp(req, :ok), %{state | jobs: jobs, apps: apps}}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "AppInstallStatusReq"}} = req, state) do
    job_id = Map.get(req.data, "JobId", "0")

    case Map.get(state.jobs, job_id) do
      nil -> {:reply, Management.app_install_status_resp(req, 0, 0), state}
      %{progress: p, state: s} -> {:reply, Management.app_install_status_resp(req, p, s), state}
    end
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "AppStatusReq"}} = req, state) do
    container = Map.get(req.data, "Container", "")
    app_filter = Map.get(req.data, "App")

    list =
      state.apps
      |> Enum.filter(fn {{c, a}, _} ->
        c == container and (app_filter == nil or a == app_filter)
      end)
      |> Enum.map(fn {_k, v} -> v end)

    {:reply, Management.app_status_resp(req, container, list), state}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "AppStartReq"}} = req, state),
    do: {:reply, Management.app_start_resp(req, :ok), state}

  defp dispatch(%DataAsdu{head: %{fun_name: "AppStopReq"}} = req, state),
    do: {:reply, Management.app_stop_resp(req, :ok), state}

  defp dispatch(%DataAsdu{head: %{fun_name: "AppRemoveReq"}} = req, state) do
    key = {Map.get(req.data, "Container"), Map.get(req.data, "App")}
    {:reply, Management.app_remove_resp(req, :ok), %{state | apps: Map.delete(state.apps, key)}}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "AppEnableReq"}} = req, state),
    do: {:reply, Management.app_enable_resp(req, :ok), state}

  defp dispatch(%DataAsdu{head: %{fun_name: "AppDisableReq"}} = req, state),
    do: {:reply, Management.app_disable_resp(req, :ok), state}

  defp dispatch(%DataAsdu{head: %{fun_name: "AppGetConfigReq"}} = req, state) do
    container = Map.get(req.data, "Container")
    app_filter = Map.get(req.data, "App")

    list =
      state.apps
      |> Enum.filter(fn {{c, a}, _} ->
        c == container and (app_filter == nil or a == app_filter)
      end)
      |> Enum.map(fn {_k, v} -> v end)

    {:reply, Management.app_get_config_resp(req, list), state}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "AppSetConfigReq"}} = req, state),
    do: {:reply, Management.app_set_config_resp(req, :ok), state}

  defp dispatch(%DataAsdu{head: %{fun_name: "DeviceGetLogReq"}} = req, state) do
    reply_log_file(req, :device, &Management.device_get_log_resp/3, state)
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "ContGetLogReq"}} = req, state) do
    key = {:container, Map.get(req.data, "Container")}
    reply_log_file(req, key, &Management.cont_get_log_resp/3, state)
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "AppGetLogReq"}} = req, state) do
    key = {:app, Map.get(req.data, "Container"), Map.get(req.data, "App")}
    reply_log_file(req, key, &Management.app_get_log_resp/3, state)
  end

  # ---------------------------------------------------------------------------
  # Business Channel Handlers
  # ---------------------------------------------------------------------------

  defp dispatch(%DataAsdu{head: %{fun_name: "GetModel"}} = req, state) do
    {:reply, Business.get_model_resp(req, state.models), state}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "DataSubs"}} = req, state) do
    subs_list = Map.get(req.data, "Subs", [])
    {new_mgr, results} = SubscriptionManager.apply_subscriptions(state.subscriptions, subs_list)
    {:reply, Business.data_subs_resp(req, results), %{state | subscriptions: new_mgr}}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "GetDataSubs"}} = req, state) do
    query = Map.get(req.data, "Subs", [])
    result = SubscriptionManager.query_subscriptions(state.subscriptions, query)
    {:reply, Business.get_data_subs_resp(req, result), state}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "DataRead"}} = req, state) do
    req_devices = safe_list(Map.get(req.data, "Devices"))

    resp_devices =
      for dev when is_map(dev) <- req_devices do
        dev_id = Map.get(dev, "DeviceId")
        dev_data = Map.get(state.data_values, dev_id, %{})

        services =
          for svc when is_map(svc) <- safe_list(Map.get(dev, "Services")) do
            svc_id = Map.get(svc, "ServiceId")
            all? = Map.get(svc, "DataAll") == "1"
            refs = safe_list(Map.get(svc, "DataList"))
            svc_points = Map.get(dev_data, svc_id, %{})

            points =
              if all? do
                Map.values(svc_points)
              else
                Enum.flat_map(refs, fn ref ->
                  case Map.get(svc_points, ref) do
                    nil -> []
                    pt -> [pt]
                  end
                end)
              end

            %{"ServiceId" => svc_id, "DataList" => points}
          end

        %{"DeviceId" => dev_id, "Services" => services}
      end

    {:reply, Business.data_read_resp(req, resp_devices), state}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "ParaRead"}} = req, state) do
    req_devices = safe_list(Map.get(req.data, "Devices"))

    resp_devices =
      for dev when is_map(dev) <- req_devices do
        dev_id = Map.get(dev, "DeviceId")
        dev_paras = Map.get(state.parameters, dev_id, %{})

        services =
          for svc when is_map(svc) <- safe_list(Map.get(dev, "Services")) do
            svc_id = Map.get(svc, "ServiceId", "parameter")
            # Compatible with both Table 116 ("All") and JSON example ("DataAll")
            all? = Map.get(svc, "DataAll") == "1" or Map.get(svc, "All") == "1"
            refs = safe_list(Map.get(svc, "DataList"))

            data_list =
              if all? do
                Enum.map(dev_paras, fn {k, v} -> %{"DataRefer" => k, "Value" => to_string(v)} end)
              else
                Enum.flat_map(refs, fn ref ->
                  case Map.fetch(dev_paras, ref) do
                    {:ok, v} -> [%{"DataRefer" => ref, "Value" => to_string(v)}]
                    :error -> []
                  end
                end)
              end

            %{"ServiceId" => svc_id, "DataList" => data_list}
          end

        %{"DeviceId" => dev_id, "Services" => services}
      end

    {:reply, Business.para_read_resp(req, resp_devices), state}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "GetTopoFile"}} = req, state) do
    {:reply, Business.get_topo_file_resp(req, state.topo_files), state}
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "GetMessage"}} = req, state) do
    max_num =
      case Integer.parse(to_string(Map.get(req.data, "MaxNumber", "100"))) do
        {n, _} when n > 0 -> n
        _ -> 100
      end

    files = Enum.take(state.message_files, max_num)
    has_more? = length(state.message_files) > max_num
    {:reply, Business.get_message_resp(req, files, has_more?), state}
  end

  # Section 8.14: SBO & Direct Remote Control / Regulation state machine
  @pending_ttl_ms 30_000

  defp dispatch(%DataAsdu{head: %{fun_name: "CtrlCmd"}} = req, state) do
    dev_id = Map.get(req.data, "DeviceId")
    ref = Map.get(req.data, "DataRefer")
    val = Map.get(req.data, "CtrlVal")
    now = System.monotonic_time(:millisecond)
    state = %{state | pending_selects: prune_expired(state.pending_selects, now)}

    case Types.decode_ctrl_type(to_string(Map.get(req.data, "CtrlType", ""))) do
      {:error, :invalid_ctrl_type} ->
        {:reply, Business.ctrl_cmd_resp(req, {:error, :control_type_error, "invalid ctrl type"}),
         state}

      {:ok, type} when type in [:yk_select, :yt_select] ->
        if Map.has_key?(state.pending_selects, dev_id) do
          {:reply,
           Business.ctrl_cmd_resp(req, {:error, :exec_cmd_error, "device already selected"}),
           state}
        else
          sel = %{
            data_refer: ref,
            ctrl_type: type,
            ctrl_val: val,
            expires_at: now + @pending_ttl_ms
          }

          {:reply, Business.ctrl_cmd_resp(req, :ok),
           %{state | pending_selects: Map.put(state.pending_selects, dev_id, sel)}}
        end

      {:ok, type} when type in [:yk_execute, :yt_execute] ->
        expected_sel = if type == :yk_execute, do: :yk_select, else: :yt_select

        case Map.get(state.pending_selects, dev_id) do
          %{data_refer: ^ref, ctrl_type: ^expected_sel, ctrl_val: ^val} ->
            {:reply, Business.ctrl_cmd_resp(req, :ok),
             %{state | pending_selects: Map.delete(state.pending_selects, dev_id)}}

          _ ->
            {:reply,
             Business.ctrl_cmd_resp(req, {:error, :exec_cmd_error, "no matching selection"}),
             state}
        end

      {:ok, type} when type in [:yk_cancel, :yt_cancel] ->
        case Map.get(state.pending_selects, dev_id) do
          %{data_refer: ^ref} ->
            {:reply, Business.ctrl_cmd_resp(req, :ok),
             %{state | pending_selects: Map.delete(state.pending_selects, dev_id)}}

          _ ->
            {:reply,
             Business.ctrl_cmd_resp(req, {:error, :exec_cmd_error, "no selection to cancel"}),
             state}
        end

      {:ok, type} when type in [:yk_direct, :yt_direct] ->
        {:reply, Business.ctrl_cmd_resp(req, :ok), state}
    end
  end

  # Section 8.15: Parameter/Setting Preset -> Activate / Cancel state machine
  defp dispatch(%DataAsdu{head: %{fun_name: "ParaSet"}} = req, state) do
    dev_id = Map.get(req.data, "DeviceId")
    set_id = to_string(Map.get(req.data, "SetId", ""))
    para_list = Map.get(req.data, "ParaList", [])
    now = System.monotonic_time(:millisecond)
    state = %{state | pending_presets: prune_expired(state.pending_presets, now)}

    if Map.has_key?(state.pending_presets, dev_id) do
      {:reply,
       Business.para_set_resp(
         req,
         {:error, :exec_cmd_error, "preset already pending for device"}
       ), state}
    else
      preset = %{set_id: set_id, para_list: para_list, expires_at: now + @pending_ttl_ms}

      {:reply, Business.para_set_resp(req, :ok),
       %{state | pending_presets: Map.put(state.pending_presets, dev_id, preset)}}
    end
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "ParaActivate"}} = req, state) do
    dev_id = Map.get(req.data, "DeviceId")
    set_id = to_string(Map.get(req.data, "SetId", ""))
    now = System.monotonic_time(:millisecond)
    state = %{state | pending_presets: prune_expired(state.pending_presets, now)}

    case Map.get(state.pending_presets, dev_id) do
      %{set_id: ^set_id, para_list: para_list} ->
        merged =
          Enum.reduce(safe_list(para_list), Map.get(state.parameters, dev_id, %{}), fn
            item, acc when is_map(item) -> Map.merge(acc, item)
            _other, acc -> acc
          end)

        {:reply, Business.para_activate_resp(req, :ok),
         %{
           state
           | pending_presets: Map.delete(state.pending_presets, dev_id),
             parameters: Map.put(state.parameters, dev_id, merged)
         }}

      _ ->
        {:reply, Business.para_activate_resp(req, {:error, :set_id_error, "invalid set id"}),
         state}
    end
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "ParaCancel"}} = req, state) do
    dev_id = Map.get(req.data, "DeviceId")
    set_id = to_string(Map.get(req.data, "SetId", ""))

    case Map.get(state.pending_presets, dev_id) do
      %{set_id: ^set_id} ->
        {:reply, Business.para_cancel_resp(req, :ok),
         %{state | pending_presets: Map.delete(state.pending_presets, dev_id)}}

      _ ->
        {:reply, Business.para_cancel_resp(req, {:error, :set_id_error, "invalid set id"}), state}
    end
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "GetHisData"}} = req, state) do
    req_devices = safe_list(Map.get(req.data, "Devices"))

    resp_devices =
      for dev when is_map(dev) <- req_devices do
        dev_id = Map.get(dev, "DeviceId")
        dev_his = Map.get(state.history_records, dev_id, %{})

        services =
          for svc when is_map(svc) <- safe_list(Map.get(dev, "Services")) do
            svc_id = Map.get(svc, "ServiceId")

            max_num =
              case Integer.parse(to_string(Map.get(svc, "MaxNumber", "100"))) do
                {n, _} when n > 0 -> n
                _ -> 100
              end

            records = dev_his |> Map.get(svc_id, []) |> Enum.take(max_num)
            %{"ServiceId" => svc_id, "DataList" => records}
          end

        %{"DeviceId" => dev_id, "DeviceDesc" => dev_id, "Services" => services}
      end

    {:reply, Business.get_his_data_resp(req, resp_devices, false), state}
  end

  # ---------------------------------------------------------------------------
  # Common File Transfer Handlers (Section 6.2)
  # ---------------------------------------------------------------------------

  defp dispatch(%DataAsdu{head: %{fun_name: "FileGet"}} = req, state) do
    path = Map.get(req.data, "FullPathFileName", "")
    cmd_id = to_string(Map.get(req.data, "CmdId", "0"))

    case Map.fetch(state.files, path) do
      {:ok, content} when is_binary(content) ->
        resp =
          Common.file_get_resp(req, :ok,
            cmd_id: cmd_id,
            file_crc: Types.crc32_hex(content),
            file_size: byte_size(content),
            modify_time: Timestamp.now()
          )

        client_pid = self()
        gw_id = state.gateway_id

        Task.start(fn ->
          try do
            _ =
              FileTransfer.serve_file_chunks(
                &Client.request(client_pid, &1),
                gw_id,
                cmd_id,
                content
              )
          catch
            :exit, _ -> :ok
          end
        end)

        {:reply, resp, state}

      :error ->
        {:reply,
         Common.file_get_resp(req, {:error, :file_no_exist, "file not found"}, cmd_id: cmd_id),
         state}
    end
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "FileSend"}} = req, state) do
    cmd_id = to_string(Map.get(req.data, "CmdId", "0"))
    size_raw = Map.get(req.data, "FileSize", "0")

    cond do
      map_size(state.file_transfers) >= 32 and not Map.has_key?(state.file_transfers, cmd_id) ->
        {:reply, Common.file_send_resp(req, {:error, :exec_cmd_error, "too many transfers"}),
         state}

      file_size_exceeds_limit?(size_raw) ->
        {:reply, Common.file_send_resp(req, {:error, :file_format_error, "file too large"}),
         state}

      true ->
        xfer = %{
          path: Map.get(req.data, "FullPathFileName", ""),
          crc: Map.get(req.data, "FileCrc", ""),
          size: size_raw,
          received_bytes: 0,
          chunks: []
        }

        {:reply, Common.file_send_resp(req, :ok),
         %{state | file_transfers: Map.put(state.file_transfers, cmd_id, xfer)}}
    end
  end

  defp dispatch(%DataAsdu{head: %{fun_name: "FileDataTrans"}} = req, state) do
    cmd_id = to_string(Map.get(req.data, "CmdId", "0"))

    case Map.get(state.file_transfers, cmd_id) do
      nil ->
        {:reply, Common.file_data_trans_resp(req, {:error, :file_no_exist, "unknown cmd_id"}),
         state}

      xfer ->
        case FileTransfer.append_segment(xfer, req) do
          {:more, updated} ->
            {:reply, Common.file_data_trans_resp(req, :ok),
             %{state | file_transfers: Map.put(state.file_transfers, cmd_id, updated)}}

          {:done, content} ->
            if is_function(state.on_file_received, 2) do
              state.on_file_received.(xfer.path, content)
            end

            {:reply, Common.file_data_trans_resp(req, :ok),
             %{
               state
               | files: Map.put(state.files, xfer.path, content),
                 file_transfers: Map.delete(state.file_transfers, cmd_id)
             }}

          {:error, code, reason} ->
            {:reply, Common.file_data_trans_resp(req, {:error, code, inspect(reason)}),
             %{state | file_transfers: Map.delete(state.file_transfers, cmd_id)}}
        end
    end
  end

  defp dispatch(_other, state), do: {:noreply, state}

  defp reply_log_file(req, key, resp_fun, state) do
    case Map.get(state.log_files, key) do
      nil ->
        {:reply, resp_fun.(req, {:error, :file_no_exist, "no log"}, []), state}

      path ->
        size_kb =
          case Map.get(state.files, path) do
            bin when is_binary(bin) -> Integer.to_string(max(1, div(byte_size(bin) + 1023, 1024)))
            _ -> "0"
          end

        file_meta = %{
          "Name" => Path.basename(path),
          "FileType" => "tar.gz",
          "Path" => path,
          "Size" => size_kb
        }

        {:reply, resp_fun.(req, :ok, file: file_meta), state}
    end
  end

  defp update_container_state(req, new_state_str, resp_fun, state) do
    name = Map.get(req.data, "Container")

    case Map.get(state.containers, name) do
      nil ->
        {:reply, resp_fun.(req, {:error, :exec_cmd_error, "container not found"}), state}

      con ->
        updated = Map.put(con, "State", new_state_str)

        {:reply, resp_fun.(req, :ok),
         %{state | containers: Map.put(state.containers, name, updated)}}
    end
  end

  defp apply_device_config_to_info(info, cfg) do
    info
    |> put_nested_if_present(cfg, "DevName", ["Dev", "DevName"])
    |> put_nested_if_present(cfg, "CpuLmt", ["Cpu", "CpuLmt"])
    |> put_nested_if_present(cfg, "MemLmt", ["Mem", "MemLmt"])
    |> put_nested_if_present(cfg, "DiskLmt", ["Disk", "DiskLmt"])
    |> put_nested_if_present(cfg, "Temperature", ["Temperature"])
  end

  defp put_nested_if_present(info, cfg, cfg_key, path) do
    case Map.fetch(cfg, cfg_key) do
      {:ok, val} ->
        case path do
          [k] ->
            Map.put(info, k, val)

          [parent, child] ->
            sub = info |> Map.get(parent, %{}) |> Map.put(child, val)
            Map.put(info, parent, sub)
        end

      :error ->
        info
    end
  end

  defp default_device_info do
    %{
      "Dev" => %{
        "DevType" => "II",
        "DevName" => "ExCEP-EdgeGateway",
        "MfgInfo" => "ExCEP",
        "HardVersion" => "HW1.0"
      },
      "Cpu" => %{"Cpus" => "4", "Frequency" => "1.8", "Arch" => "aarch64", "CpuLmt" => "80"},
      "Mem" => %{"Phy" => "2048", "MemLmt" => "80"},
      "Disk" => %{"Disk" => "16384", "DiskLmt" => "85"},
      "Os" => %{
        "Distro" => "Linux",
        "Version" => "22.04",
        "Kernel" => "5.15",
        "SoftVersion" => "V01.000"
      }
    }
  end

  defp default_device_status do
    %{
      "CpuRate" => "12.5",
      "MemUsed" => %{"Phy" => "512"},
      "DiskUsed" => "25.0",
      "TempValue" => "42.0",
      "DevDateTime" => Timestamp.now(),
      "DevStDateTime" => Timestamp.now(),
      "DevRunTime" => "3600",
      "LinkState" => [%{"Name" => "eth0", "Status" => "up"}]
    }
  end

  defp prune_expired(map, now) do
    Map.reject(map, fn {_k, v} -> Map.get(v, :expires_at, now) <= now end)
  end

  defp safe_list(v) when is_list(v), do: v
  defp safe_list(_), do: []

  defp file_size_exceeds_limit?(s) when is_integer(s), do: s > FileTransfer.max_file_size()

  defp file_size_exceeds_limit?(s) when is_binary(s) do
    case Integer.parse(s) do
      {n, ""} -> n > FileTransfer.max_file_size()
      _ -> false
    end
  end

  defp file_size_exceeds_limit?(_), do: false
end
