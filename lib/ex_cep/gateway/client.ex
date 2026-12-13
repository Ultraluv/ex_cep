defmodule ExCEP.Gateway.Client do
  @moduledoc """
  Single-channel Edge Gateway TCP/TLS client (`:management` on 9901 or `:business` on 9902).

  ## Lifecycle
  1. Opens TCP/TLS connection to the Cluster server.
  2. If `require_auth: true`, executes the Section 5 three-way SM2 authentication handshake:
     - Sends `AuthAsdu.Request` (`0x01`) with random `r1`
     - Receives & verifies `AuthAsdu.Response` (`0x02`) checking `r1` and SM2 signature
     - Sends `AuthAsdu.Confirm` (`0x03`) echoing `r2`
  3. Enters active framing mode (`{:active, :once}`), sending `Health` heartbeat whenever
     idle for `heartbeat_interval_ms` (default 60s).
  4. Correlates outgoing requests by `Head/Mid` and dispatches incoming Cluster requests to
     the configured `ExCEP.Gateway.Handler` (default `ExCEP.Gateway.DefaultHandler`).
  """

  use GenServer
  require Logger

  alias ExCEP.Codec.{AuthAsdu, DataAsdu, Frame}
  alias ExCEP.Codec.Services.{Business, Common, Management}
  alias ExCEP.Common.Types
  alias ExCEP.Gateway.{DefaultHandler, FileTransfer}
  alias ExCEP.Telemetry
  alias ExCEP.Transport.{ConnectionParams, FrameChannel, Socket}

  defstruct [
    :params,
    :socket,
    :conn_id,
    :handler_mod,
    :handler_state,
    :closed_handler,
    :heartbeat_timer,
    :master_name,
    buffer: <<>>,
    pending: %{},
    active_pulls: %{},
    connected?: false,
    authenticated?: false,
    last_activity_ms: 0,
    last_rx_ms: 0
  ]

  # ---------------------------------------------------------------------------
  # Public API
  # ---------------------------------------------------------------------------

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts \\ []) do
    GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))
  end

  @doc "Connects and authenticates to the Cluster server."
  @spec connect(GenServer.server()) :: :ok | {:error, term()}
  def connect(client), do: GenServer.call(client, :connect, 30_000)

  @doc "Closes the connection."
  @spec close(GenServer.server()) :: :ok
  def close(client), do: GenServer.call(client, :close)

  @doc "Returns `true` if connected (and authenticated when `require_auth` is enabled)."
  @spec connected?(GenServer.server()) :: boolean()
  def connected?(client), do: GenServer.call(client, :connected?)

  @doc "Returns the current connection generation ID (`conn_id`), or `nil` when disconnected."
  @spec conn_id(GenServer.server()) :: pos_integer() | nil
  def conn_id(client), do: GenServer.call(client, :conn_id)

  @doc "Returns a sanitized runtime state summary of the gateway client."
  @spec state(GenServer.server()) :: map()
  def state(client), do: GenServer.call(client, :state)

  @doc "Sends a `%DataAsdu{}` without waiting for a response (one-way upload / alarm)."
  @spec send_asdu(GenServer.server(), DataAsdu.t(), keyword()) :: :ok | {:error, term()}
  def send_asdu(client, %DataAsdu{} = asdu, opts \\ []) do
    GenServer.call(client, {:send_asdu, asdu, opts})
  end

  @doc "Sends a `%DataAsdu{}` and awaits the correlated response matching `Head/Mid`."
  @spec request(GenServer.server(), DataAsdu.t(), keyword()) ::
          {:ok, DataAsdu.t()} | {:error, term()}
  def request(client, %DataAsdu{} = asdu, opts \\ []) do
    timeout = Keyword.get(opts, :timeout)
    enqueued_at = System.monotonic_time()
    call_timeout = if is_integer(timeout) and timeout > 0, do: timeout + 1_000, else: :infinity
    GenServer.call(client, {:request, asdu, opts, timeout, enqueued_at}, call_timeout)
  end

  # Convenience Gateway -> Cluster proactive reporting helpers

  @doc "Sends a `Health` heartbeat immediately."
  @spec send_heartbeat(GenServer.server()) :: :ok | {:error, term()}
  def send_heartbeat(client), do: GenServer.call(client, :send_heartbeat)

  @doc "Reports a system alarm (`SysAlarm`) on the management channel."
  def report_sys_alarm(client, gateway_id, event_code, msg \\ nil),
    do: send_asdu(client, Management.sys_alarm(gateway_id, event_code, msg))

  @doc "Reports a container alarm (`ConAlarm`) on the management channel."
  def report_con_alarm(client, gateway_id, container, event_code, msg \\ nil),
    do: send_asdu(client, Management.con_alarm(gateway_id, container, event_code, msg))

  @doc "Reports an app alarm (`AppAlarm`) on the management channel."
  def report_app_alarm(client, gateway_id, container, app, event_code, msg \\ nil),
    do: send_asdu(client, Management.app_alarm(gateway_id, container, app, event_code, msg))

  @doc "Reports `ModelChange` and awaits `ModelChangeResp`."
  def report_model_change(client, gateway_id, models, opts \\ []),
    do: request(client, Business.model_change(gateway_id, models), opts)

  @doc "Reports `DevAdd` and awaits `DevAddResp`."
  def report_dev_add(client, gateway_id, devices, opts \\ []),
    do: request(client, Business.dev_add(gateway_id, devices), opts)

  @doc "Reports `DevUpdate` and awaits `DevUpdateResp`."
  def report_dev_update(client, gateway_id, devices, opts \\ []),
    do: request(client, Business.dev_update(gateway_id, devices), opts)

  @doc "Reports `DevDel` and awaits `DevDelResp`."
  def report_dev_del(client, gateway_id, devices, opts \\ []),
    do: request(client, Business.dev_del(gateway_id, devices), opts)

  @doc "Reports `DataSpont` (spontaneous or periodic) and awaits `DataSpontResp`."
  def report_data_spont(client, gateway_id, devices, opts \\ []),
    do: request(client, Business.data_spont(gateway_id, devices, opts), opts)

  @doc "Reports `DeviceUpdateResult` (Section 7.4.2) on the management channel."
  def report_device_update_result(client, gateway_id, job_id, result, opts \\ []),
    do: send_asdu(client, Management.device_update_result(gateway_id, job_id, result, opts))

  @doc "Reports `AppInstallResult` (Section 7.6.2) on the management channel."
  def report_app_install_result(client, gateway_id, job_id, result, opts \\ []),
    do: send_asdu(client, Management.app_install_result(gateway_id, job_id, result, opts))

  @doc "Pushes a binary file to the Cluster using Section 6.2.2 chunked transfer."
  def push_file(client, gateway_id, remote_path, content, opts \\ []) do
    FileTransfer.push_binary(&request(client, &1, opts), gateway_id, remote_path, content, opts)
  end

  @doc "Pulls a binary file from the Cluster using Section 6.2.1 `FileGet` (e.g. firmware/app package)."
  @spec pull_file(GenServer.server(), String.t(), keyword()) :: {:ok, binary()} | {:error, term()}
  def pull_file(client, remote_path, opts \\ []) do
    timeout = Keyword.get(opts, :timeout, 30_000)
    GenServer.call(client, {:pull_file, remote_path, opts, timeout}, timeout + 1_000)
  end

  # ---------------------------------------------------------------------------
  # GenServer Callbacks
  # ---------------------------------------------------------------------------

  @impl true
  def init(opts) do
    Telemetry.put_context(Keyword.get(opts, :telemetry_context))

    params =
      case Keyword.get(opts, :params) do
        %ConnectionParams{} = p -> p
        _ -> ConnectionParams.new(opts)
      end

    handler_mod = Keyword.get(opts, :handler, DefaultHandler)
    handler_opts = Keyword.get(opts, :handler_opts, gateway_id: params.gateway_id)
    {:ok, handler_state} = handler_mod.init(handler_opts)

    state = %__MODULE__{
      params: params,
      handler_mod: handler_mod,
      handler_state: handler_state,
      closed_handler: Keyword.get(opts, :closed_handler)
    }

    {:ok, state}
  end

  @impl true
  def handle_call(:connect, _from, %{connected?: true} = state) do
    {:reply, :ok, state}
  end

  def handle_call(:connect, _from, %{params: params} = state) do
    meta = %{
      host: params.host,
      port: params.port,
      channel: params.channel,
      gateway_id: params.gateway_id
    }

    result =
      Telemetry.span([:ex_cep, :gateway, :connect], meta, fn ->
        case do_connect_and_auth(params) do
          {:ok, socket, rest_buf, master_name, stage} ->
            stop_meta = Map.merge(meta, %{stage: stage, result: :ok, status: :ok, reason: nil})
            {{:ok, socket, rest_buf, master_name}, stop_meta}

          {:error, :tcp_connect, reason} ->
            stop_meta =
              Map.merge(meta, %{
                stage: :tcp_connect,
                result: :error,
                status: :error,
                reason: Telemetry.normalize_reason(reason)
              })

            {{:error, reason}, stop_meta}

          {:error, :auth, reason} ->
            stop_meta =
              Map.merge(meta, %{
                stage: :auth,
                result: :error,
                status: :error,
                reason: Telemetry.normalize_reason(reason)
              })

            {{:error, {:auth_failed, reason}}, stop_meta}
        end
      end)

    case result do
      {:ok, socket, rest_buf, master_name} ->
        case Socket.setopts(socket, active: :once) do
          :ok ->
            timer = schedule_heartbeat(params.heartbeat_interval_ms)
            conn_id = System.unique_integer([:positive, :monotonic])

            now = System.monotonic_time(:millisecond)

            new_state = %{
              state
              | socket: socket,
                conn_id: conn_id,
                buffer: rest_buf,
                master_name: master_name,
                connected?: true,
                authenticated?: true,
                heartbeat_timer: timer,
                last_activity_ms: now,
                last_rx_ms: now
            }

            Telemetry.execute(
              [:ex_cep, :gateway, :channel, :ready],
              %{monotonic_time: System.monotonic_time()},
              %{
                channel: params.channel,
                gateway_id: params.gateway_id,
                conn_id: conn_id,
                host: params.host,
                port: params.port
              }
            )

            new_state = if rest_buf != <<>>, do: process_buffer(new_state), else: new_state
            {:reply, :ok, new_state}

          {:error, reason} ->
            Socket.close(socket)
            {:reply, {:error, reason}, state}
        end

      {:error, reason} ->
        {:reply, {:error, reason}, state}
    end
  end

  def handle_call(:close, _from, state) do
    new_state = teardown(state, :closed_by_client, false)
    {:reply, :ok, new_state}
  end

  def handle_call(:connected?, _from, state) do
    {:reply, state.connected? and state.authenticated?, state}
  end

  def handle_call(:conn_id, _from, state) do
    {:reply, state.conn_id, state}
  end

  def handle_call(:state, _from, state) do
    summary = %{
      channel: state.params.channel,
      host: state.params.host,
      port: state.params.port,
      gateway_id: state.params.gateway_id,
      connected?: state.connected?,
      authenticated?: state.authenticated?,
      conn_id: state.conn_id,
      master_name: state.master_name,
      pending_count: map_size(state.pending),
      active_pulls_count: map_size(state.active_pulls)
    }

    {:reply, summary, state}
  end

  def handle_call(:send_heartbeat, _from, %{connected?: false} = state) do
    {:reply, {:error, :not_connected}, state}
  end

  def handle_call(:send_heartbeat, _from, state) do
    asdu = Common.health(state.params.gateway_id)

    case send_data_frame(state, asdu, []) do
      :ok ->
        Telemetry.execute([:ex_cep, :gateway, :heartbeat, :sent], %{}, %{
          gateway_id: state.params.gateway_id,
          channel: state.params.channel
        })

        {:reply, :ok, touch_activity(state)}

      {:error, _} = err ->
        {:reply, err, state}
    end
  end

  def handle_call({:send_asdu, _asdu, _opts}, _from, %{connected?: false} = state) do
    {:reply, {:error, :not_connected}, state}
  end

  def handle_call({:send_asdu, asdu, opts}, _from, state) do
    req_ctx = Telemetry.normalize_context(Keyword.get(opts, :telemetry_context))

    case send_data_frame(state, asdu, opts) do
      :ok ->
        Telemetry.execute(
          [:ex_cep, :gateway, :report, :sent],
          %{},
          Telemetry.merge_context(req_ctx, %{
            gateway_id: state.params.gateway_id,
            channel: state.params.channel,
            fun_name: asdu.head.fun_name
          })
        )

        {:reply, :ok, touch_activity(state)}

      {:error, _} = err ->
        {:reply, err, state}
    end
  end

  def handle_call(
        {:request, %DataAsdu{} = asdu, opts, _timeout, enqueued_at},
        _from,
        %{connected?: false} = state
      ) do
    req_ctx = Telemetry.normalize_context(Keyword.get(opts, :telemetry_context))
    {attempt_id, queue_duration} = emit_request_start(state, asdu, enqueued_at, req_ctx)

    emit_request_stop(
      state,
      %{
        attempt_id: attempt_id,
        mid: asdu.head.mid,
        fun_name: asdu.head.fun_name,
        enqueued_at: enqueued_at,
        queue_duration: queue_duration,
        sent_at: nil,
        telemetry_context: req_ctx
      },
      :send_failed,
      reason: :not_connected
    )

    {:reply, {:error, :not_connected}, state}
  end

  def handle_call({:request, %DataAsdu{} = asdu, opts, timeout, enqueued_at}, from, state) do
    req_ctx = Telemetry.normalize_context(Keyword.get(opts, :telemetry_context))

    effective_timeout =
      timeout || state.params.request_timeout_ms || ExCEP.Config.get(:request_timeout_ms)

    {attempt_id, queue_duration} = emit_request_start(state, asdu, enqueued_at, req_ctx)

    if Map.has_key?(state.pending, asdu.head.mid) do
      emit_request_stop(
        state,
        %{
          attempt_id: attempt_id,
          mid: asdu.head.mid,
          fun_name: asdu.head.fun_name,
          enqueued_at: enqueued_at,
          queue_duration: queue_duration,
          sent_at: nil,
          telemetry_context: req_ctx
        },
        :send_failed,
        reason: :duplicate_mid
      )

      {:reply, {:error, :duplicate_mid}, state}
    else
      case send_data_frame(state, asdu, opts) do
        :ok ->
          sent_at = System.monotonic_time()
          timer_ref = Process.send_after(self(), {:req_timeout, asdu.head.mid}, effective_timeout)

          entry = %{
            from: from,
            tref: timer_ref,
            attempt_id: attempt_id,
            enqueued_at: enqueued_at,
            queue_duration: queue_duration,
            sent_at: sent_at,
            fun_name: asdu.head.fun_name,
            mid: asdu.head.mid,
            telemetry_context: req_ctx
          }

          pending = Map.put(state.pending, asdu.head.mid, entry)
          {:noreply, %{touch_activity(state) | pending: pending}}

        {:error, reason} = err ->
          emit_request_stop(
            state,
            %{
              attempt_id: attempt_id,
              mid: asdu.head.mid,
              fun_name: asdu.head.fun_name,
              enqueued_at: enqueued_at,
              queue_duration: queue_duration,
              sent_at: nil,
              telemetry_context: req_ctx
            },
            :send_failed,
            reason: Telemetry.normalize_reason(reason)
          )

          {:reply, err, state}
      end
    end
  end

  def handle_call({:pull_file, _path, _opts, _timeout}, _from, %{connected?: false} = state) do
    {:reply, {:error, :not_connected}, state}
  end

  def handle_call({:pull_file, remote_path, opts, timeout}, from, state) do
    gw_id = state.params.gateway_id
    cmd_id = to_string(Keyword.get_lazy(opts, :cmd_id, &Types.next_uint32_id/0))

    if Map.has_key?(state.active_pulls, cmd_id) do
      {:reply, {:error, :duplicate_cmd_id}, state}
    else
      asdu = Common.file_get(gw_id, remote_path, cmd_id: cmd_id)

      case send_data_frame(state, asdu, opts) do
        :ok ->
          tref = Process.send_after(self(), {:pull_timeout, cmd_id}, timeout)

          pull = %{
            from: from,
            tref: tref,
            path: remote_path,
            stage: :await_brief,
            crc: nil,
            size: nil,
            chunks: []
          }

          {:noreply,
           %{touch_activity(state) | active_pulls: Map.put(state.active_pulls, cmd_id, pull)}}

        {:error, _} = err ->
          {:reply, err, state}
      end
    end
  end

  @impl true
  def handle_info({tag, sock, data}, %{connected?: true, socket: {_kind, sock}} = state)
      when tag in [:tcp, :ssl] do
    now = System.monotonic_time(:millisecond)

    state = %{
      state
      | last_rx_ms: now,
        buffer: <<state.buffer::binary, data::binary>>
    }

    state = process_buffer(state)

    if state.connected? and state.socket != nil do
      _ = Socket.setopts(state.socket, active: :once)
    end

    {:noreply, state}
  end

  def handle_info({tag, sock}, %{socket: {_kind, sock}} = state)
      when tag in [:tcp_closed, :ssl_closed] do
    {:noreply, teardown(state, :closed, true)}
  end

  def handle_info({tag, sock, reason}, %{socket: {_kind, sock}} = state)
      when tag in [:tcp_error, :ssl_error] do
    {:noreply, teardown(state, {:socket_error, reason}, true)}
  end

  def handle_info(:heartbeat_tick, %{connected?: true} = state) do
    now = System.monotonic_time(:millisecond)
    idle_ms = now - state.last_activity_ms
    rx_idle_ms = now - state.last_rx_ms

    state =
      cond do
        rx_idle_ms >= state.params.heartbeat_timeout_ms ->
          Telemetry.execute([:ex_cep, :heartbeat, :timeout], %{rx_idle_ms: rx_idle_ms}, %{
            role: :gateway,
            gateway_id: state.params.gateway_id,
            channel: state.params.channel
          })

          teardown(state, :heartbeat_timeout, true)

        idle_ms >= max(state.params.heartbeat_interval_ms - 100, 0) ->
          asdu = Common.health(state.params.gateway_id)

          case send_data_frame(state, asdu, []) do
            :ok ->
              Telemetry.execute([:ex_cep, :gateway, :heartbeat, :sent], %{}, %{
                gateway_id: state.params.gateway_id,
                channel: state.params.channel
              })

              touch_activity(state)

            {:error, reason} ->
              teardown(state, {:heartbeat_send_failed, reason}, true)
          end

        true ->
          state
      end

    timer =
      if state.connected?,
        do: schedule_heartbeat(state.params.heartbeat_interval_ms),
        else: nil

    {:noreply, %{state | heartbeat_timer: timer}}
  end

  def handle_info(:heartbeat_tick, state), do: {:noreply, state}

  def handle_info({:req_timeout, mid}, state) do
    case Map.pop(state.pending, mid) do
      {nil, _} ->
        {:noreply, state}

      {%{from: from} = entry, pending} ->
        emit_request_stop(state, entry, :timeout, reason: :timeout)
        GenServer.reply(from, {:error, :timeout})
        {:noreply, %{state | pending: pending}}
    end
  end

  def handle_info({:pull_timeout, cmd_id}, state) do
    case Map.pop(state.active_pulls, cmd_id) do
      {nil, _} ->
        {:noreply, state}

      {%{from: from}, active_pulls} ->
        GenServer.reply(from, {:error, :timeout})
        {:noreply, %{state | active_pulls: active_pulls}}
    end
  end

  def handle_info(_msg, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    _ = teardown(state, :terminate, false)
    :ok
  end

  # ---------------------------------------------------------------------------
  # Connection & Three-Way SM2 Authentication (Section 5)
  # ---------------------------------------------------------------------------

  defp do_connect_and_auth(%ConnectionParams{} = params) do
    case Socket.connect(params.host, params.port,
           connect_timeout_ms: params.connect_timeout_ms,
           tls_options: params.tls_options
         ) do
      {:ok, socket} ->
        if params.require_auth do
          case perform_auth_handshake(socket, params) do
            {:ok, rest, master_name} ->
              {:ok, socket, rest, master_name, :auth}

            {:error, reason} ->
              Socket.close(socket)
              {:error, :auth, reason}
          end
        else
          {:ok, socket, <<>>, nil, :tcp_connect}
        end

      {:error, reason} ->
        {:error, :tcp_connect, reason}
    end
  end

  defp perform_auth_handshake(socket, %ConnectionParams{} = params) do
    meta = %{gateway_id: params.gateway_id, channel: params.channel}

    Telemetry.span([:ex_cep, :auth], meta, fn ->
      res =
        with {:ok, local_ip} <- resolve_local_ip(socket, params.local_ip),
             r1 <- AuthAsdu.random_nonce(),
             req <- %AuthAsdu.Request{
               ip_address: local_ip,
               gateway_name: params.gateway_name || params.gateway_id,
               r1: r1
             },
             :ok <-
               FrameChannel.send_auth(socket, params.gateway_id, req,
                 signer: params.signer,
                 signed?: params.signer != nil,
                 auth_signature_mode: params.compat.auth_signature_mode,
                 channel: params.channel
               ),
             {:ok, %Frame{auth?: true, asdu: resp_bin} = resp_frame, rest} <-
               FrameChannel.recv_frame(socket, <<>>,
                 timeout: params.connect_timeout_ms,
                 signer: params.signer,
                 verify_signature: params.signer != nil
               ),
             :ok <- AuthAsdu.verify_embedded_signature(resp_frame, params.signer),
             {:ok, %AuthAsdu.Response{r1: ^r1, r2: r2, master_name: master_name}} <-
               AuthAsdu.decode(resp_bin),
             :ok <-
               FrameChannel.send_auth(socket, params.gateway_id, %AuthAsdu.Confirm{r2: r2},
                 signer: params.signer,
                 signed?: params.signer != nil,
                 auth_signature_mode: params.compat.auth_signature_mode,
                 channel: params.channel
               ) do
          {:ok, rest, master_name}
        else
          {:ok, %AuthAsdu.Response{}} -> {:error, :r1_mismatch}
          {:ok, %Frame{auth?: false}, _} -> {:error, :unexpected_non_auth_frame}
          {:error, _} = err -> err
          other -> {:error, {:unexpected_auth_response, other}}
        end

      {res, Map.put(meta, :status, if(match?({:ok, _, _}, res), do: :ok, else: :error))}
    end)
  end

  defp resolve_local_ip(_socket, ip) when not is_nil(ip), do: {:ok, ip}

  defp resolve_local_ip(socket, nil) do
    case Socket.sockname(socket) do
      {:ok, {ip, _port}} -> {:ok, ip}
      {:error, _} -> {:ok, {127, 0, 0, 1}}
    end
  end

  # ---------------------------------------------------------------------------
  # Frame Processing & Dispatch
  # ---------------------------------------------------------------------------

  defp process_buffer(state) do
    decode_opts = [
      signer: state.params.signer,
      cipher: state.params.cipher,
      verify_signature: state.params.signer != nil
    ]

    drain_frames(state, decode_opts)
  end

  defp drain_frames(state, decode_opts) do
    case Frame.decode_next(state.buffer, decode_opts) do
      {:ok, frame, rest} ->
        FrameChannel.capture_received(state.socket, frame)
        state = handle_incoming_frame(frame, %{state | buffer: rest})
        drain_frames(state, decode_opts)

      {:more, rest} ->
        %{state | buffer: rest}

      {:error, reason} ->
        if state.buffer != <<>> and state.socket != nil and Telemetry.raw_frame_enabled?() do
          Telemetry.raw_frame(:rx, elem(state.socket, 0), state.buffer, true)
        end

        Telemetry.execute([:ex_cep, :frame, :decode_error], %{count: 1}, %{
          role: :gateway,
          gateway_id: state.params.gateway_id,
          channel: state.params.channel,
          reason: Telemetry.normalize_reason(reason)
        })

        Logger.warning("[ExCEP.Gateway.Client] Frame decode error: #{inspect(reason)}")
        teardown(state, {:frame_error, reason}, true)
    end
  end

  defp handle_incoming_frame(%Frame{auth?: false, asdu: json} = frame, state) do
    Telemetry.execute([:ex_cep, :frame, :received], %{bytes: byte_size(json)}, %{
      gateway_id: frame.gateway_id,
      channel: state.params.channel,
      compressed?: frame.compressed?,
      signed?: frame.signed?
    })

    case DataAsdu.decode(json) do
      {:ok, %DataAsdu{head: %{fun_name: "Health"}}} ->
        Telemetry.execute([:ex_cep, :gateway, :heartbeat, :received], %{}, %{
          gateway_id: state.params.gateway_id,
          channel: state.params.channel
        })

        state

      {:ok, %DataAsdu{head: %{fun_name: "FileGetResp"}} = asdu} ->
        handle_file_get_resp(asdu, state)

      {:ok, %DataAsdu{head: %{fun_name: "FileDataTrans"}} = asdu} ->
        cmd_id = to_string(Map.get(asdu.data, "CmdId", ""))

        if Map.has_key?(state.active_pulls, cmd_id) do
          handle_pull_data_trans(cmd_id, asdu, state)
        else
          dispatch_to_handler(asdu, state)
        end

      {:ok, %DataAsdu{head: %{mid: mid}} = asdu} ->
        case Map.pop(state.pending, mid) do
          {%{from: from, tref: tref} = entry, pending} ->
            Process.cancel_timer(tref)
            {result, business_code} = classify_business_response(asdu)

            emit_request_stop(state, entry, result, business_code: business_code)

            GenServer.reply(from, {:ok, asdu})
            %{state | pending: pending}

          {nil, _} ->
            if response_asdu?(asdu) do
              Telemetry.execute([:ex_cep, :gateway, :response, :unmatched], %{}, %{
                mid: mid,
                fun_name: asdu.head.fun_name,
                channel: state.params.channel,
                gateway_id: state.params.gateway_id,
                conn_id: state.conn_id
              })

              state
            else
              if state.params.sign_control and state.params.signer != nil and
                   DataAsdu.requires_signature?(asdu.head.fun_name) and not frame.signed? do
                Telemetry.execute([:ex_cep, :security, :rejected], %{}, %{
                  role: :gateway,
                  gateway_id: state.params.gateway_id,
                  channel: state.params.channel,
                  fun_name: asdu.head.fun_name,
                  reason: :unsigned_control_command
                })

                Logger.warning(
                  "[ExCEP.Gateway.Client] Rejected unsigned control command: #{asdu.head.fun_name}"
                )

                state
              else
                dispatch_to_handler(asdu, state)
              end
            end
        end

      {:error, reason} ->
        Telemetry.execute([:ex_cep, :frame, :decode_error], %{count: 1}, %{
          role: :gateway,
          gateway_id: state.params.gateway_id,
          channel: state.params.channel,
          reason: Telemetry.normalize_reason(reason)
        })

        Logger.warning("[ExCEP.Gateway.Client] Invalid DataAsdu JSON: #{inspect(reason)}")
        state
    end
  end

  defp handle_incoming_frame(_frame, state), do: state

  defp dispatch_to_handler(%DataAsdu{} = asdu, state) do
    case state.handler_mod.handle_asdu(asdu, state.params.channel, state.handler_state) do
      {:reply, %DataAsdu{} = resp, new_hstate} ->
        _ = send_data_frame(state, resp, [])
        %{state | handler_state: new_hstate}

      {:noreply, new_hstate} ->
        %{state | handler_state: new_hstate}
    end
  end

  defp handle_file_get_resp(asdu, state) do
    cmd_id = to_string(Map.get(asdu.data, "CmdId", ""))

    case Map.get(state.active_pulls, cmd_id) do
      nil ->
        state

      %{from: from, tref: tref, path: path} = pull ->
        case FileTransfer.init_pull_state(path, asdu) do
          {:ok, info} ->
            updated = %{pull | stage: :receiving, crc: info.crc, size: info.size}
            %{state | active_pulls: Map.put(state.active_pulls, cmd_id, updated)}

          {:error, reason} ->
            Process.cancel_timer(tref)
            GenServer.reply(from, {:error, reason})
            %{state | active_pulls: Map.delete(state.active_pulls, cmd_id)}
        end
    end
  end

  defp handle_pull_data_trans(cmd_id, asdu, state) do
    pull = Map.fetch!(state.active_pulls, cmd_id)

    if Map.get(pull, :stage) != :receiving do
      Process.cancel_timer(pull.tref)

      _ =
        send_data_frame(
          state,
          Common.file_data_trans_resp(
            asdu,
            {:error, :data_format_error, "FileDataTrans received before FileGetResp"}
          ),
          []
        )

      GenServer.reply(pull.from, {:error, :unexpected_file_data_before_resp})
      %{state | active_pulls: Map.delete(state.active_pulls, cmd_id)}
    else
      case FileTransfer.append_segment(pull, asdu) do
        {:more, updated} ->
          _ = send_data_frame(state, Common.file_data_trans_resp(asdu, :ok), [])
          %{state | active_pulls: Map.put(state.active_pulls, cmd_id, updated)}

        {:done, content} ->
          Process.cancel_timer(pull.tref)
          _ = send_data_frame(state, Common.file_data_trans_resp(asdu, :ok), [])
          GenServer.reply(pull.from, {:ok, content})
          %{state | active_pulls: Map.delete(state.active_pulls, cmd_id)}

        {:error, code, reason} ->
          Process.cancel_timer(pull.tref)

          _ =
            send_data_frame(
              state,
              Common.file_data_trans_resp(asdu, {:error, code, inspect(reason)}),
              []
            )

          GenServer.reply(pull.from, {:error, reason})
          %{state | active_pulls: Map.delete(state.active_pulls, cmd_id)}
      end
    end
  end

  defp send_data_frame(%{socket: socket, params: params}, asdu, opts) do
    FrameChannel.send_data(
      socket,
      params.gateway_id,
      asdu,
      Keyword.merge(
        [
          signer: params.signer,
          cipher: params.cipher,
          deflate_mode: params.compat.deflate_mode,
          sign_control: params.sign_control,
          compress: params.compress,
          compress_threshold_bytes: params.compress_threshold_bytes,
          channel: params.channel
        ],
        opts
      )
    )
  end

  defp teardown(state, reason, notify?) do
    if state.heartbeat_timer, do: Process.cancel_timer(state.heartbeat_timer)
    if state.socket, do: Socket.close(state.socket)

    dropped_pending_count = map_size(state.pending)
    dropped_pulls_count = map_size(state.active_pulls)
    normalized_reason = Telemetry.normalize_reason(reason)

    Enum.each(state.pending, fn {_mid, %{from: from, tref: tref} = entry} ->
      Process.cancel_timer(tref)

      emit_request_stop(state, entry, :disconnected, reason: normalized_reason)

      GenServer.reply(from, {:error, reason})
    end)

    Enum.each(state.active_pulls, fn {_cid, %{from: from, tref: tref}} ->
      Process.cancel_timer(tref)
      GenServer.reply(from, {:error, reason})
    end)

    if state.connected? do
      Telemetry.execute(
        [:ex_cep, :gateway, :channel, :closed],
        %{
          dropped_pending_count: dropped_pending_count,
          dropped_pulls_count: dropped_pulls_count
        },
        %{
          channel: state.params.channel,
          gateway_id: state.params.gateway_id,
          conn_id: state.conn_id,
          reason: normalized_reason
        }
      )
    end

    if notify? and state.connected? do
      Telemetry.execute([:ex_cep, :gateway, :connection, :closed], %{}, %{
        gateway_id: state.params.gateway_id,
        channel: state.params.channel,
        conn_id: state.conn_id,
        reason: reason
      })

      invoke_closed_handler(state.closed_handler, reason)
    end

    %{
      state
      | socket: nil,
        conn_id: nil,
        buffer: <<>>,
        pending: %{},
        active_pulls: %{},
        connected?: false,
        authenticated?: false,
        heartbeat_timer: nil
    }
  end

  defp invoke_closed_handler(nil, _reason), do: :ok
  defp invoke_closed_handler(fun, reason) when is_function(fun, 1), do: fun.(reason)
  defp invoke_closed_handler({m, f, a}, reason), do: apply(m, f, [reason | a])

  defp schedule_heartbeat(interval_ms) do
    Process.send_after(self(), :heartbeat_tick, max(1_000, div(interval_ms, 2)))
  end

  defp touch_activity(state) do
    %{state | last_activity_ms: System.monotonic_time(:millisecond)}
  end

  defp emit_request_start(state, %DataAsdu{head: head}, enqueued_at, req_ctx) do
    handle_start = System.monotonic_time()
    queue_duration = max(handle_start - enqueued_at, 0)
    attempt_id = System.unique_integer([:positive, :monotonic])

    Telemetry.execute(
      [:ex_cep, :gateway, :request, :start],
      %{
        monotonic_time: handle_start,
        system_time: System.system_time(),
        queue_duration: queue_duration
      },
      Telemetry.merge_context(req_ctx, %{
        attempt_id: attempt_id,
        mid: head.mid,
        fun_name: head.fun_name,
        channel: state.params.channel,
        gateway_id: state.params.gateway_id,
        conn_id: state.conn_id
      })
    )

    {attempt_id, queue_duration}
  end

  defp emit_request_stop(state, entry, result, extra_opts) do
    stop_time = System.monotonic_time()
    duration = max(stop_time - entry.enqueued_at, 0)

    response_duration =
      if is_integer(entry.sent_at), do: max(stop_time - entry.sent_at, 0), else: 0

    meta =
      Telemetry.merge_context(
        Map.get(entry, :telemetry_context),
        %{
          attempt_id: entry.attempt_id,
          mid: entry.mid,
          fun_name: entry.fun_name,
          channel: state.params.channel,
          gateway_id: state.params.gateway_id,
          conn_id: state.conn_id,
          result: result,
          status: if(result == :ok, do: :ok, else: :error)
        }
        |> maybe_put_meta(:business_code, Keyword.get(extra_opts, :business_code))
        |> maybe_put_meta(:reason, Keyword.get(extra_opts, :reason))
      )

    Telemetry.execute(
      [:ex_cep, :gateway, :request, :stop],
      %{
        duration: duration,
        queue_duration: entry.queue_duration,
        response_duration: response_duration,
        monotonic_time: stop_time
      },
      meta
    )
  end

  defp response_asdu?(%DataAsdu{head: %{cot: cot, fun_name: fun_name}}) do
    cot in [:response, :confirm] or String.ends_with?(fun_name, "Resp")
  end

  defp maybe_put_meta(meta, _key, nil), do: meta
  defp maybe_put_meta(meta, key, val), do: Map.put(meta, key, val)

  defp classify_business_response(%DataAsdu{data: data}) when is_map(data) do
    cond do
      Map.has_key?(data, "Status") ->
        classify_status_map(data)

      is_list(data["Devices"]) ->
        classify_status_list(data["Devices"])

      is_list(data["Subs"]) ->
        classify_status_list(data["Subs"])

      is_list(data["Models"]) ->
        classify_status_list(data["Models"])

      present_code?(data["ErrorCode"]) ->
        {:business_rejected, to_string(data["ErrorCode"])}

      true ->
        {:ok, nil}
    end
  end

  defp classify_status_map(map) do
    status = to_string(Map.get(map, "Status", "0"))

    if status == "0" do
      {:ok, "0"}
    else
      code =
        case Map.get(map, "ErrorCode") do
          c when is_binary(c) and c != "" -> c
          c when is_integer(c) -> Integer.to_string(c)
          _ -> status
        end

      {:business_rejected, code}
    end
  end

  defp classify_status_list(items) do
    status_items = Enum.filter(items, &(is_map(&1) and Map.has_key?(&1, "Status")))

    case Enum.find(status_items, &(to_string(Map.get(&1, "Status")) != "0")) do
      nil ->
        if status_items == [], do: {:ok, nil}, else: {:ok, "0"}

      rejected ->
        classify_status_map(rejected)
    end
  end

  defp present_code?(c) when is_binary(c) and c != "" and c != "0", do: true
  defp present_code?(c) when is_integer(c) and c != 0, do: true
  defp present_code?(_), do: false
end
