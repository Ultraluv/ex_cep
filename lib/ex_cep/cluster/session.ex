defmodule ExCEP.Cluster.Session do
  @moduledoc """
  Per-gateway TCP/TLS connection session on the Cluster (Master) server.

  Executes the server side of Section 5 three-way SM2 authentication, registers the
  authenticated `gateway_id` with `ExCEP.Cluster.Server`, correlates Cluster -> Gateway
  requests by `Head/Mid`, and dispatches Gateway -> Cluster reports to `ExCEP.Cluster.Handler`.
  """

  use GenServer
  require Logger

  alias ExCEP.Codec.{AuthAsdu, DataAsdu, Frame}
  alias ExCEP.Codec.Services.Common
  alias ExCEP.Common.Types
  alias ExCEP.Cluster.DefaultHandler
  alias ExCEP.Gateway.FileTransfer
  alias ExCEP.Telemetry
  alias ExCEP.Transport.{FrameChannel, Socket}

  defstruct [
    :server,
    :socket,
    :channel,
    :master_name,
    :local_ip,
    :signer,
    :signer_resolver,
    :cipher,
    :authenticator,
    :handler_mod,
    :handler_state,
    :gateway_id,
    :gateway_name,
    :heartbeat_timer,
    compat: %ExCEP.Compat{},
    require_auth: true,
    sign_control: true,
    compress: :auto,
    compress_threshold_bytes: 1024,
    heartbeat_interval_ms: 60_000,
    heartbeat_timeout_ms: 180_000,
    auth_timeout_ms: 10_000,
    buffer: <<>>,
    pending: %{},
    # Active FileGet pulls keyed by cmd_id => %{from, tref, path, crc, size, chunks, stage}
    active_pulls: %{},
    authenticated?: false,
    last_activity_ms: 0,
    last_rx_ms: 0
  ]

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts)
  end

  @doc "Starts an unlinked session process (used by `ExCEP.Cluster.Server` for fault isolation)."
  @spec start(keyword()) :: GenServer.on_start()
  def start(opts) do
    GenServer.start(__MODULE__, opts)
  end

  @doc "Sends a `%DataAsdu{}` from the Cluster to this Gateway without waiting for a response."
  @spec send_asdu(pid(), DataAsdu.t(), keyword()) :: :ok | {:error, term()}
  def send_asdu(session, %DataAsdu{} = asdu, opts \\ []) do
    GenServer.call(session, {:send_asdu, asdu, opts})
  end

  @doc "Sends a `%DataAsdu{}` request from the Cluster to this Gateway and awaits its response."
  @spec request(pid(), DataAsdu.t(), keyword()) :: {:ok, DataAsdu.t()} | {:error, term()}
  def request(session, %DataAsdu{} = asdu, opts \\ []) do
    timeout = Keyword.get(opts, :timeout, ExCEP.Config.get(:request_timeout_ms))
    GenServer.call(session, {:request, asdu, opts, timeout}, timeout + 1_000)
  end

  @doc "Pulls a file from the Gateway using Section 6.2.1 `FileGet` + `FileDataTrans`."
  @spec pull_file(pid(), String.t(), keyword()) :: {:ok, binary()} | {:error, term()}
  def pull_file(session, remote_path, opts \\ []) do
    timeout = Keyword.get(opts, :timeout, 30_000)
    GenServer.call(session, {:pull_file, remote_path, opts, timeout}, timeout + 1_000)
  end

  @doc "Closes the session (idempotent if already stopped)."
  @spec close(pid()) :: :ok
  def close(session) do
    GenServer.stop(session, :normal)
  catch
    :exit, reason ->
      if expected_stop_exit?(reason), do: :ok, else: exit(reason)
  end

  defp expected_stop_exit?(:noproc), do: true
  defp expected_stop_exit?(:normal), do: true
  defp expected_stop_exit?(:shutdown), do: true
  defp expected_stop_exit?({:shutdown, _}), do: true
  defp expected_stop_exit?({inner, _}), do: expected_stop_exit?(inner)
  defp expected_stop_exit?(_), do: false

  # ---------------------------------------------------------------------------
  # GenServer Callbacks
  # ---------------------------------------------------------------------------

  @impl true
  def init(opts) do
    Telemetry.put_context(Keyword.get(opts, :telemetry_context))
    handler_mod = Keyword.get(opts, :handler, DefaultHandler)
    handler_opts = Keyword.get(opts, :handler_opts, [])
    {:ok, handler_state} = handler_mod.init(handler_opts)

    state = %__MODULE__{
      server: Keyword.fetch!(opts, :server),
      socket: Keyword.fetch!(opts, :socket),
      channel: Keyword.get(opts, :channel, :business),
      master_name: Keyword.get(opts, :master_name, "ExCEP-Cluster"),
      local_ip: Keyword.get(opts, :local_ip),
      signer: Keyword.get(opts, :signer),
      signer_resolver: Keyword.get(opts, :signer_resolver),
      cipher: Keyword.get(opts, :cipher),
      compat: Keyword.get(opts, :compat, %ExCEP.Compat{}),
      authenticator: Keyword.get(opts, :authenticator),
      handler_mod: handler_mod,
      handler_state: handler_state,
      require_auth: Keyword.get(opts, :require_auth, true),
      sign_control: Keyword.get(opts, :sign_control, true),
      compress: Keyword.get(opts, :compress, :auto),
      compress_threshold_bytes: Keyword.get(opts, :compress_threshold_bytes, 1024),
      heartbeat_interval_ms: Keyword.get(opts, :heartbeat_interval_ms, 60_000),
      heartbeat_timeout_ms: Keyword.get(opts, :heartbeat_timeout_ms, 180_000),
      auth_timeout_ms: Keyword.get(opts, :auth_timeout_ms, 10_000)
    }

    {:ok, state}
  end

  defp finalize_session_open(state, gateway_id, gateway_name, rest_buf) do
    case Socket.setopts(state.socket, active: :once) do
      :ok ->
        send(state.server, {:session_authenticated, self(), gateway_id, state.channel})

        Telemetry.execute([:ex_cep, :cluster, :session, :authenticated], %{}, %{
          gateway_id: gateway_id,
          gateway_name: gateway_name,
          channel: state.channel
        })

        timer = schedule_heartbeat(state.heartbeat_interval_ms)
        now = System.monotonic_time(:millisecond)

        new_state = %{
          state
          | gateway_id: gateway_id,
            gateway_name: gateway_name,
            buffer: rest_buf,
            authenticated?: true,
            heartbeat_timer: timer,
            last_activity_ms: now,
            last_rx_ms: now
        }

        new_state = if rest_buf != <<>>, do: process_buffer(new_state), else: new_state
        {:noreply, new_state}

      {:error, _reason} ->
        Socket.close(state.socket)
        {:stop, :normal, %{state | socket: nil}}
    end
  end

  @impl true
  def handle_call({:send_asdu, asdu, opts}, _from, state) do
    gw_id = state.gateway_id || asdu.head.node_id

    case send_data_frame(state, gw_id, asdu, opts) do
      :ok -> {:reply, :ok, touch_activity(state)}
      {:error, _} = err -> {:reply, err, state}
    end
  end

  def handle_call({:request, %DataAsdu{} = asdu, opts, timeout}, from, state) do
    if Map.has_key?(state.pending, asdu.head.mid) do
      {:reply, {:error, :duplicate_mid}, state}
    else
      gw_id = state.gateway_id || asdu.head.node_id

      case send_data_frame(state, gw_id, asdu, opts) do
        :ok ->
          tref = Process.send_after(self(), {:req_timeout, asdu.head.mid}, timeout)
          pending = Map.put(state.pending, asdu.head.mid, {from, tref})
          {:noreply, %{touch_activity(state) | pending: pending}}

        {:error, _} = err ->
          {:reply, err, state}
      end
    end
  end

  def handle_call({:pull_file, remote_path, opts, timeout}, from, state) do
    gw_id = state.gateway_id || Keyword.get(opts, :node_id, "GW-001")
    cmd_id = to_string(Keyword.get_lazy(opts, :cmd_id, &Types.next_uint32_id/0))

    if Map.has_key?(state.active_pulls, cmd_id) do
      {:reply, {:error, :duplicate_cmd_id}, state}
    else
      asdu = Common.file_get(gw_id, remote_path, cmd_id: cmd_id)

      Telemetry.execute([:ex_cep, :file_transfer, :start], %{}, %{
        direction: :pull,
        path: remote_path,
        cmd_id: cmd_id,
        gateway_id: gw_id
      })

      case send_data_frame(state, gw_id, asdu, opts) do
        :ok ->
          tref = Process.send_after(self(), {:pull_timeout, cmd_id}, timeout)

          pull = %{
            from: from,
            tref: tref,
            path: remote_path,
            mid: asdu.head.mid,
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
  def handle_info(:socket_ready, state) do
    case Socket.handshake(state.socket) do
      {:ok, sock} ->
        state = %{state | socket: sock}
        Telemetry.execute([:ex_cep, :cluster, :session, :opened], %{}, %{channel: state.channel})
        start_session_after_handshake(state)

      {:error, reason} ->
        Logger.warning("[ExCEP.Cluster.Session] TLS handshake failed: #{inspect(reason)}")
        {:stop, :normal, state}
    end
  end

  def handle_info({tag, _sock, data}, state) when tag in [:tcp, :ssl] do
    now = System.monotonic_time(:millisecond)

    state = %{
      state
      | last_rx_ms: now,
        buffer: <<state.buffer::binary, data::binary>>
    }

    state = process_buffer(state)

    if state.socket != nil do
      _ = Socket.setopts(state.socket, active: :once)
    end

    {:noreply, state}
  end

  def handle_info({tag, _sock}, state) when tag in [:tcp_closed, :ssl_closed] do
    {:stop, :normal, state}
  end

  def handle_info({tag, _sock, _reason}, state) when tag in [:tcp_error, :ssl_error] do
    {:stop, :normal, state}
  end

  def handle_info(:heartbeat_tick, state) do
    now = System.monotonic_time(:millisecond)

    if state.last_rx_ms > 0 and now - state.last_rx_ms >= state.heartbeat_timeout_ms do
      Telemetry.execute(
        [:ex_cep, :heartbeat, :timeout],
        %{rx_idle_ms: now - state.last_rx_ms},
        %{role: :cluster, gateway_id: state.gateway_id, channel: state.channel}
      )

      {:stop, :normal, state}
    else
      state =
        if state.gateway_id != nil and
             now - state.last_activity_ms >= max(state.heartbeat_interval_ms - 100, 0) do
          _ = send_data_frame(state, state.gateway_id, Common.health(state.gateway_id), [])
          touch_activity(state)
        else
          state
        end

      timer = schedule_heartbeat(state.heartbeat_interval_ms)
      {:noreply, %{state | heartbeat_timer: timer}}
    end
  end

  def handle_info({:req_timeout, mid}, state) do
    case Map.pop(state.pending, mid) do
      {nil, _} ->
        {:noreply, state}

      {{from, _tref}, pending} ->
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
  def terminate(reason, state) do
    if state.heartbeat_timer, do: Process.cancel_timer(state.heartbeat_timer)
    if state.socket, do: Socket.close(state.socket)

    Enum.each(state.pending, fn {_mid, {from, tref}} ->
      Process.cancel_timer(tref)
      GenServer.reply(from, {:error, :session_closed})
    end)

    Enum.each(state.active_pulls, fn {_cid, %{from: from, tref: tref}} ->
      Process.cancel_timer(tref)
      GenServer.reply(from, {:error, :session_closed})
    end)

    send(state.server, {:session_closed, self(), state.gateway_id})

    Telemetry.execute([:ex_cep, :cluster, :session, :closed], %{}, %{
      gateway_id: state.gateway_id,
      channel: state.channel,
      reason: reason
    })

    :ok
  end

  # ---------------------------------------------------------------------------
  # Server-Side Three-Way Auth (Section 5)
  # ---------------------------------------------------------------------------

  defp perform_server_auth(state) do
    initial_verify_opts =
      if is_function(state.signer_resolver, 1) do
        [timeout: state.auth_timeout_ms, verify_signature: false]
      else
        [
          timeout: state.auth_timeout_ms,
          signer: state.signer,
          verify_signature: state.signer != nil
        ]
      end

    with {:ok, %Frame{auth?: true, gateway_id: gw_id, asdu: req_bin} = req_frame, rest1} <-
           FrameChannel.recv_frame(state.socket, <<>>, initial_verify_opts),
         {:ok, signer} <- resolve_gateway_signer(state, gw_id),
         :ok <-
           if(is_function(state.signer_resolver, 1),
             do: Frame.verify_signature(req_frame, signer),
             else: :ok
           ),
         :ok <- AuthAsdu.verify_embedded_signature(req_frame, signer),
         {:ok, %AuthAsdu.Request{r1: r1, gateway_name: gw_name} = auth_req} <-
           AuthAsdu.decode(req_bin),
         :ok <- run_authenticator(state.authenticator, gw_id, auth_req),
         {:ok, local_ip} <- resolve_local_ip(state.socket, state.local_ip),
         r2 <- AuthAsdu.random_nonce(),
         resp <- %AuthAsdu.Response{
           ip_address: local_ip,
           master_name: state.master_name,
           r1: r1,
           r2: r2
         },
         :ok <-
           FrameChannel.send_auth(state.socket, gw_id, resp,
             signer: signer,
             signed?: signer != nil,
             auth_signature_mode: state.compat.auth_signature_mode,
             channel: state.channel
           ),
         confirm_verify_opts = [
           timeout: state.auth_timeout_ms,
           signer: signer,
           verify_signature: signer != nil
         ],
         {:ok, %Frame{auth?: true, gateway_id: ^gw_id, asdu: confirm_bin} = confirm_frame, rest2} <-
           FrameChannel.recv_frame(state.socket, rest1, confirm_verify_opts),
         :ok <- AuthAsdu.verify_embedded_signature(confirm_frame, signer),
         {:ok, %AuthAsdu.Confirm{r2: ^r2}} <- AuthAsdu.decode(confirm_bin) do
      {:ok, gw_id, gw_name, rest2, signer}
    else
      {:ok, %AuthAsdu.Confirm{}} -> {:error, :r2_mismatch}
      {:ok, %Frame{auth?: false}, _} -> {:error, :unexpected_non_auth_frame}
      {:error, _} = err -> err
      other -> {:error, {:auth_handshake_error, other}}
    end
  end

  defp resolve_gateway_signer(%{signer_resolver: nil, signer: signer}, _gw_id), do: {:ok, signer}

  defp resolve_gateway_signer(%{signer_resolver: resolver, compat: compat} = state, gw_id)
       when is_function(resolver, 1) do
    case resolver.(gw_id) do
      {:ok, signer} ->
        {:ok, ExCEP.Compat.apply_signer(signer, compat)}

      {:error, reason} ->
        Telemetry.execute([:ex_cep, :security, :rejected], %{}, %{
          role: :cluster,
          gateway_id: gw_id,
          channel: state.channel,
          reason: reason
        })

        {:error, reason}

      signer ->
        {:ok, ExCEP.Compat.apply_signer(signer, compat)}
    end
  end

  defp run_authenticator(nil, _gw_id, _req), do: :ok

  defp run_authenticator(fun, gw_id, req) when is_function(fun, 2) do
    if fun.(gw_id, req) do
      :ok
    else
      Telemetry.execute([:ex_cep, :security, :rejected], %{}, %{
        role: :cluster,
        gateway_id: gw_id,
        reason: :unauthorized_gateway
      })

      {:error, :unauthorized_gateway}
    end
  end

  defp resolve_local_ip(_socket, ip) when not is_nil(ip), do: {:ok, ip}

  defp resolve_local_ip(socket, nil) do
    case Socket.sockname(socket) do
      {:ok, {ip, _}} -> {:ok, ip}
      {:error, _} -> {:ok, {127, 0, 0, 1}}
    end
  end

  # ---------------------------------------------------------------------------
  # Incoming Data Frame Dispatch
  # ---------------------------------------------------------------------------

  defp process_buffer(state) do
    decode_opts = [
      signer: state.signer,
      cipher: state.cipher,
      verify_signature: state.signer != nil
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

        Telemetry.execute([:ex_cep, :frame, :decode_error], %{}, %{
          role: :cluster,
          gateway_id: state.gateway_id,
          channel: state.channel,
          reason: reason
        })

        Logger.warning("[ExCEP.Cluster.Session] Frame decode error: #{inspect(reason)}")
        %{state | buffer: <<>>}
    end
  end

  defp handle_incoming_frame(%Frame{auth?: false, gateway_id: gw_id} = _frame, state)
       when not is_nil(state.gateway_id) and gw_id != state.gateway_id do
    Telemetry.execute([:ex_cep, :security, :rejected], %{}, %{
      role: :cluster,
      gateway_id: state.gateway_id,
      claimed_gateway_id: gw_id,
      channel: state.channel,
      reason: :gateway_id_mismatch
    })

    Logger.warning(
      "[ExCEP.Cluster.Session] Rejected spoofed GatewayId=#{gw_id} on session=#{state.gateway_id}"
    )

    state
  end

  defp handle_incoming_frame(%Frame{auth?: false, gateway_id: gw_id, asdu: json} = frame, state) do
    state =
      if state.gateway_id == nil do
        send(state.server, {:session_authenticated, self(), gw_id, state.channel})
        %{state | gateway_id: gw_id}
      else
        state
      end

    Telemetry.execute([:ex_cep, :frame, :received], %{bytes: byte_size(json)}, %{
      gateway_id: gw_id,
      channel: state.channel,
      compressed?: frame.compressed?,
      signed?: frame.signed?
    })

    case DataAsdu.decode(json) do
      {:ok, %DataAsdu{head: %{fun_name: "Health"}}} ->
        state

      {:ok, %DataAsdu{head: %{fun_name: "FileGetResp"}} = asdu} ->
        handle_file_get_resp(asdu, state)

      {:ok, %DataAsdu{head: %{fun_name: "FileDataTrans"}} = asdu} ->
        cmd_id = to_string(Map.get(asdu.data, "CmdId", ""))

        if Map.has_key?(state.active_pulls, cmd_id) do
          handle_pull_data_trans(gw_id, cmd_id, asdu, state)
        else
          dispatch_asdu(gw_id, asdu, state)
        end

      {:ok, %DataAsdu{head: %{mid: mid}} = asdu} ->
        case Map.pop(state.pending, mid) do
          {{from, tref}, pending} ->
            Process.cancel_timer(tref)
            GenServer.reply(from, {:ok, asdu})
            %{state | pending: pending}

          {nil, _} ->
            dispatch_asdu(gw_id, asdu, state)
        end

      {:error, reason} ->
        Logger.warning("[ExCEP.Cluster.Session] Invalid JSON ASDU: #{inspect(reason)}")
        state
    end
  end

  defp handle_incoming_frame(_frame, state), do: state

  defp dispatch_asdu(gw_id, asdu, state) do
    Telemetry.execute([:ex_cep, :cluster, :report, :received], %{}, %{
      gateway_id: gw_id,
      channel: state.channel,
      fun_name: asdu.head.fun_name
    })

    case state.handler_mod.handle_asdu(gw_id, asdu, state.channel, state.handler_state) do
      {:reply, %DataAsdu{} = resp, new_hstate} ->
        _ = send_data_frame(state, gw_id, resp, [])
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

  defp handle_pull_data_trans(gw_id, cmd_id, asdu, state) do
    pull = Map.fetch!(state.active_pulls, cmd_id)

    if Map.get(pull, :stage) != :receiving do
      Process.cancel_timer(pull.tref)

      _ =
        send_data_frame(
          state,
          gw_id,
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
          _ = send_data_frame(state, gw_id, Common.file_data_trans_resp(asdu, :ok), [])
          %{state | active_pulls: Map.put(state.active_pulls, cmd_id, updated)}

        {:done, content} ->
          Process.cancel_timer(pull.tref)
          _ = send_data_frame(state, gw_id, Common.file_data_trans_resp(asdu, :ok), [])
          GenServer.reply(pull.from, {:ok, content})

          Telemetry.execute(
            [:ex_cep, :file_transfer, :stop],
            %{file_size: byte_size(content)},
            %{direction: :pull, path: pull.path, cmd_id: cmd_id, status: :ok}
          )

          %{state | active_pulls: Map.delete(state.active_pulls, cmd_id)}

        {:error, code, reason} ->
          Process.cancel_timer(pull.tref)

          _ =
            send_data_frame(
              state,
              gw_id,
              Common.file_data_trans_resp(asdu, {:error, code, inspect(reason)}),
              []
            )

          GenServer.reply(pull.from, {:error, reason})
          %{state | active_pulls: Map.delete(state.active_pulls, cmd_id)}
      end
    end
  end

  defp send_data_frame(state, gw_id, asdu, opts) do
    FrameChannel.send_data(
      state.socket,
      gw_id,
      asdu,
      Keyword.merge(
        [
          signer: state.signer,
          cipher: state.cipher,
          deflate_mode: state.compat.deflate_mode,
          sign_control: state.sign_control,
          compress: state.compress,
          compress_threshold_bytes: state.compress_threshold_bytes,
          channel: state.channel
        ],
        opts
      )
    )
  end

  defp schedule_heartbeat(interval_ms) do
    Process.send_after(self(), :heartbeat_tick, max(1_000, div(interval_ms, 2)))
  end

  defp touch_activity(state) do
    %{state | last_activity_ms: System.monotonic_time(:millisecond)}
  end

  defp start_session_after_handshake(state) do
    if state.require_auth do
      case perform_server_auth(state) do
        {:ok, gateway_id, gateway_name, rest_buf, signer} ->
          finalize_session_open(%{state | signer: signer}, gateway_id, gateway_name, rest_buf)

        {:error, reason} ->
          Logger.warning("[ExCEP.Cluster.Session] Auth failed: #{inspect(reason)}")
          Socket.close(state.socket)
          {:stop, :normal, state}
      end
    else
      :ok = Socket.setopts(state.socket, active: :once)
      timer = schedule_heartbeat(state.heartbeat_interval_ms)
      now = System.monotonic_time(:millisecond)

      {:noreply,
       %{
         state
         | authenticated?: true,
           heartbeat_timer: timer,
           last_activity_ms: now,
           last_rx_ms: now
       }}
    end
  end
end
