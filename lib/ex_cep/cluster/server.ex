defmodule ExCEP.Cluster.Server do
  @moduledoc """
  Edge Cluster (Master) TCP/TLS server and Gateway session registry.

  Listens on a CEP channel port (`9901` for `:management` or `9902` for `:business`,
  or port `0` for OS-assigned ephemeral ports in tests), spawns an `ExCEP.Cluster.Session`
  per connected Edge Gateway, and routes Cluster -> Gateway commands by `gateway_id`.
  """

  use GenServer
  require Logger

  alias ExCEP.Codec.DataAsdu
  alias ExCEP.Cluster.{DefaultHandler, Session}
  alias ExCEP.Config
  alias ExCEP.Telemetry
  alias ExCEP.Transport.Socket

  defstruct [
    :listen_socket,
    :acceptor_pid,
    :port,
    :channel,
    :session_opts,
    # %{gateway_id => session_pid}
    sessions: %{},
    # %{session_pid => gateway_id}
    pid_to_gw: %{},
    # All active session pids (including unauthenticated handshaking sessions)
    active_pids: MapSet.new()
  ]

  # ---------------------------------------------------------------------------
  # Public API
  # ---------------------------------------------------------------------------

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts \\ []) do
    GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))
  end

  @doc "Stops the Cluster server and closes all active sessions."
  @spec stop(GenServer.server()) :: :ok
  def stop(server), do: GenServer.stop(server, :normal)

  @doc "Returns the bound TCP listening port."
  @spec port(GenServer.server()) :: :inet.port_number()
  def port(server), do: GenServer.call(server, :port)

  @doc "Returns the list of currently connected and authenticated `gateway_id`s."
  @spec list_gateways(GenServer.server()) :: [String.t()]
  def list_gateways(server), do: GenServer.call(server, :list_gateways)

  @doc "Looks up the active `ExCEP.Cluster.Session` pid for `gateway_id`."
  @spec get_session(GenServer.server(), String.t()) :: {:ok, pid()} | {:error, :not_connected}
  def get_session(server, gateway_id), do: GenServer.call(server, {:get_session, gateway_id})

  @doc "Sends a one-way `%DataAsdu{}` to the connected `gateway_id`."
  @spec send_asdu(GenServer.server(), String.t(), DataAsdu.t(), keyword()) ::
          :ok | {:error, term()}
  def send_asdu(server, gateway_id, %DataAsdu{} = asdu, opts \\ []) do
    with {:ok, session} <- get_session(server, gateway_id) do
      safe_session_call(fn -> Session.send_asdu(session, asdu, opts) end)
    end
  end

  @doc "Sends a `%DataAsdu{}` request to `gateway_id` and awaits its correlated response."
  @spec request(GenServer.server(), String.t(), DataAsdu.t(), keyword()) ::
          {:ok, DataAsdu.t()} | {:error, term()}
  def request(server, gateway_id, %DataAsdu{} = asdu, opts \\ []) do
    meta = %{gateway_id: gateway_id, fun_name: asdu.head.fun_name, mid: asdu.head.mid}

    Telemetry.span([:ex_cep, :cluster, :request], meta, fn ->
      res =
        with {:ok, session} <- get_session(server, gateway_id) do
          safe_session_call(fn -> Session.request(session, asdu, opts) end)
        end

      {res, Map.put(meta, :status, if(match?({:ok, _}, res), do: :ok, else: :error))}
    end)
  end

  @doc "Pulls a file from a connected Gateway using Section 6.2.1 (`FileGet` + `FileDataTrans`)."
  @spec pull_file(GenServer.server(), String.t(), String.t(), keyword()) ::
          {:ok, binary()} | {:error, term()}
  def pull_file(server, gateway_id, remote_path, opts \\ []) do
    with {:ok, session} <- get_session(server, gateway_id) do
      safe_session_call(fn -> Session.pull_file(session, remote_path, opts) end)
    end
  end

  defp safe_session_call(fun) do
    fun.()
  catch
    :exit, _ -> {:error, :session_closed}
  end

  @doc "Pushes a binary file to a connected Gateway using Section 6.2.2 (`FileSend` + `FileDataTrans`)."
  @spec push_file(GenServer.server(), String.t(), String.t(), binary(), keyword()) ::
          :ok | {:error, term()}
  def push_file(server, gateway_id, remote_path, content, opts \\ []) when is_binary(content) do
    ExCEP.Gateway.FileTransfer.push_binary(
      &request(server, gateway_id, &1, opts),
      gateway_id,
      remote_path,
      content,
      opts
    )
  end

  # ---------------------------------------------------------------------------
  # GenServer Callbacks
  # ---------------------------------------------------------------------------

  @impl true
  def init(opts) do
    telemetry_context = Telemetry.put_context(Keyword.get(opts, :telemetry_context))
    channel = Keyword.get(opts, :channel, :business)

    default_port =
      case channel do
        :management -> Config.get(:management_port)
        :business -> Config.get(:business_port)
      end

    listen_port = Keyword.get(opts, :port, default_port)
    tls_opts = Keyword.get(opts, :tls) || Keyword.get(opts, :tls_options)

    listen_opts =
      [
        tls_options: tls_opts,
        ip: Keyword.get(opts, :ip),
        ipv6: Keyword.get(opts, :ipv6, false)
      ]

    case Socket.listen(listen_port, listen_opts) do
      {:ok, listen_socket} ->
        {:ok, {_ip, bound_port}} = Socket.sockname(listen_socket)

        compat = Keyword.get(opts, :compat, %ExCEP.Compat{})
        signer = opts |> Keyword.get(:signer) |> ExCEP.Compat.apply_signer(compat)
        handler_opts = opts |> Keyword.get(:handler_opts, []) |> Keyword.put_new(:compat, compat)

        session_opts = [
          server: self(),
          channel: channel,
          master_name: Keyword.get(opts, :master_name, "ExCEP-Cluster"),
          local_ip: Keyword.get(opts, :local_ip),
          signer: signer,
          signer_resolver: Keyword.get(opts, :signer_resolver),
          cipher: Keyword.get(opts, :cipher),
          compat: compat,
          authenticator: Keyword.get(opts, :authenticator),
          handler: Keyword.get(opts, :handler, DefaultHandler),
          handler_opts: handler_opts,
          max_connections: Keyword.get(opts, :max_connections, Config.get(:max_connections)),
          require_auth: Keyword.get(opts, :require_auth, Config.get(:require_auth)),
          sign_control: Keyword.get(opts, :sign_control, Config.get(:require_control_signature)),
          compress: Keyword.get(opts, :compress, Config.get(:default_compress)),
          compress_threshold_bytes:
            Keyword.get(opts, :compress_threshold_bytes, Config.get(:compress_threshold_bytes)),
          heartbeat_interval_ms:
            Keyword.get(opts, :heartbeat_interval_ms, Config.get(:heartbeat_interval_ms)),
          heartbeat_timeout_ms:
            Keyword.get(opts, :heartbeat_timeout_ms, Config.get(:heartbeat_timeout_ms)),
          telemetry_context: telemetry_context
        ]

        server_pid = self()

        {acceptor, _ref} =
          spawn_monitor(fn -> accept_loop(listen_socket, server_pid, session_opts) end)

        Telemetry.execute([:ex_cep, :cluster, :server, :start], %{}, %{
          port: bound_port,
          channel: channel
        })

        {:ok,
         %__MODULE__{
           listen_socket: listen_socket,
           acceptor_pid: acceptor,
           port: bound_port,
           channel: channel,
           session_opts: session_opts
         }}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  @impl true
  def handle_call(:port, _from, state), do: {:reply, state.port, state}
  def handle_call(:list_gateways, _from, state), do: {:reply, Map.keys(state.sessions), state}

  def handle_call(:session_count, _from, state), do: {:reply, map_size(state.sessions), state}

  def handle_call(:connection_count, _from, state),
    do: {:reply, MapSet.size(state.active_pids), state}

  def handle_call({:track_session, pid}, _from, state) do
    Process.monitor(pid)
    {:reply, :ok, %{state | active_pids: MapSet.put(state.active_pids, pid)}}
  end

  def handle_call({:get_session, gw_id}, _from, state) do
    case Map.get(state.sessions, gw_id) do
      nil -> {:reply, {:error, :not_connected}, state}
      pid -> {:reply, {:ok, pid}, state}
    end
  end

  @impl true
  def handle_info({:session_authenticated, pid, gw_id, _channel}, state) do
    if not MapSet.member?(state.active_pids, pid) do
      Process.monitor(pid)
    end

    # Close stale session asynchronously so a busy old session cannot block the Server
    case Map.get(state.sessions, gw_id) do
      old_pid when is_pid(old_pid) and old_pid != pid ->
        spawn(fn ->
          try do
            if Process.alive?(old_pid), do: Session.close(old_pid)
          catch
            :exit, _ -> :ok
          end
        end)

      _ ->
        :ok
    end

    sessions = Map.put(state.sessions, gw_id, pid)
    pid_to_gw = Map.put(state.pid_to_gw, pid, gw_id)
    active_pids = MapSet.put(state.active_pids, pid)
    {:noreply, %{state | sessions: sessions, pid_to_gw: pid_to_gw, active_pids: active_pids}}
  end

  def handle_info({:session_closed, pid, _gw_id}, state) do
    {:noreply, remove_session(state, pid)}
  end

  def handle_info({:DOWN, _ref, :process, pid, :normal}, %{acceptor_pid: pid} = state) do
    {:noreply, %{state | acceptor_pid: nil}}
  end

  def handle_info({:DOWN, _ref, :process, pid, reason}, %{acceptor_pid: pid} = state) do
    Logger.error(
      "[ExCEP.Cluster.Server] Acceptor exited unexpectedly: #{inspect(reason)}, restarting"
    )

    if state.listen_socket != nil and match?({:ok, _}, Socket.sockname(state.listen_socket)) do
      server_pid = self()

      {new_acceptor, _ref} =
        spawn_monitor(fn -> accept_loop(state.listen_socket, server_pid, state.session_opts) end)

      {:noreply, %{state | acceptor_pid: new_acceptor}}
    else
      {:noreply, %{state | acceptor_pid: nil}}
    end
  end

  def handle_info({:DOWN, _ref, :process, pid, _reason}, state) do
    {:noreply, remove_session(state, pid)}
  end

  def handle_info(_msg, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    if state.listen_socket, do: Socket.close(state.listen_socket)

    state.active_pids
    |> MapSet.union(MapSet.new(Map.values(state.sessions)))
    |> Enum.each(fn pid ->
      if Process.alive?(pid), do: Session.close(pid)
    end)

    Telemetry.execute([:ex_cep, :cluster, :server, :stop], %{}, %{
      port: state.port,
      channel: state.channel
    })

    :ok
  end

  defp remove_session(state, pid) do
    active_pids = MapSet.delete(state.active_pids, pid)

    case Map.pop(state.pid_to_gw, pid) do
      {nil, _} ->
        %{state | active_pids: active_pids}

      {gw_id, pid_to_gw} ->
        sessions =
          if Map.get(state.sessions, gw_id) == pid,
            do: Map.delete(state.sessions, gw_id),
            else: state.sessions

        %{state | sessions: sessions, pid_to_gw: pid_to_gw, active_pids: active_pids}
    end
  end

  defp accept_loop(listen_socket, server_pid, session_opts) do
    case Socket.accept(listen_socket) do
      {:ok, client_socket} ->
        max_conns = Keyword.get(session_opts, :max_connections, Config.get(:max_connections))

        current_conns =
          try do
            GenServer.call(server_pid, :connection_count, 5_000)
          catch
            :exit, _ -> max_conns
          end

        if current_conns >= max_conns do
          Logger.warning(
            "[ExCEP.Cluster.Server] Rejected connection: max_connections (#{max_conns}) reached"
          )

          Telemetry.execute(
            [:ex_cep, :cluster, :connection, :rejected],
            %{count: 1},
            Telemetry.merge_context(
              Keyword.get(session_opts, :telemetry_context),
              %{
                channel: Keyword.get(session_opts, :channel),
                max_connections: max_conns,
                reason: :max_connections
              }
            )
          )

          Socket.close(client_socket)
        else
          # Start session unlinked so a single bad/crashing client cannot bring down the server
          case Session.start([socket: client_socket] ++ session_opts) do
            {:ok, session_pid} ->
              try do
                GenServer.call(server_pid, {:track_session, session_pid}, 5_000)
              catch
                :exit, _ -> :ok
              end

              case Socket.controlling_process(client_socket, session_pid) do
                :ok ->
                  send(session_pid, :socket_ready)

                {:error, _reason} ->
                  Socket.close(client_socket)
                  Session.close(session_pid)
              end

            {:error, reason} ->
              Logger.warning("[ExCEP.Cluster.Server] Failed to start session: #{inspect(reason)}")
              Socket.close(client_socket)
          end
        end

        accept_loop(listen_socket, server_pid, session_opts)

      {:error, :closed} ->
        :ok

      {:error, reason} ->
        Logger.warning("[ExCEP.Cluster.Server] Accept error: #{inspect(reason)}")
        Process.sleep(100)
        accept_loop(listen_socket, server_pid, session_opts)
    end
  end
end
