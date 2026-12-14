defmodule ExCEP.Gateway.ReconnectWorker do
  @moduledoc """
  Supervisor-friendly auto-reconnecting CEP Gateway client worker with exponential backoff.

  Modeled after `ExIEC61850.IEC61850.Client.ReconnectWorker`. Manages an underlying
  `ExCEP.Gateway.Client`, automatically reconnects on initial failure or passive disconnect,
  and invokes `:on_connected` after every successful (re)connection.
  """

  use GenServer
  require Logger

  alias ExCEP.Gateway.Client
  alias ExCEP.Telemetry
  alias ExCEP.Transport.ConnectionParams

  defstruct [
    :client,
    :client_opts,
    :channel,
    :gateway_id,
    :on_connected,
    :on_disconnected,
    :reconnect_timer,
    :connect_task_ref,
    :connect_task_pid,
    initial_backoff_ms: 500,
    max_backoff_ms: 15_000,
    current_backoff_ms: 500,
    attempt: 0,
    connected?: false,
    last_conn_id: nil
  ]

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) when is_list(opts) do
    GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))
  end

  @doc "Returns the underlying `ExCEP.Gateway.Client` pid."
  @spec get_client(GenServer.server()) :: pid()
  def get_client(worker), do: GenServer.call(worker, :get_client)

  @doc "Returns `true` if the worker is currently connected."
  @spec connected?(GenServer.server()) :: boolean()
  def connected?(worker), do: GenServer.call(worker, :connected?)

  @doc "Returns the active `conn_id` of the underlying client, or `nil`."
  @spec conn_id(GenServer.server()) :: pos_integer() | nil
  def conn_id(worker), do: GenServer.call(worker, :conn_id)

  @doc "Closes the underlying client and stops the reconnect worker."
  @spec close(GenServer.server()) :: :ok
  def close(worker) do
    GenServer.stop(worker, :normal)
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

  @doc false
  def notify_closed(reason, worker_pid), do: send(worker_pid, {:cep_disconnected, reason})

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)
    ExCEP.Telemetry.put_context(Keyword.get(opts, :telemetry_context))
    initial_backoff = Keyword.get(opts, :initial_backoff_ms, 500)
    max_backoff = Keyword.get(opts, :max_backoff_ms, 15_000)

    client_opts =
      opts
      |> Keyword.drop([
        :name,
        :initial_backoff_ms,
        :max_backoff_ms,
        :on_connected,
        :on_disconnected
      ])
      |> Keyword.put(:closed_handler, {__MODULE__, :notify_closed, [self()]})

    params =
      case Keyword.get(client_opts, :params) do
        %ConnectionParams{} = p -> p
        _ -> ConnectionParams.new(client_opts)
      end

    {:ok, client} = Client.start_link(client_opts)

    state = %__MODULE__{
      client: client,
      client_opts: client_opts,
      channel: params.channel,
      gateway_id: params.gateway_id,
      on_connected: Keyword.get(opts, :on_connected),
      on_disconnected: Keyword.get(opts, :on_disconnected),
      initial_backoff_ms: initial_backoff,
      max_backoff_ms: max_backoff,
      current_backoff_ms: initial_backoff,
      attempt: 0
    }

    send(self(), :attempt_connect)
    {:ok, state}
  end

  @impl true
  def handle_call(:get_client, _from, state), do: {:reply, state.client, state}
  def handle_call(:connected?, _from, state), do: {:reply, state.connected?, state}

  def handle_call(:conn_id, _from, state) do
    cid =
      if state.client && Process.alive?(state.client) do
        try do
          Client.conn_id(state.client)
        catch
          :exit, _ -> nil
        end
      else
        nil
      end

    {:reply, cid, state}
  end

  @impl true
  def handle_info(:attempt_connect, %{connected?: true} = state) do
    {:noreply, %{state | reconnect_timer: nil}}
  end

  def handle_info(:attempt_connect, %{connect_task_ref: ref} = state) when is_reference(ref) do
    {:noreply, %{state | reconnect_timer: nil}}
  end

  def handle_info(:attempt_connect, state) do
    worker = self()
    client = state.client

    {pid, ref} =
      spawn_monitor(fn ->
        result =
          try do
            Client.connect(client)
          catch
            :exit, reason -> {:error, {:connect_exit, reason}}
          end

        send(worker, {:connect_attempt_result, self(), result})
      end)

    {:noreply, %{state | reconnect_timer: nil, connect_task_pid: pid, connect_task_ref: ref}}
  end

  def handle_info({:connect_attempt_result, pid, result}, %{connect_task_pid: pid} = state) do
    if state.connect_task_ref, do: Process.demonitor(state.connect_task_ref, [:flush])
    state = %{state | connect_task_pid: nil, connect_task_ref: nil}

    case result do
      :ok ->
        cid =
          try do
            Client.conn_id(state.client)
          catch
            :exit, _ -> nil
          end

        invoke_on_connected(state.on_connected, state.client, cid)

        {:noreply,
         %{
           state
           | connected?: true,
             last_conn_id: cid,
             current_backoff_ms: state.initial_backoff_ms,
             attempt: 0,
             reconnect_timer: nil
         }}

      {:error, reason} ->
        attempt = state.attempt + 1
        delay = state.current_backoff_ms
        timer = Process.send_after(self(), :attempt_connect, delay)
        next_backoff = min(delay * 2, state.max_backoff_ms)

        emit_reconnect_scheduled(state, delay, attempt, reason)

        {:noreply,
         %{
           state
           | connected?: false,
             attempt: attempt,
             current_backoff_ms: next_backoff,
             reconnect_timer: timer
         }}
    end
  end

  def handle_info({:connect_attempt_result, _stale_pid, _result}, state) do
    {:noreply, state}
  end

  def handle_info({:DOWN, ref, :process, _pid, reason}, %{connect_task_ref: ref} = state) do
    attempt = state.attempt + 1
    delay = state.current_backoff_ms
    timer = Process.send_after(self(), :attempt_connect, delay)
    next_backoff = min(delay * 2, state.max_backoff_ms)

    emit_reconnect_scheduled(state, delay, attempt, {:connect_task_exit, reason})

    {:noreply,
     %{
       state
       | connected?: false,
         connect_task_pid: nil,
         connect_task_ref: nil,
         attempt: attempt,
         current_backoff_ms: next_backoff,
         reconnect_timer: timer
     }}
  end

  def handle_info({:cep_disconnected, reason}, state) do
    invoke_on_disconnected(state.on_disconnected, reason, state.last_conn_id)
    if state.reconnect_timer, do: Process.cancel_timer(state.reconnect_timer)
    delay = state.initial_backoff_ms
    attempt = 1
    timer = Process.send_after(self(), :attempt_connect, delay)
    next_backoff = min(delay * 2, state.max_backoff_ms)

    emit_reconnect_scheduled(state, delay, attempt, reason)

    {:noreply,
     %{
       state
       | connected?: false,
         attempt: attempt,
         current_backoff_ms: next_backoff,
         reconnect_timer: timer
     }}
  end

  def handle_info({:EXIT, pid, reason}, %{client: pid} = state) do
    Logger.warning(
      "[ExCEP.Gateway.ReconnectWorker] Client exited unexpectedly: #{inspect(reason)}, restarting"
    )

    if state.reconnect_timer, do: Process.cancel_timer(state.reconnect_timer)
    if state.connect_task_ref, do: Process.demonitor(state.connect_task_ref, [:flush])
    if state.connect_task_pid, do: Process.exit(state.connect_task_pid, :kill)

    invoke_on_disconnected(state.on_disconnected, reason, state.last_conn_id)

    {:ok, new_client} = Client.start_link(state.client_opts)
    delay = state.initial_backoff_ms
    attempt = 1
    timer = Process.send_after(self(), :attempt_connect, delay)
    next_backoff = min(delay * 2, state.max_backoff_ms)

    emit_reconnect_scheduled(state, delay, attempt, reason)

    {:noreply,
     %{
       state
       | client: new_client,
         connected?: false,
         connect_task_pid: nil,
         connect_task_ref: nil,
         attempt: attempt,
         current_backoff_ms: next_backoff,
         reconnect_timer: timer
     }}
  end

  def handle_info({:EXIT, _pid, _reason}, state), do: {:noreply, state}

  def handle_info(_msg, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    if state.reconnect_timer, do: Process.cancel_timer(state.reconnect_timer)
    if state.connect_task_ref, do: Process.demonitor(state.connect_task_ref, [:flush])
    if state.connect_task_pid, do: Process.exit(state.connect_task_pid, :kill)

    if state.client && Process.alive?(state.client) do
      try do
        Client.close(state.client)
      catch
        :exit, _ -> :ok
      end
    end

    :ok
  end

  defp emit_reconnect_scheduled(state, delay_ms, attempt, reason) do
    Telemetry.execute(
      [:ex_cep, :gateway, :reconnect, :scheduled],
      %{delay_ms: delay_ms},
      %{
        channel: state.channel,
        gateway_id: state.gateway_id,
        attempt: attempt,
        reason: Telemetry.normalize_reason(reason)
      }
    )
  end

  defp invoke_on_connected(nil, _client, _conn_id), do: :ok

  defp invoke_on_connected(fun, client, conn_id) when is_function(fun, 2) do
    fun.(client, conn_id)
  rescue
    e ->
      Logger.warning("[ExCEP.Gateway.ReconnectWorker] Callback raised: #{Exception.message(e)}")
      :ok
  end

  defp invoke_on_connected(fun, client, _conn_id) when is_function(fun, 1) do
    fun.(client)
  rescue
    e ->
      Logger.warning("[ExCEP.Gateway.ReconnectWorker] Callback raised: #{Exception.message(e)}")
      :ok
  end

  defp invoke_on_connected({m, f, extra}, client, conn_id) do
    if function_exported?(m, f, length(extra) + 2) do
      apply(m, f, [client, conn_id | extra])
    else
      apply(m, f, [client | extra])
    end
  rescue
    e ->
      Logger.warning("[ExCEP.Gateway.ReconnectWorker] Callback raised: #{Exception.message(e)}")
      :ok
  end

  defp invoke_on_disconnected(nil, _reason, _conn_id), do: :ok

  defp invoke_on_disconnected(fun, reason, conn_id) when is_function(fun, 2) do
    fun.(reason, conn_id)
  rescue
    e ->
      Logger.warning("[ExCEP.Gateway.ReconnectWorker] Callback raised: #{Exception.message(e)}")
      :ok
  end

  defp invoke_on_disconnected(fun, reason, _conn_id) when is_function(fun, 1) do
    fun.(reason)
  rescue
    e ->
      Logger.warning("[ExCEP.Gateway.ReconnectWorker] Callback raised: #{Exception.message(e)}")
      :ok
  end

  defp invoke_on_disconnected({m, f, extra}, reason, conn_id) do
    if function_exported?(m, f, length(extra) + 2) do
      apply(m, f, [reason, conn_id | extra])
    else
      apply(m, f, [reason | extra])
    end
  rescue
    e ->
      Logger.warning("[ExCEP.Gateway.ReconnectWorker] Callback raised: #{Exception.message(e)}")
      :ok
  end
end
