defmodule ExCEP.Gateway.ReconnectWorker do
  @moduledoc """
  Supervisor-friendly auto-reconnecting CEP Gateway client worker with exponential backoff.

  Modeled after `ExIEC61850.IEC61850.Client.ReconnectWorker`. Manages an underlying
  `ExCEP.Gateway.Client`, automatically reconnects on initial failure or passive disconnect,
  and invokes `:on_connected` after every successful (re)connection.
  """

  use GenServer

  alias ExCEP.Gateway.Client

  defstruct [
    :client,
    :on_connected,
    :on_disconnected,
    :reconnect_timer,
    initial_backoff_ms: 500,
    max_backoff_ms: 15_000,
    current_backoff_ms: 500,
    connected?: false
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

  @doc false
  def notify_closed(reason, worker_pid), do: send(worker_pid, {:cep_disconnected, reason})

  @impl true
  def init(opts) do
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

    {:ok, client} = Client.start_link(client_opts)

    state = %__MODULE__{
      client: client,
      on_connected: Keyword.get(opts, :on_connected),
      on_disconnected: Keyword.get(opts, :on_disconnected),
      initial_backoff_ms: initial_backoff,
      max_backoff_ms: max_backoff,
      current_backoff_ms: initial_backoff
    }

    send(self(), :attempt_connect)
    {:ok, state}
  end

  @impl true
  def handle_call(:get_client, _from, state), do: {:reply, state.client, state}
  def handle_call(:connected?, _from, state), do: {:reply, state.connected?, state}

  @impl true
  def handle_info(:attempt_connect, state) do
    case Client.connect(state.client) do
      :ok ->
        invoke_cb(state.on_connected, [state.client])

        {:noreply,
         %{
           state
           | connected?: true,
             current_backoff_ms: state.initial_backoff_ms,
             reconnect_timer: nil
         }}

      {:error, _reason} ->
        delay = state.current_backoff_ms
        timer = Process.send_after(self(), :attempt_connect, delay)
        next_backoff = min(delay * 2, state.max_backoff_ms)

        {:noreply,
         %{state | connected?: false, current_backoff_ms: next_backoff, reconnect_timer: timer}}
    end
  end

  def handle_info({:cep_disconnected, reason}, state) do
    invoke_cb(state.on_disconnected, [reason])
    if state.reconnect_timer, do: Process.cancel_timer(state.reconnect_timer)
    timer = Process.send_after(self(), :attempt_connect, state.initial_backoff_ms)

    {:noreply,
     %{
       state
       | connected?: false,
         current_backoff_ms: state.initial_backoff_ms,
         reconnect_timer: timer
     }}
  end

  defp invoke_cb(nil, _args), do: :ok
  defp invoke_cb(fun, args) when is_function(fun), do: apply(fun, args)
  defp invoke_cb({m, f, extra}, args), do: apply(m, f, args ++ extra)
end
