defmodule ExCEP.Gateway.DualChannel do
  @moduledoc """
  Coordinates both CEP Northbound channels for an Edge Gateway:
  - Management Channel (TCP 9901)
  - Business Channel (TCP 9902)

  ## Options
  - `:auto_reconnect` (default `false`) — when `true`, manages each channel via
    `ExCEP.Gateway.ReconnectWorker` so either channel automatically reconnects
    independently with exponential backoff.
  """

  use GenServer

  alias ExCEP.Gateway.{Client, ReconnectWorker}

  defstruct [
    :gateway_id,
    :mgmt_client,
    :biz_client,
    :mgmt_worker,
    :biz_worker,
    auto_reconnect?: false
  ]

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))
  end

  @doc "Connects both Management and Business channels (no-op returning `:ok` when `auto_reconnect: true`)."
  @spec connect(GenServer.server()) :: :ok | {:error, term()}
  def connect(dual), do: GenServer.call(dual, :connect, 65_000)

  @doc "Closes both channels."
  @spec close(GenServer.server()) :: :ok
  def close(dual), do: GenServer.call(dual, :close)

  @doc "Returns `true` if both Management and Business channels are currently connected."
  @spec connected?(GenServer.server()) :: boolean()
  def connected?(dual), do: GenServer.call(dual, :connected?)

  @doc "Returns `%{management: boolean(), business: boolean()}` connection states."
  @spec channel_status(GenServer.server()) :: %{management: boolean(), business: boolean()}
  def channel_status(dual), do: GenServer.call(dual, :channel_status)

  @doc "Returns `{mgmt_pid, biz_pid}`."
  @spec channels(GenServer.server()) :: {pid(), pid()}
  def channels(dual), do: GenServer.call(dual, :channels)

  @doc "Returns the Management channel `ExCEP.Gateway.Client` pid."
  @spec management(GenServer.server()) :: pid()
  def management(dual), do: GenServer.call(dual, :management)

  @doc "Returns the Business channel `ExCEP.Gateway.Client` pid."
  @spec business(GenServer.server()) :: pid()
  def business(dual), do: GenServer.call(dual, :business)

  @impl true
  def init(opts) do
    host = Keyword.get(opts, :host, "127.0.0.1")
    mgmt_port = Keyword.get(opts, :management_port, ExCEP.Config.get(:management_port))
    biz_port = Keyword.get(opts, :business_port, ExCEP.Config.get(:business_port))
    gateway_id = Keyword.get(opts, :gateway_id, "GW-001")
    auto_reconnect? = Keyword.get(opts, :auto_reconnect, false)

    base_opts =
      opts
      |> Keyword.drop([:name, :management_port, :business_port, :port, :channel, :auto_reconnect])
      |> Keyword.put(:host, host)
      |> Keyword.put(:gateway_id, gateway_id)

    mgmt_opts = Keyword.merge(base_opts, channel: :management, port: mgmt_port)
    biz_opts = Keyword.merge(base_opts, channel: :business, port: biz_port)

    if auto_reconnect? do
      {:ok, mgmt_worker} = ReconnectWorker.start_link(mgmt_opts)
      {:ok, biz_worker} = ReconnectWorker.start_link(biz_opts)

      {:ok,
       %__MODULE__{
         gateway_id: gateway_id,
         mgmt_worker: mgmt_worker,
         biz_worker: biz_worker,
         mgmt_client: ReconnectWorker.get_client(mgmt_worker),
         biz_client: ReconnectWorker.get_client(biz_worker),
         auto_reconnect?: true
       }}
    else
      {:ok, mgmt} = Client.start_link(mgmt_opts)
      {:ok, biz} = Client.start_link(biz_opts)

      {:ok,
       %__MODULE__{
         gateway_id: gateway_id,
         mgmt_client: mgmt,
         biz_client: biz,
         auto_reconnect?: false
       }}
    end
  end

  @impl true
  def handle_call(:connect, _from, %{auto_reconnect?: true} = state) do
    {:reply, :ok, state}
  end

  def handle_call(:connect, _from, state) do
    with :ok <- Client.connect(state.mgmt_client),
         :ok <- Client.connect(state.biz_client) do
      {:reply, :ok, state}
    else
      {:error, _} = err ->
        _ = Client.close(state.mgmt_client)
        _ = Client.close(state.biz_client)
        {:reply, err, state}
    end
  end

  def handle_call(:close, _from, %{auto_reconnect?: true} = state) do
    _ = ReconnectWorker.close(state.mgmt_worker)
    _ = ReconnectWorker.close(state.biz_worker)
    {:reply, :ok, state}
  end

  def handle_call(:close, _from, state) do
    _ = Client.close(state.mgmt_client)
    _ = Client.close(state.biz_client)
    {:reply, :ok, state}
  end

  def handle_call(:connected?, _from, state) do
    status = current_status(state)
    {:reply, status.management and status.business, state}
  end

  def handle_call(:channel_status, _from, state) do
    {:reply, current_status(state), state}
  end

  def handle_call(:channels, _from, state),
    do: {:reply, {state.mgmt_client, state.biz_client}, state}

  def handle_call(:management, _from, state), do: {:reply, state.mgmt_client, state}
  def handle_call(:business, _from, state), do: {:reply, state.biz_client, state}

  defp current_status(%{auto_reconnect?: true, mgmt_worker: mw, biz_worker: bw}) do
    %{
      management: safe_connected?(fn -> ReconnectWorker.connected?(mw) end),
      business: safe_connected?(fn -> ReconnectWorker.connected?(bw) end)
    }
  end

  defp current_status(%{mgmt_client: mc, biz_client: bc}) do
    %{
      management: safe_connected?(fn -> Client.connected?(mc) end),
      business: safe_connected?(fn -> Client.connected?(bc) end)
    }
  end

  defp safe_connected?(fun) do
    fun.()
  catch
    :exit, _ -> false
  end
end
