defmodule ExCEP.Gateway.DualChannel do
  @moduledoc """
  Coordinates both CEP Northbound channels for an Edge Gateway:
  - Management Channel (TCP 9901)
  - Business Channel (TCP 9902)
  """

  use GenServer

  alias ExCEP.Gateway.Client

  defstruct [:gateway_id, :mgmt_client, :biz_client]

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))
  end

  @doc "Connects both Management and Business channels."
  @spec connect(GenServer.server()) :: :ok | {:error, term()}
  def connect(dual), do: GenServer.call(dual, :connect, 30_000)

  @doc "Closes both channels."
  @spec close(GenServer.server()) :: :ok
  def close(dual), do: GenServer.call(dual, :close)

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

    base_opts =
      opts
      |> Keyword.drop([:name, :management_port, :business_port, :port, :channel])
      |> Keyword.put(:host, host)
      |> Keyword.put(:gateway_id, gateway_id)

    {:ok, mgmt} =
      Client.start_link(Keyword.merge(base_opts, channel: :management, port: mgmt_port))

    {:ok, biz} = Client.start_link(Keyword.merge(base_opts, channel: :business, port: biz_port))

    {:ok, %__MODULE__{gateway_id: gateway_id, mgmt_client: mgmt, biz_client: biz}}
  end

  @impl true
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

  def handle_call(:close, _from, state) do
    _ = Client.close(state.mgmt_client)
    _ = Client.close(state.biz_client)
    {:reply, :ok, state}
  end

  def handle_call(:channels, _from, state),
    do: {:reply, {state.mgmt_client, state.biz_client}, state}

  def handle_call(:management, _from, state), do: {:reply, state.mgmt_client, state}
  def handle_call(:business, _from, state), do: {:reply, state.biz_client, state}
end
