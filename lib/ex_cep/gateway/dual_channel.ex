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
    Process.flag(:trap_exit, true)
    ExCEP.Telemetry.put_context(Keyword.get(opts, :telemetry_context))
    host = Keyword.get(opts, :host, "127.0.0.1")
    mgmt_port = Keyword.get(opts, :management_port, ExCEP.Config.get(:management_port))
    biz_port = Keyword.get(opts, :business_port, ExCEP.Config.get(:business_port))
    gateway_id = Keyword.get(opts, :gateway_id, "GW-001")
    auto_reconnect? = Keyword.get(opts, :auto_reconnect, false)
    on_ch_connected = Keyword.get(opts, :on_channel_connected)
    on_ch_disconnected = Keyword.get(opts, :on_channel_disconnected)
    mgmt_overrides = Keyword.get(opts, :management_opts, [])
    biz_overrides = Keyword.get(opts, :business_opts, [])

    base_opts =
      opts
      |> Keyword.drop([
        :name,
        :management_port,
        :business_port,
        :port,
        :channel,
        :auto_reconnect,
        :management_opts,
        :business_opts,
        :on_channel_connected,
        :on_channel_disconnected
      ])
      |> Keyword.put(:host, host)
      |> Keyword.put(:gateway_id, gateway_id)

    mgmt_opts =
      base_opts
      |> Keyword.merge(mgmt_overrides)
      |> Keyword.merge(channel: :management, port: mgmt_port)
      |> maybe_wrap_channel_callbacks(:management, on_ch_connected, on_ch_disconnected)

    biz_opts =
      base_opts
      |> Keyword.merge(biz_overrides)
      |> Keyword.merge(channel: :business, port: biz_port)
      |> maybe_wrap_channel_callbacks(:business, on_ch_connected, on_ch_disconnected)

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
    do: {:reply, {resolve_mgmt(state), resolve_biz(state)}, state}

  def handle_call(:management, _from, state), do: {:reply, resolve_mgmt(state), state}
  def handle_call(:business, _from, state), do: {:reply, resolve_biz(state), state}

  @impl true
  def handle_info({:EXIT, _pid, _reason}, state), do: {:noreply, state}
  def handle_info(_msg, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, %{auto_reconnect?: true} = state) do
    if state.mgmt_worker && Process.alive?(state.mgmt_worker) do
      try do
        ReconnectWorker.close(state.mgmt_worker)
      catch
        :exit, _ -> :ok
      end
    end

    if state.biz_worker && Process.alive?(state.biz_worker) do
      try do
        ReconnectWorker.close(state.biz_worker)
      catch
        :exit, _ -> :ok
      end
    end

    :ok
  end

  def terminate(_reason, state) do
    if state.mgmt_client && Process.alive?(state.mgmt_client) do
      try do
        Client.close(state.mgmt_client)
      catch
        :exit, _ -> :ok
      end
    end

    if state.biz_client && Process.alive?(state.biz_client) do
      try do
        Client.close(state.biz_client)
      catch
        :exit, _ -> :ok
      end
    end

    :ok
  end

  defp resolve_mgmt(%{auto_reconnect?: true, mgmt_worker: mw, mgmt_client: fallback}) do
    if mw && Process.alive?(mw) do
      try do
        ReconnectWorker.get_client(mw)
      catch
        :exit, _ -> fallback
      end
    else
      fallback
    end
  end

  defp resolve_mgmt(%{mgmt_client: mc}), do: mc

  defp resolve_biz(%{auto_reconnect?: true, biz_worker: bw, biz_client: fallback}) do
    if bw && Process.alive?(bw) do
      try do
        ReconnectWorker.get_client(bw)
      catch
        :exit, _ -> fallback
      end
    else
      fallback
    end
  end

  defp resolve_biz(%{biz_client: bc}), do: bc

  defp maybe_wrap_channel_callbacks(opts, channel, on_ch_conn, on_ch_disc) do
    opts =
      if on_ch_conn != nil and not Keyword.has_key?(opts, :on_connected) do
        Keyword.put(opts, :on_connected, fn client, conn_id ->
          invoke_channel_connected(on_ch_conn, channel, client, conn_id)
        end)
      else
        opts
      end

    if on_ch_disc != nil and not Keyword.has_key?(opts, :on_disconnected) do
      Keyword.put(opts, :on_disconnected, fn reason, conn_id ->
        invoke_channel_disconnected(on_ch_disc, channel, reason, conn_id)
      end)
    else
      opts
    end
  end

  defp invoke_channel_connected(fun, ch, client, cid) when is_function(fun, 3),
    do: fun.(ch, client, cid)

  defp invoke_channel_connected(fun, ch, client, _cid) when is_function(fun, 2),
    do: fun.(ch, client)

  defp invoke_channel_connected({m, f, extra}, ch, client, cid) do
    if function_exported?(m, f, length(extra) + 3),
      do: apply(m, f, [ch, client, cid | extra]),
      else: apply(m, f, [ch, client | extra])
  end

  defp invoke_channel_disconnected(fun, ch, reason, cid) when is_function(fun, 3),
    do: fun.(ch, reason, cid)

  defp invoke_channel_disconnected(fun, ch, reason, _cid) when is_function(fun, 2),
    do: fun.(ch, reason)

  defp invoke_channel_disconnected({m, f, extra}, ch, reason, cid) do
    if function_exported?(m, f, length(extra) + 3),
      do: apply(m, f, [ch, reason, cid | extra]),
      else: apply(m, f, [ch, reason | extra])
  end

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
