defmodule ExCEP.Gateway.ReportScheduler do
  @moduledoc """
  Periodic and spontaneous `DataSpont` reporting engine for an Edge Gateway (Section 8.7 & 8.9).

  Manages:
  - Registered sub-devices (`device_id => model`)
  - Live point values (`{device_id, service_id, data_refer} => %{value, angle, quality, timestamp}`)
  - `ExCEP.Gateway.SubscriptionManager` rules
  - Automatic periodic timers (`TransCot: "peroid"` per Table 112, or `"period"` when
    `legacy_trans_cot: false`)
  - Immediate spontaneous uploads (`TransCot: "spont"`) whenever a subscribed point changes
  """

  use GenServer

  alias ExCEP.Common.{Timestamp, Types}
  alias ExCEP.Gateway.{Client, SubscriptionManager}

  defstruct [
    :client,
    :gateway_id,
    legacy_trans_cot: true,
    # %{device_id => model}
    devices: %{},
    # %{{device_id, service_id, data_refer} => point_map}
    points: %{},
    subscriptions: nil,
    # %{{device_id, service_id} => timer_ref}
    timers: %{}
  ]

  # ---------------------------------------------------------------------------
  # Public API
  # ---------------------------------------------------------------------------

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))
  end

  @doc "Registers a sub-device instance with its model name."
  @spec register_device(GenServer.server(), String.t(), String.t()) :: :ok
  def register_device(sched, device_id, model) do
    GenServer.call(sched, {:register_device, device_id, model})
  end

  @doc "Applies a `DataSubs` `Subs` list and reschedules periodic timers."
  @spec apply_subscriptions(GenServer.server(), [map()]) :: [map()]
  def apply_subscriptions(sched, subs_list) when is_list(subs_list) do
    GenServer.call(sched, {:apply_subscriptions, subs_list})
  end

  @doc """
  Updates a data point value. If the point matches an active spontaneous subscription
  and the value changed, immediately uploads a `DataSpont` (`TransCot: "spont"`) frame.
  """
  @spec update_point(GenServer.server(), String.t(), String.t(), String.t(), term(), keyword()) ::
          :ok
  def update_point(sched, device_id, service_id, data_refer, value, opts \\ []) do
    GenServer.call(sched, {:update_point, device_id, service_id, data_refer, value, opts})
  end

  @doc "Triggers an immediate periodic upload for `{device_id, service_id}` (useful in tests)."
  @spec flush_periodic(GenServer.server(), String.t(), String.t()) :: :ok
  def flush_periodic(sched, device_id, service_id) do
    GenServer.call(sched, {:flush_periodic, device_id, service_id})
  end

  # ---------------------------------------------------------------------------
  # GenServer Callbacks
  # ---------------------------------------------------------------------------

  @impl true
  def init(opts) do
    state = %__MODULE__{
      client: Keyword.fetch!(opts, :client),
      gateway_id: Keyword.get(opts, :gateway_id, "GW-001"),
      legacy_trans_cot: Keyword.get(opts, :legacy_trans_cot, true),
      devices: Keyword.get(opts, :devices, %{}),
      subscriptions: SubscriptionManager.new()
    }

    {:ok, state}
  end

  @impl true
  def handle_call({:register_device, dev_id, model}, _from, state) do
    new_state = %{state | devices: Map.put(state.devices, dev_id, model)}
    {:reply, :ok, reschedule_timers(new_state)}
  end

  def handle_call({:apply_subscriptions, subs_list}, _from, state) do
    {new_mgr, resp} = SubscriptionManager.apply_subscriptions(state.subscriptions, subs_list)
    new_state = %{state | subscriptions: new_mgr} |> reschedule_timers()
    {:reply, resp, new_state}
  end

  def handle_call({:update_point, dev_id, svc_id, ref, val, opts}, _from, state) do
    key = {dev_id, svc_id, ref}
    val_str = to_string(val)

    point = %{
      "DataRefer" => ref,
      "Value" => val_str,
      "Angle" => to_string(Keyword.get(opts, :angle, "")),
      "TimeStamp" => Keyword.get_lazy(opts, :timestamp, &Timestamp.now/0),
      "Quality" => Keyword.get(opts, :quality, Types.encode_quality(true, false))
    }

    prev_val = get_in(state.points, [key, "Value"])
    new_state = %{state | points: Map.put(state.points, key, point)}

    if prev_val != val_str do
      case Map.get(new_state.devices, dev_id) do
        nil ->
          :ok

        model ->
          if SubscriptionManager.should_report_spont?(
               new_state.subscriptions,
               model,
               svc_id,
               dev_id,
               ref
             ) do
            send_spont(new_state, dev_id, svc_id, "spont", [point], :spontaneous)
          end
      end
    end

    {:reply, :ok, new_state}
  end

  def handle_call({:flush_periodic, dev_id, svc_id}, _from, state) do
    do_periodic_upload(state, dev_id, svc_id)
    {:reply, :ok, state}
  end

  @impl true
  def handle_info({:periodic_tick, token, dev_id, svc_id, period_ms}, state) do
    case Map.get(state.timers, {dev_id, svc_id}) do
      {^token, _old_tref} ->
        do_periodic_upload(state, dev_id, svc_id)
        new_token = make_ref()

        tref =
          Process.send_after(
            self(),
            {:periodic_tick, new_token, dev_id, svc_id, period_ms},
            period_ms
          )

        {:noreply, %{state | timers: Map.put(state.timers, {dev_id, svc_id}, {new_token, tref})}}

      _stale ->
        {:noreply, state}
    end
  end

  def handle_info(_msg, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    Enum.each(state.timers, fn {_k, {_token, tref}} -> Process.cancel_timer(tref) end)
    :ok
  end

  # ---------------------------------------------------------------------------
  # Helpers
  # ---------------------------------------------------------------------------

  defp reschedule_timers(state) do
    Enum.each(state.timers, fn {_k, {_token, tref}} -> Process.cancel_timer(tref) end)

    timers =
      for {dev_id, model} <- state.devices,
          svc_id <- ["analog", "discrete", "accumulator"],
          rule = SubscriptionManager.resolve(state.subscriptions, model, svc_id, dev_id),
          rule != nil and rule.period_sec > 0,
          into: %{} do
        period_ms = rule.period_sec * 1_000
        token = make_ref()

        tref =
          Process.send_after(
            self(),
            {:periodic_tick, token, dev_id, svc_id, period_ms},
            period_ms
          )

        {{dev_id, svc_id}, {token, tref}}
      end

    %{state | timers: timers}
  end

  defp do_periodic_upload(state, dev_id, svc_id) do
    case Map.get(state.devices, dev_id) do
      nil ->
        :ok

      model ->
        case SubscriptionManager.resolve(state.subscriptions, model, svc_id, dev_id) do
          nil ->
            :ok

          rule ->
            points =
              state.points
              |> Enum.filter(fn {{d, s, ref}, _pt} ->
                d == dev_id and s == svc_id and (rule.all_data? or ref in rule.data_list)
              end)
              |> Enum.map(fn {_k, pt} -> pt end)

            if points != [] do
              trans_cot = if state.legacy_trans_cot, do: "peroid", else: "period"
              send_spont(state, dev_id, svc_id, trans_cot, points, :periodic)
            end
        end
    end
  end

  defp send_spont(state, dev_id, svc_id, trans_cot, points, cot) do
    devices_payload = [
      %{
        "DeviceId" => dev_id,
        "TransCot" => trans_cot,
        "Services" => [%{"ServiceId" => svc_id, "DataList" => points}]
      }
    ]

    _ =
      Task.start(fn ->
        try do
          _ = Client.report_data_spont(state.client, state.gateway_id, devices_payload, cot: cot)
        catch
          :exit, _ -> :ok
        end
      end)

    :ok
  end
end
