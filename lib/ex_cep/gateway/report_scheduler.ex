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

  alias ExCEP.Codec.DataAsdu
  alias ExCEP.Common.{Timestamp, Types}
  alias ExCEP.Gateway.{Client, DualChannel, ReconnectWorker, SubscriptionManager}
  alias ExCEP.Model
  alias ExCEP.Model.Point

  # Erlang VM max Process.send_after/3 interval (2^32 - 1 ms, ~49.7 days)
  @max_timer_ms 4_294_967_295

  defstruct [
    :client,
    :reconnect_worker,
    :dual_channel,
    :client_resolver,
    :gateway_id,
    :on_delivery,
    :retry_timer,
    legacy_trans_cot: true,
    periodic_trans_cot: "peroid",
    max_retry_queue: 500,
    retry_interval_ms: 1_000,
    retry_queue: [],
    # %{device_id => model_name}
    devices: %{},
    # %{model_name => %ExCEP.Model{}} for optional deadband evaluation
    models: %{},
    # %{{device_id, service_id, data_refer} => point_map}
    points: %{},
    # %{{device_id, service_id, data_refer} => last_reported_value_str}
    last_reported: %{},
    # %{{device_id, service_id, data_refer} => in_flight_value_str}
    in_flight_reported: %{},
    subscriptions: nil,
    # %{{device_id, service_id} => {token, timer_ref}}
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

  @doc """
  Registers a parsed `%ExCEP.Model{}` definition so spontaneous uploads honor
  each point's TS2.1 `deadzonetype` (`"0"` relative / `"1"` absolute) and `deadzoneval`.
  """
  @spec register_model(GenServer.server(), Model.t()) :: :ok
  def register_model(sched, %Model{} = model) do
    GenServer.call(sched, {:register_model, model})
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

  @doc "Notifies the scheduler that the transport channel reconnected and flushes queued retries."
  @spec notify_connected(GenServer.server()) :: :ok
  def notify_connected(sched) do
    GenServer.cast(sched, :notify_connected)
  end

  @doc "Returns the current number of pending unconfirmed spontaneous uploads in the retry queue."
  @spec retry_queue_size(GenServer.server()) :: non_neg_integer()
  def retry_queue_size(sched) do
    GenServer.call(sched, :retry_queue_size)
  end

  # ---------------------------------------------------------------------------
  # GenServer Callbacks
  # ---------------------------------------------------------------------------

  @impl true
  def init(opts) do
    legacy_trans_cot = Keyword.get(opts, :legacy_trans_cot, true)

    periodic_trans_cot =
      case Keyword.get(opts, :compat) do
        %ExCEP.Compat{periodic_trans_cot: cot} -> cot
        _ -> if legacy_trans_cot, do: "peroid", else: "period"
      end

    client = Keyword.get(opts, :client)
    reconnect_worker = Keyword.get(opts, :reconnect_worker)
    dual_channel = Keyword.get(opts, :dual_channel)
    client_resolver = Keyword.get(opts, :client_resolver)

    if is_nil(client) and is_nil(reconnect_worker) and is_nil(dual_channel) and
         not is_function(client_resolver, 0) do
      raise KeyError, key: :client, term: opts
    end

    state = %__MODULE__{
      client: client,
      reconnect_worker: reconnect_worker,
      dual_channel: dual_channel,
      client_resolver: client_resolver,
      gateway_id: Keyword.get(opts, :gateway_id, "GW-001"),
      on_delivery: Keyword.get(opts, :on_delivery),
      legacy_trans_cot: legacy_trans_cot,
      periodic_trans_cot: periodic_trans_cot,
      max_retry_queue: Keyword.get(opts, :max_retry_queue, 500),
      retry_interval_ms: Keyword.get(opts, :retry_interval_ms, 1_000),
      devices: Keyword.get(opts, :devices, %{}),
      models: Keyword.get(opts, :models, %{}),
      subscriptions: SubscriptionManager.new()
    }

    {:ok, state}
  end

  @impl true
  def handle_call({:register_device, dev_id, model}, _from, state) do
    new_state = %{state | devices: Map.put(state.devices, dev_id, model)}
    {:reply, :ok, reschedule_timers(new_state)}
  end

  def handle_call({:register_model, %Model{model: name} = model}, _from, state) do
    {:reply, :ok, %{state | models: Map.put(state.models, name, model)}}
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

    prev_reported = Map.get(state.last_reported, key) || Map.get(state.in_flight_reported, key)
    new_state = %{state | points: Map.put(state.points, key, point)}

    new_state =
      case Map.get(new_state.devices, dev_id) do
        nil ->
          new_state

        model_name ->
          if value_changed?(new_state.models, model_name, svc_id, ref, prev_reported, val_str) and
               SubscriptionManager.should_report_spont?(
                 new_state.subscriptions,
                 model_name,
                 svc_id,
                 dev_id,
                 ref
               ) do
            new_state = %{
              new_state
              | in_flight_reported: Map.put(new_state.in_flight_reported, key, val_str)
            }

            dispatch_spont(new_state, dev_id, svc_id, "spont", [point], :spontaneous, true)
          else
            new_state
          end
      end

    {:reply, :ok, new_state}
  end

  def handle_call({:flush_periodic, dev_id, svc_id}, _from, state) do
    do_periodic_upload(state, dev_id, svc_id)
    {:reply, :ok, state}
  end

  def handle_call(:retry_queue_size, _from, state) do
    {:reply, length(state.retry_queue), state}
  end

  @impl true
  def handle_cast(:notify_connected, state) do
    {:noreply, flush_retry_queue(state)}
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

  def handle_info(
        {:spont_delivery_result, dev_id, svc_id, trans_cot, points, cot, retry?, result},
        state
      ) do
    case classify_delivery_result(result) do
      :ok ->
        {last_reported, in_flight} =
          if trans_cot == "spont" do
            Enum.reduce(points, {state.last_reported, state.in_flight_reported}, fn pt,
                                                                                    {lr, inf} ->
              k = {dev_id, svc_id, pt["DataRefer"]}
              {Map.put(lr, k, pt["Value"]), Map.delete(inf, k)}
            end)
          else
            {state.last_reported, state.in_flight_reported}
          end

        invoke_on_delivery(state.on_delivery, %{
          status: :ok,
          device_id: dev_id,
          service_id: svc_id,
          trans_cot: trans_cot,
          points: points,
          reason: nil
        })

        {:noreply, %{state | last_reported: last_reported, in_flight_reported: in_flight}}

      {:error, reason} ->
        in_flight =
          if trans_cot == "spont" do
            Enum.reduce(points, state.in_flight_reported, fn pt, inf ->
              Map.delete(inf, {dev_id, svc_id, pt["DataRefer"]})
            end)
          else
            state.in_flight_reported
          end

        invoke_on_delivery(state.on_delivery, %{
          status: :error,
          device_id: dev_id,
          service_id: svc_id,
          trans_cot: trans_cot,
          points: points,
          reason: reason
        })

        state = %{state | in_flight_reported: in_flight}

        state =
          if retry? do
            enqueue_retry(state, {dev_id, svc_id, trans_cot, points, cot})
          else
            state
          end

        {:noreply, state}
    end
  end

  def handle_info(:retry_tick, state) do
    state = %{state | retry_timer: nil}
    {:noreply, flush_retry_queue(state)}
  end

  def handle_info(_msg, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    if state.retry_timer, do: Process.cancel_timer(state.retry_timer)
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
          svc_id <-
            Enum.uniq(
              ["analog", "discrete", "accumulator"] ++
                SubscriptionManager.subscribed_services(state.subscriptions, model, dev_id)
            ),
          rule = SubscriptionManager.resolve(state.subscriptions, model, svc_id, dev_id),
          rule != nil and rule.period_sec > 0,
          into: %{} do
        period_ms = min(rule.period_sec * 1_000, @max_timer_ms)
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

  defp value_changed?(_models, _model_name, _svc_id, _ref, nil, _new_str), do: true

  defp value_changed?(models, model_name, svc_id, ref, prev_str, new_str) do
    with %Model{} = model <- Map.get(models, model_name),
         {:ok, %Point{} = pt_def} <- Model.find_point(model, svc_id, ref),
         {old_num, ""} <- Float.parse(String.trim(prev_str)),
         {new_num, ""} <- Float.parse(String.trim(new_str)) do
      Point.exceeds_deadband?(pt_def, old_num, new_num)
    else
      _ -> prev_str != new_str
    end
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
              _ =
                dispatch_spont(
                  state,
                  dev_id,
                  svc_id,
                  state.periodic_trans_cot,
                  points,
                  :periodic,
                  false
                )
            end
        end
    end
  end

  defp dispatch_spont(state, dev_id, svc_id, trans_cot, points, cot, retry?) do
    case resolve_client(state) do
      nil ->
        if retry? do
          enqueue_retry(state, {dev_id, svc_id, trans_cot, points, cot})
        else
          state
        end

      client ->
        sched = self()
        gateway_id = state.gateway_id

        devices_payload = [
          %{
            "DeviceId" => dev_id,
            "TransCot" => trans_cot,
            "Services" => [%{"ServiceId" => svc_id, "DataList" => points}]
          }
        ]

        _ =
          Task.start(fn ->
            result =
              try do
                Client.report_data_spont(client, gateway_id, devices_payload, cot: cot)
              catch
                :exit, reason -> {:error, reason}
              end

            send(
              sched,
              {:spont_delivery_result, dev_id, svc_id, trans_cot, points, cot, retry?, result}
            )
          end)

        state
    end
  end

  defp resolve_client(%{client_resolver: f}) when is_function(f, 0) do
    f.()
  catch
    :exit, _ -> nil
  end

  defp resolve_client(%{dual_channel: dc}) when not is_nil(dc) do
    DualChannel.business(dc)
  catch
    :exit, _ -> nil
  end

  defp resolve_client(%{reconnect_worker: rw}) when not is_nil(rw) do
    ReconnectWorker.get_client(rw)
  catch
    :exit, _ -> nil
  end

  defp resolve_client(%{client: client}), do: client

  defp client_connected?(nil), do: false

  defp client_connected?(client) do
    Client.connected?(client)
  catch
    :exit, _ -> false
  end

  defp enqueue_retry(state, item) do
    queue = Enum.take(state.retry_queue ++ [item], -max(state.max_retry_queue, 1))
    schedule_retry_timer(%{state | retry_queue: queue})
  end

  defp schedule_retry_timer(%{retry_timer: ref} = state) when is_reference(ref), do: state

  defp schedule_retry_timer(state) do
    ref = Process.send_after(self(), :retry_tick, state.retry_interval_ms)
    %{state | retry_timer: ref}
  end

  defp flush_retry_queue(%{retry_queue: []} = state), do: state

  defp flush_retry_queue(state) do
    client = resolve_client(state)

    if client_connected?(client) do
      items = state.retry_queue
      base_state = %{state | retry_queue: []}

      Enum.reduce(items, base_state, fn {dev_id, svc_id, trans_cot, points, cot}, acc ->
        dispatch_spont(acc, dev_id, svc_id, trans_cot, points, cot, true)
      end)
    else
      schedule_retry_timer(state)
    end
  end

  defp classify_delivery_result({:ok, %DataAsdu{data: data}}) when is_map(data) do
    cond do
      Map.has_key?(data, "Status") ->
        status = to_string(Map.get(data, "Status", "0"))
        if status == "0", do: :ok, else: {:error, {:rejected, status}}

      is_list(data["Devices"]) ->
        case Enum.find(data["Devices"], fn d ->
               is_map(d) and Map.has_key?(d, "Status") and to_string(d["Status"]) != "0"
             end) do
          nil -> :ok
          rejected -> {:error, {:rejected, to_string(rejected["Status"])}}
        end

      true ->
        :ok
    end
  end

  defp classify_delivery_result({:ok, _}), do: :ok
  defp classify_delivery_result({:error, reason}), do: {:error, reason}
  defp classify_delivery_result(other), do: {:error, other}

  defp invoke_on_delivery(fun, info) when is_function(fun, 1) do
    fun.(info)
  rescue
    _ -> :ok
  end

  defp invoke_on_delivery(_, _), do: :ok
end
