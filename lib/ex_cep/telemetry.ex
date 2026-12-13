defmodule ExCEP.Telemetry do
  @moduledoc """
  Telemetry instrumentation for `ExCEP` using `:telemetry ~> 1.4`.

  ## Events

  ### Transport / Frame
  - `[:ex_cep, :frame, :sent]`
  - `[:ex_cep, :frame, :received]`
  - `[:ex_cep, :raw_frame]` (disabled by default, with authentication frames redacted)
  - `[:ex_cep, :frame, :decode_error]`

  ### Security & Heartbeat Watchdog
  - `[:ex_cep, :security, :rejected]` (unsigned control command, unauthorized gateway)
  - `[:ex_cep, :heartbeat, :timeout]`

  ### Authentication
  - `[:ex_cep, :auth, :start | :stop | :exception]`

  ### Gateway Client (`ExCEP.Gateway.*`)
  - `[:ex_cep, :gateway, :connect, :start | :stop | :exception]`
  - `[:ex_cep, :gateway, :reconnect, :scheduled]`
  - `[:ex_cep, :gateway, :channel, :ready | :closed]`
  - `[:ex_cep, :gateway, :connection, :closed]` (legacy compatibility event)
  - `[:ex_cep, :gateway, :request, :start | :stop | :exception]`
  - `[:ex_cep, :gateway, :response, :unmatched]`
  - `[:ex_cep, :gateway, :heartbeat, :sent | :received]`
  - `[:ex_cep, :gateway, :report, :sent]`

  #### Request Timing Semantics (`[:ex_cep, :gateway, :request, :stop]`)
  All durations are measured with `System.monotonic_time/0` (native units):
  - `duration`: end-to-end latency from `Gateway.Client.request/3` entry (`enqueued_at`)
    to terminal resolution (matched response, send failure, timeout, or disconnect).
  - `queue_duration`: time spent waiting in the `Gateway.Client` GenServer mailbox
    before request handling begins (`handle_start - enqueued_at`).
  - `response_duration`: time from frame transmission completion (`sent_at`) to
    terminal resolution (`stop_time - sent_at`; `0` on `:send_failed`).

  ### Cluster Server (`ExCEP.Cluster.*`)
  - `[:ex_cep, :cluster, :server, :start | :stop]`
  - `[:ex_cep, :cluster, :connection, :rejected]`
  - `[:ex_cep, :cluster, :session, :opened | :authenticated | :closed]`
  - `[:ex_cep, :cluster, :request, :start | :stop | :exception]`
  - `[:ex_cep, :cluster, :report, :received]`
  - `[:ex_cep, :cluster, :control, :executed]`

  ### File Transfer
  - `[:ex_cep, :file_transfer, :start | :chunk | :stop]`

  ## Prometheus / `Telemetry.Metrics` Integration

  `ExCEP.Telemetry.metric_specs/0` returns a dependency-free list of recommended metric
  definitions that can be fed directly into `Telemetry.Metrics` (e.g. Phoenix LiveDashboard
  or `TelemetryMetricsPrometheus`):

      import Telemetry.Metrics

      Enum.map(ExCEP.Telemetry.metric_specs(), fn spec ->
        opts = [event_name: spec.event_name, measurement: spec.measurement, tags: spec.tags, unit: spec.unit]
        case spec.type do
          :counter -> counter(spec.name, opts)
          :sum -> sum(spec.name, opts)
          :summary -> summary(spec.name, opts)
        end
      end)
  """

  require Logger

  @events [
    [:ex_cep, :raw_frame],
    [:ex_cep, :frame, :sent],
    [:ex_cep, :frame, :received],
    [:ex_cep, :frame, :decode_error],
    [:ex_cep, :security, :rejected],
    [:ex_cep, :heartbeat, :timeout],
    [:ex_cep, :auth, :start],
    [:ex_cep, :auth, :stop],
    [:ex_cep, :auth, :exception],
    [:ex_cep, :gateway, :connect, :start],
    [:ex_cep, :gateway, :connect, :stop],
    [:ex_cep, :gateway, :connect, :exception],
    [:ex_cep, :gateway, :reconnect, :scheduled],
    [:ex_cep, :gateway, :channel, :ready],
    [:ex_cep, :gateway, :channel, :closed],
    [:ex_cep, :gateway, :connection, :closed],
    [:ex_cep, :gateway, :request, :start],
    [:ex_cep, :gateway, :request, :stop],
    [:ex_cep, :gateway, :request, :exception],
    [:ex_cep, :gateway, :response, :unmatched],
    [:ex_cep, :gateway, :heartbeat, :sent],
    [:ex_cep, :gateway, :heartbeat, :received],
    [:ex_cep, :gateway, :report, :sent],
    [:ex_cep, :cluster, :server, :start],
    [:ex_cep, :cluster, :server, :stop],
    [:ex_cep, :cluster, :connection, :rejected],
    [:ex_cep, :cluster, :session, :opened],
    [:ex_cep, :cluster, :session, :authenticated],
    [:ex_cep, :cluster, :session, :closed],
    [:ex_cep, :cluster, :request, :start],
    [:ex_cep, :cluster, :request, :stop],
    [:ex_cep, :cluster, :request, :exception],
    [:ex_cep, :cluster, :report, :received],
    [:ex_cep, :cluster, :control, :executed],
    [:ex_cep, :file_transfer, :start],
    [:ex_cep, :file_transfer, :chunk],
    [:ex_cep, :file_transfer, :stop]
  ]

  @doc "Returns all telemetry event names emitted by `ExCEP`."
  @spec events() :: [[atom()]]
  def events, do: @events

  @doc """
  Returns recommended metric definitions for Prometheus / `Telemetry.Metrics` / LiveDashboard
  without requiring `:telemetry_metrics` as a library dependency.
  """
  @spec metric_specs() :: [map()]
  def metric_specs do
    [
      %{
        name: "ex_cep.frame.sent.bytes",
        type: :sum,
        event_name: [:ex_cep, :frame, :sent],
        measurement: :bytes,
        tags: [:channel, :fun_name, :signed?, :compressed?],
        unit: :byte,
        description: "Total APDU wire bytes sent"
      },
      %{
        name: "ex_cep.frame.received.bytes",
        type: :sum,
        event_name: [:ex_cep, :frame, :received],
        measurement: :bytes,
        tags: [:channel, :signed?, :compressed?],
        unit: :byte,
        description: "Total decoded ASDU bytes received"
      },
      %{
        name: "ex_cep.frame.decode_error.count",
        type: :counter,
        event_name: [:ex_cep, :frame, :decode_error],
        measurement: :count,
        tags: [:role, :channel, :reason],
        unit: :unit,
        description: "Frame decode / SM2 signature verification failures"
      },
      %{
        name: "ex_cep.security.rejected.count",
        type: :counter,
        event_name: [:ex_cep, :security, :rejected],
        measurement: :count,
        tags: [:role, :channel, :fun_name, :reason],
        unit: :unit,
        description:
          "Security policy rejections (unsigned control commands, unauthorized gateways)"
      },
      %{
        name: "ex_cep.heartbeat.timeout.count",
        type: :counter,
        event_name: [:ex_cep, :heartbeat, :timeout],
        measurement: :count,
        tags: [:role, :channel],
        unit: :unit,
        description: "Connections closed due to heartbeat watchdog timeout"
      },
      %{
        name: "ex_cep.auth.duration",
        type: :summary,
        event_name: [:ex_cep, :auth, :stop],
        measurement: :duration,
        tags: [:channel, :status],
        unit: {:native, :millisecond},
        description: "SM2 3-way authentication handshake duration"
      },
      %{
        name: "ex_cep.cluster.request.duration",
        type: :summary,
        event_name: [:ex_cep, :cluster, :request, :stop],
        measurement: :duration,
        tags: [:fun_name, :status],
        unit: {:native, :millisecond},
        description: "Cluster -> Gateway request round-trip latency"
      },
      %{
        name: "ex_cep.gateway.connect.duration",
        type: :summary,
        event_name: [:ex_cep, :gateway, :connect, :stop],
        measurement: :duration,
        tags: [:channel, :stage, :result],
        unit: {:native, :millisecond},
        description: "Gateway TCP/TLS connect and authentication duration"
      },
      %{
        name: "ex_cep.gateway.reconnect.scheduled.count",
        type: :counter,
        event_name: [:ex_cep, :gateway, :reconnect, :scheduled],
        measurement: :count,
        tags: [:channel, :reason],
        unit: :unit,
        description: "Gateway reconnect attempts scheduled with backoff"
      },
      %{
        name: "ex_cep.gateway.channel.ready.count",
        type: :counter,
        event_name: [:ex_cep, :gateway, :channel, :ready],
        measurement: :count,
        tags: [:channel],
        unit: :unit,
        description: "Gateway channels becoming ready after auth"
      },
      %{
        name: "ex_cep.gateway.channel.closed.count",
        type: :counter,
        event_name: [:ex_cep, :gateway, :channel, :closed],
        measurement: :count,
        tags: [:channel, :reason],
        unit: :unit,
        description: "Gateway channel closures with normalized disconnect reason"
      },
      %{
        name: "ex_cep.gateway.request.duration",
        type: :summary,
        event_name: [:ex_cep, :gateway, :request, :stop],
        measurement: :duration,
        tags: [:channel, :fun_name, :result],
        unit: {:native, :millisecond},
        description: "Gateway -> Cluster end-to-end request latency"
      },
      %{
        name: "ex_cep.gateway.request.queue_duration",
        type: :summary,
        event_name: [:ex_cep, :gateway, :request, :stop],
        measurement: :queue_duration,
        tags: [:channel, :fun_name, :result],
        unit: {:native, :millisecond},
        description: "Gateway -> Cluster local mailbox queue latency before send"
      },
      %{
        name: "ex_cep.gateway.request.response_duration",
        type: :summary,
        event_name: [:ex_cep, :gateway, :request, :stop],
        measurement: :response_duration,
        tags: [:channel, :fun_name, :result],
        unit: {:native, :millisecond},
        description: "Gateway -> Cluster peer wait latency after send"
      },
      %{
        name: "ex_cep.gateway.response.unmatched.count",
        type: :counter,
        event_name: [:ex_cep, :gateway, :response, :unmatched],
        measurement: :count,
        tags: [:channel, :fun_name],
        unit: :unit,
        description: "Responses received with no matching pending Mid (late or wrong Mid)"
      },
      %{
        name: "ex_cep.cluster.control.executed.count",
        type: :counter,
        event_name: [:ex_cep, :cluster, :control, :executed],
        measurement: :count,
        tags: [:ctrl_type, :status],
        unit: :unit,
        description: "Remote control / regulation commands executed"
      },
      %{
        name: "ex_cep.cluster.session.authenticated.count",
        type: :counter,
        event_name: [:ex_cep, :cluster, :session, :authenticated],
        measurement: :count,
        tags: [:channel],
        unit: :unit,
        description: "Authenticated gateway sessions"
      },
      %{
        name: "ex_cep.file_transfer.stop.bytes",
        type: :sum,
        event_name: [:ex_cep, :file_transfer, :stop],
        measurement: :file_size,
        tags: [:direction, :status],
        unit: :byte,
        description: "Total bytes transferred via FileGet / FileSend"
      }
    ]
  end

  @context_key :ex_cep_telemetry_context

  @doc """
  Normalizes an optional caller-supplied `telemetry_context` map to flat scalar values.
  """
  @spec normalize_context(term()) :: map()
  def normalize_context(ctx) when is_map(ctx) and not is_struct(ctx) do
    for {k, v} <- ctx,
        is_atom(k) or is_binary(k),
        is_binary(v) or is_atom(v) or is_number(v) or is_boolean(v),
        into: %{} do
      {k, v}
    end
  end

  def normalize_context(_), do: %{}

  @doc """
  Stores normalized `telemetry_context` in the current process for automatic merging
  underneath native library metadata in `execute/3` and `span/3`.
  """
  @spec put_context(term()) :: map()
  def put_context(ctx) do
    normalized = normalize_context(ctx)

    if map_size(normalized) == 0 do
      Process.delete(@context_key)
    else
      Process.put(@context_key, normalized)
    end

    normalized
  end

  @doc "Merges `context` underneath `metadata` so native keys cannot be overwritten."
  @spec merge_context(map() | nil, map()) :: map()
  def merge_context(nil, metadata), do: metadata

  def merge_context(context, metadata) when is_map(context) and map_size(context) == 0,
    do: metadata

  def merge_context(context, metadata) when is_map(context) and is_map(metadata),
    do: Map.merge(context, metadata)

  def merge_context(_, metadata), do: metadata

  @doc "Executes a telemetry event."
  @spec execute([atom()], map(), map()) :: :ok
  def execute(event, measurements \\ %{}, metadata \\ %{}) do
    :telemetry.execute(event, measurements, merge_context(Process.get(@context_key), metadata))
  end

  @doc "Wraps an operation in `:telemetry.span/3`."
  @spec span([atom()], map(), (-> {term(), map()})) :: term()
  def span(event_prefix, start_metadata, fun) when is_function(fun, 0) do
    ctx = Process.get(@context_key)

    :telemetry.span(event_prefix, merge_context(ctx, start_metadata), fn ->
      {result, stop_metadata} = fun.()
      {result, merge_context(ctx, stop_metadata)}
    end)
  end

  @doc """
  Normalizes an error reason into a low-cardinality atom safe for telemetry metadata
  (never includes certificates, keys, or raw frame payloads).
  """
  @spec normalize_reason(term()) :: atom()
  def normalize_reason({:auth_failed, inner}), do: normalize_reason(inner)
  def normalize_reason({:connect_exit, inner}), do: normalize_reason(inner)
  def normalize_reason({:socket_error, inner}), do: normalize_reason(inner)
  def normalize_reason({:frame_error, inner}), do: normalize_reason(inner)
  def normalize_reason({:heartbeat_send_failed, inner}), do: normalize_reason(inner)
  def normalize_reason({:tls_alert, _}), do: :tls_alert
  def normalize_reason({:unexpected_auth_response, _}), do: :unexpected_auth_response
  def normalize_reason({tag, _}) when is_atom(tag), do: tag
  def normalize_reason(reason) when is_atom(reason), do: reason
  def normalize_reason(_), do: :unknown

  @doc """
  Attaches a default `Logger`-based telemetry handler.

  ## Options
  - `:level` - Logger level (default from `ExCEP.Config.get(:telemetry_log_level)`)
  - `:id` - handler ID (default `"ex_cep-default-logger"`)
  - `:raw` - when `true`, includes hex from enabled raw frame telemetry (default `false`)
  - `:max_raw_bytes` - max wire bytes to hex-dump when `raw: true` (default `512`, or `:infinity`)
  """
  @spec attach_default_logger(keyword()) :: :ok | {:error, :already_exists}
  def attach_default_logger(opts \\ []) do
    level = Keyword.get(opts, :level, ExCEP.Config.get(:telemetry_log_level))
    handler_id = Keyword.get(opts, :id, "ex_cep-default-logger")
    raw? = Keyword.get(opts, :raw, false)
    max_raw_bytes = Keyword.get(opts, :max_raw_bytes, 512)

    events = if raw?, do: @events, else: @events -- [[:ex_cep, :raw_frame]]

    :telemetry.attach_many(
      handler_id,
      events,
      &__MODULE__.handle_event/4,
      %{level: level, raw?: raw?, max_raw_bytes: max_raw_bytes}
    )
  end

  @doc "Detaches the default telemetry logger handler."
  @spec detach_default_logger(String.t()) :: :ok | {:error, :not_found}
  def detach_default_logger(handler_id \\ "ex_cep-default-logger") do
    :telemetry.detach(handler_id)
  end

  @doc """
  Attaches a focused hex logger for enabled `[:ex_cep, :raw_frame]` events.

  ## Options
  - `:level` - Logger level (default `:info`)
  - `:id` - handler ID (default `"ex_cep-raw-frame-logger"`)
  - `:max_raw_bytes` - max bytes to hex-dump per frame (default `512`, or `:infinity`)
  """
  @spec attach_raw_frame_logger(keyword()) :: :ok | {:error, :already_exists}
  def attach_raw_frame_logger(opts \\ []) do
    level = Keyword.get(opts, :level, :info)
    handler_id = Keyword.get(opts, :id, "ex_cep-raw-frame-logger")
    max_raw_bytes = Keyword.get(opts, :max_raw_bytes, 512)

    :telemetry.attach_many(
      handler_id,
      [[:ex_cep, :raw_frame]],
      &__MODULE__.handle_raw_frame/4,
      %{level: level, max_raw_bytes: max_raw_bytes}
    )
  end

  @doc "Detaches the raw APDU frame hex logger."
  @spec detach_raw_frame_logger(String.t()) :: :ok | {:error, :not_found}
  def detach_raw_frame_logger(handler_id \\ "ex_cep-raw-frame-logger") do
    :telemetry.detach(handler_id)
  end

  @doc false
  def handle_event(event, measurements, metadata, %{level: level} = cfg) do
    raw? = Map.get(cfg, :raw?, false)
    max_raw = Map.get(cfg, :max_raw_bytes, 512)
    {raw_bin, clean_meta} = Map.pop(metadata, :bytes)
    clean_meta = if is_binary(raw_bin), do: clean_meta, else: metadata

    Logger.log(level, fn ->
      base =
        "[ExCEP] #{Enum.join(event, ".")} measurements=#{inspect(measurements)} metadata=#{inspect(clean_meta)}"

      if raw? and is_binary(raw_bin) do
        base <> "\n  raw(#{byte_size(raw_bin)}B): #{format_hex(raw_bin, max_raw)}"
      else
        base
      end
    end)
  end

  @doc false
  def handle_raw_frame(_event, measurements, metadata, %{level: level, max_raw_bytes: max_raw}) do
    Logger.log(level, fn ->
      preview = if metadata.redacted?, do: "[REDACTED]", else: format_hex(metadata.bytes, max_raw)
      "[ExCEP #{metadata.direction}] wire=#{measurements.byte_size}B HEX: #{preview}"
    end)
  end

  defp format_hex(bin, :infinity) do
    bin |> Base.encode16(case: :upper) |> chunk_hex()
  end

  defp format_hex(bin, max_bytes) when is_integer(max_bytes) and byte_size(bin) > max_bytes do
    prefix = binary_part(bin, 0, max_bytes) |> Base.encode16(case: :upper) |> chunk_hex()
    prefix <> " ... (truncated, total #{byte_size(bin)}B)"
  end

  defp format_hex(bin, _max_bytes) do
    bin |> Base.encode16(case: :upper) |> chunk_hex()
  end

  defp chunk_hex(hex) do
    hex
    |> String.codepoints()
    |> Enum.chunk_every(2)
    |> Enum.map_join(" ", &Enum.join/1)
  end

  @doc "Enables or disables raw frame telemetry for this library at runtime (default: false)."
  def set_raw_frame(enabled) when is_boolean(enabled) do
    :persistent_term.put({__MODULE__, :raw_frame}, enabled)
  end

  @doc "Enables raw frame telemetry while the given local capture process is alive."
  def set_raw_frame_owner(owner) when is_pid(owner) and node(owner) == node() do
    :persistent_term.put({__MODULE__, :raw_frame_owner}, owner)
  end

  def set_raw_frame_owner(nil) do
    :persistent_term.erase({__MODULE__, :raw_frame_owner})
    :ok
  end

  @doc false
  def raw_frame_enabled? do
    :persistent_term.get({__MODULE__, :raw_frame}, false) or
      case :persistent_term.get({__MODULE__, :raw_frame_owner}, nil) do
        nil -> false
        pid -> Process.alive?(pid)
      end
  end

  @doc false
  def raw_frame(direction, transport, bytes, redacted?) do
    if raw_frame_enabled?() do
      event = [:ex_cep, :raw_frame]
      measurements = %{byte_size: byte_size(bytes)}

      metadata = %{
        direction: direction,
        transport: transport,
        bytes: if(redacted?, do: :redacted, else: bytes),
        redacted?: redacted?,
        summary: nil
      }

      execute(event, measurements, metadata)
    end

    :ok
  end
end
