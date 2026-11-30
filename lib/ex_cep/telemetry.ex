defmodule ExCEP.Telemetry do
  @moduledoc """
  Telemetry instrumentation for `ExCEP` using `:telemetry ~> 1.4`.

  ## Events

  ### Transport / Frame
  - `[:ex_cep, :frame, :sent]`
  - `[:ex_cep, :frame, :received]`

  ### Authentication
  - `[:ex_cep, :auth, :start | :stop | :exception]`

  ### Gateway Client (`ExCEP.Gateway.*`)
  - `[:ex_cep, :gateway, :connect, :start | :stop | :exception]`
  - `[:ex_cep, :gateway, :connection, :closed]`
  - `[:ex_cep, :gateway, :request, :start | :stop | :exception]`
  - `[:ex_cep, :gateway, :heartbeat, :sent | :received]`
  - `[:ex_cep, :gateway, :report, :sent]`

  ### Cluster Server (`ExCEP.Cluster.*`)
  - `[:ex_cep, :cluster, :server, :start | :stop]`
  - `[:ex_cep, :cluster, :session, :opened | :authenticated | :closed]`
  - `[:ex_cep, :cluster, :request, :start | :stop | :exception]`
  - `[:ex_cep, :cluster, :report, :received]`
  - `[:ex_cep, :cluster, :control, :executed]`

  ### File Transfer
  - `[:ex_cep, :file_transfer, :start | :chunk | :stop]`
  """

  require Logger

  @events [
    [:ex_cep, :frame, :sent],
    [:ex_cep, :frame, :received],
    [:ex_cep, :auth, :start],
    [:ex_cep, :auth, :stop],
    [:ex_cep, :auth, :exception],
    [:ex_cep, :gateway, :connect, :start],
    [:ex_cep, :gateway, :connect, :stop],
    [:ex_cep, :gateway, :connect, :exception],
    [:ex_cep, :gateway, :connection, :closed],
    [:ex_cep, :gateway, :request, :start],
    [:ex_cep, :gateway, :request, :stop],
    [:ex_cep, :gateway, :request, :exception],
    [:ex_cep, :gateway, :heartbeat, :sent],
    [:ex_cep, :gateway, :heartbeat, :received],
    [:ex_cep, :gateway, :report, :sent],
    [:ex_cep, :cluster, :server, :start],
    [:ex_cep, :cluster, :server, :stop],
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

  @doc "Executes a telemetry event."
  @spec execute([atom()], map(), map()) :: :ok
  def execute(event, measurements \\ %{}, metadata \\ %{}) do
    :telemetry.execute(event, measurements, metadata)
  end

  @doc "Wraps an operation in `:telemetry.span/3`."
  @spec span([atom()], map(), (-> {term(), map()})) :: term()
  def span(event_prefix, start_metadata, fun) when is_function(fun, 0) do
    :telemetry.span(event_prefix, start_metadata, fun)
  end

  @doc "Attaches a default `Logger`-based telemetry handler."
  @spec attach_default_logger(keyword()) :: :ok | {:error, :already_exists}
  def attach_default_logger(opts \\ []) do
    level = Keyword.get(opts, :level, ExCEP.Config.get(:telemetry_log_level))
    handler_id = Keyword.get(opts, :id, "ex_cep-default-logger")

    :telemetry.attach_many(
      handler_id,
      @events,
      &__MODULE__.handle_event/4,
      %{level: level}
    )
  end

  @doc "Detaches the default telemetry logger handler."
  @spec detach_default_logger(String.t()) :: :ok | {:error, :not_found}
  def detach_default_logger(handler_id \\ "ex_cep-default-logger") do
    :telemetry.detach(handler_id)
  end

  @doc false
  def handle_event(event, measurements, metadata, %{level: level}) do
    Logger.log(level, fn ->
      "[ExCEP] #{Enum.join(event, ".")} measurements=#{inspect(measurements)} metadata=#{inspect(metadata)}"
    end)
  end
end
