defmodule ExCEP.Config do
  @moduledoc """
  Runtime stack configuration accessors and consistency validation for `ExCEP`.
  """

  @defaults %{
    management_port: 9901,
    business_port: 9902,
    heartbeat_interval_ms: 60_000,
    heartbeat_timeout_ms: 180_000,
    connect_timeout_ms: 10_000,
    request_timeout_ms: 10_000,
    max_asdu_size: 65_535,
    compress_threshold_bytes: 1024,
    default_compress: false,
    require_auth: true,
    require_control_signature: true,
    file_chunk_size: 16_384,
    max_connections: 1_000,
    tcp_keepalive: true,
    telemetry_log_level: :debug
  }

  @spec get(atom()) :: term()
  def get(key) when is_map_key(@defaults, key) do
    Application.get_env(:ex_cep, key, Map.fetch!(@defaults, key))
  end

  @spec all() :: map()
  def all do
    Map.new(@defaults, fn {k, v} -> {k, Application.get_env(:ex_cep, k, v)} end)
  end

  @doc """
  Validates stack configuration consistency.
  """
  @spec validate!() :: :ok
  def validate! do
    if get(:max_asdu_size) < 64 or get(:max_asdu_size) > 65_535 do
      raise ArgumentError, "max_asdu_size must be between 64 and 65535"
    end

    if get(:heartbeat_interval_ms) < 1_000 do
      raise ArgumentError, "heartbeat_interval_ms must be >= 1000"
    end

    if get(:file_chunk_size) < 256 or get(:file_chunk_size) > 45_000 do
      raise ArgumentError, "file_chunk_size must be between 256 and 45000"
    end

    :ok
  end
end
