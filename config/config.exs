import Config

config :ex_cep,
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
  telemetry_log_level: :debug
