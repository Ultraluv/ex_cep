defmodule ExCEP.Transport.ConnectionParams do
  @moduledoc """
  Connection parameters for CEP Gateway clients and Cluster servers.
  """

  alias ExCEP.{Compat, Config}

  defstruct [
    :host,
    :port,
    :gateway_id,
    :gateway_name,
    :local_ip,
    :signer,
    :cipher,
    :tls_options,
    compat: %Compat{},
    channel: :business,
    require_auth: true,
    sign_control: true,
    compress: :auto,
    compress_threshold_bytes: 1024,
    heartbeat_interval_ms: 60_000,
    heartbeat_timeout_ms: 180_000,
    connect_timeout_ms: 10_000,
    request_timeout_ms: 10_000
  ]

  @type channel :: :management | :business
  @type compress_mode :: :auto | true | false

  @type t :: %__MODULE__{
          host: String.t() | :inet.ip_address() | nil,
          port: :inet.port_number() | nil,
          gateway_id: String.t() | nil,
          gateway_name: String.t() | nil,
          local_ip: :inet.ip_address() | String.t() | nil,
          signer: {module(), term()} | nil,
          cipher: {module(), keyword()} | nil,
          tls_options: keyword() | nil,
          compat: Compat.t(),
          channel: channel(),
          require_auth: boolean(),
          sign_control: boolean(),
          compress: compress_mode(),
          compress_threshold_bytes: non_neg_integer(),
          heartbeat_interval_ms: pos_integer(),
          heartbeat_timeout_ms: pos_integer(),
          connect_timeout_ms: pos_integer(),
          request_timeout_ms: pos_integer()
        }

  @doc "Builds `%ConnectionParams{}` with defaults from `ExCEP.Config`."
  @spec new(keyword()) :: t()
  def new(opts \\ []) do
    channel = Keyword.get(opts, :channel, :business)

    default_port =
      case channel do
        :management -> Config.get(:management_port)
        :business -> Config.get(:business_port)
      end

    compat = Keyword.get(opts, :compat, %Compat{})
    signer = opts |> Keyword.get(:signer) |> Compat.apply_signer(compat)

    %__MODULE__{
      host: Keyword.get(opts, :host, "127.0.0.1"),
      port: Keyword.get(opts, :port, default_port),
      channel: channel,
      gateway_id: Keyword.get(opts, :gateway_id, "GW-001"),
      gateway_name: Keyword.get(opts, :gateway_name, Keyword.get(opts, :gateway_id, "GW-001")),
      local_ip: Keyword.get(opts, :local_ip),
      signer: signer,
      cipher: Keyword.get(opts, :cipher),
      tls_options: Keyword.get(opts, :tls) || Keyword.get(opts, :tls_options),
      compat: compat,
      require_auth: Keyword.get(opts, :require_auth, Config.get(:require_auth)),
      sign_control: Keyword.get(opts, :sign_control, Config.get(:require_control_signature)),
      compress: Keyword.get(opts, :compress, Config.get(:default_compress)),
      compress_threshold_bytes:
        Keyword.get(opts, :compress_threshold_bytes, Config.get(:compress_threshold_bytes)),
      heartbeat_interval_ms:
        Keyword.get(opts, :heartbeat_interval_ms, Config.get(:heartbeat_interval_ms)),
      heartbeat_timeout_ms:
        Keyword.get(opts, :heartbeat_timeout_ms, Config.get(:heartbeat_timeout_ms)),
      connect_timeout_ms: Keyword.get(opts, :connect_timeout_ms, Config.get(:connect_timeout_ms)),
      request_timeout_ms: Keyword.get(opts, :request_timeout_ms, Config.get(:request_timeout_ms))
    }
  end
end
