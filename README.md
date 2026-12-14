# ExCEP

Pure Elixir implementation of the **China Southern Power Grid (CSG) CEP** Edge Gateway Plug-and-Play Protocol (**TS2.2** — 第2部分第2篇：边缘网关即插即用接口及协议), with `Jason` JSON encoding, pure-Elixir **SM2/SM3** signing, `deflate`/zlib compression, and `:telemetry ~> 1.4` instrumentation.

## Installation

Add `ex_cep` to your `mix.exs` dependencies:

```elixir
def deps do
  [
    {:ex_cep, "~> 0.1.5"}
  ]
end
```

## Architecture & Modules

| Layer / Feature | Modules |
|---|---|
| Top-level Facade & Supervisor | `ExCEP`, `ExCEP.Supervisor` |
| Stack Configuration & Interop | `config/config.exs`, `ExCEP.Config`, `ExCEP.Compat` |
| Telemetry | `ExCEP.Telemetry` (`:telemetry ~> 1.4`) |
| Common Types & Error Codes | `ExCEP.Common.{ErrorCode, AlarmEvent, Timestamp, Types}` |
| National Crypto (SM2/SM3/SM4) | `ExCEP.Crypto.{Signer, NoopSigner, SM2, SM3, SM4}` |
| Device Model Parser & Catalog (TS2.1) | `ExCEP.Model`, `ExCEP.Model.{Point, Service, Parser, IcdParser, Consistency, Catalog}` (5 domains, 26 devices, 168 LNs, 1,395 DOs) |
| APDU & ASDU Codecs | `ExCEP.Codec.{Frame, AuthAsdu, DataAsdu}` |
| Service Codecs | `ExCEP.Codec.Services.{Common, Management, Business}` |
| TCP / TLS / Cipher Transport | `ExCEP.Transport.{ConnectionParams, Socket, Cipher, NoopCipher, FrameChannel}` |
| Edge Gateway Client | `ExCEP.Gateway.{Client, DualChannel, ReconnectWorker, Handler, DefaultHandler, FileTransfer, SubscriptionManager, ReportScheduler}` |
| Edge Cluster Server | `ExCEP.Cluster.{Server, Session, Handler, DefaultHandler, ControlClient, ManagementClient}` |
| Examples & Fuzzing | `examples/{dual_channel_demo,file_transfer_demo,cluster_server,edge_gateway}.exs`, `fuzz/fuzz_decoders.exs` |

## Quick Start

```elixir
{cluster_pub, cluster_priv} = ExCEP.Crypto.SM2.generate_keypair()
{gw_pub, gw_priv} = ExCEP.Crypto.SM2.generate_keypair()

{:ok, server} =
  ExCEP.start_server(
    channel: :business,
    port: 9902,
    signer: {ExCEP.Crypto.SM2, private_key: cluster_priv, peer_public_key: gw_pub}
  )

{:ok, gw} =
  ExCEP.connect("127.0.0.1", 9902,
    channel: :business,
    gateway_id: "GW-001",
    signer: {ExCEP.Crypto.SM2, private_key: gw_priv, peer_public_key: cluster_pub}
  )

{:ok, models} = ExCEP.get_model(server, "GW-001")
{:ok, _resp} = ExCEP.sbo_control(server, "GW-001", "DEV-1", "Breaker1", :yk, "1")

:ok = ExCEP.disconnect(gw)
:ok = ExCEP.stop_server(server)
```

## Production Features

### Per-Gateway SM2 Public Keys & Connection Limits

In multi-gateway deployments where each Edge Gateway holds its own SM2 keypair, pass `:signer_resolver` and `:max_connections` to `ExCEP.Cluster.Server`:

```elixir
{:ok, server} =
  ExCEP.start_server(
    channel: :management,
    port: 9901,
    max_connections: 256,
    signer_resolver: fn gw_id ->
      case MyRegistry.fetch_sm2_pub(gw_id) do
        {:ok, peer_pub} ->
          {:ok, {ExCEP.Crypto.SM2, private_key: cluster_priv, peer_public_key: peer_pub}}

        :error ->
          {:error, :unknown_gateway}
      end
    end
  )
```

`max_connections` enforces the limit across **all** active TCP sessions (including unauthenticated handshaking connections).

### Dual-Channel Auto-Reconnect & Deadband Reporting

- `ExCEP.Gateway.DualChannel` supports `auto_reconnect: true` (backed by independent `ExCEP.Gateway.ReconnectWorker` processes for Management `9901` and Business `9902`), plus `connected?/1` and `channel_status/1`.
- `ExCEP.Gateway.ReportScheduler.register_model/2` enables TS2.1 relative (`"0"`) and absolute (`"1"`) deadband filtering on spontaneous `DataSpont` uploads relative to each point's last reported value.

### Field Vendor Compatibility (`ExCEP.Compat`)

Use `ExCEP.Compat` presets (`:standard`, `:strict_spec`, `:raw_deflate`) or override individual struct fields for site-specific quirks:

- `deflate_mode`: `:zlib` | `:raw`
- `auth_signature_mode`: `:trailer` | `:embedded`
- `sm2_user_id`: SM2 `ZA` user ID (default `"1234567812345678"`)
- `dev_del_resp_name`: `"DevDelResp"` | `"DevDelRsp"`
- `para_read_all_key`: `"DataAll"` | `"AllData"`
- `periodic_trans_cot`: `"peroid"` (TS2.2 Table 112 literal) | `"period"`

## Telemetry

Attach the default logger with `ExCEP.Telemetry.attach_default_logger/1` or subscribe to `ExCEP.Telemetry.events/0`.

Gateway client lifecycle & request observability includes:
- `[:ex_cep, :gateway, :request, :start | :stop]` (single terminal event per attempt with `attempt_id`, `queue_duration`, `response_duration`, `duration`, `result`, `business_code`)
- `[:ex_cep, :gateway, :response, :unmatched]`
- `[:ex_cep, :gateway, :connect, :stop]` (`stage: :tcp_connect | :auth`, normalized `reason`)
- `[:ex_cep, :gateway, :reconnect, :scheduled]`
- `[:ex_cep, :gateway, :channel, :ready | :closed]` (`conn_id`, `dropped_pending_count`, `dropped_pulls_count`)

Pass an optional flat scalar `telemetry_context: %{...}` map to `ExCEP.Gateway.Client`, `ExCEP.Gateway.ReconnectWorker`, `ExCEP.Gateway.DualChannel`, or `ExCEP.Cluster.Server` (propagated to `ExCEP.Cluster.Session`) to attach correlation fields (e.g. `channel_id`, `config_revision`) to all emitted events and spans without overwriting native library keys (`result`, `status`, `channel`, etc.).

Raw wire frame capture (`[:ex_cep, :raw_frame]`) is disabled by default (`false`). Enable on demand via `ExCEP.Telemetry.set_raw_frame(true)` or bind capture lifetime to a local sniffer process with `ExCEP.Telemetry.set_raw_frame_owner(pid)` (or attach the hex logger via `ExCEP.Telemetry.attach_raw_frame_logger/1`). Handshake and authentication frames are automatically redacted (`bytes: :redacted, redacted?: true`).

## Running Tests & Demo

```bash
mix deps.get
mix compile --warnings-as-errors
mix test
mix run fuzz/fuzz_decoders.exs 500
mix run examples/dual_channel_demo.exs
mix run examples/file_transfer_demo.exs
```
