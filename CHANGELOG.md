# Changelog

## 0.1.3

### Added
- **Per-gateway SM2 key resolution**: `ExCEP.Cluster.Server` & `ExCEP.Cluster.Session` now support `:signer_resolver` (`gateway_id -> {:ok, signer} | signer | nil | {:error, reason}`) together with `ExCEP.Codec.Frame.verify_signature/2` for multi-gateway SM2 deployments.
- **Gateway terminal & lifecycle telemetry**: `[:ex_cep, :gateway, :request, :start | :stop]` (with `attempt_id`, `queue_duration`, `response_duration`, `result`, `business_code`), `[:ex_cep, :gateway, :response, :unmatched]`, `[:ex_cep, :gateway, :connect, :stop]`, `[:ex_cep, :gateway, :reconnect, :scheduled]`, and `[:ex_cep, :gateway, :channel, :ready | :closed]`.
- **Deadband filtering in `ExCEP.Gateway.ReportScheduler`**: `register_model/2` and `:models` option evaluate TS2.1 relative (`"0"`) and absolute (`"1"`) deadbands against each point's last reported value; periodic timers also cover custom subscribed `ServiceId`s.
- **`ExCEP.Gateway.DualChannel` enhancements**: `auto_reconnect: true` mode (backed by `ReconnectWorker`), `connected?/1`, and `channel_status/1`.
- **`ExCEP.Gateway.ReconnectWorker.close/1`** and non-blocking async connect attempts with callback exception isolation.

### Fixed
- **Full `ExCEP.Compat` & `ExCEP.Config` runtime wiring**: wired `auth_signature_mode: :embedded`, `sm2_user_id`, `dev_del_resp_name`, `para_read_all_key`, `periodic_trans_cot`, `:default_compress`, `:request_timeout_ms`, `:tcp_keepalive`, and `:max_asdu_size`; aligned Management alarm helpers with `AlarmEvent.encode/1`, default `Msg` auto-fill, and UTF-8 safe 256-char truncation.
- **`ExCEP.Cluster.Server` connection limits**: forwarded `:max_connections` to `session_opts` and tracked all active sessions (including unauthenticated handshaking sockets) to enforce the limit and close all sockets on shutdown.
- **Subscription & scheduler resilience**: guarded `ExCEP.Gateway.SubscriptionManager` against malformed non-list/non-map `DataSubs`/`GetDataSubs` payloads, required exact integer parsing for `Period`, and capped periodic timer intervals to Erlang VM's `4_294_967_295` ms limit.
- **File transfer pull state machine**: enforced upfront `max_bytes` check in `FileTransfer.init_pull_state/3`, tightened 0-byte file `declared_limit` to `0`, fixed non-numeric `FileSegNo` error reporting (`:unexpected_seg_no`), guarded duplicate `cmd_id`, and rejected `FileDataTrans` arriving before `FileGetResp` in both `Gateway.Client` and `Cluster.Session`.
- **Graceful peer disconnect during auth completion**: handled `Socket.setopts/2` errors cleanly in `Cluster.Session.finalize_session_open/4`.

## 0.1.2

### Added
- Default-off, opt-in raw wire frame telemetry `[:ex_cep, :raw_frame]` controlled via `ExCEP.Telemetry.set_raw_frame/1` and `ExCEP.Telemetry.set_raw_frame_owner/1` (plus `attach_raw_frame_logger/1`), automatically redacting handshake and authentication frames (`bytes: :redacted, redacted?: true`) while merging `telemetry_context`.

## 0.1.1

### Added
- Optional `telemetry_context: map()` metadata passthrough on `ExCEP.Gateway.Client`, `ExCEP.Gateway.ReconnectWorker`, `ExCEP.Gateway.DualChannel`, and `ExCEP.Cluster.Server` (propagated to `ExCEP.Cluster.Session`), merged underneath native library metadata in both `ExCEP.Telemetry.execute/3` and `ExCEP.Telemetry.span/3`.

## 0.1.0

### Added
- Full pure-Elixir implementation of the China Southern Power Grid (CSG) CEP Edge Gateway Plug-and-Play Protocol (**TS2.2**) for both Edge Cluster (Master) Server and Edge Gateway Client.
- Complete 32-byte APDU framing, stream reassembly, bounded `deflate`/zlib compression (1 MiB cap), binary 3-way SM2 authentication (`0x01`/`0x02`/`0x03`), and `Jason` JSON Data ASDU envelope.
- Pure-Elixir national cryptography: **SM3** (GB/T 32905), **SM2** 64-byte signing/verification with on-curve public key validation (GB/T 32918.2), and **SM4** CBC/CTR payload encryption (GB/T 32907), plus pluggable `ExCEP.Crypto.Signer` and `ExCEP.Transport.Cipher` behaviours.
- Full Management Channel (TCP 9901) and Business Channel (TCP 9902) services: time sync, device/container/app lifecycle & alarms, log recall, model discovery/change, sub-device management, subscription rule engine, periodic/spontaneous reporting (`ReportScheduler`), SBO & direct remote control/regulation, parameter preset/activate/cancel, topology/message/history queries, and bidirectional chunked file transfer (`FileGet` / `FileSend`) with `FileSegNo` & CRC32 verification.
- **TS2.1** Device Model support: Simplified JSON parser/validator (`ExCEP.Model.Parser`), DL/T 860 `.icd` XML parser (`ExCEP.Model.IcdParser` via `:xmerl`), Section 9.3 ICD ↔ JSON consistency verifier (`ExCEP.Model.Consistency`), `DataRefer` resolver, deadband evaluator, and built-in **5-domain / 26-device / 168-LN / 1,395-DO** standard modeling catalog (`ExCEP.Model.Catalog` + `priv/ts21_catalog.json`).
- Vendor interoperability profile (`ExCEP.Compat`), OTP supervision (`ExCEP.Supervisor`), exponential-backoff `ReconnectWorker`, `:telemetry ~> 1.4` instrumentation, runnable examples, and decoder fuzzing harness.
