# Changelog

## 0.1.5

### Fixed & Enhanced
- **Supervised `DualChannel` graceful shutdown**: enabled `Process.flag(:trap_exit, true)` in `ExCEP.Gateway.DualChannel`, handled `{:EXIT, _, _}`, and guarded `ReconnectWorker.close/1` calls in `terminate/2` (`auto_reconnect?: true`) with `try/catch :exit`.
- **Disconnect `conn_id` correlation**: passed the active session `conn_id` to `on_disconnected` (arity-compatible: 1-arity `(reason)` or 2-arity `(reason, conn_id)`) in `ExCEP.Gateway.ReconnectWorker` and to `on_channel_disconnected` (arity-compatible: 2-arity `(channel, reason)` or 3-arity `(channel, reason, conn_id)`) in `ExCEP.Gateway.DualChannel`.

## 0.1.4

### Added
- **Session generation & state inspection**: exposed `ExCEP.Gateway.Client.conn_id/1`, `ExCEP.Gateway.ReconnectWorker.conn_id/1`, `ExCEP.Gateway.Client.state/1` (sanitized summary), 2-arity `on_connected(client, conn_id)` on `ReconnectWorker`, and per-request `:telemetry_context` on `Client.request/3` and `Client.send_asdu/3`.
- **Channel-aware `ExCEP.Gateway.DualChannel`**: added `:management_opts` / `:business_opts`, `:on_channel_connected` (`(channel, client)` / `(channel, client, conn_id)`), `:on_channel_disconnected` (`(channel, reason)`), `Telemetry.put_context/1`, and graceful `terminate/2` channel shutdown.
- **Confirmed spontaneous retry loop in `ExCEP.Gateway.ReportScheduler`**: advances `last_reported` only after `DataSpontResp` confirms `Status == "0"`, queues failed/disconnected spontaneous updates in a bounded retry queue (`:max_retry_queue`, `:retry_interval_ms`), supports `:on_delivery`, `notify_connected/1`, `retry_queue_size/1`, and binding to `:reconnect_worker` / `:dual_channel` / `:client_resolver` while preserving TS2.1 deadband filtering.
- **Cluster rejection telemetry & TLS security defaults**: added `[:ex_cep, :cluster, :connection, :rejected]` on `max_connections` rejection and defaulted `ExCEP.Transport.Socket` TLS clients to `verify: :verify_peer` + `:public_key.cacerts_get()` + automatic hostname `:server_name_indication` (preserving explicit `verify: :verify_none` overrides).

### Fixed
- **Graceful `Socket.setopts/2` error handling in `ExCEP.Gateway.Client`**: handled peer disconnects right after auth completion cleanly instead of raising `MatchError`, and honored per-connection `params.request_timeout_ms` as the default timeout for `Client.request/3`.
- **Crash isolation**: `ReconnectWorker` now traps exits and automatically restarts and reconnects if its internal `Client` exits unexpectedly; `Cluster.Server` monitors `accept_loop` via `spawn_monitor` and automatically restarts the acceptor on unexpected crash without dropping active sessions.
- **Malformed frame observability**: emitted redacted `:rx` `[:ex_cep, :raw_frame]` (`bytes: :redacted, redacted?: true`) when `Frame.decode_next/2` fails in `Gateway.Client`, `Cluster.Session`, and handshake `FrameChannel.recv_frame/3`, and emitted `[:ex_cep, :frame, :decode_error]` when `DataAsdu.decode/1` fails in `Gateway.Client`.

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
