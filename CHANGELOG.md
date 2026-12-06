# Changelog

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
