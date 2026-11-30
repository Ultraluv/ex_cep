# Standalone Edge Gateway Client example
# Usage: mix run examples/edge_gateway.exs [host] [mgmt_port] [biz_port] [gateway_id]

{host, mgmt_port, biz_port, gw_id} =
  case System.argv() do
    [h, m, b, id] -> {h, String.to_integer(m), String.to_integer(b), id}
    _ -> {"127.0.0.1", 9901, 9902, "GW-CLI-001"}
  end

ExCEP.Telemetry.attach_default_logger(level: :info)

{:ok, dual} =
  ExCEP.connect_dual(
    host: host,
    management_port: mgmt_port,
    business_port: biz_port,
    gateway_id: gw_id,
    gateway_name: "边缘网关示例节点",
    signer: {ExCEP.Crypto.NoopSigner, []}
  )

IO.puts("Gateway #{gw_id} connected on Management:#{mgmt_port} & Business:#{biz_port}.")
_ = ExCEP.Gateway.Client.send_heartbeat(ExCEP.Gateway.DualChannel.business(dual))
IO.puts("Heartbeat sent. Press Ctrl+C to stop.")
Process.sleep(:infinity)
