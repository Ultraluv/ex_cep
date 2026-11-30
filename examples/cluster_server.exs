# Standalone Edge Cluster (Master) Server example
# Usage: mix run examples/cluster_server.exs [mgmt_port] [biz_port]
# Pair with: mix run examples/edge_gateway.exs

{mgmt_port, biz_port} =
  case System.argv() do
    [m, b] -> {String.to_integer(m), String.to_integer(b)}
    _ -> {9901, 9902}
  end

ExCEP.Telemetry.attach_default_logger(level: :info)

{:ok, mgmt} =
  ExCEP.start_server(
    channel: :management,
    port: mgmt_port,
    master_name: "CSG-Cluster-Mgmt",
    signer: {ExCEP.Crypto.NoopSigner, []}
  )

{:ok, biz} =
  ExCEP.start_server(
    channel: :business,
    port: biz_port,
    master_name: "CSG-Cluster-Biz",
    signer: {ExCEP.Crypto.NoopSigner, []}
  )

IO.puts(
  "CEP Cluster Server listening on Management:#{ExCEP.Cluster.Server.port(mgmt)} Business:#{ExCEP.Cluster.Server.port(biz)}"
)

IO.puts("Press Ctrl+C to stop.")
Process.sleep(:infinity)
