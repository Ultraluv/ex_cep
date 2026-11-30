# Bidirectional File Transfer Demo (Section 6.2.1 FileGet Pull + Section 6.2.2 FileSend Push)
# Usage: mix run examples/file_transfer_demo.exs

alias ExCEP.Cluster.Server
alias ExCEP.Crypto.SM2

{cluster_pub, cluster_priv} = SM2.generate_keypair()
{gw_pub, gw_priv} = SM2.generate_keypair()

{:ok, server} =
  ExCEP.start_server(
    channel: :business,
    port: 0,
    signer: {SM2, private_key: cluster_priv, peer_public_key: gw_pub}
  )

model_json = Jason.encode!(%{model: "CSG_ESS_V1.0", points: ["SOC", "SOH", "P", "Q"]})

{:ok, gw} =
  ExCEP.connect("127.0.0.1", Server.port(server),
    channel: :business,
    gateway_id: "GW-FILE-01",
    signer: {SM2, private_key: gw_priv, peer_public_key: cluster_pub},
    handler_opts: [
      gateway_id: "GW-FILE-01",
      files: %{"/models/CSG_ESS_V1.0.json" => model_json}
    ]
  )

Process.sleep(50)

# 1. Cluster pulls model file from Gateway (FileGet)
{:ok, pulled} = ExCEP.pull_file(server, "GW-FILE-01", "/models/CSG_ESS_V1.0.json")
IO.puts("Pulled model file (#{byte_size(pulled)} bytes): #{pulled}")

# 2. Cluster pushes config file to Gateway (FileSend)
cfg_bin = "upgrade_policy=immediate\nversion=V2.0\n"
:ok = ExCEP.push_file(server, "GW-FILE-01", "/config/upgrade.ini", cfg_bin)

# 3. Pull back pushed file to verify persistence & CRC32 roundtrip
{:ok, ^cfg_bin} = ExCEP.pull_file(server, "GW-FILE-01", "/config/upgrade.ini")
IO.puts("Push + Pull roundtrip verified with CRC32!")

ExCEP.disconnect(gw)
ExCEP.stop_server(server)
