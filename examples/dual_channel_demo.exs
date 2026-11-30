# Run with: mix run examples/dual_channel_demo.exs

alias ExCEP.Cluster.{ControlClient, ManagementClient, Server}
alias ExCEP.Crypto.SM2
alias ExCEP.Gateway.{Client, DualChannel}

ExCEP.Telemetry.attach_default_logger(level: :info)

{cluster_pub, cluster_priv} = SM2.generate_keypair()
{gw_pub, gw_priv} = SM2.generate_keypair()

cluster_signer = {SM2, private_key: cluster_priv, peer_public_key: gw_pub}
gw_signer = {SM2, private_key: gw_priv, peer_public_key: cluster_pub}

{:ok, mgmt_server} = ExCEP.start_server(channel: :management, port: 0, signer: cluster_signer)
{:ok, biz_server} = ExCEP.start_server(channel: :business, port: 0, signer: cluster_signer)

{:ok, dual} =
  ExCEP.connect_dual(
    host: "127.0.0.1",
    management_port: Server.port(mgmt_server),
    business_port: Server.port(biz_server),
    gateway_id: "GW-DEMO-01",
    gateway_name: "南网演示边缘网关",
    signer: gw_signer
  )

Process.sleep(50)

IO.inspect(ManagementClient.device_info(mgmt_server, "GW-DEMO-01"), label: "DeviceInfoResp")

IO.inspect(ControlClient.sbo_control(biz_server, "GW-DEMO-01", "DEV-1", "CB1", :yk, "1"),
  label: "SBO CtrlCmdResp"
)

dev_add_resp =
  Client.report_dev_add(DualChannel.business(dual), "GW-DEMO-01", [
    %{"DeviceId" => "DEV-1", "DeviceDesc" => "逆变器", "Model" => "M1"}
  ])

IO.inspect(dev_add_resp, label: "DevAddResp")

DualChannel.close(dual)
ExCEP.stop_server(mgmt_server)
ExCEP.stop_server(biz_server)
