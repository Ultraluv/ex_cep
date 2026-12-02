defmodule ExCEP.ClientServerTest do
  use ExUnit.Case, async: false

  alias ExCEP.Cluster.{ControlClient, ManagementClient, Server}
  alias ExCEP.Codec.DataAsdu
  alias ExCEP.Crypto.SM2
  alias ExCEP.Gateway.{Client, DualChannel, ReconnectWorker}

  setup do
    {cluster_pub, cluster_priv} = SM2.generate_keypair()
    {gw_pub, gw_priv} = SM2.generate_keypair()

    cluster_signer = {SM2, private_key: cluster_priv, peer_public_key: gw_pub}
    gw_signer = {SM2, private_key: gw_priv, peer_public_key: cluster_pub}

    {:ok,
     cluster_signer: cluster_signer,
     gw_signer: gw_signer,
     cluster_pub: cluster_pub,
     gw_pub: gw_pub}
  end

  test "full dual-channel SM2 auth, management, business, SBO control, parameter preset, and file push",
       %{cluster_signer: cluster_signer, gw_signer: gw_signer} do
    test_pid = self()

    # Start Management Cluster Server (port 0 = ephemeral)
    {:ok, mgmt_server} =
      ExCEP.start_server(
        channel: :management,
        port: 0,
        master_name: "CSG-Cluster-Mgmt",
        signer: cluster_signer,
        handler_opts: [
          on_asdu: fn gw_id, asdu, ch ->
            send(test_pid, {:cluster_rx, ch, gw_id, asdu.head.fun_name})
          end,
          on_file_received: fn gw_id, path, content ->
            send(test_pid, {:file_rx, gw_id, path, content})
          end
        ]
      )

    # Start Business Cluster Server (port 0 = ephemeral)
    {:ok, biz_server} =
      ExCEP.start_server(
        channel: :business,
        port: 0,
        master_name: "CSG-Cluster-Biz",
        signer: cluster_signer,
        handler_opts: [
          on_asdu: fn gw_id, asdu, ch ->
            send(test_pid, {:cluster_rx, ch, gw_id, asdu.head.fun_name})
          end
        ]
      )

    mgmt_port = Server.port(mgmt_server)
    biz_port = Server.port(biz_server)

    # Start DualChannel Edge Gateway Client
    {:ok, dual} =
      ExCEP.connect_dual(
        host: "127.0.0.1",
        management_port: mgmt_port,
        business_port: biz_port,
        gateway_id: "GW-SZ-001",
        gateway_name: "深圳配电边缘网关",
        signer: gw_signer,
        handler_opts: [
          gateway_id: "GW-SZ-001",
          models: [
            %{
              "ModelName" => "CSG_INV-100_J_V1.00",
              "ModifyTime" => "2026-11-30 12:00:00",
              "FullPathFileName" => "/models/CSG_INV-100_J_V1.00.json",
              "FileCrc" => "0x12345678"
            }
          ],
          data_values: %{
            "DEV-INV-1" => %{
              "analog" => %{
                "P_total" => %{
                  "DataRefer" => "P_total",
                  "Value" => "125.6",
                  "TimeStamp" => "2026-11-30 12:00:00.000",
                  "Quality" => "00"
                }
              }
            }
          },
          parameters: %{
            "DEV-INV-1" => %{"P_limit" => "500.0"}
          },
          topo_files: [
            %{
              "ModifyTime" => "2026-11-30 12:00:00",
              "FullPathFileName" => "/topo/station1.json",
              "FileCrc" => "0xabcdef01"
            }
          ],
          history_records: %{
            "DEV-INV-1" => %{
              "discrete" => [
                %{
                  "DataRefer" => "Breaker1",
                  "DataDesc" => "主开关",
                  "Value" => "1",
                  "TimeStamp" => "2026-11-30 11:55:00.000",
                  "Quality" => "00"
                }
              ]
            }
          }
        ]
      )

    # Wait briefly for server registration
    Process.sleep(50)
    assert "GW-SZ-001" in ExCEP.list_gateways(mgmt_server)
    assert "GW-SZ-001" in ExCEP.list_gateways(biz_server)

    # -------------------------------------------------------------------------
    # 1. Management Channel Tests (Section 7)
    # -------------------------------------------------------------------------
    {:ok, %DataAsdu{head: %{fun_name: "TimeSyncResp"}, data: %{"Status" => "0"}}} =
      ManagementClient.sync_time(mgmt_server, "GW-SZ-001")

    {:ok, %DataAsdu{head: %{fun_name: "TimeReadResp"}, data: %{"Time" => time_str}}} =
      ManagementClient.read_time(mgmt_server, "GW-SZ-001")

    assert is_binary(time_str)

    {:ok, %DataAsdu{head: %{fun_name: "DeviceInfoResp"}, data: %{"Dev" => %{"DevType" => "II"}}}} =
      ManagementClient.device_info(mgmt_server, "GW-SZ-001")

    {:ok, %DataAsdu{head: %{fun_name: "DeviceStatusResp"}, data: %{"CpuRate" => _}}} =
      ManagementClient.device_status(mgmt_server, "GW-SZ-001")

    {:ok, %DataAsdu{head: %{fun_name: "ConInstallResp"}, data: %{"Status" => "0"}}} =
      ManagementClient.container_install(mgmt_server, "GW-SZ-001", "edge-app-con")

    {:ok,
     %DataAsdu{
       head: %{fun_name: "ConStatusResp"},
       data: %{"ContStatus" => [%{"State" => "running"}]}
     }} =
      ManagementClient.container_status(mgmt_server, "GW-SZ-001", "edge-app-con")

    {:ok, %DataAsdu{head: %{fun_name: "ConStopResp"}, data: %{"Status" => "0"}}} =
      ManagementClient.container_stop(mgmt_server, "GW-SZ-001", "edge-app-con")

    {:ok, %DataAsdu{head: %{fun_name: "AppInstallResp"}, data: %{"Status" => "0"}}} =
      ManagementClient.app_install(
        mgmt_server,
        "GW-SZ-001",
        "job-1",
        "edge-app-con",
        "pv_ctrl",
        "1.0.0",
        %{"Name" => "pv.tar", "Path" => "/pkg/pv.tar", "Size" => "100"}
      )

    {:ok,
     %DataAsdu{
       head: %{fun_name: "AppInstallStatusResp"},
       data: %{"State" => "5", "Progress" => "100"}
     }} =
      ManagementClient.app_install_status(mgmt_server, "GW-SZ-001", "job-1")

    # Gateway -> Cluster SysAlarm
    mgmt_client = DualChannel.management(dual)
    assert :ok == Client.report_sys_alarm(mgmt_client, "GW-SZ-001", "1001", "CPU > 80%")
    assert_receive {:cluster_rx, :management, "GW-SZ-001", "SysAlarm"}, 1_000

    # Chunked File Push with CRC32 verification (Section 6.2.2)
    sample_file = :crypto.strong_rand_bytes(3_500)

    assert :ok ==
             Client.push_file(mgmt_client, "GW-SZ-001", "/logs/gw.tar.gz", sample_file,
               chunk_size: 1_000
             )

    assert_receive {:file_rx, "GW-SZ-001", "/logs/gw.tar.gz", ^sample_file}, 2_000

    # -------------------------------------------------------------------------
    # 2. Business Channel Tests (Section 8)
    # -------------------------------------------------------------------------
    {:ok,
     %DataAsdu{
       head: %{fun_name: "GetModelResp"},
       data: %{"Models" => [%{"ModelName" => "CSG_INV-100_J_V1.00"}]}
     }} =
      ControlClient.get_model(biz_server, "GW-SZ-001")

    # Subscription + Query
    {:ok,
     %DataAsdu{
       head: %{fun_name: "DataSubsResp"},
       data: %{"Subs" => [%{"Model" => "CSG_INV-100_J_V1.00"}]}
     }} =
      ControlClient.subscribe(biz_server, "GW-SZ-001", [
        %{
          "Model" => "CSG_INV-100_J_V1.00",
          "Services" => [
            %{
              "ServiceId" => "analog",
              "Spont" => "1",
              "Period" => "60",
              "AllDev" => "1",
              "DeviceList" => [],
              "AllData" => "1",
              "DataList" => []
            }
          ]
        }
      ])

    # Data Read
    {:ok, %DataAsdu{head: %{fun_name: "DataReadResp"}, data: %{"Devices" => [dev_resp]}}} =
      ControlClient.read_data(biz_server, "GW-SZ-001", [
        %{
          "DeviceId" => "DEV-INV-1",
          "Services" => [%{"ServiceId" => "analog", "DataAll" => "1", "DataList" => []}]
        }
      ])

    assert [%{"DataList" => [%{"DataRefer" => "P_total", "Value" => "125.6"}]}] =
             dev_resp["Services"]

    # Remote Control SBO (Select -> Execute) with automatic SM2 signing
    {:ok, %DataAsdu{head: %{fun_name: "CtrlCmdResp"}, data: %{"Status" => "0"}}} =
      ControlClient.sbo_control(biz_server, "GW-SZ-001", "DEV-INV-1", "Breaker1", :yk, "1")

    # Direct Regulation (YT Direct)
    {:ok, %DataAsdu{head: %{fun_name: "CtrlCmdResp"}, data: %{"Status" => "0"}}} =
      ControlClient.direct_control(
        biz_server,
        "GW-SZ-001",
        "DEV-INV-1",
        "P_setpoint",
        :yt,
        "250.0"
      )

    # Parameter Preset -> Activate -> Read back
    {:ok, %DataAsdu{head: %{fun_name: "ParaActivateResp"}, data: %{"Status" => "0"}}} =
      ControlClient.update_parameters(biz_server, "GW-SZ-001", "DEV-INV-1", [
        %{"P_limit" => "600.0"}
      ])

    {:ok, %DataAsdu{head: %{fun_name: "ParaReadResp"}, data: %{"Devices" => [para_dev]}}} =
      ControlClient.read_parameters(biz_server, "GW-SZ-001", [
        %{
          "DeviceId" => "DEV-INV-1",
          "Services" => [%{"ServiceId" => "parameter", "DataAll" => "1", "DataList" => []}]
        }
      ])

    assert [%{"DataList" => [%{"DataRefer" => "P_limit", "Value" => "600.0"}]}] =
             para_dev["Services"]

    # Topology & History
    {:ok,
     %DataAsdu{
       head: %{fun_name: "GetTopoFileResp"},
       data: %{"FileList" => [%{"FullPathFileName" => "/topo/station1.json"}]}
     }} =
      ControlClient.get_topo_files(biz_server, "GW-SZ-001")

    {:ok,
     %DataAsdu{head: %{fun_name: "GetHisDataResp"}, data: %{"Continue" => "0", "Devices" => [_]}}} =
      ControlClient.get_history(biz_server, "GW-SZ-001", [
        %{
          "DeviceId" => "DEV-INV-1",
          "Services" => [
            %{
              "ServiceId" => "discrete",
              "StartTime" => "2026-11-30 00:00:00",
              "EndTime" => "2026-11-30 23:59:59",
              "MaxNumber" => "50"
            }
          ]
        }
      ])

    # Gateway -> Cluster proactive DevAdd + DataSpont
    biz_client = DualChannel.business(dual)

    {:ok,
     %DataAsdu{
       head: %{fun_name: "DevAddResp"},
       data: %{"Devices" => [%{"DeviceId" => "DEV-INV-2", "Status" => "0"}]}
     }} =
      Client.report_dev_add(biz_client, "GW-SZ-001", [
        %{"DeviceId" => "DEV-INV-2", "DeviceDesc" => "光伏逆变器2", "Model" => "CSG_INV-100_J_V1.00"}
      ])

    {:ok,
     %DataAsdu{head: %{fun_name: "DataSpontResp"}, data: %{"Devices" => [%{"Status" => "0"}]}}} =
      Client.report_data_spont(biz_client, "GW-SZ-001", [
        %{
          "DeviceId" => "DEV-INV-1",
          "TransCot" => "spont",
          "Services" => [
            %{
              "ServiceId" => "analog",
              "DataList" => [
                %{
                  "DataRefer" => "P_total",
                  "Value" => "130.2",
                  "TimeStamp" => "2026-11-30 12:01:00.000",
                  "Quality" => "00"
                }
              ]
            }
          ]
        }
      ])

    # Cleanup
    :ok = DualChannel.close(dual)
    :ok = ExCEP.stop_server(mgmt_server)
    :ok = ExCEP.stop_server(biz_server)
  end

  @tag :capture_log
  test "rejects gateway with mismatched SM2 key during 3-way authentication", %{
    cluster_signer: cluster_signer,
    cluster_pub: cluster_pub
  } do
    {:ok, server} =
      ExCEP.start_server(channel: :business, port: 0, signer: cluster_signer)

    port = Server.port(server)
    {_rogue_pub, rogue_priv} = SM2.generate_keypair()

    assert {:error, {:auth_failed, _}} =
             ExCEP.connect("127.0.0.1", port,
               channel: :business,
               gateway_id: "GW-ROGUE",
               signer: {SM2, private_key: rogue_priv, peer_public_key: cluster_pub},
               connect_timeout_ms: 1_500
             )

    :ok = ExCEP.stop_server(server)
  end

  test "ReconnectWorker automatically connects once server comes online", %{
    cluster_signer: cluster_signer,
    gw_signer: gw_signer
  } do
    {:ok, server} = ExCEP.start_server(channel: :business, port: 0, signer: cluster_signer)
    port = Server.port(server)
    test_pid = self()

    {:ok, worker} =
      ExCEP.start_reconnect_client(
        host: "127.0.0.1",
        port: port,
        channel: :business,
        gateway_id: "GW-RECON-1",
        signer: gw_signer,
        initial_backoff_ms: 50,
        max_backoff_ms: 200,
        on_connected: fn _client -> send(test_pid, :worker_connected) end
      )

    assert_receive :worker_connected, 2_000
    assert ReconnectWorker.connected?(worker)

    GenServer.stop(worker)
    :ok = ExCEP.stop_server(server)
  end
end
