defmodule ExCEP.AdvancedServicesTest do
  use ExUnit.Case, async: false

  alias ExCEP.Cluster.{ControlClient, ManagementClient, Server}
  alias ExCEP.Codec.DataAsdu
  alias ExCEP.Common.AlarmEvent
  alias ExCEP.Crypto.SM2
  alias ExCEP.Gateway.{Client, ReportScheduler}

  setup do
    {c_pub, c_priv} = SM2.generate_keypair()
    {g_pub, g_priv} = SM2.generate_keypair()

    cluster_signer = {SM2, private_key: c_priv, peer_public_key: g_pub}
    gw_signer = {SM2, private_key: g_priv, peer_public_key: c_pub}

    {:ok, cluster_signer: cluster_signer, gw_signer: gw_signer}
  end

  test "FileGet pull (multi-chunk + missing file) and Cluster->Gateway FileSend push", %{
    cluster_signer: c_signer,
    gw_signer: g_signer
  } do
    large_blob = :crypto.strong_rand_bytes(40_000)

    {:ok, server} = ExCEP.start_server(channel: :business, port: 0, signer: c_signer)
    port = Server.port(server)

    {:ok, gw} =
      ExCEP.connect("127.0.0.1", port,
        channel: :business,
        gateway_id: "GW-FT-01",
        signer: g_signer,
        handler_opts: [
          gateway_id: "GW-FT-01",
          files: %{"/models/large.bin" => large_blob}
        ]
      )

    Process.sleep(50)

    # Multi-chunk pull (> 16KB default chunk size => 3 chunks)
    assert {:ok, ^large_blob} = ExCEP.pull_file(server, "GW-FT-01", "/models/large.bin")

    # Missing file returns ErrorCode "4" (file-no-exist)
    assert {:error, {:file_get_rejected, %{"Status" => "1", "ErrorCode" => "4"}}} =
             ExCEP.pull_file(server, "GW-FT-01", "/models/does_not_exist.json")

    # Cluster -> Gateway push, then pull back to verify
    pushed = :crypto.strong_rand_bytes(5_000)
    assert :ok = ExCEP.push_file(server, "GW-FT-01", "/cfg/new.dat", pushed, chunk_size: 1_500)
    assert {:ok, ^pushed} = ExCEP.pull_file(server, "GW-FT-01", "/cfg/new.dat")

    :ok = ExCEP.disconnect(gw)
    :ok = ExCEP.stop_server(server)
  end

  test "ReportScheduler pushes spontaneous changes and periodic snapshots", %{
    cluster_signer: c_signer,
    gw_signer: g_signer
  } do
    test_pid = self()

    {:ok, server} =
      ExCEP.start_server(
        channel: :business,
        port: 0,
        signer: c_signer,
        handler_opts: [
          on_asdu: fn _gw, asdu, _ch ->
            if asdu.head.fun_name == "DataSpont", do: send(test_pid, {:spont, asdu})
          end
        ]
      )

    {:ok, gw} =
      ExCEP.connect("127.0.0.1", Server.port(server),
        channel: :business,
        gateway_id: "GW-SCH-01",
        signer: g_signer
      )

    {:ok, sched} =
      ReportScheduler.start_link(client: gw, gateway_id: "GW-SCH-01")

    :ok = ReportScheduler.register_device(sched, "INV-1", "ModelINV")

    _resp =
      ReportScheduler.apply_subscriptions(sched, [
        %{
          "Model" => "ModelINV",
          "Services" => [
            %{
              "ServiceId" => "analog",
              "Spont" => "1",
              "Period" => "60",
              "AllDev" => "1",
              "DeviceList" => [],
              "AllData" => "0",
              "DataList" => ["P_out"]
            }
          ]
        }
      ])

    # Unsubscribed point should NOT trigger spontaneous upload
    :ok = ReportScheduler.update_point(sched, "INV-1", "analog", "Q_out", "10.0")
    refute_receive {:spont, _}, 150

    # Subscribed point triggers immediate spontaneous upload
    :ok = ReportScheduler.update_point(sched, "INV-1", "analog", "P_out", "88.5")

    assert_receive {:spont,
                    %DataAsdu{
                      head: %{cot: :spontaneous},
                      data: %{
                        "Devices" => [
                          %{
                            "DeviceId" => "INV-1",
                            "TransCot" => "spont",
                            "Services" => [
                              %{"DataList" => [%{"DataRefer" => "P_out", "Value" => "88.5"}]}
                            ]
                          }
                        ]
                      }
                    }},
                   1_000

    # Periodic flush uploads with TransCot "peroid" (Table 112)
    :ok = ReportScheduler.flush_periodic(sched, "INV-1", "analog")

    assert_receive {:spont,
                    %DataAsdu{
                      head: %{cot: :periodic},
                      data: %{"Devices" => [%{"DeviceId" => "INV-1", "TransCot" => "peroid"}]}
                    }},
                   1_000

    GenServer.stop(sched)
    :ok = ExCEP.disconnect(gw)
    :ok = ExCEP.stop_server(server)
  end

  @doc false
  def handle_test_telemetry(event, _meas, meta, test_pid) do
    send(test_pid, {:tel, event, meta})
  end

  test "SBO control and Parameter preset edge cases + telemetry + auto-compression", %{
    cluster_signer: c_signer,
    gw_signer: g_signer
  } do
    test_pid = self()
    handler_id = "test-telemetry-#{System.unique_integer([:positive])}"

    :ok =
      :telemetry.attach_many(
        handler_id,
        [[:ex_cep, :cluster, :control, :executed], [:ex_cep, :frame, :sent]],
        &__MODULE__.handle_test_telemetry/4,
        test_pid
      )

    on_exit(fn -> :telemetry.detach(handler_id) end)

    # Large model list triggers auto deflate compression (> 1024 bytes)
    many_models =
      for i <- 1..30 do
        %{
          "ModelName" => "CSG_DEV_MODEL_#{i}_V1.00",
          "ModifyTime" => "2026-11-30 12:00:00",
          "FullPathFileName" => "/models/model_#{i}.json",
          "FileCrc" => "0x12345678"
        }
      end

    {:ok, server} =
      ExCEP.start_server(
        channel: :business,
        port: 0,
        signer: c_signer,
        compress: :auto,
        compress_threshold_bytes: 512
      )

    {:ok, gw} =
      ExCEP.connect("127.0.0.1", Server.port(server),
        channel: :business,
        gateway_id: "GW-EDGE-01",
        signer: g_signer,
        compress: :auto,
        compress_threshold_bytes: 512,
        handler_opts: [gateway_id: "GW-EDGE-01", models: many_models]
      )

    Process.sleep(50)

    # Auto-compressed GetModelResp roundtrip
    {:ok, %DataAsdu{head: %{fun_name: "GetModelResp"}, data: %{"Models" => models_rx}}} =
      ControlClient.get_model(server, "GW-EDGE-01")

    assert length(models_rx) == 30

    assert_receive {:tel, [:ex_cep, :frame, :sent],
                    %{fun_name: "GetModelResp", compressed?: true}},
                   1_000

    # SBO edge cases: duplicate select rejected, cancel releases lock
    {:ok, %DataAsdu{data: %{"Status" => "0"}}} =
      ControlClient.send_control(server, "GW-EDGE-01", "D1", "CB1", :yk_select, "1")

    {:ok, %DataAsdu{data: %{"Status" => "1"}}} =
      ControlClient.send_control(server, "GW-EDGE-01", "D1", "CB1", :yk_select, "1")

    {:ok, %DataAsdu{data: %{"Status" => "0"}}} =
      ControlClient.send_control(server, "GW-EDGE-01", "D1", "CB1", :yk_cancel, "1")

    assert_receive {:tel, [:ex_cep, :cluster, :control, :executed],
                    %{ctrl_type: :yk_cancel, status: :ok}},
                   1_000

    # Parameter preset edge cases: duplicate preset rejected, bad set_id returns "6", cancel works
    {:ok, %DataAsdu{data: %{"Status" => "0"}}} =
      ControlClient.preset_parameters(server, "GW-EDGE-01", "D1", "100", [%{"P1" => "10"}])

    {:ok, %DataAsdu{data: %{"Status" => "1"}}} =
      ControlClient.preset_parameters(server, "GW-EDGE-01", "D1", "101", [%{"P1" => "20"}])

    {:ok, %DataAsdu{data: %{"Status" => "1", "ErrorCode" => "6"}}} =
      ControlClient.activate_parameters(server, "GW-EDGE-01", "D1", "999")

    {:ok, %DataAsdu{data: %{"Status" => "0"}}} =
      ControlClient.cancel_parameters(server, "GW-EDGE-01", "D1", "100")

    :ok = ExCEP.disconnect(gw)
    :ok = ExCEP.stop_server(server)
  end

  test "AlarmEvent tables (46/47/65/91), Gateway FileGet upgrade download, upgrade result, and Log Recall (7.7)",
       %{cluster_signer: c_signer, gw_signer: g_signer} do
    # 1. AlarmEvent codes across all 4 tables
    assert {:ok, %{event: :sys_cpu_high, severity: :normal}} = AlarmEvent.decode("1001")
    assert {:ok, %{event: :sys_temp_low_recovered, severity: :normal}} = AlarmEvent.decode("3004")
    assert {:ok, %{event: :con_fault, severity: :critical}} = AlarmEvent.decode("4007")
    assert {:ok, %{event: :app_abnormal_restart, severity: :critical}} = AlarmEvent.decode("5005")
    assert AlarmEvent.encode(:con_abnormal_restart) == "4006"

    # Management alarm builders accept atom AlarmEvent names and auto-fill default Msg when nil
    sys_a = ExCEP.Codec.Services.Management.sys_alarm("GW-01", :sys_cpu_high)
    assert sys_a.data["Event"] == "1001"
    assert sys_a.data["Msg"] == "cpu利用率超过阀值"

    con_a = ExCEP.Codec.Services.Management.con_alarm("GW-01", "c1", :con_abnormal_restart)
    assert con_a.data["Event"] == "4006"
    assert con_a.data["Msg"] == "容器异常重启"

    app_a = ExCEP.Codec.Services.Management.app_alarm("GW-01", "c1", "a1", :app_abnormal_restart)
    assert app_a.data["Event"] == "5005"
    assert app_a.data["Msg"] == "应用异常重启"

    # Table 45: Data/Msg capped at 256 characters (UTF-8 safe)
    long_msg = String.duplicate("警", 300)
    capped = ExCEP.Codec.Services.Management.sys_alarm("GW-01", :sys_cpu_high, long_msg)
    assert String.length(capped.data["Msg"]) == 256

    test_pid = self()
    firmware_pkg = :crypto.strong_rand_bytes(22_000)
    gw_log_tgz = :crypto.strong_rand_bytes(4_096)

    {:ok, server} =
      ExCEP.start_server(
        channel: :management,
        port: 0,
        signer: c_signer,
        handler_opts: [
          files: %{"/firmware/gw_v2.tar.gz" => firmware_pkg},
          on_asdu: fn gw_id, asdu, _ch ->
            send(test_pid, {:mgmt_rx, gw_id, asdu.head.fun_name, asdu.data})
          end
        ]
      )

    {:ok, gw} =
      ExCEP.connect("127.0.0.1", Server.port(server),
        channel: :management,
        gateway_id: "GW-UPG-01",
        signer: g_signer,
        handler_opts: [
          gateway_id: "GW-UPG-01",
          files: %{"/var/log/device.tar.gz" => gw_log_tgz},
          log_files: %{device: "/var/log/device.tar.gz"}
        ]
      )

    Process.sleep(50)

    # 2. Full Section 7.4.1 Device Upgrade workflow:
    # Cluster sends DeviceUpdateReq -> Gateway pulls package via FileGet -> Gateway reports DeviceUpdateResult
    {:ok, %DataAsdu{head: %{fun_name: "DeviceUpdateResp"}, data: %{"Status" => "0"}}} =
      ManagementClient.device_update(
        server,
        "GW-UPG-01",
        "upg-job-42",
        "V2.0.0",
        "3",
        %{"Name" => "gw_v2.tar.gz", "Path" => "/firmware/gw_v2.tar.gz", "Size" => "22"}
      )

    assert {:ok, ^firmware_pkg} = Client.pull_file(gw, "/firmware/gw_v2.tar.gz")
    assert :ok = Client.report_device_update_result(gw, "GW-UPG-01", "upg-job-42", :ok)

    assert_receive {:mgmt_rx, "GW-UPG-01", "DeviceUpdateResult",
                    %{"JobId" => "upg-job-42", "Status" => "0"}},
                   1_000

    # 3. Full Section 7.7 Log Recall workflow:
    # Cluster sends DeviceGetLogReq -> receives File path -> pulls log tar.gz via FileGet
    {:ok,
     %DataAsdu{
       head: %{fun_name: "DeviceGetLogResp"},
       data: %{"Status" => "0", "File" => %{"Path" => log_path}}
     }} =
      ManagementClient.device_get_log(server, "GW-UPG-01")

    assert log_path == "/var/log/device.tar.gz"
    assert {:ok, ^gw_log_tgz} = ExCEP.pull_file(server, "GW-UPG-01", log_path)

    :ok = ExCEP.disconnect(gw)
    :ok = ExCEP.stop_server(server)
  end

  @tag :capture_log
  test "OTP fault isolation, duplicate gateway_id takeover, unsigned control rejection, and FileSegNo check",
       %{cluster_signer: c_signer, gw_signer: g_signer} do
    # 1. FileSegNo out-of-order rejection
    xfer = %{chunks: [], next_seg_no: 1, crc: "0x00000000", size: "0"}

    bad_seg =
      ExCEP.Codec.Services.Common.file_data_trans("GW-1", "1", 2, "abc", false)

    assert {:error, :data_format_error, {:unexpected_seg_no, "2", 1}} =
             ExCEP.Gateway.FileTransfer.append_segment(xfer, bad_seg)

    # 2. Server fault isolation: killing one Session does NOT crash Server or other gateways
    {:ok, server} = ExCEP.start_server(channel: :business, port: 0, signer: c_signer)
    port = Server.port(server)

    {:ok, gw1} =
      ExCEP.connect("127.0.0.1", port,
        channel: :business,
        gateway_id: "GW-ISO-1",
        signer: g_signer
      )

    {:ok, gw2} =
      ExCEP.connect("127.0.0.1", port,
        channel: :business,
        gateway_id: "GW-ISO-2",
        signer: g_signer
      )

    Process.sleep(50)

    {:ok, sess1} = Server.get_session(server, "GW-ISO-1")
    Process.exit(sess1, :kill)
    Process.sleep(50)

    assert Process.alive?(server)
    assert "GW-ISO-2" in ExCEP.list_gateways(server)
    refute "GW-ISO-1" in ExCEP.list_gateways(server)

    # 3. Duplicate gateway_id takeover closes stale session cleanly
    {:ok, old_sess2} = Server.get_session(server, "GW-ISO-2")

    {:ok, gw2_new} =
      ExCEP.connect("127.0.0.1", port,
        channel: :business,
        gateway_id: "GW-ISO-2",
        signer: g_signer
      )

    Process.sleep(50)

    {:ok, new_sess2} = Server.get_session(server, "GW-ISO-2")
    assert new_sess2 != old_sess2
    refute Process.alive?(old_sess2)

    # 4. Unsigned CtrlCmd rejected by Gateway when sign_control: true & signer configured
    assert {:error, :timeout} =
             ControlClient.direct_control(server, "GW-ISO-2", "D1", "CB1", :yk, "1",
               signed?: false,
               timeout: 200
             )

    :ok = ExCEP.disconnect(gw1)
    :ok = ExCEP.disconnect(gw2)
    :ok = ExCEP.disconnect(gw2_new)
    :ok = ExCEP.stop_server(server)
  end
end
