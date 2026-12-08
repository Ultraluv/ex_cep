defmodule ExCEP.EdgeCasesTest do
  use ExUnit.Case, async: false

  alias ExCEP.Cluster.Server
  alias ExCEP.Codec.DataAsdu
  alias ExCEP.Codec.Services.{Common, Management}
  alias ExCEP.Crypto.SM2

  alias ExCEP.Gateway.{
    Client,
    DualChannel,
    FileTransfer,
    ReconnectWorker,
    ReportScheduler,
    SubscriptionManager
  }

  alias ExCEP.Model
  alias ExCEP.Model.{Point, Service}

  describe "SubscriptionManager defensive parsing" do
    test "handles malformed DataList, DeviceList, query_subs, and huge Period without crashing" do
      mgr = SubscriptionManager.new()

      {mgr, resp} =
        SubscriptionManager.apply_subscriptions(mgr, [
          %{
            "Model" => "M1",
            "Services" => [
              %{
                "ServiceId" => "analog",
                "AllDev" => "0",
                "AllData" => "0",
                "Spont" => "1",
                "Period" => "999999999999",
                "DeviceList" => "not-a-list",
                "DataList" => nil
              },
              %{
                "ServiceId" => "discrete",
                "AllDev" => "1",
                "AllData" => "1",
                "Spont" => "1",
                "Period" => "10abc"
              },
              "invalid-service-entry"
            ]
          },
          "invalid-sub-entry"
        ])

      assert length(resp) == 2
      rule = SubscriptionManager.resolve(mgr, "M1", "discrete", "D1")
      assert rule.period_sec == 0

      {mgr, _} =
        SubscriptionManager.apply_subscriptions(mgr, [
          %{
            "Model" => "M1",
            "Services" => [
              %{
                "ServiceId" => "analog",
                "AllDev" => "1",
                "AllData" => "1",
                "Spont" => "1",
                "Period" => "999999999999"
              }
            ]
          }
        ])

      capped = SubscriptionManager.resolve(mgr, "M1", "analog", "D1")
      assert capped.period_sec == 4_294_967

      # Malformed query_subscriptions inputs
      assert SubscriptionManager.query_subscriptions(mgr, "not-a-list") == []

      assert [
               %{"Model" => "M1", "Services" => []}
             ] =
               SubscriptionManager.query_subscriptions(mgr, [
                 "bad",
                 %{
                   "Model" => "M1",
                   "Services" => [
                     "bad-svc",
                     %{"ServiceId" => "analog", "AllDev" => "0", "DeviceList" => nil}
                   ]
                 }
               ])
    end
  end

  describe "ReportScheduler timer cap and deadband filtering" do
    test "huge Period does not crash ReportScheduler and deadband filters small drifts" do
      test_pid = self()

      defmodule DeadbandClusterHandler do
        @behaviour ExCEP.Cluster.Handler
        @impl true
        def init(opts), do: {:ok, opts}

        @impl true
        def handle_asdu(_gw_id, asdu, _channel, state) do
          if asdu.head.fun_name == "DataSpont" do
            send(Keyword.fetch!(state, :test_pid), {:spont, asdu.data})
          end

          {:noreply, state}
        end
      end

      {:ok, server} =
        Server.start_link(
          port: 0,
          channel: :business,
          require_auth: false,
          handler: DeadbandClusterHandler,
          handler_opts: [test_pid: test_pid]
        )

      port = Server.port(server)
      {:ok, client} = ExCEP.connect("127.0.0.1", port, gateway_id: "GW-DB", require_auth: false)

      model = %Model{
        model: "CSG_METER_J_V1.00",
        services: [
          %Service{
            service_id: "analog",
            dos: [
              %Point{
                ld_name: "MEAS",
                ln_type: "MMXU",
                ln_inst: "1",
                do_name: "Ua",
                deadzonetype: "1",
                deadzoneval: "5.0"
              }
            ]
          }
        ]
      }

      {:ok, sched} =
        ReportScheduler.start_link(client: client, gateway_id: "GW-DB")

      :ok = ReportScheduler.register_model(sched, model)
      :ok = ReportScheduler.register_device(sched, "DEV-1", "CSG_METER_J_V1.00")

      # Apply subscription with huge Period (must NOT crash Process.send_after)
      _resp =
        ReportScheduler.apply_subscriptions(sched, [
          %{
            "Model" => "CSG_METER_J_V1.00",
            "Services" => [
              %{
                "ServiceId" => "analog",
                "AllDev" => "1",
                "AllData" => "1",
                "Spont" => "1",
                "Period" => "99999999999"
              }
            ]
          }
        ])

      assert Process.alive?(sched)

      # First value always reports
      :ok = ReportScheduler.update_point(sched, "DEV-1", "analog", "MEAS.MMXU.1.Ua", 220.0)

      assert_receive {:spont,
                      %{
                        "Devices" => [%{"Services" => [%{"DataList" => [%{"Value" => "220.0"}]}]}]
                      }},
                     1_000

      # Small drift within deadband (220.0 -> 222.0 -> 224.0) should NOT report
      :ok = ReportScheduler.update_point(sched, "DEV-1", "analog", "MEAS.MMXU.1.Ua", 222.0)
      :ok = ReportScheduler.update_point(sched, "DEV-1", "analog", "MEAS.MMXU.1.Ua", 224.0)
      refute_receive {:spont, _}, 150

      # Cumulative drift >= 5.0 from last reported (220.0 -> 225.5) MUST report
      :ok = ReportScheduler.update_point(sched, "DEV-1", "analog", "MEAS.MMXU.1.Ua", 225.5)

      assert_receive {:spont,
                      %{
                        "Devices" => [%{"Services" => [%{"DataList" => [%{"Value" => "225.5"}]}]}]
                      }},
                     1_000

      GenServer.stop(sched)
      Client.close(client)
      Server.stop(server)
    end
  end

  describe "FileTransfer boundary checks" do
    test "0-byte file caps declared_limit to 0, non-numeric FileSegNo reports unexpected_seg_no, and init_pull_state rejects oversized files" do
      oversized_resp =
        Common.file_get_resp(
          Common.file_get("GW-1", "/big.bin", cmd_id: "1"),
          :ok,
          file_crc: "00000000",
          file_size: 999_999_999,
          modify_time: "2026-01-01 00:00:00"
        )

      assert {:error, {:file_too_large, 999_999_999, 1024}} =
               FileTransfer.init_pull_state("/big.bin", oversized_resp, max_bytes: 1024)

      empty_resp =
        Common.file_get_resp(
          Common.file_get("GW-1", "/empty.bin", cmd_id: "2"),
          :ok,
          file_crc: "00000000",
          file_size: 0,
          modify_time: "2026-01-01 00:00:00"
        )

      {:ok, xfer} = FileTransfer.init_pull_state("/empty.bin", empty_resp)

      # Non-empty segment for 0-byte file is immediately rejected
      non_empty_seg = Common.file_data_trans("GW-1", "2", 1, "x", false)

      assert {:error, :file_format_error, {:file_too_large, 1, 0}} =
               FileTransfer.append_segment(xfer, non_empty_seg)

      # Non-numeric FileSegNo returns :unexpected_seg_no (not :invalid_base64)
      bad_seg = %DataAsdu{
        head: %{fun_name: "FileDataTrans", mid: "1", node_id: "GW-1"},
        data: %{"CmdId" => "2", "FileSegNo" => "abc", "Content" => "", "Continue" => "0"}
      }

      assert {:error, :data_format_error, {:unexpected_seg_no, "abc", 1}} =
               FileTransfer.append_segment(xfer, bad_seg)

      # Empty segment succeeds
      ok_empty_seg = Common.file_data_trans("GW-1", "2", 1, <<>>, false)
      assert {:done, <<>>} = FileTransfer.append_segment(xfer, ok_empty_seg)
    end
  end

  describe "Cluster.Server max_connections and per-gateway signer_resolver" do
    test "enforces max_connections option including unauthenticated TCP sockets" do
      {:ok, server} = Server.start_link(port: 0, channel: :business, max_connections: 1)
      port = Server.port(server)

      # Open 1 unauthenticated raw TCP socket (never sends AuthReq)
      {:ok, sock1} = :gen_tcp.connect(~c"127.0.0.1", port, [:binary, active: false], 2_000)
      Process.sleep(50)

      # Second TCP socket should be rejected immediately by max_connections: 1
      {:ok, sock2} = :gen_tcp.connect(~c"127.0.0.1", port, [:binary, active: false], 2_000)
      assert {:error, :closed} = :gen_tcp.recv(sock2, 0, 1_000)

      :gen_tcp.close(sock1)
      :gen_tcp.close(sock2)
      Server.stop(server)
    end

    test "supports per-gateway SM2 public keys via signer_resolver" do
      {cluster_pub, cluster_priv} = SM2.generate_keypair()
      {gw1_pub, gw1_priv} = SM2.generate_keypair()
      {gw2_pub, gw2_priv} = SM2.generate_keypair()
      {_rogue_pub, rogue_priv} = SM2.generate_keypair()

      keys = %{"GW-A" => gw1_pub, "GW-B" => gw2_pub}

      resolver = fn gw_id ->
        case Map.fetch(keys, gw_id) do
          {:ok, peer_pub} ->
            {:ok, {SM2, private_key: cluster_priv, peer_public_key: peer_pub}}

          :error ->
            {:error, :unknown_gateway}
        end
      end

      {:ok, server} =
        Server.start_link(
          port: 0,
          channel: :management,
          require_auth: true,
          signer_resolver: resolver
        )

      port = Server.port(server)

      {:ok, c1} =
        ExCEP.connect("127.0.0.1", port,
          channel: :management,
          gateway_id: "GW-A",
          signer: {SM2, private_key: gw1_priv, peer_public_key: cluster_pub}
        )

      {:ok, c2} =
        ExCEP.connect("127.0.0.1", port,
          channel: :management,
          gateway_id: "GW-B",
          signer: {SM2, private_key: gw2_priv, peer_public_key: cluster_pub}
        )

      # Unknown gateway is rejected
      assert {:error, _} =
               ExCEP.connect("127.0.0.1", port,
                 channel: :management,
                 gateway_id: "GW-UNKNOWN",
                 signer: {SM2, private_key: rogue_priv, peer_public_key: cluster_pub}
               )

      Process.sleep(50)
      assert Enum.sort(Server.list_gateways(server)) == ["GW-A", "GW-B"]

      # Verify signed requests work on both gateways with their respective signers
      assert {:ok, %DataAsdu{head: %{fun_name: "TimeReadResp"}}} =
               Server.request(server, "GW-A", Management.time_read_req("GW-A"))

      assert {:ok, %DataAsdu{head: %{fun_name: "TimeReadResp"}}} =
               Server.request(server, "GW-B", Management.time_read_req("GW-B"))

      Client.close(c1)
      Client.close(c2)
      Server.stop(server)
    end
  end

  describe "DualChannel status & auto_reconnect and ReconnectWorker.close/1" do
    test "DualChannel auto_reconnect connects both channels and reports connected?/channel_status" do
      {:ok, mgmt_srv} = Server.start_link(port: 0, channel: :management, require_auth: false)
      {:ok, biz_srv} = Server.start_link(port: 0, channel: :business, require_auth: false)

      {:ok, dual} =
        DualChannel.start_link(
          host: "127.0.0.1",
          management_port: Server.port(mgmt_srv),
          business_port: Server.port(biz_srv),
          gateway_id: "GW-DUAL-AR",
          require_auth: false,
          auto_reconnect: true,
          initial_backoff_ms: 50
        )

      # Wait for both channels to auto-connect
      wait_until(fn -> DualChannel.connected?(dual) end, 2_000)

      assert DualChannel.connected?(dual)
      assert %{management: true, business: true} = DualChannel.channel_status(dual)

      assert :ok = DualChannel.close(dual)
      refute DualChannel.connected?(dual)

      GenServer.stop(dual)
      Server.stop(mgmt_srv)
      Server.stop(biz_srv)
    end

    test "ReconnectWorker.close/1 stops cleanly and connected?/1 stays responsive" do
      {:ok, worker} =
        ReconnectWorker.start_link(
          host: "127.0.0.1",
          port: 1,
          gateway_id: "GW-RW-CLOSE",
          initial_backoff_ms: 500
        )

      refute ReconnectWorker.connected?(worker)
      assert :ok = ReconnectWorker.close(worker)
      refute Process.alive?(worker)
    end
  end

  defp wait_until(fun, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_until(fun, deadline)
  end

  defp do_wait_until(fun, deadline) do
    if fun.() do
      :ok
    else
      if System.monotonic_time(:millisecond) >= deadline do
        flunk("Timed out waiting for condition")
      else
        Process.sleep(20)
        do_wait_until(fun, deadline)
      end
    end
  end
end
