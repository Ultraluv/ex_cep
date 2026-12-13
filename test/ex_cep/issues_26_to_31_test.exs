defmodule ExCEP.Issues26To31Test do
  use ExUnit.Case, async: false

  alias ExCEP.Cluster.Server
  alias ExCEP.Codec.{AuthAsdu, DataAsdu, Frame}
  alias ExCEP.Gateway.{Client, DualChannel, ReconnectWorker, ReportScheduler}
  alias ExCEP.Codec.Services.Business
  alias ExCEP.Telemetry
  alias ExCEP.Transport.Socket

  def handle_telemetry(event, measurements, metadata, parent) do
    send(parent, {:tel, event, measurements, metadata})
  end

  defp attach_telemetry(events) do
    id = "issues-26-31-#{System.unique_integer([:positive])}"
    :ok = :telemetry.attach_many(id, events, &__MODULE__.handle_telemetry/4, self())
    on_exit(fn -> :telemetry.detach(id) end)
    id
  end

  defp safe_stop(pid) do
    if is_pid(pid) and Process.alive?(pid) do
      try do
        GenServer.stop(pid)
      catch
        :exit, _ -> :ok
      end
    end
  end

  defmodule SilentHandler do
    @behaviour ExCEP.Cluster.Handler
    @impl true
    def init(opts), do: {:ok, opts}
    @impl true
    def handle_asdu(_asdu, _channel, _session, state), do: {:noreply, state}
  end

  defmodule CaptureSpontHandler do
    @behaviour ExCEP.Cluster.Handler
    @impl true
    def init(opts), do: {:ok, opts}

    @impl true
    def handle_asdu(
          _gw_id,
          %DataAsdu{head: %{fun_name: "DataSpont"}, data: data} = asdu,
          _channel,
          state
        ) do
      if pid = state[:test_pid], do: send(pid, {:cluster_spont, data})
      resp = Business.data_spont_resp(asdu, [%{"Status" => "0"}])
      {:reply, resp, state}
    end

    def handle_asdu(_gw_id, _asdu, _channel, state), do: {:noreply, state}
  end

  describe "ISSUE-26: Client setopts safety, params.request_timeout_ms, and conn_id/1" do
    test "uses params.request_timeout_ms as default request/3 timeout and exposes conn_id/1 and 2-arity on_connected" do
      {:ok, server} =
        Server.start_link(
          port: 0,
          channel: :business,
          require_auth: false,
          handler: SilentHandler
        )

      port = Server.port(server)
      on_exit(fn -> if Process.alive?(server), do: GenServer.stop(server) end)

      parent = self()

      {:ok, worker} =
        ReconnectWorker.start_link(
          host: "127.0.0.1",
          port: port,
          channel: :business,
          gateway_id: "GW-26",
          require_auth: false,
          request_timeout_ms: 250,
          initial_backoff_ms: 100,
          on_connected: fn client, conn_id -> send(parent, {:connected_2, client, conn_id}) end
        )

      on_exit(fn -> ReconnectWorker.close(worker) end)

      assert_receive {:connected_2, client, conn_id}, 2_000
      assert is_integer(conn_id) and conn_id > 0
      assert Client.conn_id(client) == conn_id
      assert ReconnectWorker.conn_id(worker) == conn_id

      # Without explicit timeout:, Client.request/2 uses params.request_timeout_ms (~250ms)
      asdu = Business.data_spont("GW-26", [])
      t0 = System.monotonic_time(:millisecond)
      assert {:error, :timeout} = Client.request(client, asdu)
      elapsed = System.monotonic_time(:millisecond) - t0
      assert elapsed >= 200 and elapsed < 1_500
    end

    test "does not crash with MatchError when peer closes socket immediately after AuthAsdu.Confirm" do
      {:ok, listen} =
        :gen_tcp.listen(0, [:binary, ip: {127, 0, 0, 1}, active: false, reuseaddr: true])

      {:ok, port} = :inet.port(listen)

      server_task =
        Task.async(fn ->
          {:ok, sock} = :gen_tcp.accept(listen, 2_000)
          # Receive Auth Request
          {:ok, req_wire} = :gen_tcp.recv(sock, 0, 2_000)
          {:ok, req_frame, _} = Frame.decode_next(req_wire, verify_signature: false)
          {:ok, %AuthAsdu.Request{r1: r1}} = AuthAsdu.decode(req_frame.asdu)

          # Send Auth Response (unsigned)
          {:ok, resp_bin} =
            AuthAsdu.encode(%AuthAsdu.Response{
              ip_type: :ipv4,
              ip_address: {127, 0, 0, 1},
              master_name: "M1",
              r1: r1,
              r2: AuthAsdu.random_nonce()
            })

          {:ok, wire} =
            Frame.encode(%Frame{
              gateway_id: "GW-RST",
              asdu: resp_bin,
              auth?: true,
              signed?: false
            })

          :ok = :gen_tcp.send(sock, wire)
          # Receive Confirm and immediately close socket
          {:ok, _confirm} = :gen_tcp.recv(sock, 0, 2_000)
          :gen_tcp.close(sock)
          :gen_tcp.close(listen)
        end)

      {:ok, client} =
        Client.start_link(
          host: "127.0.0.1",
          port: port,
          channel: :business,
          gateway_id: "GW-RST",
          require_auth: true
        )

      on_exit(fn -> if Process.alive?(client), do: GenServer.stop(client) end)

      # Even if peer closes right at setopts or right after, Client stays alive (no MatchError crash)
      _res = Client.connect(client)
      assert Process.alive?(client)
      Task.await(server_task, 2_000)
    end
  end

  describe "ISSUE-27: DualChannel channel-aware callbacks/terminate and ReconnectWorker client crash recovery" do
    test "DualChannel distinguishes :management and :business callbacks and emits closed on GenServer.stop" do
      attach_telemetry([[:ex_cep, :gateway, :channel, :closed]])

      {:ok, mgmt_srv} = Server.start_link(port: 0, channel: :management, require_auth: false)
      {:ok, biz_srv} = Server.start_link(port: 0, channel: :business, require_auth: false)

      on_exit(fn ->
        safe_stop(mgmt_srv)
        safe_stop(biz_srv)
      end)

      parent = self()

      {:ok, dual} =
        DualChannel.start_link(
          host: "127.0.0.1",
          management_port: Server.port(mgmt_srv),
          business_port: Server.port(biz_srv),
          gateway_id: "GW-27",
          require_auth: false,
          auto_reconnect: true,
          initial_backoff_ms: 50,
          on_channel_connected: fn ch, client, cid ->
            send(parent, {:dual_up, ch, client, cid})
          end,
          on_channel_disconnected: fn ch, reason ->
            send(parent, {:dual_down, ch, reason})
          end
        )

      assert_receive {:dual_up, :management, _mc, mcid}, 2_000
      assert_receive {:dual_up, :business, _bc, bcid}, 2_000
      assert is_integer(mcid) and is_integer(bcid)

      # GenServer.stop(dual) triggers terminate/2 closing both channels cleanly
      GenServer.stop(dual)

      assert_receive {:tel, [:ex_cep, :gateway, :channel, :closed], _, %{channel: :management}},
                     1_000

      assert_receive {:tel, [:ex_cep, :gateway, :channel, :closed], _, %{channel: :business}},
                     1_000
    end

    test "ReconnectWorker survives and restarts killed internal Client process" do
      {:ok, srv} = Server.start_link(port: 0, channel: :business, require_auth: false)
      on_exit(fn -> if Process.alive?(srv), do: GenServer.stop(srv) end)

      parent = self()

      {:ok, worker} =
        ReconnectWorker.start_link(
          host: "127.0.0.1",
          port: Server.port(srv),
          channel: :business,
          gateway_id: "GW-KILL",
          require_auth: false,
          initial_backoff_ms: 50,
          on_connected: fn client, _cid -> send(parent, {:reconnected, client}) end
        )

      on_exit(fn -> ReconnectWorker.close(worker) end)

      assert_receive {:reconnected, client1}, 2_000
      Process.exit(client1, :kill)

      assert_receive {:reconnected, client2}, 2_000
      assert client2 != client1
      assert Process.alive?(worker)
      assert ReconnectWorker.connected?(worker)
    end
  end

  describe "ISSUE-28: Malformed frame redacted raw_frame and invalid JSON decode_error" do
    test "emits redacted raw_frame on malformed wire bytes and decode_error on invalid JSON ASDU" do
      Telemetry.set_raw_frame(true)
      on_exit(fn -> Telemetry.set_raw_frame(false) end)

      attach_telemetry([[:ex_cep, :raw_frame], [:ex_cep, :frame, :decode_error]])

      {:ok, listen} =
        :gen_tcp.listen(0, [:binary, ip: {127, 0, 0, 1}, active: false, reuseaddr: true])

      {:ok, port} = :inet.port(listen)

      server_task =
        Task.async(fn ->
          {:ok, sock} = :gen_tcp.accept(listen, 2_000)

          # 1. Valid APDU header with invalid JSON payload -> decode_error
          {:ok, bad_json_wire} =
            Frame.encode(%Frame{
              gateway_id: "GW-28",
              asdu: "{not-valid-json",
              auth?: false,
              signed?: false
            })

          :ok = :gen_tcp.send(sock, bad_json_wire)
          Process.sleep(60)

          # 2. Malformed APDU frame (invalid GatewayId: all NUL bytes in 32-byte header) -> redacted raw_frame + decode_error
          bad_gw_header = <<0xEB, 0x90, 0xEB, 0x90, 0, 2, 0, 0, 0::24*8, "{}">>
          :ok = :gen_tcp.send(sock, bad_gw_header)
          Process.sleep(100)
          :gen_tcp.close(sock)
          :gen_tcp.close(listen)
        end)

      {:ok, client} =
        Client.start_link(
          host: "127.0.0.1",
          port: port,
          channel: :business,
          gateway_id: "GW-28",
          require_auth: false
        )

      on_exit(fn -> safe_stop(client) end)

      assert :ok = Client.connect(client)

      assert_receive {:tel, [:ex_cep, :frame, :decode_error], %{count: 1},
                      %{role: :gateway, gateway_id: "GW-28"}},
                     1_000

      assert_receive {:tel, [:ex_cep, :raw_frame], %{byte_size: 34},
                      %{direction: :rx, redacted?: true, bytes: :redacted}},
                     1_000

      Task.await(server_task, 2_000)
    end
  end

  describe "ISSUE-29: Socket TLS defaults (verify_peer + system CA + SNI)" do
    test "resolve_tls_options injects verify_peer, system cacerts, and SNI for hostnames while preserving verify_none" do
      opts = Socket.resolve_tls_options(~c"cluster.example.com.", [])
      assert Keyword.get(opts, :verify) == :verify_peer
      assert Keyword.get(opts, :server_name_indication) == ~c"cluster.example.com"

      if function_exported?(:public_key, :cacerts_get, 0) do
        assert Keyword.has_key?(opts, :cacerts)
      end

      override = Socket.resolve_tls_options({127, 0, 0, 1}, verify: :verify_none)
      assert Keyword.get(override, :verify) == :verify_none
      refute Keyword.has_key?(override, :server_name_indication)
    end
  end

  describe "ISSUE-30: Cluster.Server connection rejection telemetry and acceptor restart" do
    test "emits [:ex_cep, :cluster, :connection, :rejected] when max_connections reached and restarts killed acceptor" do
      attach_telemetry([[:ex_cep, :cluster, :connection, :rejected]])

      {:ok, srv} =
        Server.start_link(
          port: 0,
          channel: :business,
          require_auth: false,
          max_connections: 1,
          telemetry_context: %{cluster_tag: "edge_1"}
        )

      port = Server.port(srv)
      on_exit(fn -> if Process.alive?(srv), do: GenServer.stop(srv) end)

      {:ok, c1} =
        Client.start_link(
          host: "127.0.0.1",
          port: port,
          channel: :business,
          gateway_id: "GW-30-A",
          require_auth: false
        )

      on_exit(fn -> if Process.alive?(c1), do: GenServer.stop(c1) end)
      assert :ok = Client.connect(c1)

      # 2nd raw TCP connection exceeds max_connections: 1
      {:ok, extra} = :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false])
      on_exit(fn -> :gen_tcp.close(extra) end)

      assert_receive {:tel, [:ex_cep, :cluster, :connection, :rejected], %{count: 1},
                      %{
                        channel: :business,
                        max_connections: 1,
                        reason: :max_connections,
                        cluster_tag: "edge_1"
                      }},
                     1_000

      assert Client.connected?(c1)

      # Kill acceptor_pid -> Server survives and spawns a new acceptor
      srv_state = :sys.get_state(srv)
      old_acceptor = srv_state.acceptor_pid
      Process.exit(old_acceptor, :kill)
      Process.sleep(50)

      assert Process.alive?(srv)
      new_acceptor = :sys.get_state(srv).acceptor_pid
      assert is_pid(new_acceptor) and new_acceptor != old_acceptor
      assert Client.connected?(c1)
    end
  end

  describe "ISSUE-31: Client.state/1, per-request telemetry_context, and ReportScheduler retry loop" do
    test "Client.state/1 returns summary and request/3 merges per-request telemetry_context" do
      attach_telemetry([
        [:ex_cep, :gateway, :request, :start],
        [:ex_cep, :gateway, :request, :stop]
      ])

      {:ok, srv} =
        Server.start_link(
          port: 0,
          channel: :business,
          require_auth: false,
          handler: CaptureSpontHandler,
          handler_opts: [test_pid: self()]
        )

      on_exit(fn -> if Process.alive?(srv), do: GenServer.stop(srv) end)

      {:ok, client} =
        Client.start_link(
          host: "127.0.0.1",
          port: Server.port(srv),
          channel: :business,
          gateway_id: "GW-31",
          require_auth: false
        )

      on_exit(fn -> if Process.alive?(client), do: GenServer.stop(client) end)
      assert :ok = Client.connect(client)

      summary = Client.state(client)
      assert summary.channel == :business
      assert summary.gateway_id == "GW-31"
      assert summary.connected? == true
      assert summary.authenticated? == true
      assert is_integer(summary.conn_id)
      assert summary.pending_count == 0
      assert summary.active_pulls_count == 0

      asdu = Business.data_spont("GW-31", [])
      assert {:ok, _resp} = Client.request(client, asdu, telemetry_context: %{device_id: "m1"})

      assert_receive {:tel, [:ex_cep, :gateway, :request, :start], _,
                      %{device_id: "m1", gateway_id: "GW-31"}},
                     500

      assert_receive {:tel, [:ex_cep, :gateway, :request, :stop], _,
                      %{device_id: "m1", gateway_id: "GW-31", result: :ok}},
                     500
    end

    test "ReportScheduler queues spontaneous update during disconnect and delivers after reconnect" do
      {:ok, srv} =
        Server.start_link(
          port: 0,
          channel: :business,
          require_auth: false,
          handler: CaptureSpontHandler,
          handler_opts: [test_pid: self()]
        )

      on_exit(fn -> if Process.alive?(srv), do: GenServer.stop(srv) end)

      {:ok, client} =
        Client.start_link(
          host: "127.0.0.1",
          port: Server.port(srv),
          channel: :business,
          gateway_id: "GW-31R",
          require_auth: false
        )

      on_exit(fn -> if Process.alive?(client), do: GenServer.stop(client) end)

      parent = self()

      {:ok, sched} =
        ReportScheduler.start_link(
          client: client,
          gateway_id: "GW-31R",
          retry_interval_ms: 100,
          on_delivery: fn ev -> send(parent, {:delivery, ev}) end
        )

      on_exit(fn -> if Process.alive?(sched), do: GenServer.stop(sched) end)

      :ok = ReportScheduler.register_device(sched, "DEV-1", "Meter")

      ReportScheduler.apply_subscriptions(sched, [
        %{
          "Model" => "Meter",
          "Services" => [
            %{
              "ServiceId" => "analog",
              "AllDev" => "1",
              "AllData" => "1",
              "Spont" => "1",
              "Period" => "0"
            }
          ]
        }
      ])

      # Update while client is NOT connected -> delivery fails, queued for retry
      :ok = ReportScheduler.update_point(sched, "DEV-1", "analog", "Va", 220.5)
      assert_receive {:delivery, %{status: :error, device_id: "DEV-1"}}, 1_000
      assert ReportScheduler.retry_queue_size(sched) == 1

      # Now connect client and notify scheduler -> queued point is delivered and confirmed!
      assert :ok = Client.connect(client)
      :ok = ReportScheduler.notify_connected(sched)

      assert_receive {:cluster_spont, %{"Devices" => [%{"DeviceId" => "DEV-1"}]}}, 1_000
      assert_receive {:delivery, %{status: :ok, device_id: "DEV-1"}}, 1_000
      assert ReportScheduler.retry_queue_size(sched) == 0
    end
  end
end
