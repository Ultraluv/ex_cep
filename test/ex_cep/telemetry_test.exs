defmodule ExCEP.TelemetryTest do
  use ExUnit.Case, async: false

  alias ExCEP.Cluster.Server
  alias ExCEP.Codec.DataAsdu
  alias ExCEP.Codec.Services.Business
  alias ExCEP.Crypto.SM2
  alias ExCEP.Gateway.{Client, ReconnectWorker}

  defmodule TestClusterHandler do
    @behaviour ExCEP.Cluster.Handler

    @impl true
    def init(opts) do
      {:ok, %{responder: Keyword.fetch!(opts, :responder)}}
    end

    @impl true
    def handle_asdu(gw_id, asdu, channel, %{responder: responder} = state) do
      case responder.(gw_id, asdu, channel) do
        {:reply, resp} -> {:reply, resp, state}
        :noreply -> {:noreply, state}
      end
    end
  end

  @doc false
  def forward_event(event, measurements, metadata, pid) do
    send(pid, {:telemetry_event, event, measurements, metadata})
  end

  defp wait_for_session(server, gw_id, retries \\ 20) do
    case Server.get_session(server, gw_id) do
      {:ok, sess} ->
        {:ok, sess}

      {:error, :not_connected} when retries > 0 ->
        Process.sleep(15)
        wait_for_session(server, gw_id, retries - 1)

      other ->
        other
    end
  end

  setup do
    handler_id = "telemetry-test-#{System.unique_integer([:positive])}"
    test_pid = self()

    events = [
      [:ex_cep, :gateway, :connect, :start],
      [:ex_cep, :gateway, :connect, :stop],
      [:ex_cep, :gateway, :reconnect, :scheduled],
      [:ex_cep, :gateway, :channel, :ready],
      [:ex_cep, :gateway, :channel, :closed],
      [:ex_cep, :gateway, :request, :start],
      [:ex_cep, :gateway, :request, :stop],
      [:ex_cep, :gateway, :response, :unmatched],
      [:ex_cep, :gateway, :report, :sent]
    ]

    :ok =
      :telemetry.attach_many(
        handler_id,
        events,
        &__MODULE__.forward_event/4,
        test_pid
      )

    on_exit(fn -> :telemetry.detach(handler_id) end)

    {cluster_pub, cluster_priv} = SM2.generate_keypair()
    {gw_pub, gw_priv} = SM2.generate_keypair()

    {:ok,
     cluster_signer: {SM2, private_key: cluster_priv, peer_public_key: gw_pub},
     gw_signer: {SM2, private_key: gw_priv, peer_public_key: cluster_pub}}
  end

  defp closed_port do
    {:ok, sock} = :gen_tcp.listen(0, [:binary, active: false, reuseaddr: true])
    {:ok, port} = :inet.port(sock)
    :gen_tcp.close(sock)
    port
  end

  test "connect span distinguishes TCP failure vs auth rejection with normalized reason", %{
    cluster_signer: cluster_signer
  } do
    # 1. TCP connect failure on closed port
    dead_port = closed_port()

    {:ok, tcp_client} =
      Client.start_link(
        host: "127.0.0.1",
        port: dead_port,
        channel: :management,
        gateway_id: "GW-TCP-FAIL",
        connect_timeout_ms: 500,
        require_auth: true
      )

    assert {:error, _} = Client.connect(tcp_client)

    assert_receive {:telemetry_event, [:ex_cep, :gateway, :connect, :stop], %{duration: duration},
                    %{
                      stage: :tcp_connect,
                      result: :error,
                      status: :error,
                      reason: :econnrefused,
                      channel: :management,
                      gateway_id: "GW-TCP-FAIL",
                      host: "127.0.0.1",
                      port: ^dead_port
                    }}

    assert is_integer(duration) and duration >= 0
    GenServer.stop(tcp_client)

    # 2. Auth rejection (mismatched SM2 keypair -> Cluster rejects signature and closes)
    {:ok, server} =
      ExCEP.start_server(
        channel: :business,
        port: 0,
        master_name: "CSG-Auth-Test",
        signer: cluster_signer
      )

    port = Server.port(server)
    {wrong_pub, wrong_priv} = SM2.generate_keypair()
    bad_gw_signer = {SM2, private_key: wrong_priv, peer_public_key: wrong_pub}

    {:ok, auth_client} =
      Client.start_link(
        host: "127.0.0.1",
        port: port,
        channel: :business,
        gateway_id: "GW-AUTH-FAIL",
        signer: bad_gw_signer,
        connect_timeout_ms: 1_000,
        require_auth: true
      )

    assert {:error, {:auth_failed, _}} = Client.connect(auth_client)

    assert_receive {:telemetry_event, [:ex_cep, :gateway, :connect, :stop], %{duration: auth_dur},
                    %{
                      stage: :auth,
                      result: :error,
                      status: :error,
                      reason: reason,
                      channel: :business,
                      gateway_id: "GW-AUTH-FAIL",
                      host: "127.0.0.1",
                      port: ^port
                    } = stop_meta}

    assert is_integer(auth_dur) and auth_dur >= 0
    assert is_atom(reason) and reason != nil
    refute Map.has_key?(stop_meta, :raw)
    refute Map.has_key?(stop_meta, :signer)

    GenServer.stop(auth_client)
    GenServer.stop(server)
  end

  test "ReconnectWorker emits reconnect scheduled telemetry with exponential backoff and recovers",
       %{cluster_signer: cluster_signer, gw_signer: gw_signer} do
    # First reserve an ephemeral port that is currently closed so reconnect fails twice
    dead_port = closed_port()

    {:ok, worker} =
      ReconnectWorker.start_link(
        host: "127.0.0.1",
        port: dead_port,
        channel: :business,
        gateway_id: "GW-RECONN",
        signer: gw_signer,
        connect_timeout_ms: 300,
        initial_backoff_ms: 40,
        max_backoff_ms: 120
      )

    assert_receive {:telemetry_event, [:ex_cep, :gateway, :reconnect, :scheduled],
                    %{delay_ms: 40},
                    %{
                      channel: :business,
                      gateway_id: "GW-RECONN",
                      attempt: 1,
                      reason: :econnrefused
                    }},
                   1_000

    assert_receive {:telemetry_event, [:ex_cep, :gateway, :reconnect, :scheduled],
                    %{delay_ms: 80},
                    %{
                      channel: :business,
                      gateway_id: "GW-RECONN",
                      attempt: 2,
                      reason: :econnrefused
                    }},
                   1_000

    # Start server on that port (or verify recovery after passive disconnect)
    GenServer.stop(worker)

    # Now verify passive disconnect triggers reconnect scheduled + successful connect span
    {:ok, server} =
      ExCEP.start_server(
        channel: :business,
        port: 0,
        master_name: "CSG-Reconn-Test",
        signer: cluster_signer
      )

    port = Server.port(server)
    test_pid = self()

    {:ok, worker2} =
      ReconnectWorker.start_link(
        host: "127.0.0.1",
        port: port,
        channel: :business,
        gateway_id: "GW-RECONN-2",
        signer: gw_signer,
        initial_backoff_ms: 50,
        max_backoff_ms: 200,
        on_connected: fn _client -> send(test_pid, :reconn_connected) end
      )

    assert_receive :reconn_connected, 2_000

    assert_receive {:telemetry_event, [:ex_cep, :gateway, :connect, :stop], %{duration: _},
                    %{
                      stage: :auth,
                      result: :ok,
                      status: :ok,
                      reason: nil,
                      channel: :business,
                      gateway_id: "GW-RECONN-2",
                      port: ^port
                    }},
                   1_000

    # Kick the gateway session from the cluster side to trigger passive disconnect
    {:ok, sess} = wait_for_session(server, "GW-RECONN-2")
    GenServer.stop(sess, :normal)

    assert_receive {:telemetry_event, [:ex_cep, :gateway, :reconnect, :scheduled],
                    %{delay_ms: 50},
                    %{
                      channel: :business,
                      gateway_id: "GW-RECONN-2",
                      attempt: 1,
                      reason: :closed
                    }},
                   1_000

    assert_receive :reconn_connected, 2_000

    GenServer.stop(worker2)
    GenServer.stop(server)
  end

  test "DataSpont request emits single terminal stop for ok, business_rejected, wrong-mid timeout, retry same mid, send_failed, and disconnected",
       %{cluster_signer: cluster_signer, gw_signer: gw_signer} do
    mode_agent = start_supervised!({Agent, fn -> :ok end})

    responder = fn _gw_id, req, _ch ->
      case Agent.get(mode_agent, & &1) do
        :ok ->
          {:reply, Business.data_spont_resp(req, [%{"DeviceId" => "D1", "Status" => "0"}])}

        :reject ->
          {:reply,
           Business.data_spont_resp(req, [
             %{"DeviceId" => "D1", "Status" => "1", "ErrorCode" => "2001", "Note" => "bad_value"}
           ])}

        :wrong_mid ->
          wrong_req = %{req | head: %{req.head | mid: "WRONG-MID-999"}}
          {:reply, Business.data_spont_resp(wrong_req, [%{"DeviceId" => "D1", "Status" => "0"}])}

        :drop ->
          :noreply
      end
    end

    {:ok, server} =
      ExCEP.start_server(
        channel: :business,
        port: 0,
        master_name: "CSG-Spont-Test",
        signer: cluster_signer,
        handler: TestClusterHandler,
        handler_opts: [responder: responder]
      )

    port = Server.port(server)

    {:ok, client} =
      Client.start_link(
        host: "127.0.0.1",
        port: port,
        channel: :business,
        gateway_id: "GW-SPONT",
        signer: gw_signer
      )

    # 1. Send failure when not connected
    asdu_unsent = Business.data_spont("GW-SPONT", [%{"DeviceId" => "D1"}], mid: "M-UNSENT")
    assert {:error, :not_connected} = Client.request(client, asdu_unsent)

    assert_receive {:telemetry_event, [:ex_cep, :gateway, :request, :stop], %{duration: d0},
                    %{
                      mid: "M-UNSENT",
                      fun_name: "DataSpont",
                      channel: :business,
                      gateway_id: "GW-SPONT",
                      result: :send_failed,
                      reason: :not_connected
                    }}

    assert is_integer(d0) and d0 >= 0
    refute_receive {:telemetry_event, [:ex_cep, :gateway, :request, :stop], _, %{mid: "M-UNSENT"}}

    # Connect now
    assert :ok = Client.connect(client)

    # 2. Positive DataSpontResp
    asdu_ok = Business.data_spont("GW-SPONT", [%{"DeviceId" => "D1"}], mid: "M-OK")
    assert {:ok, %DataAsdu{head: %{fun_name: "DataSpontResp"}}} = Client.request(client, asdu_ok)

    assert_receive {:telemetry_event, [:ex_cep, :gateway, :request, :stop], %{duration: d1},
                    %{
                      mid: "M-OK",
                      fun_name: "DataSpont",
                      channel: :business,
                      gateway_id: "GW-SPONT",
                      result: :ok,
                      business_code: "0"
                    } = ok_meta}

    assert is_integer(d1) and d1 >= 0
    refute Map.has_key?(ok_meta, :data)
    refute_receive {:telemetry_event, [:ex_cep, :gateway, :request, :stop], _, %{mid: "M-OK"}}

    # 3. Negative DataSpontResp (business_rejected)
    Agent.update(mode_agent, fn _ -> :reject end)
    asdu_rej = Business.data_spont("GW-SPONT", [%{"DeviceId" => "D1"}], mid: "M-REJ")
    assert {:ok, %DataAsdu{head: %{fun_name: "DataSpontResp"}}} = Client.request(client, asdu_rej)

    assert_receive {:telemetry_event, [:ex_cep, :gateway, :request, :stop], %{duration: d2},
                    %{
                      mid: "M-REJ",
                      fun_name: "DataSpont",
                      channel: :business,
                      gateway_id: "GW-SPONT",
                      result: :business_rejected,
                      business_code: "2001"
                    }}

    assert is_integer(d2) and d2 >= 0
    refute_receive {:telemetry_event, [:ex_cep, :gateway, :request, :stop], _, %{mid: "M-REJ"}}

    # 4. Wrong Mid arrives -> client keeps waiting until timeout, then retries with SAME Mid and succeeds
    Agent.update(mode_agent, fn _ -> :wrong_mid end)
    asdu_retry = Business.data_spont("GW-SPONT", [%{"DeviceId" => "D1"}], mid: "M-SAME")
    assert {:error, :timeout} = Client.request(client, asdu_retry, timeout: 150)

    assert_receive {:telemetry_event, [:ex_cep, :gateway, :request, :stop], %{duration: d3},
                    %{
                      mid: "M-SAME",
                      fun_name: "DataSpont",
                      channel: :business,
                      gateway_id: "GW-SPONT",
                      result: :timeout,
                      reason: :timeout
                    }}

    assert is_integer(d3) and d3 >= 0
    refute_receive {:telemetry_event, [:ex_cep, :gateway, :request, :stop], _, %{mid: "M-SAME"}}

    # Retry with the exact same Mid "M-SAME"
    Agent.update(mode_agent, fn _ -> :ok end)

    assert {:ok, %DataAsdu{head: %{fun_name: "DataSpontResp"}}} =
             Client.request(client, asdu_retry, timeout: 1_000)

    assert_receive {:telemetry_event, [:ex_cep, :gateway, :request, :stop], %{duration: d4},
                    %{
                      mid: "M-SAME",
                      fun_name: "DataSpont",
                      channel: :business,
                      gateway_id: "GW-SPONT",
                      result: :ok,
                      business_code: "0"
                    }}

    assert is_integer(d4) and d4 >= 0
    refute_receive {:telemetry_event, [:ex_cep, :gateway, :request, :stop], _, %{mid: "M-SAME"}}

    # 5. Disconnect while waiting for DataSpontResp -> single :disconnected terminal event
    Agent.update(mode_agent, fn _ -> :drop end)
    asdu_disc = Business.data_spont("GW-SPONT", [%{"DeviceId" => "D1"}], mid: "M-DISC")

    task = Task.async(fn -> Client.request(client, asdu_disc, timeout: 2_000) end)

    # Wait until the request start event is emitted, then kill the cluster session
    assert_receive {:telemetry_event, [:ex_cep, :gateway, :request, :start], _, %{mid: "M-DISC"}},
                   1_000

    Process.sleep(30)
    {:ok, sess} = wait_for_session(server, "GW-SPONT")
    GenServer.stop(sess, :normal)

    assert {:error, :closed} = Task.await(task, 2_000)

    assert_receive {:telemetry_event, [:ex_cep, :gateway, :request, :stop], %{duration: d5},
                    %{
                      mid: "M-DISC",
                      fun_name: "DataSpont",
                      channel: :business,
                      gateway_id: "GW-SPONT",
                      result: :disconnected,
                      reason: :closed
                    }},
                   1_000

    assert is_integer(d5) and d5 >= 0

    refute_receive {:telemetry_event, [:ex_cep, :gateway, :request, :stop], _, %{mid: "M-DISC"}},
                   100

    GenServer.stop(client)
    GenServer.stop(server)
  end

  test "attempt_id distinguishes same-Mid retries, response:unmatched ignores master requests, and durations are populated",
       %{cluster_signer: cluster_signer, gw_signer: gw_signer} do
    mode_agent = start_supervised!({Agent, fn -> :wrong_mid end})

    responder = fn _gw_id, req, _ch ->
      case Agent.get(mode_agent, & &1) do
        :wrong_mid ->
          wrong_req = %{req | head: %{req.head | mid: "LATE-WRONG-MID"}}
          {:reply, Business.data_spont_resp(wrong_req, [%{"DeviceId" => "D1", "Status" => "0"}])}

        :ok ->
          {:reply, Business.data_spont_resp(req, [%{"DeviceId" => "D1", "Status" => "0"}])}
      end
    end

    {:ok, server} =
      ExCEP.start_server(
        channel: :business,
        port: 0,
        master_name: "CSG-Unmatched-Test",
        signer: cluster_signer,
        handler: TestClusterHandler,
        handler_opts: [responder: responder]
      )

    port = Server.port(server)

    {:ok, client} =
      Client.start_link(
        host: "127.0.0.1",
        port: port,
        channel: :business,
        gateway_id: "GW-UNMATCHED",
        signer: gw_signer
      )

    assert :ok = Client.connect(client)

    assert_receive {:telemetry_event, [:ex_cep, :gateway, :channel, :ready], %{monotonic_time: _},
                    %{
                      channel: :business,
                      gateway_id: "GW-UNMATCHED",
                      conn_id: conn_id,
                      port: ^port
                    }},
                   1_000

    assert is_integer(conn_id)

    # Attempt 1: wrong Mid arrives -> response:unmatched emitted, request times out
    asdu = Business.data_spont("GW-UNMATCHED", [%{"DeviceId" => "D1"}], mid: "M-RETRY-1")
    assert {:error, :timeout} = Client.request(client, asdu, timeout: 150)

    assert_receive {:telemetry_event, [:ex_cep, :gateway, :response, :unmatched], %{},
                    %{
                      mid: "LATE-WRONG-MID",
                      fun_name: "DataSpontResp",
                      channel: :business,
                      gateway_id: "GW-UNMATCHED",
                      conn_id: ^conn_id
                    }},
                   1_000

    assert_receive {:telemetry_event, [:ex_cep, :gateway, :request, :stop],
                    %{duration: d1, queue_duration: q1, response_duration: r1},
                    %{
                      attempt_id: attempt_1,
                      mid: "M-RETRY-1",
                      result: :timeout,
                      conn_id: ^conn_id
                    }},
                   1_000

    assert is_integer(attempt_1)
    assert d1 >= 0 and q1 >= 0 and r1 >= 0 and d1 >= q1

    # Attempt 2: retry with SAME Mid -> distinct attempt_id, succeeds
    Agent.update(mode_agent, fn _ -> :ok end)
    assert {:ok, %DataAsdu{}} = Client.request(client, asdu, timeout: 1_000)

    assert_receive {:telemetry_event, [:ex_cep, :gateway, :request, :stop],
                    %{duration: d2, queue_duration: q2, response_duration: r2},
                    %{
                      attempt_id: attempt_2,
                      mid: "M-RETRY-1",
                      result: :ok,
                      business_code: "0",
                      conn_id: ^conn_id
                    }},
                   1_000

    assert is_integer(attempt_2) and attempt_2 != attempt_1
    assert d2 >= 0 and q2 >= 0 and r2 >= 0 and d2 >= q2

    # Master -> Gateway request (GetModel) must NOT emit response:unmatched
    {:ok, _sess} = wait_for_session(server, "GW-UNMATCHED")

    assert {:ok, %DataAsdu{head: %{fun_name: "GetModelResp"}}} =
             ExCEP.get_model(server, "GW-UNMATCHED")

    refute_receive {:telemetry_event, [:ex_cep, :gateway, :response, :unmatched], _, _}, 100

    # Explicit close emits channel:closed with matching conn_id and 0 dropped pending
    assert :ok = Client.close(client)

    assert_receive {:telemetry_event, [:ex_cep, :gateway, :channel, :closed],
                    %{dropped_pending_count: 0},
                    %{
                      channel: :business,
                      gateway_id: "GW-UNMATCHED",
                      conn_id: ^conn_id,
                      reason: :closed_by_client
                    }},
                   1_000

    GenServer.stop(client)
    GenServer.stop(server)
  end

  test "race between response, timeout, and disconnect emits exactly one terminal stop per attempt",
       %{cluster_signer: cluster_signer, gw_signer: gw_signer} do
    responder = fn _gw_id, _req, _ch -> :noreply end

    {:ok, server} =
      ExCEP.start_server(
        channel: :business,
        port: 0,
        master_name: "CSG-Race-Test",
        signer: cluster_signer,
        handler: TestClusterHandler,
        handler_opts: [responder: responder]
      )

    port = Server.port(server)

    {:ok, client} =
      Client.start_link(
        host: "127.0.0.1",
        port: port,
        channel: :business,
        gateway_id: "GW-RACE",
        signer: gw_signer
      )

    assert :ok = Client.connect(client)

    assert_receive {:telemetry_event, [:ex_cep, :gateway, :channel, :ready], _,
                    %{channel: :business, gateway_id: "GW-RACE", conn_id: conn_id}},
                   1_000

    asdu_a = Business.data_spont("GW-RACE", [%{"DeviceId" => "D1"}], mid: "M-RACE-A")
    asdu_b = Business.data_spont("GW-RACE", [%{"DeviceId" => "D2"}], mid: "M-RACE-B")

    task_a = Task.async(fn -> Client.request(client, asdu_a, timeout: 5_000) end)
    task_b = Task.async(fn -> Client.request(client, asdu_b, timeout: 5_000) end)

    assert_receive {:telemetry_event, [:ex_cep, :gateway, :request, :start], _,
                    %{mid: "M-RACE-A", attempt_id: att_a}},
                   1_000

    assert_receive {:telemetry_event, [:ex_cep, :gateway, :request, :start], _,
                    %{mid: "M-RACE-B", attempt_id: att_b}},
                   1_000

    # Suspend client so response, timeout, and disconnect all land in its mailbox simultaneously
    %{socket: {kind, sock}} = :sys.get_state(client)
    :ok = :sys.suspend(client)

    # 1. Queue a matching DataSpontResp for M-RACE-A
    resp_a = Business.data_spont_resp(asdu_a, [%{"DeviceId" => "D1", "Status" => "0"}])
    {:ok, json_a} = DataAsdu.encode(resp_a)

    {:ok, wire_a} =
      ExCEP.Codec.Frame.encode(
        %ExCEP.Codec.Frame{
          gateway_id: "GW-RACE",
          asdu: json_a,
          signed?: false
        },
        signer: cluster_signer
      )

    data_tag = if kind == :ssl, do: :ssl, else: :tcp
    closed_tag = if kind == :ssl, do: :ssl_closed, else: :tcp_closed

    send(client, {data_tag, sock, wire_a})
    # 2. Immediately queue {:req_timeout, "M-RACE-A"} right behind the response
    send(client, {:req_timeout, "M-RACE-A"})
    # 3. Immediately queue socket close (while M-RACE-B is still pending!)
    send(client, {closed_tag, sock})
    # 4. Also queue a late timeout for M-RACE-B after close
    send(client, {:req_timeout, "M-RACE-B"})

    :ok = :sys.resume(client)

    assert {:ok, %DataAsdu{head: %{fun_name: "DataSpontResp"}}} = Task.await(task_a, 2_000)
    assert {:error, :closed} = Task.await(task_b, 2_000)

    # M-RACE-A: exactly ONE :stop (result: :ok)
    assert_receive {:telemetry_event, [:ex_cep, :gateway, :request, :stop], _,
                    %{attempt_id: ^att_a, mid: "M-RACE-A", result: :ok, business_code: "0"}},
                   1_000

    refute_receive {:telemetry_event, [:ex_cep, :gateway, :request, :stop], _,
                    %{attempt_id: ^att_a}},
                   100

    # M-RACE-B: exactly ONE :stop (result: :disconnected)
    assert_receive {:telemetry_event, [:ex_cep, :gateway, :request, :stop], _,
                    %{attempt_id: ^att_b, mid: "M-RACE-B", result: :disconnected, reason: :closed}},
                   1_000

    refute_receive {:telemetry_event, [:ex_cep, :gateway, :request, :stop], _,
                    %{attempt_id: ^att_b}},
                   100

    # channel:closed accurately reports 1 dropped pending request (M-RACE-B; M-RACE-A already succeeded)
    assert_receive {:telemetry_event, [:ex_cep, :gateway, :channel, :closed],
                    %{dropped_pending_count: 1},
                    %{
                      channel: :business,
                      gateway_id: "GW-RACE",
                      conn_id: ^conn_id,
                      reason: :closed
                    }},
                   1_000

    GenServer.stop(client)
    GenServer.stop(server)
  end
end
