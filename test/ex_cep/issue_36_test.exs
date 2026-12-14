defmodule ExCEP.Issue36Test do
  use ExUnit.Case, async: false

  alias ExCEP.Cluster.Server
  alias ExCEP.Gateway.{DualChannel, ReconnectWorker}

  defmodule SilentHandler do
    @behaviour ExCEP.Cluster.Handler
    @impl true
    def init(opts), do: {:ok, opts}
    @impl true
    def handle_asdu(_gw_id, _asdu, _channel, state), do: {:noreply, state}
  end

  defp start_cluster_server do
    {:ok, mgmt_server} =
      Server.start_link(
        channel: :management,
        port: 0,
        handler: SilentHandler,
        auth_enabled: false
      )

    {:ok, biz_server} =
      Server.start_link(
        channel: :business,
        port: 0,
        handler: SilentHandler,
        auth_enabled: false
      )

    on_exit(fn ->
      if Process.alive?(mgmt_server), do: GenServer.stop(mgmt_server)
      if Process.alive?(biz_server), do: GenServer.stop(biz_server)
    end)

    {mgmt_server, biz_server, Server.port(mgmt_server), Server.port(biz_server)}
  end

  test "DualChannel traps exit and terminates cleanly under Supervisor.stop with auto_reconnect: true" do
    {_mgmt_srv, _biz_srv, mgmt_port, biz_port} = start_cluster_server()
    test_pid = self()

    {:ok, sup} =
      Supervisor.start_link(
        [
          %{
            id: DualChannel,
            start:
              {DualChannel, :start_link,
               [
                 [
                   host: "127.0.0.1",
                   management_port: mgmt_port,
                   business_port: biz_port,
                   gateway_id: "GW-ISSUE36-SUP",
                   auto_reconnect: true,
                   auth_enabled: false,
                   initial_backoff_ms: 50,
                   on_channel_connected: fn ch, _client, cid ->
                     send(test_pid, {:ch_connected, ch, cid})
                   end
                 ]
               ]}
          }
        ],
        strategy: :one_for_one
      )

    assert_receive {:ch_connected, :management, _}, 2_000
    assert_receive {:ch_connected, :business, _}, 2_000

    [{DualChannel, dual_pid, :worker, _}] = Supervisor.which_children(sup)
    %{mgmt_worker: mw, biz_worker: bw} = :sys.get_state(dual_pid)
    {mgmt_client, biz_client} = DualChannel.channels(dual_pid)
    assert ExCEP.Gateway.Client.connected?(mgmt_client)
    assert ExCEP.Gateway.Client.connected?(biz_client)

    assert :ok = Supervisor.stop(sup)
    refute Process.alive?(dual_pid)
    refute Process.alive?(mw)
    refute Process.alive?(bw)
    refute ExCEP.Gateway.Client.connected?(mgmt_client)
    refute ExCEP.Gateway.Client.connected?(biz_client)
  end

  test "ReconnectWorker passes conn_id to 2-arity on_disconnected and keeps 1-arity compatibility" do
    {mgmt_srv, _biz_srv, mgmt_port, _biz_port} = start_cluster_server()
    test_pid = self()

    {:ok, w2} =
      ReconnectWorker.start_link(
        host: "127.0.0.1",
        port: mgmt_port,
        channel: :management,
        gateway_id: "GW-RW-2",
        auth_enabled: false,
        initial_backoff_ms: 50,
        on_connected: fn _client, cid -> send(test_pid, {:w2_conn, cid}) end,
        on_disconnected: fn reason, cid -> send(test_pid, {:w2_disc, reason, cid}) end
      )

    {:ok, w1} =
      ReconnectWorker.start_link(
        host: "127.0.0.1",
        port: mgmt_port,
        channel: :management,
        gateway_id: "GW-RW-1",
        auth_enabled: false,
        initial_backoff_ms: 50,
        on_connected: fn _client -> send(test_pid, :w1_conn) end,
        on_disconnected: fn reason -> send(test_pid, {:w1_disc, reason}) end
      )

    on_exit(fn ->
      ReconnectWorker.close(w2)
      ReconnectWorker.close(w1)
    end)

    assert_receive {:w2_conn, cid}, 2_000
    assert is_integer(cid)
    assert_receive :w1_conn, 2_000

    # Stop server to trigger passive disconnect
    GenServer.stop(mgmt_srv)

    assert_receive {:w2_disc, _reason, ^cid}, 2_000
    assert_receive {:w1_disc, _reason}, 2_000
  end

  test "DualChannel passes conn_id to 3-arity on_channel_disconnected and keeps 2-arity compatibility" do
    {mgmt_srv, biz_srv, mgmt_port, biz_port} = start_cluster_server()
    test_pid = self()

    {:ok, dual3} =
      DualChannel.start_link(
        host: "127.0.0.1",
        management_port: mgmt_port,
        business_port: biz_port,
        gateway_id: "GW-DC-3",
        auto_reconnect: true,
        auth_enabled: false,
        initial_backoff_ms: 50,
        on_channel_connected: fn ch, _client, cid -> send(test_pid, {:dc3_conn, ch, cid}) end,
        on_channel_disconnected: fn ch, reason, cid ->
          send(test_pid, {:dc3_disc, ch, reason, cid})
        end
      )

    {:ok, dual2} =
      DualChannel.start_link(
        host: "127.0.0.1",
        management_port: mgmt_port,
        business_port: biz_port,
        gateway_id: "GW-DC-2",
        auto_reconnect: true,
        auth_enabled: false,
        initial_backoff_ms: 50,
        on_channel_connected: fn ch, _client -> send(test_pid, {:dc2_conn, ch}) end,
        on_channel_disconnected: fn ch, reason -> send(test_pid, {:dc2_disc, ch, reason}) end
      )

    on_exit(fn ->
      for p <- [dual3, dual2] do
        if Process.alive?(p) do
          try do
            GenServer.stop(p)
          catch
            :exit, _ -> :ok
          end
        end
      end
    end)

    assert_receive {:dc3_conn, :management, mgmt_cid}, 2_000
    assert_receive {:dc3_conn, :business, biz_cid}, 2_000
    assert_receive {:dc2_conn, :management}, 2_000
    assert_receive {:dc2_conn, :business}, 2_000

    GenServer.stop(mgmt_srv)
    GenServer.stop(biz_srv)

    assert_receive {:dc3_disc, :management, _r1, ^mgmt_cid}, 2_000
    assert_receive {:dc3_disc, :business, _r2, ^biz_cid}, 2_000
    assert_receive {:dc2_disc, :management, _r3}, 2_000
    assert_receive {:dc2_disc, :business, _r4}, 2_000
  end
end
