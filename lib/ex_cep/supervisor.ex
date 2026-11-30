defmodule ExCEP.Supervisor do
  @moduledoc """
  OTP Supervisor helper for embedding `ExCEP` Cluster servers and/or auto-reconnecting
  Edge Gateway clients into a host application's supervision tree.

  ## Example (Dual-Channel Cluster Server)

      children = [
        {ExCEP.Supervisor,
         name: MyApp.CEPSupervisor,
         servers: [
           [channel: :management, port: 9901, name: :cep_mgmt, signer: cluster_signer],
           [channel: :business, port: 9902, name: :cep_biz, signer: cluster_signer]
         ]}
      ]

  ## Example (Auto-Reconnecting Dual-Channel Edge Gateway)

      children = [
        {ExCEP.Supervisor,
         name: MyGateway.CEPSupervisor,
         reconnect_clients: [
           [host: "10.0.0.1", port: 9901, channel: :management, gateway_id: "GW-01", name: :gw_mgmt, signer: gw_signer],
           [host: "10.0.0.1", port: 9902, channel: :business, gateway_id: "GW-01", name: :gw_biz, signer: gw_signer]
         ]}
      ]
  """

  use Supervisor

  alias ExCEP.Cluster.Server
  alias ExCEP.Gateway.ReconnectWorker

  @spec start_link(keyword()) :: Supervisor.on_start()
  def start_link(opts \\ []) do
    Supervisor.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))
  end

  @impl true
  def init(opts) do
    server_children =
      opts
      |> Keyword.get(:servers, [])
      |> Enum.with_index()
      |> Enum.map(fn {srv_opts, idx} ->
        Supervisor.child_spec({Server, srv_opts}, id: {:cep_server, idx})
      end)

    client_children =
      opts
      |> Keyword.get(:reconnect_clients, [])
      |> Enum.with_index()
      |> Enum.map(fn {cli_opts, idx} ->
        Supervisor.child_spec({ReconnectWorker, cli_opts}, id: {:cep_reconnect_client, idx})
      end)

    Supervisor.init(server_children ++ client_children, strategy: :one_for_one)
  end
end
