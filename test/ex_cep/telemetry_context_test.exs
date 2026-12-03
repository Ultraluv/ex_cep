defmodule ExCEP.TelemetryContextTest do
  use ExUnit.Case, async: false

  alias ExCEP.Cluster.Server
  alias ExCEP.Gateway.Client
  alias ExCEP.Telemetry

  setup do
    id = "ex_cep-ctx-#{System.unique_integer([:positive])}"
    parent = self()
    :ok = :telemetry.attach_many(id, Telemetry.events(), &__MODULE__.forward/4, parent)
    on_exit(fn -> :telemetry.detach(id) end)
    :ok
  end

  def forward(event, meas, meta, owner), do: send(owner, {:telemetry, event, meas, meta})

  test "cluster server and gateway client propagate telemetry_context without overwriting native fields" do
    {:ok, server} =
      Server.start_link(
        port: 0,
        channel: :business,
        require_auth: false,
        telemetry_context: %{channel_id: "cep_srv", config_revision: 9, channel: :spoofed}
      )

    on_exit(fn -> if Process.alive?(server), do: GenServer.stop(server) end)

    assert_receive {:telemetry, [:ex_cep, :cluster, :server, :start], _,
                    %{channel_id: "cep_srv", config_revision: 9, channel: :business}},
                   1_000

    port = Server.port(server)

    {:ok, client} =
      Client.start_link(
        host: "127.0.0.1",
        port: port,
        channel: :business,
        gateway_id: "GW-CTX",
        require_auth: false,
        telemetry_context: %{channel_id: "ch1", config_revision: 3, result: :spoofed}
      )

    on_exit(fn -> if Process.alive?(client), do: GenServer.stop(client) end)

    assert :ok = Client.connect(client)

    assert_receive {:telemetry, [:ex_cep, :gateway, :connect, :stop], _,
                    %{channel_id: "ch1", config_revision: 3, result: :ok}},
                   1_000

    assert_receive {:telemetry, [:ex_cep, :cluster, :session, :opened], _,
                    %{channel_id: "cep_srv", config_revision: 9, channel: :business}},
                   1_000
  end
end
