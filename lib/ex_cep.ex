defmodule ExCEP do
  @moduledoc """
  Pure Elixir implementation of the **China Southern Power Grid (CSG) CEP**
  Edge Gateway Plug-and-Play Protocol (TS2.2).

  This top-level module provides ergonomic entrypoints for starting Cluster (Master)
  servers, connecting Edge Gateways (single-channel, dual-channel, or auto-reconnecting),
  and executing Management (TCP 9901) & Business (TCP 9902) services while delegating to
  the layered protocol stack under `ExCEP.*`.

  ## Quick Start

      # Generate SM2 keypairs for Cluster and Gateway
      {cluster_pub, cluster_priv} = ExCEP.Crypto.SM2.generate_keypair()
      {gw_pub, gw_priv} = ExCEP.Crypto.SM2.generate_keypair()

      # Start Cluster Business Server
      {:ok, server} =
        ExCEP.start_server(
          channel: :business,
          port: 9902,
          signer: {ExCEP.Crypto.SM2, private_key: cluster_priv, peer_public_key: gw_pub}
        )

      # Connect Edge Gateway Client
      {:ok, gw} =
        ExCEP.connect("127.0.0.1", 9902,
          channel: :business,
          gateway_id: "GW-001",
          signer: {ExCEP.Crypto.SM2, private_key: gw_priv, peer_public_key: cluster_pub}
        )

      {:ok, resp} = ExCEP.get_model(server, "GW-001")
      :ok = ExCEP.disconnect(gw)
      :ok = ExCEP.stop_server(server)
  """

  alias ExCEP.Cluster.{ControlClient, ManagementClient, Server}
  alias ExCEP.Crypto.Cert
  alias ExCEP.Gateway.{Client, DualChannel, ReconnectWorker}
  alias ExCEP.Model.{Catalog, Consistency, IcdParser, Parser}

  @doc "Returns the current `ExCEP` package version string."
  @spec version() :: String.t()
  def version, do: "0.1.0"

  # ---------------------------------------------------------------------------
  # Cluster (Master) Server Facade
  # ---------------------------------------------------------------------------

  @doc "Starts an Edge Cluster server (`:management` on 9901 or `:business` on 9902)."
  @spec start_server(keyword()) :: GenServer.on_start()
  def start_server(opts \\ []), do: Server.start_link(opts)

  @doc "Stops a running Cluster server."
  @spec stop_server(GenServer.server()) :: :ok
  def stop_server(server), do: Server.stop(server)

  @doc "Lists connected and authenticated `gateway_id`s on `server`."
  @spec list_gateways(GenServer.server()) :: [String.t()]
  def list_gateways(server), do: Server.list_gateways(server)

  @doc "Pulls a file from a connected Gateway using Section 6.2.1 (`FileGet` + `FileDataTrans`)."
  defdelegate pull_file(server, gateway_id, remote_path, opts \\ []), to: Server

  @doc "Pushes a binary file to a connected Gateway using Section 6.2.2 (`FileSend` + `FileDataTrans`)."
  defdelegate push_file(server, gateway_id, remote_path, content, opts \\ []), to: Server

  # ---------------------------------------------------------------------------
  # Edge Gateway Client Facade
  # ---------------------------------------------------------------------------

  @doc "Creates and connects a single-channel Edge Gateway client to `host:port`."
  @spec connect(String.t() | :inet.ip_address(), :inet.port_number(), keyword()) ::
          {:ok, pid()} | {:error, term()}
  def connect(host, port \\ 9902, opts \\ []) do
    client_opts = Keyword.merge([host: host, port: port], opts)

    with {:ok, client} <- Client.start_link(client_opts),
         :ok <- Client.connect(client) do
      {:ok, client}
    else
      {:error, _} = err -> err
    end
  end

  @doc "Closes a connected Gateway client."
  @spec disconnect(GenServer.server()) :: :ok
  def disconnect(client), do: Client.close(client)

  @doc "Starts and connects a DualChannel Gateway client (both 9901 Management + 9902 Business)."
  @spec connect_dual(keyword()) :: {:ok, pid()} | {:error, term()}
  def connect_dual(opts) do
    with {:ok, dual} <- DualChannel.start_link(opts),
         :ok <- DualChannel.connect(dual) do
      {:ok, dual}
    end
  end

  @doc "Starts a supervisor-friendly auto-reconnecting Gateway client worker."
  @spec start_reconnect_client(keyword()) :: GenServer.on_start()
  def start_reconnect_client(opts), do: ReconnectWorker.start_link(opts)

  # ---------------------------------------------------------------------------
  # Frequently Used Cluster Service Shortcuts
  # ---------------------------------------------------------------------------

  defdelegate sync_time(server, gateway_id, time \\ nil, opts \\ []), to: ManagementClient
  defdelegate read_time(server, gateway_id, opts \\ []), to: ManagementClient
  defdelegate device_info(server, gateway_id, opts \\ []), to: ManagementClient
  defdelegate device_status(server, gateway_id, opts \\ []), to: ManagementClient

  defdelegate get_model(server, gateway_id, opts \\ []), to: ControlClient
  defdelegate subscribe(server, gateway_id, subs, opts \\ []), to: ControlClient
  defdelegate read_data(server, gateway_id, devices, opts \\ []), to: ControlClient
  defdelegate read_parameters(server, gateway_id, devices, opts \\ []), to: ControlClient

  defdelegate sbo_control(server, gateway_id, device_id, data_refer, mode, ctrl_val, opts \\ []),
    to: ControlClient

  defdelegate direct_control(server, gw_id, dev_id, ref, mode, val, opts \\ []),
    to: ControlClient

  defdelegate update_parameters(server, gateway_id, device_id, para_list, opts \\ []),
    to: ControlClient

  @doc "Parses a CSG CEP TS2.1 device model file (`.json` or `.icd`) from disk into `%ExCEP.Model{}`."
  @spec parse_model(Path.t(), keyword()) :: {:ok, ExCEP.Model.t()} | {:error, term()}
  def parse_model(path, opts \\ []) when is_binary(path) do
    if String.ends_with?(path, ".icd") do
      IcdParser.parse_file(path, opts)
    else
      Parser.parse_file(path, opts)
    end
  end

  @doc "Parses a CSG CEP TS2.1 simplified JSON model binary into `%ExCEP.Model{}`."
  defdelegate parse_model_json(json, opts \\ []), to: Parser, as: :parse_json

  @doc "Parses a CSG CEP TS2.1 DL/T 860 `.icd` XML binary into `%ExCEP.Model{}`."
  defdelegate parse_model_icd(xml, opts \\ []), to: IcdParser, as: :parse_xml

  @doc "Verifies TS2.1 Section 9.3 consistency between an ICD model and a simplified JSON model."
  defdelegate verify_model_consistency(icd_model, json_model), to: Consistency, as: :verify

  @doc "Builds a TS2.1 standard `%ExCEP.Model{}` from the built-in 5-domain/26-device catalog."
  defdelegate build_standard_model(domain, device, opts \\ []), to: Catalog, as: :build_model

  @doc "Looks up a TS2.1 standard Logical Node (e.g. `\"SlrBrkMMXU\"`) and its Appendix A DOs."
  defdelegate lookup_logical_node(ln_name), to: Catalog, as: :get_logical_node

  @doc "Parses an SM2 X.509 certificate from a PEM or DER binary."
  defdelegate parse_cert(bin), to: Cert

  @doc "Loads and parses an SM2 X.509 certificate file (`.pem`, `.crt`, `.cer`, `.der`)."
  defdelegate parse_cert_file(path), to: Cert

  @doc "Builds an `{ExCEP.Crypto.SM2, opts}` signer tuple from PEM/DER/file certificates and keys."
  defdelegate build_sm2_signer(opts), to: Cert, as: :build_signer
end
