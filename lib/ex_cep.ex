defmodule ExCEP do
  @moduledoc """
  Pure Elixir implementation of the **China Southern Power Grid (CSG) CEP**
  Edge Gateway Plug-and-Play Protocol (TS2.2).

  This top-level module provides unified entrypoints for starting Cluster (Master)
  servers, connecting Edge Gateways (single-channel, dual-channel, or auto-reconnecting),
  and executing **every** Management (TCP 9901), Business (TCP 9902), File Transfer,
  Proactive Reporting, TS2.1 Model/Catalog, and SM2 Certificate API.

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
  def version, do: "0.1.2"

  # ---------------------------------------------------------------------------
  # Cluster (Master) Server Facade
  # ---------------------------------------------------------------------------

  @doc "Starts an Edge Cluster server (`:management` on 9901 or `:business` on 9902)."
  @spec start_server(keyword()) :: GenServer.on_start()
  def start_server(opts \\ []), do: Server.start_link(opts)

  @doc "Stops a running Cluster server."
  @spec stop_server(GenServer.server()) :: :ok
  def stop_server(server), do: Server.stop(server)

  @doc "Returns the TCP listen port bound by `server`."
  defdelegate server_port(server), to: Server, as: :port

  @doc "Lists connected and authenticated `gateway_id`s on `server`."
  @spec list_gateways(GenServer.server()) :: [String.t()]
  def list_gateways(server), do: Server.list_gateways(server)

  @doc "Looks up the active `ExCEP.Cluster.Session` pid for `gateway_id`."
  defdelegate get_session(server, gateway_id), to: Server

  @doc "Sends a one-way `%DataAsdu{}` from Cluster `server` to `gateway_id`."
  defdelegate cluster_send_asdu(server, gateway_id, asdu, opts \\ []), to: Server, as: :send_asdu

  @doc "Sends a `%DataAsdu{}` request from Cluster `server` to `gateway_id` and awaits response."
  defdelegate cluster_request(server, gateway_id, asdu, opts \\ []), to: Server, as: :request

  @doc "Pulls a file from a connected Gateway using Section 6.2.1 (`FileGet` + `FileDataTrans`)."
  defdelegate pull_file(server, gateway_id, remote_path, opts \\ []), to: Server

  @doc "Pushes a binary file to a connected Gateway using Section 6.2.2 (`FileSend` + `FileDataTrans`)."
  defdelegate push_file(server, gateway_id, remote_path, content, opts \\ []), to: Server

  # ---------------------------------------------------------------------------
  # Edge Gateway Client & Dual-Channel Facade
  # ---------------------------------------------------------------------------

  @doc "Creates and connects a single-channel Edge Gateway client to `host:port`."
  @spec connect(String.t() | :inet.ip_address(), :inet.port_number(), keyword()) ::
          {:ok, pid()} | {:error, term()}
  def connect(host, port \\ 9902, opts \\ []) do
    client_opts = Keyword.merge([host: host, port: port], opts)

    case Client.start_link(client_opts) do
      {:ok, client} ->
        case Client.connect(client) do
          :ok ->
            {:ok, client}

          {:error, _} = err ->
            GenServer.stop(client, :normal)
            err
        end

      {:error, _} = err ->
        err
    end
  end

  @doc "Closes a connected Gateway client."
  @spec disconnect(GenServer.server()) :: :ok
  def disconnect(client), do: Client.close(client)

  @doc "Returns `true` if Gateway `client` is connected and authenticated."
  defdelegate connected?(client), to: Client

  @doc "Starts and connects a DualChannel Gateway client (both 9901 Management + 9902 Business)."
  @spec connect_dual(keyword()) :: {:ok, pid()} | {:error, term()}
  def connect_dual(opts) do
    case DualChannel.start_link(opts) do
      {:ok, dual} ->
        case DualChannel.connect(dual) do
          :ok ->
            {:ok, dual}

          {:error, _} = err ->
            GenServer.stop(dual, :normal)
            err
        end

      {:error, _} = err ->
        err
    end
  end

  @doc "Closes both Management and Business channels of a DualChannel Gateway client."
  defdelegate disconnect_dual(dual), to: DualChannel, as: :close

  @doc "Returns `{mgmt_client_pid, biz_client_pid}` for a DualChannel Gateway client."
  defdelegate dual_channels(dual), to: DualChannel, as: :channels

  @doc "Returns the Management channel client pid from a DualChannel Gateway client."
  defdelegate dual_management(dual), to: DualChannel, as: :management

  @doc "Returns the Business channel client pid from a DualChannel Gateway client."
  defdelegate dual_business(dual), to: DualChannel, as: :business

  @doc "Starts a supervisor-friendly auto-reconnecting Gateway client worker."
  @spec start_reconnect_client(keyword()) :: GenServer.on_start()
  def start_reconnect_client(opts), do: ReconnectWorker.start_link(opts)

  @doc "Sends a one-way `%DataAsdu{}` from Gateway `client` to Cluster."
  defdelegate gateway_send_asdu(client, asdu, opts \\ []), to: Client, as: :send_asdu

  @doc "Sends a `%DataAsdu{}` request from Gateway `client` to Cluster and awaits response."
  defdelegate gateway_request(client, asdu, opts \\ []), to: Client, as: :request

  @doc "Pulls a binary file from the Cluster (`FileGet` initiated by Gateway)."
  defdelegate gateway_pull_file(client, remote_path, opts \\ []), to: Client, as: :pull_file

  @doc "Pushes a binary file from the Gateway to the Cluster (`FileSend` initiated by Gateway)."
  defdelegate gateway_push_file(client, gateway_id, remote_path, content, opts \\ []),
    to: Client,
    as: :push_file

  @doc "Sends an immediate `Health` heartbeat from Gateway `client`."
  defdelegate send_heartbeat(client), to: Client

  @doc "Reports a system alarm (`SysAlarm`) on the management channel."
  defdelegate report_sys_alarm(client, gateway_id, event_code, msg \\ nil), to: Client

  @doc "Reports a container alarm (`ConAlarm`) on the management channel."
  defdelegate report_con_alarm(client, gateway_id, container, event_code, msg \\ nil), to: Client

  @doc "Reports an application alarm (`AppAlarm`) on the management channel."
  defdelegate report_app_alarm(client, gateway_id, container, app, event_code, msg \\ nil),
    to: Client

  @doc "Reports asynchronous firmware/device upgrade completion (`DeviceUpdateResult`)."
  defdelegate report_device_update_result(client, gateway_id, job_id, result, opts \\ []),
    to: Client

  @doc "Reports asynchronous application install completion (`AppInstallResult`)."
  defdelegate report_app_install_result(client, gateway_id, job_id, result, opts \\ []),
    to: Client

  @doc "Reports device model changes (`ModelChange`) to the Cluster."
  defdelegate report_model_change(client, gateway_id, models, opts \\ []), to: Client

  @doc "Reports sub-device additions (`DevAdd`) to the Cluster."
  defdelegate report_dev_add(client, gateway_id, devices, opts \\ []), to: Client

  @doc "Reports sub-device updates (`DevUpdate`) to the Cluster."
  defdelegate report_dev_update(client, gateway_id, devices, opts \\ []), to: Client

  @doc "Reports sub-device deletions (`DevDel`) to the Cluster."
  defdelegate report_dev_del(client, gateway_id, devices, opts \\ []), to: Client

  @doc "Reports spontaneous/periodic measurements (`DataSpont`) to the Cluster."
  defdelegate report_data_spont(client, gateway_id, devices, opts \\ []), to: Client

  # ---------------------------------------------------------------------------
  # Cluster Management Channel Services (TCP 9901 — Full TS2.2 Section 7)
  # ---------------------------------------------------------------------------

  defdelegate sync_time(server, gateway_id, time \\ nil, opts \\ []), to: ManagementClient
  defdelegate read_time(server, gateway_id, opts \\ []), to: ManagementClient

  defdelegate device_info(server, gateway_id, opts \\ []), to: ManagementClient
  defdelegate device_status(server, gateway_id, opts \\ []), to: ManagementClient
  defdelegate device_config(server, gateway_id, config_map, opts \\ []), to: ManagementClient
  defdelegate device_control(server, gateway_id, action, opts \\ []), to: ManagementClient

  defdelegate device_update(
                server,
                gateway_id,
                job_id,
                version,
                upgrade_type,
                file_map,
                opts \\ []
              ),
              to: ManagementClient

  defdelegate device_update_status(server, gateway_id, job_id, opts \\ []), to: ManagementClient

  defdelegate container_install(server, gateway_id, container, params \\ %{}, opts \\ []),
    to: ManagementClient

  defdelegate container_status(server, gateway_id, container \\ nil, opts \\ []),
    to: ManagementClient

  defdelegate container_start(server, gateway_id, container, opts \\ []), to: ManagementClient
  defdelegate container_stop(server, gateway_id, container, opts \\ []), to: ManagementClient
  defdelegate container_restart(server, gateway_id, container, opts \\ []), to: ManagementClient
  defdelegate container_remove(server, gateway_id, container, opts \\ []), to: ManagementClient

  defdelegate container_get_config(server, gateway_id, container \\ nil, opts \\ []),
    to: ManagementClient

  defdelegate container_set_config(server, gateway_id, container, cfg_map, opts \\ []),
    to: ManagementClient

  defdelegate app_install(
                server,
                gateway_id,
                job_id,
                container,
                app,
                version,
                file_map,
                opts \\ []
              ),
              to: ManagementClient

  defdelegate app_install_status(server, gateway_id, job_id, opts \\ []), to: ManagementClient

  defdelegate app_status(server, gateway_id, container, app \\ nil, opts \\ []),
    to: ManagementClient

  defdelegate app_start(server, gateway_id, container, app, opts \\ []), to: ManagementClient
  defdelegate app_stop(server, gateway_id, container, app, opts \\ []), to: ManagementClient
  defdelegate app_remove(server, gateway_id, container, app, opts \\ []), to: ManagementClient
  defdelegate app_enable(server, gateway_id, container, app, opts \\ []), to: ManagementClient
  defdelegate app_disable(server, gateway_id, container, app, opts \\ []), to: ManagementClient

  defdelegate app_get_config(server, gateway_id, container, app \\ nil, opts \\ []),
    to: ManagementClient

  defdelegate app_set_config(server, gateway_id, container, app, cfg_cpu, cfg_mem, opts \\ []),
    to: ManagementClient

  defdelegate device_get_log(server, gateway_id, opts \\ []), to: ManagementClient
  defdelegate container_get_log(server, gateway_id, container, opts \\ []), to: ManagementClient
  defdelegate app_get_log(server, gateway_id, container, app, opts \\ []), to: ManagementClient

  # ---------------------------------------------------------------------------
  # Cluster Business Channel Services (TCP 9902 — Full TS2.2 Section 8)
  # ---------------------------------------------------------------------------

  defdelegate get_model(server, gateway_id, opts \\ []), to: ControlClient
  defdelegate subscribe(server, gateway_id, subs, opts \\ []), to: ControlClient
  defdelegate get_subscriptions(server, gateway_id, subs, opts \\ []), to: ControlClient
  defdelegate read_data(server, gateway_id, devices, opts \\ []), to: ControlClient
  defdelegate read_parameters(server, gateway_id, devices, opts \\ []), to: ControlClient
  defdelegate get_topo_files(server, gateway_id, opts \\ []), to: ControlClient

  defdelegate get_message_files(server, gateway_id, start_time, end_time, max_number, opts \\ []),
    to: ControlClient

  defdelegate get_history(server, gateway_id, devices, opts \\ []), to: ControlClient

  defdelegate send_control(
                server,
                gateway_id,
                device_id,
                data_refer,
                ctrl_type,
                ctrl_val,
                opts \\ []
              ),
              to: ControlClient

  defdelegate sbo_control(server, gateway_id, device_id, data_refer, mode, ctrl_val, opts \\ []),
    to: ControlClient

  defdelegate direct_control(server, gw_id, dev_id, ref, mode, val, opts \\ []),
    to: ControlClient

  defdelegate preset_parameters(server, gateway_id, device_id, set_id, para_list, opts \\ []),
    to: ControlClient

  defdelegate activate_parameters(server, gateway_id, device_id, set_id, opts \\ []),
    to: ControlClient

  defdelegate cancel_parameters(server, gateway_id, device_id, set_id, opts \\ []),
    to: ControlClient

  defdelegate update_parameters(server, gateway_id, device_id, para_list, opts \\ []),
    to: ControlClient

  # ---------------------------------------------------------------------------
  # TS2.1 Modeling, ICD & Catalog
  # ---------------------------------------------------------------------------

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

  @doc "Returns the 5 standard TS2.1 domains."
  defdelegate list_domains(), to: Catalog, as: :domains

  @doc "Lists all 26 standard TS2.1 device model definitions (optionally filtered by domain)."
  defdelegate list_standard_devices(domain \\ nil), to: Catalog, as: :list_devices

  @doc "Builds a TS2.1 standard `%ExCEP.Model{}` from the built-in 5-domain/26-device catalog."
  defdelegate build_standard_model(domain, device, opts \\ []), to: Catalog, as: :build_model

  @doc "Looks up a TS2.1 standard Logical Node (e.g. `\"SlrBrkMMXU\"`) and its Appendix A DOs."
  defdelegate lookup_logical_node(ln_name), to: Catalog, as: :get_logical_node

  @doc "Returns all 168 TS2.1 logical node names."
  defdelegate list_logical_nodes(), to: Catalog

  @doc "Searches all 1,395 TS2.1 Data Objects by keyword."
  defdelegate search_dos(query), to: Catalog

  # ---------------------------------------------------------------------------
  # SM2 Certificates & Signers
  # ---------------------------------------------------------------------------

  @doc "Parses an SM2 X.509 certificate from a PEM or DER binary."
  defdelegate parse_cert(bin), to: Cert

  @doc "Loads and parses an SM2 X.509 certificate file (`.pem`, `.crt`, `.cer`, `.der`)."
  defdelegate parse_cert_file(path), to: Cert

  @doc "Builds an `{ExCEP.Crypto.SM2, opts}` signer tuple from PEM/DER/file certificates and keys."
  defdelegate build_sm2_signer(opts), to: Cert, as: :build_signer
end
