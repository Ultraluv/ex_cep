defmodule ExCEP.Cluster.ManagementClient do
  @moduledoc """
  High-level Management Channel (TCP 9901) Cluster -> Gateway service client.

  Covers all CSG CEP TS2.2 Section 7 operations:
  - Time sync & read
  - Device upgrade, control, info, status, config
  - Container install, status, start/stop/restart/remove, get/set config
  - Application install, status, start/stop/remove/enable/disable, get/set config
  - Device/Container/Application log recall
  """

  alias ExCEP.Cluster.Server
  alias ExCEP.Codec.Services.Management

  # Time
  def sync_time(server, gateway_id, time \\ nil, opts \\ []),
    do: Server.request(server, gateway_id, Management.time_sync_req(gateway_id, time), opts)

  def read_time(server, gateway_id, opts \\ []),
    do: Server.request(server, gateway_id, Management.time_read_req(gateway_id), opts)

  # Device Management
  def device_info(server, gateway_id, opts \\ []),
    do: Server.request(server, gateway_id, Management.device_info_req(gateway_id), opts)

  def device_status(server, gateway_id, opts \\ []),
    do: Server.request(server, gateway_id, Management.device_status_req(gateway_id), opts)

  def device_config(server, gateway_id, config_map, opts \\ []),
    do:
      Server.request(
        server,
        gateway_id,
        Management.device_config_req(gateway_id, config_map),
        opts
      )

  def device_control(server, gateway_id, action, opts \\ []),
    do: Server.request(server, gateway_id, Management.device_ctrl_req(gateway_id, action), opts)

  def device_update(server, gateway_id, job_id, version, upgrade_type, file_map, opts \\ []) do
    asdu = Management.device_update_req(gateway_id, job_id, version, upgrade_type, file_map, opts)
    Server.request(server, gateway_id, asdu, opts)
  end

  def device_update_status(server, gateway_id, job_id, opts \\ []),
    do:
      Server.request(
        server,
        gateway_id,
        Management.device_update_status_req(gateway_id, job_id),
        opts
      )

  # Container Management
  def container_install(server, gateway_id, container, params \\ %{}, opts \\ []),
    do:
      Server.request(
        server,
        gateway_id,
        Management.con_install_req(gateway_id, container, params),
        opts
      )

  def container_status(server, gateway_id, container \\ nil, opts \\ []),
    do: Server.request(server, gateway_id, Management.con_status_req(gateway_id, container), opts)

  def container_start(server, gateway_id, container, opts \\ []),
    do: Server.request(server, gateway_id, Management.con_start_req(gateway_id, container), opts)

  def container_stop(server, gateway_id, container, opts \\ []),
    do: Server.request(server, gateway_id, Management.con_stop_req(gateway_id, container), opts)

  def container_restart(server, gateway_id, container, opts \\ []),
    do:
      Server.request(server, gateway_id, Management.con_restart_req(gateway_id, container), opts)

  def container_remove(server, gateway_id, container, opts \\ []),
    do: Server.request(server, gateway_id, Management.con_remove_req(gateway_id, container), opts)

  def container_get_config(server, gateway_id, container \\ nil, opts \\ []),
    do:
      Server.request(
        server,
        gateway_id,
        Management.con_get_config_req(gateway_id, container),
        opts
      )

  def container_set_config(server, gateway_id, container, cfg_map, opts \\ []),
    do:
      Server.request(
        server,
        gateway_id,
        Management.con_set_config_req(gateway_id, container, cfg_map),
        opts
      )

  # Application Management
  def app_install(server, gateway_id, job_id, container, app, version, file_map, opts \\ []) do
    asdu = Management.app_install_req(gateway_id, job_id, container, app, version, file_map, opts)
    Server.request(server, gateway_id, asdu, opts)
  end

  def app_install_status(server, gateway_id, job_id, opts \\ []),
    do:
      Server.request(
        server,
        gateway_id,
        Management.app_install_status_req(gateway_id, job_id),
        opts
      )

  def app_status(server, gateway_id, container, app \\ nil, opts \\ []),
    do:
      Server.request(
        server,
        gateway_id,
        Management.app_status_req(gateway_id, container, app),
        opts
      )

  def app_start(server, gateway_id, container, app, opts \\ []),
    do:
      Server.request(
        server,
        gateway_id,
        Management.app_start_req(gateway_id, container, app),
        opts
      )

  def app_stop(server, gateway_id, container, app, opts \\ []),
    do:
      Server.request(
        server,
        gateway_id,
        Management.app_stop_req(gateway_id, container, app),
        opts
      )

  def app_remove(server, gateway_id, container, app, opts \\ []),
    do:
      Server.request(
        server,
        gateway_id,
        Management.app_remove_req(gateway_id, container, app),
        opts
      )

  def app_enable(server, gateway_id, container, app, opts \\ []),
    do:
      Server.request(
        server,
        gateway_id,
        Management.app_enable_req(gateway_id, container, app),
        opts
      )

  def app_disable(server, gateway_id, container, app, opts \\ []),
    do:
      Server.request(
        server,
        gateway_id,
        Management.app_disable_req(gateway_id, container, app),
        opts
      )

  def app_get_config(server, gateway_id, container, app \\ nil, opts \\ []),
    do:
      Server.request(
        server,
        gateway_id,
        Management.app_get_config_req(gateway_id, container, app),
        opts
      )

  def app_set_config(server, gateway_id, container, app, cfg_cpu, cfg_mem, opts \\ []) do
    asdu = Management.app_set_config_req(gateway_id, container, app, cfg_cpu, cfg_mem)
    Server.request(server, gateway_id, asdu, opts)
  end

  # Logs
  def device_get_log(server, gateway_id, opts \\ []),
    do: Server.request(server, gateway_id, Management.device_get_log_req(gateway_id), opts)

  def container_get_log(server, gateway_id, container, opts \\ []),
    do:
      Server.request(server, gateway_id, Management.cont_get_log_req(gateway_id, container), opts)

  def app_get_log(server, gateway_id, container, app, opts \\ []),
    do:
      Server.request(
        server,
        gateway_id,
        Management.app_get_log_req(gateway_id, container, app),
        opts
      )
end
