defmodule ExCEP.Cluster.ControlClient do
  @moduledoc """
  High-level Business Channel (TCP 9902) Cluster -> Gateway service client.

  Covers all CSG CEP TS2.2 Section 8 downlink operations:
  - Model discovery (`get_model/3`)
  - Subscriptions (`subscribe/4`, `get_subscriptions/4`)
  - Data & Parameter reads (`read_data/4`, `read_parameters/4`)
  - Remote Control & Regulation: Select / Execute / Cancel / Direct / full `sbo_control/6`
  - Parameter/Setting Preset / Activate / Cancel / full `update_parameters/6`
  - Topology, Message files, and Historical data queries
  """

  alias ExCEP.Cluster.Server
  alias ExCEP.Codec.DataAsdu
  alias ExCEP.Codec.Services.Business
  alias ExCEP.Common.Types
  alias ExCEP.Telemetry

  def get_model(server, gateway_id, opts \\ []) do
    Server.request(server, gateway_id, Business.get_model(gateway_id), opts)
  end

  def subscribe(server, gateway_id, subs, opts \\ []) when is_list(subs) do
    Server.request(server, gateway_id, Business.data_subs(gateway_id, subs), opts)
  end

  def get_subscriptions(server, gateway_id, subs, opts \\ []) when is_list(subs) do
    Server.request(server, gateway_id, Business.get_data_subs(gateway_id, subs), opts)
  end

  def read_data(server, gateway_id, devices, opts \\ []) when is_list(devices) do
    Server.request(server, gateway_id, Business.data_read(gateway_id, devices), opts)
  end

  def read_parameters(server, gateway_id, devices, opts \\ []) when is_list(devices) do
    Server.request(server, gateway_id, Business.para_read(gateway_id, devices, opts), opts)
  end

  def get_topo_files(server, gateway_id, opts \\ []) do
    Server.request(server, gateway_id, Business.get_topo_file(gateway_id), opts)
  end

  def get_message_files(server, gateway_id, start_time, end_time, max_number, opts \\ []) do
    asdu = Business.get_message(gateway_id, start_time, end_time, max_number)
    Server.request(server, gateway_id, asdu, opts)
  end

  def get_history(server, gateway_id, devices, opts \\ []) when is_list(devices) do
    Server.request(server, gateway_id, Business.get_his_data(gateway_id, devices), opts)
  end

  # ---------------------------------------------------------------------------
  # 8.14 Remote Control (YK) & Remote Regulation (YT)
  # ---------------------------------------------------------------------------

  @spec send_control(
          GenServer.server(),
          String.t(),
          String.t(),
          String.t(),
          Types.ctrl_type(),
          term(),
          keyword()
        ) ::
          {:ok, DataAsdu.t()} | {:error, term()}
  def send_control(server, gateway_id, device_id, data_refer, ctrl_type, ctrl_val, opts \\ []) do
    asdu = Business.ctrl_cmd(gateway_id, device_id, data_refer, ctrl_type, ctrl_val)

    res = Server.request(server, gateway_id, asdu, opts)

    Telemetry.execute([:ex_cep, :cluster, :control, :executed], %{}, %{
      gateway_id: gateway_id,
      device_id: device_id,
      data_refer: data_refer,
      ctrl_type: ctrl_type,
      status: if(match?({:ok, %DataAsdu{data: %{"Status" => "0"}}}, res), do: :ok, else: :error)
    })

    res
  end

  @doc """
  Executes a complete Select-Before-Operate (SBO) sequence:
  1. `select` (`:yk_select` or `:yt_select`)
  2. `execute` (`:yk_execute` or `:yt_execute`)
  """
  @spec sbo_control(
          GenServer.server(),
          String.t(),
          String.t(),
          String.t(),
          :yk | :yt,
          term(),
          keyword()
        ) ::
          {:ok, DataAsdu.t()} | {:error, term()}
  def sbo_control(server, gateway_id, device_id, data_refer, mode, ctrl_val, opts \\ [])
      when mode in [:yk, :yt] do
    {sel_type, exec_type} =
      case mode do
        :yk -> {:yk_select, :yk_execute}
        :yt -> {:yt_select, :yt_execute}
      end

    with {:ok, %DataAsdu{data: %{"Status" => "0"}}} <-
           send_control(server, gateway_id, device_id, data_refer, sel_type, ctrl_val, opts) do
      send_control(server, gateway_id, device_id, data_refer, exec_type, ctrl_val, opts)
    else
      {:ok, %DataAsdu{data: data}} -> {:error, {:select_failed, data}}
      {:error, _} = err -> err
    end
  end

  @doc "Executes a direct control command (`:yk_direct` or `:yt_direct`)."
  def direct_control(server, gateway_id, device_id, data_refer, mode, ctrl_val, opts \\ [])
      when mode in [:yk, :yt] do
    ctrl_type = if mode == :yk, do: :yk_direct, else: :yt_direct
    send_control(server, gateway_id, device_id, data_refer, ctrl_type, ctrl_val, opts)
  end

  # ---------------------------------------------------------------------------
  # 8.15 Parameter / Setting Preset, Activate, Cancel
  # ---------------------------------------------------------------------------

  def preset_parameters(server, gateway_id, device_id, set_id, para_list, opts \\ []) do
    asdu = Business.para_set(gateway_id, device_id, set_id, para_list)
    Server.request(server, gateway_id, asdu, opts)
  end

  def activate_parameters(server, gateway_id, device_id, set_id, opts \\ []) do
    asdu = Business.para_activate(gateway_id, device_id, set_id)
    Server.request(server, gateway_id, asdu, opts)
  end

  def cancel_parameters(server, gateway_id, device_id, set_id, opts \\ []) do
    asdu = Business.para_cancel(gateway_id, device_id, set_id)
    Server.request(server, gateway_id, asdu, opts)
  end

  @doc "Performs a full two-phase Preset -> Activate parameter update."
  def update_parameters(server, gateway_id, device_id, para_list, opts \\ []) do
    set_id = Keyword.get_lazy(opts, :set_id, &Types.next_uint32_id/0)

    with {:ok, %DataAsdu{data: %{"Status" => "0"}}} <-
           preset_parameters(server, gateway_id, device_id, set_id, para_list, opts) do
      activate_parameters(server, gateway_id, device_id, set_id, opts)
    else
      {:ok, %DataAsdu{data: data}} -> {:error, {:preset_failed, data}}
      {:error, _} = err -> err
    end
  end
end
