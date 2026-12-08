defmodule ExCEP.Cluster.Handler do
  @moduledoc """
  Callback behaviour for handling Gateway-initiated ASDUs on the Cluster (Master) server.
  """

  alias ExCEP.Codec.DataAsdu

  @type state :: term()

  @callback init(opts :: term()) :: {:ok, state()}

  @callback handle_asdu(
              gateway_id :: String.t(),
              asdu :: DataAsdu.t(),
              channel :: :management | :business,
              state :: state()
            ) :: {:reply, DataAsdu.t(), state()} | {:noreply, state()}
end

defmodule ExCEP.Cluster.DefaultHandler do
  @moduledoc """
  Default `ExCEP.Cluster.Handler` that acknowledges Gateway reports (`ModelChange`, `DevAdd`,
  `DevUpdate`, `DevDel`, `DataSpont`), accepts incoming chunked `FileSend`/`FileDataTrans`
  transfers with CRC32 verification, and invokes optional user callbacks (`:on_asdu`, `:on_file_received`).
  """

  @behaviour ExCEP.Cluster.Handler

  alias ExCEP.Cluster.Session
  alias ExCEP.Codec.DataAsdu
  alias ExCEP.Codec.Services.{Business, Common}
  alias ExCEP.Common.{Timestamp, Types}
  alias ExCEP.Gateway.FileTransfer

  defstruct [
    :on_asdu,
    :on_file_received,
    compat: %ExCEP.Compat{},
    files: %{},
    file_transfers: %{}
  ]

  @impl true
  def init(opts) do
    opts = if is_list(opts), do: opts, else: []

    {:ok,
     %__MODULE__{
       on_asdu: Keyword.get(opts, :on_asdu),
       on_file_received: Keyword.get(opts, :on_file_received),
       compat: Keyword.get(opts, :compat, %ExCEP.Compat{}),
       files: Keyword.get(opts, :files, %{})
     }}
  end

  @impl true
  def handle_asdu(gateway_id, %DataAsdu{} = asdu, channel, state) do
    if is_function(state.on_asdu, 3), do: state.on_asdu.(gateway_id, asdu, channel)
    dispatch(gateway_id, asdu, state)
  end

  defp dispatch(_gw, %DataAsdu{head: %{fun_name: "ModelChange"}} = req, state) do
    results =
      req.data
      |> Map.get("Models", [])
      |> Enum.map(fn m -> %{"ModelName" => Map.get(m, "ModelName", ""), "Status" => "0"} end)

    {:reply, Business.model_change_resp(req, results), state}
  end

  defp dispatch(_gw, %DataAsdu{head: %{fun_name: "DevAdd"}} = req, state) do
    results = ok_device_results(req.data)
    {:reply, Business.dev_add_resp(req, results), state}
  end

  defp dispatch(_gw, %DataAsdu{head: %{fun_name: "DevUpdate"}} = req, state) do
    results = ok_device_results(req.data)
    {:reply, Business.dev_update_resp(req, results), state}
  end

  defp dispatch(_gw, %DataAsdu{head: %{fun_name: "DevDel"}} = req, state) do
    results = ok_device_results(req.data)
    {:reply, Business.dev_del_resp(req, results, compat: state.compat), state}
  end

  defp dispatch(_gw, %DataAsdu{head: %{fun_name: "DataSpont"}} = req, state) do
    results = ok_device_results(req.data)
    {:reply, Business.data_spont_resp(req, results), state}
  end

  # Section 6.2.1 Gateway -> Cluster FileGet (e.g. DeviceUpdate / AppInstall package download)
  defp dispatch(gw, %DataAsdu{head: %{fun_name: "FileGet"}} = req, state) do
    path = Map.get(req.data, "FullPathFileName", "")
    cmd_id = to_string(Map.get(req.data, "CmdId", "0"))

    case Map.fetch(state.files, path) do
      {:ok, content} when is_binary(content) ->
        resp =
          Common.file_get_resp(req, :ok,
            cmd_id: cmd_id,
            file_crc: Types.crc32_hex(content),
            file_size: byte_size(content),
            modify_time: Timestamp.now()
          )

        session_pid = self()

        Task.start(fn ->
          try do
            _ =
              FileTransfer.serve_file_chunks(
                &Session.request(session_pid, &1),
                gw,
                cmd_id,
                content
              )
          catch
            :exit, _ -> :ok
          end
        end)

        {:reply, resp, state}

      :error ->
        {:reply,
         Common.file_get_resp(req, {:error, :file_no_exist, "file not found"}, cmd_id: cmd_id),
         state}
    end
  end

  # Section 6.2.2 incoming FileSend + FileDataTrans reassembly
  defp dispatch(_gw, %DataAsdu{head: %{fun_name: "FileSend"}} = req, state) do
    cmd_id = to_string(Map.get(req.data, "CmdId", "0"))
    size_raw = Map.get(req.data, "FileSize", "0")

    cond do
      map_size(state.file_transfers) >= 32 and not Map.has_key?(state.file_transfers, cmd_id) ->
        {:reply, Common.file_send_resp(req, {:error, :exec_cmd_error, "too many transfers"}),
         state}

      file_size_exceeds_limit?(size_raw) ->
        {:reply, Common.file_send_resp(req, {:error, :file_format_error, "file too large"}),
         state}

      true ->
        xfer = %{
          path: Map.get(req.data, "FullPathFileName", ""),
          crc: Map.get(req.data, "FileCrc", ""),
          size: size_raw,
          received_bytes: 0,
          chunks: []
        }

        {:reply, Common.file_send_resp(req, :ok),
         %{state | file_transfers: Map.put(state.file_transfers, cmd_id, xfer)}}
    end
  end

  defp dispatch(gw, %DataAsdu{head: %{fun_name: "FileDataTrans"}} = req, state) do
    cmd_id = to_string(Map.get(req.data, "CmdId", "0"))

    case Map.get(state.file_transfers, cmd_id) do
      nil ->
        {:reply, Common.file_data_trans_resp(req, {:error, :file_no_exist, "unknown cmd_id"}),
         state}

      xfer ->
        case FileTransfer.append_segment(xfer, req) do
          {:more, updated} ->
            {:reply, Common.file_data_trans_resp(req, :ok),
             %{state | file_transfers: Map.put(state.file_transfers, cmd_id, updated)}}

          {:done, content} ->
            if is_function(state.on_file_received, 3) do
              state.on_file_received.(gw, xfer.path, content)
            end

            {:reply, Common.file_data_trans_resp(req, :ok),
             %{state | file_transfers: Map.delete(state.file_transfers, cmd_id)}}

          {:error, code, reason} ->
            {:reply, Common.file_data_trans_resp(req, {:error, code, inspect(reason)}),
             %{state | file_transfers: Map.delete(state.file_transfers, cmd_id)}}
        end
    end
  end

  # One-way alarms & results
  defp dispatch(_gw, %DataAsdu{head: %{fun_name: fun}}, state)
       when fun in ["SysAlarm", "ConAlarm", "AppAlarm", "DeviceUpdateResult", "AppInstallResult"] do
    {:noreply, state}
  end

  defp dispatch(_gw, _asdu, state), do: {:noreply, state}

  defp ok_device_results(data) do
    data
    |> Map.get("Devices", [])
    |> Enum.map(fn d -> %{"DeviceId" => Map.get(d, "DeviceId", ""), "Status" => "0"} end)
  end

  defp file_size_exceeds_limit?(s) when is_integer(s), do: s > FileTransfer.max_file_size()

  defp file_size_exceeds_limit?(s) when is_binary(s) do
    case Integer.parse(s) do
      {n, ""} -> n > FileTransfer.max_file_size()
      _ -> false
    end
  end

  defp file_size_exceeds_limit?(_), do: false
end
