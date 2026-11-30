defmodule ExCEP.Codec.Services.Common do
  @moduledoc """
  Builders and helpers for Common Data ASDUs (CSG CEP TS2.2 Section 6),
  supported on both Management (9901) and Business (9902) channels:
  - Channel Heartbeat (`Health`)
  - File Pull (`FileGet`, `FileGetResp`, `FileDataTrans`, `FileDataTransResp`)
  - File Push (`FileSend`, `FileSendResp`, `FileDataTrans`, `FileDataTransResp`)
  """

  alias ExCEP.Codec.DataAsdu
  alias ExCEP.Common.{ErrorCode, Types}

  # ---------------------------------------------------------------------------
  # 6.1 Heartbeat
  # ---------------------------------------------------------------------------

  @spec health(String.t(), keyword()) :: DataAsdu.t()
  def health(node_id, opts \\ []) do
    DataAsdu.new("Health", node_id, Keyword.get(opts, :cot, :periodic), %{}, opts)
  end

  # ---------------------------------------------------------------------------
  # 6.2.1 File Pull (召唤文件)
  # ---------------------------------------------------------------------------

  @spec file_get(String.t(), String.t(), keyword()) :: DataAsdu.t()
  def file_get(node_id, full_path_file_name, opts \\ []) do
    cmd_id = Keyword.get_lazy(opts, :cmd_id, &Types.next_uint32_id/0)

    DataAsdu.new(
      "FileGet",
      node_id,
      :request,
      %{"CmdId" => to_string(cmd_id), "FullPathFileName" => full_path_file_name},
      opts
    )
  end

  @spec file_get_resp(
          DataAsdu.t(),
          :ok | {:error, ErrorCode.t() | String.t(), String.t()},
          keyword()
        ) ::
          DataAsdu.t()
  def file_get_resp(%DataAsdu{} = req, :ok, opts) do
    cmd_id = Map.get(req.data, "CmdId", Keyword.get(opts, :cmd_id, "0"))

    data =
      %{
        "CmdId" => to_string(cmd_id),
        "Status" => "0",
        "FileCrc" => Keyword.fetch!(opts, :file_crc),
        "FileSize" => to_string(Keyword.fetch!(opts, :file_size)),
        "ModifyTime" => Keyword.fetch!(opts, :modify_time)
      }
      |> maybe_put("Note", Keyword.get(opts, :note))

    DataAsdu.reply(req, "FileGetResp", data)
  end

  def file_get_resp(%DataAsdu{} = req, {:error, error_code, note}, opts) do
    cmd_id = Map.get(req.data, "CmdId", Keyword.get(opts, :cmd_id, "0"))

    data = %{
      "CmdId" => to_string(cmd_id),
      "Status" => "1",
      "ErrorCode" => ErrorCode.encode(error_code),
      "Note" => note
    }

    DataAsdu.reply(req, "FileGetResp", data)
  end

  # ---------------------------------------------------------------------------
  # 6.2.2 File Push (推送文件)
  # ---------------------------------------------------------------------------

  @spec file_send(String.t(), String.t(), keyword()) :: DataAsdu.t()
  def file_send(node_id, full_path_file_name, opts) do
    cmd_id = Keyword.get_lazy(opts, :cmd_id, &Types.next_uint32_id/0)

    data = %{
      "CmdId" => to_string(cmd_id),
      "FullPathFileName" => full_path_file_name,
      "FileCrc" => Keyword.fetch!(opts, :file_crc),
      "FileSize" => to_string(Keyword.fetch!(opts, :file_size)),
      "ModifyTime" => Keyword.fetch!(opts, :modify_time)
    }

    DataAsdu.new("FileSend", node_id, :request, data, opts)
  end

  @spec file_send_resp(
          DataAsdu.t(),
          :ok | {:error, ErrorCode.t() | String.t(), String.t()},
          keyword()
        ) ::
          DataAsdu.t()
  def file_send_resp(%DataAsdu{} = req, result, opts \\ []) do
    cmd_id = Map.get(req.data, "CmdId", Keyword.get(opts, :cmd_id, "0"))

    DataAsdu.reply(
      req,
      "FileSendResp",
      status_payload(%{"CmdId" => to_string(cmd_id)}, result, opts)
    )
  end

  # ---------------------------------------------------------------------------
  # File Segment Transfer & Ack (shared by Pull & Push)
  # ---------------------------------------------------------------------------

  @spec file_data_trans(String.t(), String.t(), pos_integer(), binary(), boolean(), keyword()) ::
          DataAsdu.t()
  def file_data_trans(node_id, cmd_id, seg_no, raw_chunk, has_more?, opts \\ []) do
    data = %{
      "CmdId" => to_string(cmd_id),
      "FileSegNo" => to_string(seg_no),
      "Content" => Base.encode64(raw_chunk),
      "Continue" => if(has_more?, do: "1", else: "0")
    }

    DataAsdu.new("FileDataTrans", node_id, Keyword.get(opts, :cot, :request), data, opts)
  end

  @spec file_data_trans_resp(
          DataAsdu.t(),
          :ok | {:error, ErrorCode.t() | String.t(), String.t()},
          keyword()
        ) :: DataAsdu.t()
  def file_data_trans_resp(%DataAsdu{} = req, result, opts \\ []) do
    base = %{
      "CmdId" => to_string(Map.get(req.data, "CmdId", "0")),
      "FileSegNo" => to_string(Map.get(req.data, "FileSegNo", "1"))
    }

    DataAsdu.reply(req, "FileDataTransResp", status_payload(base, result, opts), cot: :confirm)
  end

  # ---------------------------------------------------------------------------
  # Shared Status Helper
  # ---------------------------------------------------------------------------

  @doc false
  def status_payload(base \\ %{}, result, opts \\ [])

  def status_payload(base, :ok, opts) do
    base
    |> Map.put("Status", "0")
    |> maybe_put("Note", Keyword.get(opts, :note))
  end

  def status_payload(base, {:error, error_code, note}, _opts) do
    base
    |> Map.put("Status", "1")
    |> Map.put("ErrorCode", ErrorCode.encode(error_code))
    |> Map.put("Note", note)
  end

  defp maybe_put(map, _k, nil), do: map
  defp maybe_put(map, k, v), do: Map.put(map, k, v)
end
