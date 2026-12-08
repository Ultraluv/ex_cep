defmodule ExCEP.Gateway.FileTransfer do
  @moduledoc """
  Bidirectional chunked file transfer engine per CSG CEP TS2.2 Section 6.2.

  Supports both directions:
  - **Pull (`FileGet`, Section 6.2.1)** — Requester sends `FileGet`, receives `FileGetResp`
    metadata (`FileCrc`, `FileSize`, `ModifyTime`), and receives & acknowledges each
    `FileDataTrans` segment until `Continue == "0"`, verifying CRC32 + size.
  - **Push (`FileSend`, Section 6.2.2)** — Sender sends `FileSend`, awaits `FileSendResp`,
    then streams `FileDataTrans` chunks stop-and-wait until complete.
  """

  alias ExCEP.Codec.DataAsdu
  alias ExCEP.Codec.Services.Common
  alias ExCEP.Common.{Timestamp, Types}
  alias ExCEP.Config
  alias ExCEP.Telemetry

  @doc """
  Splits binary `content` into chunks of `chunk_size` bytes with 1-based segment numbers
  and `has_more?` boolean flags.
  """
  @spec chunk_binary(binary(), pos_integer()) :: [{pos_integer(), binary(), boolean()}]
  def chunk_binary(<<>>, _chunk_size), do: [{1, <<>>, false}]

  def chunk_binary(content, chunk_size) when is_binary(content) and chunk_size > 0 do
    do_chunk(content, chunk_size, 1, [])
  end

  defp do_chunk(bin, chunk_size, seg_no, acc) when byte_size(bin) <= chunk_size do
    Enum.reverse([{seg_no, bin, false} | acc])
  end

  defp do_chunk(bin, chunk_size, seg_no, acc) do
    <<chunk::binary-size(^chunk_size), rest::binary>> = bin
    do_chunk(rest, chunk_size, seg_no + 1, [{seg_no, chunk, true} | acc])
  end

  @doc """
  Pushes `content` (binary) to a remote peer using `request_fn.(asdu) :: {:ok, resp} | {:error, reason}`.
  """
  @spec push_binary(
          (DataAsdu.t() -> {:ok, DataAsdu.t()} | {:error, term()}),
          String.t(),
          String.t(),
          binary(),
          keyword()
        ) :: :ok | {:error, term()}
  def push_binary(request_fn, node_id, remote_path, content, opts \\ [])
      when is_function(request_fn, 1) and is_binary(content) do
    cmd_id = Keyword.get_lazy(opts, :cmd_id, &Types.next_uint32_id/0)
    chunk_size = Keyword.get(opts, :chunk_size, Config.get(:file_chunk_size))
    modify_time = Keyword.get_lazy(opts, :modify_time, &Timestamp.now/0)
    crc = Types.crc32_hex(content)

    Telemetry.execute(
      [:ex_cep, :file_transfer, :start],
      %{file_size: byte_size(content)},
      %{direction: :push, path: remote_path, cmd_id: cmd_id}
    )

    send_req =
      Common.file_send(node_id, remote_path,
        cmd_id: cmd_id,
        file_crc: crc,
        file_size: byte_size(content),
        modify_time: modify_time
      )

    with {:ok, %DataAsdu{head: %{fun_name: "FileSendResp"}, data: %{"Status" => "0"}}} <-
           request_fn.(send_req) do
      result = stream_chunks(request_fn, node_id, cmd_id, content, chunk_size, :push)

      Telemetry.execute(
        [:ex_cep, :file_transfer, :stop],
        %{file_size: byte_size(content)},
        %{direction: :push, path: remote_path, cmd_id: cmd_id, status: result}
      )

      result
    else
      {:ok, %DataAsdu{data: data}} -> {:error, {:file_send_rejected, data}}
      {:error, _} = err -> err
    end
  end

  @doc """
  Streams `content` chunks in response to a peer's `FileGet` after `FileGetResp` has been sent.
  Uses stop-and-wait per-segment confirmation (`FileDataTrans` -> `FileDataTransResp`).
  """
  @spec serve_file_chunks(
          (DataAsdu.t() -> {:ok, DataAsdu.t()} | {:error, term()}),
          String.t(),
          String.t(),
          binary(),
          keyword()
        ) :: :ok | {:error, term()}
  def serve_file_chunks(request_fn, node_id, cmd_id, content, opts \\ [])
      when is_function(request_fn, 1) and is_binary(content) do
    chunk_size = Keyword.get(opts, :chunk_size, Config.get(:file_chunk_size))
    stream_chunks(request_fn, node_id, cmd_id, content, chunk_size, :pull_serve)
  end

  @max_file_size 16 * 1024 * 1024

  @doc "Returns the maximum allowed transfer size in bytes (16 MiB)."
  @spec max_file_size() :: pos_integer()
  def max_file_size, do: @max_file_size

  @doc """
  Verifies reassembled file content against expected `FileCrc` and `FileSize` metadata.
  """
  @spec verify_file(binary(), term(), term()) :: :ok | {:error, term()}
  def verify_file(content, expected_crc, expected_size) do
    actual_size = byte_size(content)
    actual_crc = :erlang.crc32(content)

    with {:ok, expected_size_int} <- parse_non_neg_int(expected_size),
         :ok <-
           if(actual_size == expected_size_int,
             do: :ok,
             else: {:error, {:size_mismatch, actual_size, expected_size_int}}
           ),
         {:ok, exp_crc_int} <- Types.parse_crc32_hex(expected_crc) do
      if actual_crc == exp_crc_int do
        :ok
      else
        {:error, {:crc_mismatch, Types.crc32_hex(content), expected_crc}}
      end
    end
  end

  defp parse_non_neg_int(n) when is_integer(n) and n >= 0, do: {:ok, n}

  defp parse_non_neg_int(s) when is_binary(s) do
    case Integer.parse(s) do
      {n, ""} when n >= 0 -> {:ok, n}
      _ -> {:error, :invalid_file_size}
    end
  end

  defp parse_non_neg_int(_), do: {:error, :invalid_file_size}

  @doc """
  Helper for `FileGet` receiver/reassembler state.
  Given a `FileGetResp` ASDU, creates an initial transfer accumulator map.
  Rejects negative/non-integer `FileSize` or declared sizes exceeding `:max_bytes`
  (default `#{@max_file_size}` bytes).
  """
  @spec init_pull_state(String.t(), DataAsdu.t(), keyword()) :: {:ok, map()} | {:error, term()}
  def init_pull_state(path, asdu, opts \\ [])

  def init_pull_state(
        path,
        %DataAsdu{
          head: %{fun_name: "FileGetResp"},
          data: %{"Status" => "0"} = d
        },
        opts
      ) do
    max_bytes = Keyword.get(opts, :max_bytes, @max_file_size)
    raw_size = Map.get(d, "FileSize", "0")

    case parse_non_neg_int(raw_size) do
      {:ok, sz} when sz <= max_bytes ->
        {:ok,
         %{
           cmd_id: to_string(Map.get(d, "CmdId", "0")),
           path: path,
           crc: Map.get(d, "FileCrc", ""),
           size: raw_size,
           modify_time: Map.get(d, "ModifyTime", ""),
           next_seg_no: 1,
           max_bytes: max_bytes,
           chunks: []
         }}

      {:ok, sz} ->
        {:error, {:file_too_large, sz, max_bytes}}

      {:error, _} = err ->
        err
    end
  end

  def init_pull_state(_path, %DataAsdu{data: d}, _opts), do: {:error, {:file_get_rejected, d}}

  @doc """
  Validates monotonic `FileSegNo` (1, 2, 3, ...) and Base64-decodes a `FileDataTrans` ASDU
  into a transfer accumulator map.

  Returns:
  - `{:more, updated_xfer}` when `Continue == "1"`
  - `{:done, content}` when `Continue == "0"` and CRC32 + size match
  - `{:error, error_code, reason}` on out-of-order segment, invalid base64, or CRC/size mismatch
  """
  @spec append_segment(map(), DataAsdu.t()) ::
          {:more, map()} | {:done, binary()} | {:error, atom(), term()}
  def append_segment(xfer, %DataAsdu{data: data}) do
    expected_seg = Map.get(xfer, :next_seg_no, 1)
    seg_str = to_string(Map.get(data, "FileSegNo", ""))
    b64 = Map.get(data, "Content", "")
    has_more? = Map.get(data, "Continue") == "1"
    received_bytes = Map.get(xfer, :received_bytes, 0)
    max_bytes = Map.get(xfer, :max_bytes, @max_file_size)

    declared_limit =
      case parse_non_neg_int(Map.get(xfer, :size)) do
        {:ok, sz} when sz >= 0 -> min(sz, max_bytes)
        _ -> max_bytes
      end

    with {:seg, {seg_no, ""}} when seg_no == expected_seg <- {:seg, Integer.parse(seg_str)},
         {:b64_bin, true} <- {:b64_bin, is_binary(b64)},
         {:b64, {:ok, raw}} <- {:b64, Base.decode64(b64)} do
      new_received = received_bytes + byte_size(raw)

      cond do
        new_received > declared_limit ->
          {:error, :file_format_error, {:file_too_large, new_received, declared_limit}}

        has_more? ->
          {:more,
           xfer
           |> Map.put(:chunks, [raw | xfer.chunks])
           |> Map.put(:received_bytes, new_received)
           |> Map.put(:next_seg_no, expected_seg + 1)}

        true ->
          content = [raw | xfer.chunks] |> Enum.reverse() |> IO.iodata_to_binary()

          case verify_file(content, xfer.crc, xfer.size) do
            :ok -> {:done, content}
            {:error, reason} -> {:error, :file_format_error, reason}
          end
      end
    else
      {:seg, _} ->
        {:error, :data_format_error, {:unexpected_seg_no, seg_str, expected_seg}}

      {:b64_bin, false} ->
        {:error, :data_format_error, :invalid_base64}

      {:b64, :error} ->
        {:error, :data_format_error, :invalid_base64}
    end
  end

  defp stream_chunks(request_fn, node_id, cmd_id, content, chunk_size, direction) do
    content
    |> chunk_binary(chunk_size)
    |> Enum.reduce_while(:ok, fn {seg_no, chunk, has_more?}, :ok ->
      trans = Common.file_data_trans(node_id, cmd_id, seg_no, chunk, has_more?)

      Telemetry.execute(
        [:ex_cep, :file_transfer, :chunk],
        %{bytes: byte_size(chunk), seg_no: seg_no},
        %{direction: direction, cmd_id: cmd_id, has_more?: has_more?}
      )

      case request_fn.(trans) do
        {:ok, %DataAsdu{head: %{fun_name: "FileDataTransResp"}, data: %{"Status" => "0"}}} ->
          {:cont, :ok}

        {:ok, %DataAsdu{data: data}} ->
          {:halt, {:error, {:segment_rejected, seg_no, data}}}

        {:error, _} = err ->
          {:halt, err}
      end
    end)
  end
end
