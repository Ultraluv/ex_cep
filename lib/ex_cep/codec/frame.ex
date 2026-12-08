defmodule ExCEP.Codec.Frame do
  @moduledoc """
  APDU framing codec for CSG CEP TS2.2 Section 4.6–4.8.

  ## Frame Layout
  ```text
  +-----------------------------------+------------------+------------------------+
  | Fixed 32-byte Header              | ASDU (0..65535B) | Optional SM2 Sig (64B) |
  +-----------------------------------+------------------+------------------------+
  ```

  ### 32-Byte Header (Table 1)
  - Bytes 0..3: Sync bytes `<<0xEB, 0x90, 0xEB, 0x90>>`
  - Bytes 4..5: ASDU wire length (`uint16`, big-endian, max 65535)
  - Byte 6: Control byte (Figure 5):
    - `bit0` (`0x01`): Signature flag (1 = 64-byte SM2 signature appended)
    - `bit1` (`0x02`): Auth flag (1 = binary authentication ASDU)
    - `bit2` (`0x04`): Compression flag (1 = deflate/zlib compressed ASDU)
    - `bit3..bit7`: Reserved (`0`)
  - Byte 7: Reserved (`0x00`)
  - Bytes 8..31: `GatewayId` (24 bytes, 1..23 byte UTF-8 string, NUL-terminated & NUL-padded)
  """

  import Bitwise
  alias ExCEP.Crypto.Signer

  @sync <<0xEB, 0x90, 0xEB, 0x90>>
  @header_size 32
  @signature_size 64
  @max_asdu_size 65_535
  @max_gateway_id_len 23

  @flag_signed 0x01
  @flag_auth 0x02
  @flag_compressed 0x04

  defstruct [
    :gateway_id,
    :asdu,
    :signature,
    :raw_signed_data,
    compressed?: false,
    auth?: false,
    signed?: false,
    reserved: 0
  ]

  @type t :: %__MODULE__{
          gateway_id: String.t(),
          asdu: binary(),
          signature: binary() | nil,
          raw_signed_data: binary() | nil,
          compressed?: boolean(),
          auth?: boolean(),
          signed?: boolean(),
          reserved: non_neg_integer()
        }

  @doc "Returns the 4-byte sync header `<<0xEB, 0x90, 0xEB, 0x90>>`."
  @spec sync_bytes() :: <<_::32>>
  def sync_bytes, do: @sync

  @doc "Reconstructs the exact raw wire bytes of a decoded `%Frame{}` (header + wire ASDU + optional 64B signature)."
  @spec raw_wire(t()) :: binary() | nil
  def raw_wire(%__MODULE__{raw_signed_data: nil}), do: nil

  def raw_wire(%__MODULE__{raw_signed_data: body, signed?: true, signature: sig})
      when is_binary(sig),
      do: <<body::binary, sig::binary>>

  def raw_wire(%__MODULE__{raw_signed_data: body}), do: body

  @doc """
  Encodes a `%Frame{}` into wire binary.

  ## Options
  - `:signer` - `{module, opts}` implementing `ExCEP.Crypto.Signer` (required when `signed?: true`
    and `frame.signature == nil`)
  - `:deflate_mode` - `:zlib` (default, RFC 1950) or `:raw` (RFC 1951 raw deflate)
  - `:cipher` - optional `{module, opts}` implementing `ExCEP.Transport.Cipher` (e.g. SM4)
  """
  @spec encode(t(), keyword()) :: {:ok, binary()} | {:error, term()}
  def encode(%__MODULE__{} = frame, opts \\ []) do
    deflate_mode = Keyword.get(opts, :deflate_mode, :zlib)
    cipher = Keyword.get(opts, :cipher)

    with {:ok, gw_bin} <- encode_gateway_id(frame.gateway_id),
         {:ok, compressed_asdu} <- maybe_compress(frame.asdu, frame.compressed?, deflate_mode),
         {:ok, wire_asdu} <- maybe_encrypt(compressed_asdu, cipher),
         :ok <- validate_asdu_len(wire_asdu) do
      ctrl = encode_ctrl(frame.compressed?, frame.auth?, frame.signed?)
      len = byte_size(wire_asdu)

      header =
        <<@sync, len::unsigned-big-16, ctrl::unsigned-8, frame.reserved::unsigned-8,
          gw_bin::binary>>

      body = <<header::binary, wire_asdu::binary>>

      if frame.signed? do
        case resolve_signature(frame.signature, body, Keyword.get(opts, :signer)) do
          {:ok, sig} -> {:ok, <<body::binary, sig::binary>>}
          {:error, _} = err -> err
        end
      else
        {:ok, body}
      end
    end
  end

  @doc """
  Decodes a single complete APDU frame binary.

  ## Options
  - `:signer` - `{module, opts}` for SM2 signature verification when `signed?: true`
  - `:verify_signature` - boolean (default `true` when `:signer` is provided, `false` otherwise)
  """
  @spec decode(binary(), keyword()) :: {:ok, t()} | {:error, term()}
  def decode(binary, opts \\ []) when is_binary(binary) do
    case decode_next(binary, opts) do
      {:ok, frame, <<>>} -> {:ok, frame}
      {:ok, _frame, _trailing} -> {:error, :trailing_bytes}
      {:more, _} -> {:error, :incomplete_frame}
      {:error, _} = err -> err
    end
  end

  @doc """
  Extracts all complete APDU frames from a TCP byte stream buffer.

  Returns `{:ok, frames, rest_buffer}` or `{:error, reason, rest_buffer}`.
  Automatically skips leading garbage bytes until the `0xEB 0x90 0xEB 0x90` sync header.
  """
  @spec decode_stream(binary(), keyword()) ::
          {:ok, [t()], binary()} | {:error, term(), binary()}
  def decode_stream(buffer, opts \\ []) when is_binary(buffer) do
    do_decode_stream(buffer, opts, [])
  end

  defp do_decode_stream(buffer, opts, acc) do
    case decode_next(buffer, opts) do
      {:ok, frame, rest} ->
        do_decode_stream(rest, opts, [frame | acc])

      {:more, rest} ->
        {:ok, Enum.reverse(acc), rest}

      {:error, reason} ->
        {:error, reason, <<>>}
    end
  end

  @doc """
  Decodes the next complete frame from `buffer`.

  Returns `{:ok, frame, rest}`, `{:more, remaining_buffer}`, or `{:error, reason}`.
  """
  @spec decode_next(binary(), keyword()) ::
          {:ok, t(), binary()} | {:more, binary()} | {:error, term()}
  def decode_next(buffer, opts \\ [])

  def decode_next(buffer, _opts) when byte_size(buffer) < 4 do
    {:more, buffer}
  end

  def decode_next(<<@sync, _::binary>> = buffer, _opts) when byte_size(buffer) < @header_size do
    {:more, buffer}
  end

  def decode_next(
        <<@sync, len::unsigned-big-16, ctrl::unsigned-8, reserved::unsigned-8,
          gw_bin::binary-size(24), payload_and_rest::binary>> = buffer,
        opts
      ) do
    {compressed?, auth?, signed?} = decode_ctrl(ctrl)
    sig_len = if signed?, do: @signature_size, else: 0
    needed = len + sig_len

    if byte_size(payload_and_rest) < needed do
      {:more, buffer}
    else
      <<wire_asdu::binary-size(^len), sig_bin::binary-size(^sig_len), rest::binary>> =
        payload_and_rest

      header = binary_part(buffer, 0, @header_size)
      signed_data = <<header::binary, wire_asdu::binary>>
      signature = if signed?, do: sig_bin, else: nil

      with :ok <- check_cipher_authentication(signed?, opts),
           :ok <- maybe_verify_signature(signed?, signed_data, signature, opts),
           {:ok, plain_asdu} <- maybe_decrypt(wire_asdu, Keyword.get(opts, :cipher)),
           {:ok, asdu} <- maybe_decompress(plain_asdu, compressed?),
           {:ok, gateway_id} <- decode_gateway_id(gw_bin) do
        frame = %__MODULE__{
          gateway_id: gateway_id,
          asdu: asdu,
          signature: signature,
          raw_signed_data: signed_data,
          compressed?: compressed?,
          auth?: auth?,
          signed?: signed?,
          reserved: reserved
        }

        {:ok, frame, rest}
      end
    end
  end

  def decode_next(buffer, opts) do
    case :binary.match(buffer, @sync) do
      {pos, 4} ->
        decode_next(binary_part(buffer, pos, byte_size(buffer) - pos), opts)

      :nomatch ->
        # Retain up to last 3 bytes in case sync header straddles chunk boundary
        keep = min(3, byte_size(buffer))
        {:more, binary_part(buffer, byte_size(buffer) - keep, keep)}
    end
  end

  @doc "Verifies the 64-byte frame-level signature of a decoded `%Frame{}` against `signer`."
  @spec verify_signature(t(), term()) :: :ok | {:error, term()}
  def verify_signature(%__MODULE__{signed?: false}, _signer), do: :ok
  def verify_signature(%__MODULE__{signed?: true}, nil), do: :ok

  def verify_signature(
        %__MODULE__{signed?: true, raw_signed_data: data, signature: sig},
        signer
      )
      when is_binary(data) and is_binary(sig) do
    Signer.verify(signer, data, sig)
  end

  # ---------------------------------------------------------------------------
  # Helpers
  # ---------------------------------------------------------------------------

  @spec encode_ctrl(boolean(), boolean(), boolean()) :: non_neg_integer()
  def encode_ctrl(compressed?, auth?, signed?) do
    c = if compressed?, do: @flag_compressed, else: 0
    a = if auth?, do: @flag_auth, else: 0
    s = if signed?, do: @flag_signed, else: 0
    c ||| a ||| s
  end

  @spec decode_ctrl(non_neg_integer()) :: {boolean(), boolean(), boolean()}
  def decode_ctrl(ctrl) do
    {
      (ctrl &&& @flag_compressed) != 0,
      (ctrl &&& @flag_auth) != 0,
      (ctrl &&& @flag_signed) != 0
    }
  end

  defp encode_gateway_id(id) when is_binary(id) do
    len = byte_size(id)

    cond do
      len == 0 ->
        {:error, :empty_gateway_id}

      len > @max_gateway_id_len ->
        {:error, {:gateway_id_too_long, len}}

      true ->
        pad_len = 24 - len
        {:ok, <<id::binary, 0::size(pad_len * 8)>>}
    end
  end

  defp encode_gateway_id(_), do: {:error, :invalid_gateway_id}

  defp decode_gateway_id(<<gw_bin::binary-size(24)>>) do
    case :binary.split(gw_bin, <<0>>) do
      [head, _rest] when byte_size(head) >= 1 and byte_size(head) <= @max_gateway_id_len ->
        {:ok, head}

      _ ->
        {:error, :invalid_gateway_id}
    end
  end

  defp validate_asdu_len(bin) do
    max_size = min(ExCEP.Config.get(:max_asdu_size), @max_asdu_size)

    if byte_size(bin) <= max_size do
      :ok
    else
      {:error, {:asdu_too_large, byte_size(bin)}}
    end
  end

  defp maybe_compress(data, false, _mode), do: {:ok, data}
  defp maybe_compress(data, true, :zlib), do: {:ok, :zlib.compress(data)}

  defp maybe_compress(data, true, :raw) do
    z = :zlib.open()

    try do
      :ok = :zlib.deflateInit(z, :default, :deflated, -15, 8, :default)
      out = z |> :zlib.deflate(data, :finish) |> IO.iodata_to_binary()
      :ok = :zlib.deflateEnd(z)
      {:ok, out}
    after
      :zlib.close(z)
    end
  end

  defp maybe_encrypt(data, nil), do: {:ok, data}
  defp maybe_encrypt(data, {mod, opts}), do: mod.encrypt(data, opts)

  defp maybe_decrypt(data, nil), do: {:ok, data}
  defp maybe_decrypt(data, {mod, opts}), do: mod.decrypt(data, opts)

  @max_decompressed_size 1_048_576

  defp maybe_decompress(data, false), do: {:ok, data}

  defp maybe_decompress(data, true) do
    # Bounded inflate to protect against zlib zip-bombs (max 1 MiB)
    case bounded_inflate(data, 15, @max_decompressed_size) do
      {:ok, out} ->
        {:ok, out}

      {:error, :decompressed_too_large} = err ->
        err

      {:error, _} ->
        # Fallback to raw deflate (windowBits = -15) in case peer omits zlib wrapper
        case bounded_inflate(data, -15, @max_decompressed_size) do
          {:ok, out} -> {:ok, out}
          {:error, :decompressed_too_large} = err -> err
          {:error, _} -> {:error, :decompression_failed}
        end
    end
  end

  defp bounded_inflate(data, window_bits, max_bytes) do
    z = :zlib.open()

    try do
      :ok = :zlib.inflateInit(z, window_bits)
      collect_inflated(z, :zlib.safeInflate(z, data), [], 0, max_bytes, true)
    rescue
      _ -> {:error, :decompression_failed}
    after
      :zlib.close(z)
    end
  end

  defp collect_inflated(z, {:continue, chunk}, acc, total, max_bytes, first_step?) do
    chunk_len = IO.iodata_length(chunk)
    new_total = total + chunk_len

    cond do
      new_total > max_bytes ->
        {:error, :decompressed_too_large}

      not first_step? and chunk_len == 0 ->
        {:error, :truncated_compressed_data}

      true ->
        collect_inflated(z, :zlib.safeInflate(z, []), [chunk | acc], new_total, max_bytes, false)
    end
  end

  defp collect_inflated(z, {:finished, chunk}, acc, total, max_bytes, _first_step?) do
    new_total = total + IO.iodata_length(chunk)

    if new_total > max_bytes do
      {:error, :decompressed_too_large}
    else
      :ok = :zlib.inflateEnd(z)
      {:ok, [chunk | acc] |> Enum.reverse() |> IO.iodata_to_binary()}
    end
  end

  defp collect_inflated(_z, _other, _acc, _total, _max_bytes, _first_step?) do
    {:error, :decompression_failed}
  end

  defp resolve_signature(<<sig::binary-size(64)>>, _body, _signer), do: {:ok, sig}
  defp resolve_signature(nil, body, signer), do: Signer.sign(signer, body)
  defp resolve_signature(_, _body, _signer), do: {:error, :invalid_signature_length}

  defp check_cipher_authentication(false, opts) do
    if Keyword.get(opts, :cipher) != nil and Keyword.get(opts, :signer) != nil do
      {:error, :unsigned_encrypted_frame}
    else
      :ok
    end
  end

  defp check_cipher_authentication(true, _opts), do: :ok

  defp maybe_verify_signature(false, _data, _sig, _opts), do: :ok

  defp maybe_verify_signature(true, data, sig, opts) do
    signer = Keyword.get(opts, :signer)
    verify? = Keyword.get(opts, :verify_signature, signer != nil)

    if verify? do
      Signer.verify(signer, data, sig)
    else
      :ok
    end
  end
end
