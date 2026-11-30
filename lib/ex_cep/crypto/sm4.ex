defmodule ExCEP.Crypto.SM4 do
  @moduledoc """
  Pure Elixir implementation of the Chinese national block cipher **SM4** (GB/T 32907-2016).

  Supports:
  - Raw 128-bit ECB block encryption/decryption (`encrypt_block/2`, `decrypt_block/2`)
  - **SM4-CBC** with PKCS#7 padding (`encrypt_cbc/3`, `decrypt_cbc/3`)
  - **SM4-CTR** stream mode (`crypt_ctr/3`)

  Implements `ExCEP.Transport.Cipher` for CSG CEP TS6.3 encrypted channels.
  """

  @behaviour ExCEP.Transport.Cipher

  import Bitwise

  @mask32 0xFFFFFFFF

  @fk {0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC}

  @ck {
    0x00070E15,
    0x1C232A31,
    0x383F464D,
    0x545B6269,
    0x70777E85,
    0x8C939AA1,
    0xA8AFB6BD,
    0xC4CBD2D9,
    0xE0E7EEF5,
    0xFC030A11,
    0x181F262D,
    0x343B4249,
    0x50575E65,
    0x6C737A81,
    0x888F969D,
    0xA4ABB2B9,
    0xC0C7CED5,
    0xDCE3EAF1,
    0xF8FF060D,
    0x141B2229,
    0x30373E45,
    0x4C535A61,
    0x686F767D,
    0x848B9299,
    0xA0A7AEB5,
    0xBCC3CAD1,
    0xD8DFE6ED,
    0xF4FB0209,
    0x10171E25,
    0x2C333A41,
    0x484F565D,
    0x646B7279
  }

  @sbox {
    0xD6,
    0x90,
    0xE9,
    0xFE,
    0xCC,
    0xE1,
    0x3D,
    0xB7,
    0x16,
    0xB6,
    0x14,
    0xC2,
    0x28,
    0xFB,
    0x2C,
    0x05,
    0x2B,
    0x67,
    0x9A,
    0x76,
    0x2A,
    0xBE,
    0x04,
    0xC3,
    0xAA,
    0x44,
    0x13,
    0x26,
    0x49,
    0x86,
    0x06,
    0x99,
    0x9C,
    0x42,
    0x50,
    0xF4,
    0x91,
    0xEF,
    0x98,
    0x7A,
    0x33,
    0x54,
    0x0B,
    0x43,
    0xED,
    0xCF,
    0xAC,
    0x62,
    0xE4,
    0xB3,
    0x1C,
    0xA9,
    0xC9,
    0x08,
    0xE8,
    0x95,
    0x80,
    0xDF,
    0x94,
    0xFA,
    0x75,
    0x8F,
    0x3F,
    0xA6,
    0x47,
    0x07,
    0xA7,
    0xFC,
    0xF3,
    0x73,
    0x17,
    0xBA,
    0x83,
    0x59,
    0x3C,
    0x19,
    0xE6,
    0x85,
    0x4F,
    0xA8,
    0x68,
    0x6B,
    0x81,
    0xB2,
    0x71,
    0x64,
    0xDA,
    0x8B,
    0xF8,
    0xEB,
    0x0F,
    0x4B,
    0x70,
    0x56,
    0x9D,
    0x35,
    0x1E,
    0x24,
    0x0E,
    0x5E,
    0x63,
    0x58,
    0xD1,
    0xA2,
    0x25,
    0x22,
    0x7C,
    0x3B,
    0x01,
    0x21,
    0x78,
    0x87,
    0xD4,
    0x00,
    0x46,
    0x57,
    0x9F,
    0xD3,
    0x27,
    0x52,
    0x4C,
    0x36,
    0x02,
    0xE7,
    0xA0,
    0xC4,
    0xC8,
    0x9E,
    0xEA,
    0xBF,
    0x8A,
    0xD2,
    0x40,
    0xC7,
    0x38,
    0xB5,
    0xA3,
    0xF7,
    0xF2,
    0xCE,
    0xF9,
    0x61,
    0x15,
    0xA1,
    0xE0,
    0xAE,
    0x5D,
    0xA4,
    0x9B,
    0x34,
    0x1A,
    0x55,
    0xAD,
    0x93,
    0x32,
    0x30,
    0xF5,
    0x8C,
    0xB1,
    0xE3,
    0x1D,
    0xF6,
    0xE2,
    0x2E,
    0x82,
    0x66,
    0xCA,
    0x60,
    0xC0,
    0x29,
    0x23,
    0xAB,
    0x0D,
    0x53,
    0x4E,
    0x6F,
    0xD5,
    0xDB,
    0x37,
    0x45,
    0xDE,
    0xFD,
    0x8E,
    0x2F,
    0x03,
    0xFF,
    0x6A,
    0x72,
    0x6D,
    0x6C,
    0x5B,
    0x51,
    0x8D,
    0x1B,
    0xAF,
    0x92,
    0xBB,
    0xDD,
    0xBC,
    0x7F,
    0x11,
    0xD9,
    0x5C,
    0x41,
    0x1F,
    0x10,
    0x5A,
    0xD8,
    0x0A,
    0xC1,
    0x31,
    0x88,
    0xA5,
    0xCD,
    0x7B,
    0xBD,
    0x2D,
    0x74,
    0xD0,
    0x12,
    0xB8,
    0xE5,
    0xB4,
    0xB0,
    0x89,
    0x69,
    0x97,
    0x4A,
    0x0C,
    0x96,
    0x77,
    0x7E,
    0x65,
    0xB9,
    0xF1,
    0x09,
    0xC5,
    0x6E,
    0xC6,
    0x84,
    0x18,
    0xF0,
    0x7D,
    0xEC,
    0x3A,
    0xDC,
    0x4D,
    0x20,
    0x79,
    0xEE,
    0x5F,
    0x3E,
    0xD7,
    0xCB,
    0x39,
    0x48
  }

  # ---------------------------------------------------------------------------
  # ExCEP.Transport.Cipher Callbacks
  # ---------------------------------------------------------------------------

  @doc """
  Encrypts `plaintext` with SM4.

  ## Options
  - `:key` - 16-byte SM4 key (required)
  - `:mode` - `:cbc` (default, prepends 16-byte random IV) or `:ctr` (prepends 16-byte random nonce)
  """
  @impl true
  def encrypt(plaintext, opts) when is_binary(plaintext) do
    mode = Keyword.get(opts, :mode, :cbc)

    with {:ok, key} <- fetch_key(opts) do
      iv = :crypto.strong_rand_bytes(16)

      case mode do
        :cbc -> {:ok, <<iv::binary-size(16), encrypt_cbc(plaintext, key, iv)::binary>>}
        :ctr -> {:ok, <<iv::binary-size(16), crypt_ctr(plaintext, key, iv)::binary>>}
        other -> {:error, {:unsupported_sm4_mode, other}}
      end
    end
  end

  @impl true
  def decrypt(<<iv::binary-size(16), ciphertext::binary>>, opts) do
    mode = Keyword.get(opts, :mode, :cbc)

    with {:ok, key} <- fetch_key(opts) do
      case mode do
        :cbc -> decrypt_cbc(ciphertext, key, iv)
        :ctr -> {:ok, crypt_ctr(ciphertext, key, iv)}
        other -> {:error, {:unsupported_sm4_mode, other}}
      end
    end
  end

  def decrypt(_ciphertext, _opts), do: {:error, :invalid_ciphertext}

  # ---------------------------------------------------------------------------
  # Public Block & Mode API
  # ---------------------------------------------------------------------------

  @doc "Encrypts a single 16-byte block with a 16-byte SM4 key."
  @spec encrypt_block(<<_::128>>, <<_::128>>) :: <<_::128>>
  def encrypt_block(<<_::128>> = block, <<_::128>> = key) do
    crypt_block(block, round_keys(key))
  end

  @doc "Decrypts a single 16-byte block with a 16-byte SM4 key."
  @spec decrypt_block(<<_::128>>, <<_::128>>) :: <<_::128>>
  def decrypt_block(<<_::128>> = block, <<_::128>> = key) do
    crypt_block(block, Enum.reverse(round_keys(key)))
  end

  @doc "Encrypts binary `plaintext` using SM4-CBC with PKCS#7 padding."
  @spec encrypt_cbc(binary(), <<_::128>>, <<_::128>>) :: binary()
  def encrypt_cbc(plaintext, <<_::128>> = key, <<_::128>> = iv) when is_binary(plaintext) do
    rks = round_keys(key)
    padded = pkcs7_pad(plaintext, 16)
    do_encrypt_cbc(padded, rks, iv, [])
  end

  @doc "Decrypts SM4-CBC ciphertext with PKCS#7 unpadding."
  @spec decrypt_cbc(binary(), <<_::128>>, <<_::128>>) :: {:ok, binary()} | {:error, term()}
  def decrypt_cbc(ciphertext, <<_::128>> = key, <<_::128>> = iv)
      when is_binary(ciphertext) and byte_size(ciphertext) > 0 and
             rem(byte_size(ciphertext), 16) == 0 do
    rks = Enum.reverse(round_keys(key))
    plain_padded = do_decrypt_cbc(ciphertext, rks, iv, [])
    pkcs7_unpad(plain_padded, 16)
  end

  def decrypt_cbc(_, _, _), do: {:error, :invalid_cbc_length}

  @doc "Encrypts or decrypts binary `data` using SM4-CTR mode."
  @spec crypt_ctr(binary(), <<_::128>>, <<_::128>>) :: binary()
  def crypt_ctr(data, <<_::128>> = key, <<nonce::unsigned-big-128>>) when is_binary(data) do
    rks = round_keys(key)
    do_crypt_ctr(data, rks, nonce, [])
  end

  # ---------------------------------------------------------------------------
  # Core SM4 Internals
  # ---------------------------------------------------------------------------

  defp do_encrypt_cbc(<<>>, _rks, _prev, acc), do: acc |> Enum.reverse() |> IO.iodata_to_binary()

  defp do_encrypt_cbc(<<block::binary-size(16), rest::binary>>, rks, prev, acc) do
    xored = xor16(block, prev)
    ct = crypt_block(xored, rks)
    do_encrypt_cbc(rest, rks, ct, [ct | acc])
  end

  defp do_decrypt_cbc(<<>>, _rks, _prev, acc), do: acc |> Enum.reverse() |> IO.iodata_to_binary()

  defp do_decrypt_cbc(<<block::binary-size(16), rest::binary>>, rks, prev, acc) do
    pt = xor16(crypt_block(block, rks), prev)
    do_decrypt_cbc(rest, rks, block, [pt | acc])
  end

  defp do_crypt_ctr(<<>>, _rks, _ctr, acc), do: acc |> Enum.reverse() |> IO.iodata_to_binary()

  defp do_crypt_ctr(data, rks, ctr, acc) when byte_size(data) >= 16 do
    <<chunk::binary-size(16), rest::binary>> = data
    ks = crypt_block(<<ctr::unsigned-big-128>>, rks)
    next_ctr = rem(ctr + 1, 1 <<< 128)
    do_crypt_ctr(rest, rks, next_ctr, [xor16(chunk, ks) | acc])
  end

  defp do_crypt_ctr(data, rks, ctr, acc) do
    n = byte_size(data)
    <<ks::binary-size(^n), _::binary>> = crypt_block(<<ctr::unsigned-big-128>>, rks)
    out = :crypto.exor(data, ks)
    [out | acc] |> Enum.reverse() |> IO.iodata_to_binary()
  end

  defp crypt_block(
         <<x0::unsigned-big-32, x1::unsigned-big-32, x2::unsigned-big-32, x3::unsigned-big-32>>,
         rks
       ) do
    {y0, y1, y2, y3} =
      Enum.reduce(rks, {x0, x1, x2, x3}, fn rk, {a, b, c, d} ->
        x_next = bxor(a, t_round(bxor(bxor(b, c), bxor(d, rk))))
        {b, c, d, x_next}
      end)

    <<y3::unsigned-big-32, y2::unsigned-big-32, y1::unsigned-big-32, y0::unsigned-big-32>>
  end

  defp round_keys(
         <<mk0::unsigned-big-32, mk1::unsigned-big-32, mk2::unsigned-big-32,
           mk3::unsigned-big-32>>
       ) do
    k0 = bxor(mk0, elem(@fk, 0))
    k1 = bxor(mk1, elem(@fk, 1))
    k2 = bxor(mk2, elem(@fk, 2))
    k3 = bxor(mk3, elem(@fk, 3))

    {rks_rev, _} =
      Enum.reduce(0..31, {[], {k0, k1, k2, k3}}, fn i, {acc, {a, b, c, d}} ->
        ck = elem(@ck, i)
        rk = bxor(a, t_key(bxor(bxor(b, c), bxor(d, ck))))
        {[rk | acc], {b, c, d, rk}}
      end)

    Enum.reverse(rks_rev)
  end

  defp tau(word) do
    b0 = elem(@sbox, word >>> 24 &&& 0xFF)
    b1 = elem(@sbox, word >>> 16 &&& 0xFF)
    b2 = elem(@sbox, word >>> 8 &&& 0xFF)
    b3 = elem(@sbox, word &&& 0xFF)
    b0 <<< 24 ||| b1 <<< 16 ||| b2 <<< 8 ||| b3
  end

  defp t_round(word) do
    b = tau(word)
    bxor(bxor(b, rotl(b, 2)), bxor(rotl(b, 10), bxor(rotl(b, 18), rotl(b, 24))))
  end

  defp t_key(word) do
    b = tau(word)
    bxor(b, bxor(rotl(b, 13), rotl(b, 23)))
  end

  defp rotl(x, n) do
    x = x &&& @mask32
    (x <<< n ||| x >>> (32 - n)) &&& @mask32
  end

  defp xor16(<<a::128>>, <<b::128>>), do: <<bxor(a, b)::128>>

  defp pkcs7_pad(bin, block_size) do
    pad_len = block_size - rem(byte_size(bin), block_size)
    <<bin::binary, :binary.copy(<<pad_len>>, pad_len)::binary>>
  end

  defp pkcs7_unpad(bin, block_size) do
    len = byte_size(bin)
    pad_len = :binary.at(bin, len - 1)

    if pad_len >= 1 and pad_len <= block_size and pad_len <= len do
      pad = binary_part(bin, len - pad_len, pad_len)

      if pad == :binary.copy(<<pad_len>>, pad_len) do
        {:ok, binary_part(bin, 0, len - pad_len)}
      else
        {:error, :invalid_padding}
      end
    else
      {:error, :invalid_padding}
    end
  end

  defp fetch_key(opts) do
    case Keyword.get(opts, :key) do
      <<_::128>> = k -> {:ok, k}
      _ -> {:error, :invalid_sm4_key}
    end
  end
end
