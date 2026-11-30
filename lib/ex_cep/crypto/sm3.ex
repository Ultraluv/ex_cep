defmodule ExCEP.Crypto.SM3 do
  @moduledoc """
  Pure Elixir implementation of the Chinese national cryptographic hash function **SM3** (GB/T 32905-2016).

  Produces a 256-bit (32-byte) digest, used as the hash primitive for `ExCEP.Crypto.SM2`.
  """

  import Bitwise

  @iv {
    0x7380166F,
    0x4914B2B9,
    0x172442D7,
    0xDA8A0600,
    0xA96F30BC,
    0x163138AA,
    0xE38DEE4D,
    0xB0FB0E4E
  }

  @mask32 0xFFFFFFFF

  @doc "Computes the 32-byte SM3 digest of `data`."
  @spec hash(iodata()) :: <<_::256>>
  def hash(data) do
    bin = IO.iodata_to_binary(data)
    padded = pad(bin)
    {v0, v1, v2, v3, v4, v5, v6, v7} = compress_blocks(padded, @iv)

    <<v0::unsigned-big-32, v1::unsigned-big-32, v2::unsigned-big-32, v3::unsigned-big-32,
      v4::unsigned-big-32, v5::unsigned-big-32, v6::unsigned-big-32, v7::unsigned-big-32>>
  end

  defp pad(bin) do
    bit_len = bit_size(bin)
    # Append 0x80, then k zero bytes such that (len + 1 + k) mod 64 == 56
    rem_bytes = rem(byte_size(bin) + 1, 64)
    zero_bytes = rem(56 - rem_bytes + 64, 64)
    <<bin::binary, 0x80, 0::size(zero_bytes * 8), bit_len::unsigned-big-64>>
  end

  defp compress_blocks(<<>>, v), do: v

  defp compress_blocks(<<block::binary-size(64), rest::binary>>, v) do
    compress_blocks(rest, cf(v, block))
  end

  defp cf({v0, v1, v2, v3, v4, v5, v6, v7}, block) do
    {w, w_prime} = expand(block)

    {a, b, c, d, e, f, g, h} =
      Enum.reduce(0..63, {v0, v1, v2, v3, v4, v5, v6, v7}, fn j, {a, b, c, d, e, f, g, h} ->
        t_j = if j <= 15, do: 0x79CC4519, else: 0x7A879D8A
        ss1 = rotl(rotl(a, 12) + e + rotl(t_j, rem(j, 32)) &&& @mask32, 7)
        ss2 = bxor(ss1, rotl(a, 12))
        tt1 = ff(j, a, b, c) + d + ss2 + elem(w_prime, j) &&& @mask32
        tt2 = gg(j, e, f, g) + h + ss1 + elem(w, j) &&& @mask32

        {
          tt1,
          a,
          rotl(b, 9),
          c,
          p0(tt2),
          e,
          rotl(f, 19),
          g
        }
      end)

    {
      bxor(a, v0),
      bxor(b, v1),
      bxor(c, v2),
      bxor(d, v3),
      bxor(e, v4),
      bxor(f, v5),
      bxor(g, v6),
      bxor(h, v7)
    }
  end

  defp expand(block) do
    w0_15 =
      for <<word::unsigned-big-32 <- block>> do
        word
      end

    w_map =
      w0_15
      |> Enum.with_index()
      |> Map.new(fn {val, idx} -> {idx, val} end)

    w_full_map =
      Enum.reduce(16..67, w_map, fn j, acc ->
        x =
          bxor(
            bxor(Map.fetch!(acc, j - 16), Map.fetch!(acc, j - 9)),
            rotl(Map.fetch!(acc, j - 3), 15)
          )

        val =
          bxor(
            bxor(p1(x), rotl(Map.fetch!(acc, j - 13), 7)),
            Map.fetch!(acc, j - 6)
          )

        Map.put(acc, j, val)
      end)

    w_tuple = List.to_tuple(for i <- 0..67, do: Map.fetch!(w_full_map, i))

    w_prime_tuple =
      List.to_tuple(
        for j <- 0..63 do
          bxor(elem(w_tuple, j), elem(w_tuple, j + 4))
        end
      )

    {w_tuple, w_prime_tuple}
  end

  defp ff(j, x, y, z) when j <= 15, do: bxor(bxor(x, y), z)
  defp ff(_j, x, y, z), do: (x &&& y) ||| (x &&& z) ||| (y &&& z)

  defp gg(j, x, y, z) when j <= 15, do: bxor(bxor(x, y), z)
  defp gg(_j, x, y, z), do: (x &&& y) ||| (bnot(x) &&& @mask32 &&& z)

  defp p0(x), do: bxor(bxor(x, rotl(x, 9)), rotl(x, 17))
  defp p1(x), do: bxor(bxor(x, rotl(x, 15)), rotl(x, 23))

  defp rotl(x, 0), do: x &&& @mask32

  defp rotl(x, n) do
    x = x &&& @mask32
    (x <<< n ||| x >>> (32 - n)) &&& @mask32
  end
end
