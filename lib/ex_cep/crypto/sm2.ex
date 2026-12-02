defmodule ExCEP.Crypto.SM2 do
  @moduledoc """
  Pure Elixir implementation of **SM2** digital signatures (GB/T 32918.2-2016) over `sm2p256v1`.

  Implements `ExCEP.Crypto.Signer` and produces/verifies standard 64-byte `<<r::256, s::256>>`
  signatures required by CSG CEP TS2.2 Section 4.8 and Section 5 (Authentication).

  ## Key Format
  - Private key: 32-byte big-endian binary (`<<d::unsigned-big-256>>`)
  - Public key: 64-byte uncompressed raw coordinates (`<<x::256, y::256>>`) or 65-byte SEC1
    uncompressed (`<<0x04, x::256, y::256>>`)

  ## Signer Options
  - `:private_key` - 32-byte private key binary (required for `sign/2`)
  - `:public_key` - 64- or 65-byte public key binary (optional for `sign/2`, derived from
    `:private_key` if omitted; required for `verify/3` unless `:peer_public_key` is set)
  - `:peer_public_key` - 64- or 65-byte peer public key binary (used by `verify/3` if present)
  - `:user_id` - SM2 user ID binary (default `"1234567812345678"` per GB/T 32918.2)
  """

  @behaviour ExCEP.Crypto.Signer

  import Bitwise
  alias ExCEP.Crypto.SM3

  @p 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
  @a 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC
  @b 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
  @n 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123
  @gx 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7
  @gy 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0

  @default_user_id "1234567812345678"

  @doc "Generates a new SM2 keypair `{public_key_64b, private_key_32b}`."
  @spec generate_keypair() :: {<<_::512>>, <<_::256>>}
  def generate_keypair do
    d = random_scalar()
    {px, py} = scalar_mul(d, {@gx, @gy})
    {<<px::unsigned-big-256, py::unsigned-big-256>>, <<d::unsigned-big-256>>}
  end

  @doc "Derives the 64-byte raw public key from a 32-byte private key (`1 <= d <= n - 2`)."
  @spec public_key_from_private(<<_::256>>) :: <<_::512>>
  def public_key_from_private(<<d::unsigned-big-256>>) when d >= 1 and d < @n - 1 do
    {px, py} = scalar_mul(d, {@gx, @gy})
    <<px::unsigned-big-256, py::unsigned-big-256>>
  end

  @doc """
  Normalizes and validates an SM2 public key into a 64-byte raw binary `<<X::256, Y::256>>`.

  Accepts 64-byte raw, 65-byte uncompressed (`0x04 || X || Y`), 33-byte compressed
  (`0x02/0x03 || X`), or `%ExCEP.Crypto.Cert{}`.
  """
  @spec normalize_public_key(binary() | struct()) :: {:ok, <<_::512>>} | {:error, term()}
  def normalize_public_key(%{__struct__: ExCEP.Crypto.Cert, public_key: pub}) do
    normalize_public_key(pub)
  end

  def normalize_public_key(bin) when is_binary(bin) do
    with {:ok, {x, y}} <- decode_public_key(bin) do
      {:ok, <<x::unsigned-big-256, y::unsigned-big-256>>}
    end
  end

  def normalize_public_key(_), do: {:error, :missing_or_invalid_public_key}

  @impl true
  def sign(payload, opts) when is_binary(payload) do
    user_id = get_opt(opts, :user_id, @default_user_id)

    with {:ok, d} <- fetch_private_key(opts),
         {:ok, {px, py}} <- fetch_sign_public_key(opts, d) do
      za = compute_za(user_id, px, py)
      <<e::unsigned-big-256>> = SM3.hash([za, payload])
      {r, s} = do_sign(e, d)
      {:ok, <<r::unsigned-big-256, s::unsigned-big-256>>}
    end
  end

  @impl true
  def verify(payload, <<r::unsigned-big-256, s::unsigned-big-256>>, opts)
      when is_binary(payload) do
    user_id = get_opt(opts, :user_id, @default_user_id)

    with {:ok, {px, py}} <- fetch_verify_public_key(opts),
         true <- r >= 1 and r < @n and s >= 1 and s < @n,
         t <- rem(r + s, @n),
         true <- t != 0 do
      za = compute_za(user_id, px, py)
      <<e::unsigned-big-256>> = SM3.hash([za, payload])

      case point_add(scalar_mul(s, {@gx, @gy}), scalar_mul(t, {px, py})) do
        :infinity ->
          {:error, :invalid_signature}

        {x1, _y1} ->
          if rem(e + x1, @n) == r, do: :ok, else: {:error, :invalid_signature}
      end
    else
      false -> {:error, :invalid_signature}
      {:error, _} = err -> err
    end
  end

  def verify(_payload, _sig, _opts), do: {:error, :invalid_signature_length}

  # ---------------------------------------------------------------------------
  # Internal SM2 Signing Loop
  # ---------------------------------------------------------------------------

  defp do_sign(e, d) do
    k = random_scalar()
    {x1, _y1} = scalar_mul(k, {@gx, @gy})
    r = rem(e + x1, @n)

    if r == 0 or r + k == @n do
      do_sign(e, d)
    else
      inv = mod_inv(rem(1 + d, @n), @n)
      s = mod(inv * mod(k - r * d, @n), @n)

      if s == 0 do
        do_sign(e, d)
      else
        {r, s}
      end
    end
  end

  defp compute_za(user_id, px, py) do
    entl = bit_size(user_id)

    SM3.hash([
      <<entl::unsigned-big-16>>,
      user_id,
      <<@a::unsigned-big-256, @b::unsigned-big-256, @gx::unsigned-big-256, @gy::unsigned-big-256,
        px::unsigned-big-256, py::unsigned-big-256>>
    ])
  end

  # Unbiased rejection sampling in [1, n - 2] per GB/T 32918.2-2016
  defp random_scalar do
    <<k::unsigned-big-256>> = :crypto.strong_rand_bytes(32)

    if k >= 1 and k < @n - 1 do
      k
    else
      random_scalar()
    end
  end

  # ---------------------------------------------------------------------------
  # Elliptic Curve Arithmetic (Jacobian Coordinates for speed)
  # ---------------------------------------------------------------------------

  defp scalar_mul(k, point) when k > 0 do
    {x, y} = point
    jacobian_to_affine(jacobian_mul(k, {x, y, 1}, :infinity))
  end

  defp jacobian_mul(0, _p, acc), do: acc

  defp jacobian_mul(k, p, acc) do
    acc = if (k &&& 1) == 1, do: jacobian_add(acc, p), else: acc
    jacobian_mul(k >>> 1, jacobian_double(p), acc)
  end

  defp jacobian_double(:infinity), do: :infinity
  defp jacobian_double({_x, 0, _z}), do: :infinity

  defp jacobian_double({x1, y1, z1}) do
    y1_sq = mod(y1 * y1, @p)
    s = mod(4 * x1 * y1_sq, @p)
    z1_sq = mod(z1 * z1, @p)
    # Since a = p - 3 for sm2p256v1: m = 3 * (x1 - z1^2) * (x1 + z1^2)
    m = mod(3 * mod(x1 - z1_sq, @p) * mod(x1 + z1_sq, @p), @p)
    x3 = mod(m * m - 2 * s, @p)
    y3 = mod(m * mod(s - x3, @p) - 8 * mod(y1_sq * y1_sq, @p), @p)
    z3 = mod(2 * y1 * z1, @p)
    {x3, y3, z3}
  end

  defp jacobian_add(:infinity, q), do: q
  defp jacobian_add(p, :infinity), do: p

  defp jacobian_add({x1, y1, z1}, {x2, y2, z2}) do
    z1_sq = mod(z1 * z1, @p)
    z2_sq = mod(z2 * z2, @p)
    u1 = mod(x1 * z2_sq, @p)
    u2 = mod(x2 * z1_sq, @p)
    s1 = mod(y1 * z2 * z2_sq, @p)
    s2 = mod(y2 * z1 * z1_sq, @p)

    cond do
      u1 == u2 and s1 == s2 ->
        jacobian_double({x1, y1, z1})

      u1 == u2 ->
        :infinity

      true ->
        h = mod(u2 - u1, @p)
        r = mod(s2 - s1, @p)
        h_sq = mod(h * h, @p)
        h_cu = mod(h * h_sq, @p)
        u1_h2 = mod(u1 * h_sq, @p)
        x3 = mod(r * r - h_cu - 2 * u1_h2, @p)
        y3 = mod(r * mod(u1_h2 - x3, @p) - s1 * h_cu, @p)
        z3 = mod(h * z1 * z2, @p)
        {x3, y3, z3}
    end
  end

  defp jacobian_to_affine(:infinity), do: :infinity
  defp jacobian_to_affine({_x, _y, 0}), do: :infinity

  defp jacobian_to_affine({x, y, z}) do
    z_inv = mod_inv(z, @p)
    z_inv2 = mod(z_inv * z_inv, @p)
    z_inv3 = mod(z_inv2 * z_inv, @p)
    {mod(x * z_inv2, @p), mod(y * z_inv3, @p)}
  end

  defp point_add(:infinity, q), do: q
  defp point_add(p, :infinity), do: p

  defp point_add({x1, y1}, {x2, y2}) do
    jacobian_to_affine(jacobian_add({x1, y1, 1}, {x2, y2, 1}))
  end

  defp mod(a, m) do
    r = rem(a, m)
    if r < 0, do: r + m, else: r
  end

  defp mod_inv(a, m) do
    {1, x, _y} = egcd(mod(a, m), m)
    mod(x, m)
  end

  defp egcd(a, 0), do: {a, 1, 0}

  defp egcd(a, b) do
    {g, x1, y1} = egcd(b, rem(a, b))
    {g, y1, x1 - div(a, b) * y1}
  end

  # ---------------------------------------------------------------------------
  # Key Extraction Helpers
  # ---------------------------------------------------------------------------

  defp fetch_private_key(opts) do
    case get_opt(opts, :private_key, nil) do
      <<d::unsigned-big-256>> when d >= 1 and d < @n - 1 -> {:ok, d}
      _ -> {:error, :missing_or_invalid_private_key}
    end
  end

  defp fetch_sign_public_key(opts, d) do
    case get_opt(opts, :public_key, nil) do
      nil -> {:ok, scalar_mul(d, {@gx, @gy})}
      pub -> decode_public_key(pub)
    end
  end

  defp fetch_verify_public_key(opts) do
    pub = get_opt(opts, :peer_public_key, nil) || get_opt(opts, :public_key, nil)
    decode_public_key(pub)
  end

  defp decode_public_key(%{__struct__: ExCEP.Crypto.Cert, public_key: pub}),
    do: decode_public_key(pub)

  defp decode_public_key(<<0x04, x::unsigned-big-256, y::unsigned-big-256>>),
    do: validate_curve_point(x, y)

  defp decode_public_key(<<x::unsigned-big-256, y::unsigned-big-256>>),
    do: validate_curve_point(x, y)

  defp decode_public_key(<<prefix, x::unsigned-big-256>>)
       when prefix in [0x02, 0x03] and x < @p do
    rhs = mod(mod(x * x, @p) * x + @a * x + @b, @p)
    # sm2p256v1 prime satisfies p ≡ 3 (mod 4), so sqrt(rhs) = rhs^((p + 1) / 4) mod p
    y_cand = :crypto.mod_pow(rhs, div(@p + 1, 4), @p) |> :binary.decode_unsigned()
    want_odd = prefix == 0x03
    y = if (y_cand &&& 1) == 1 == want_odd, do: y_cand, else: mod(@p - y_cand, @p)
    validate_curve_point(x, y)
  end

  defp decode_public_key(_), do: {:error, :missing_or_invalid_public_key}

  defp validate_curve_point(x, y) when x >= 0 and x < @p and y >= 0 and y < @p do
    lhs = mod(y * y, @p)
    rhs = mod(mod(x * x, @p) * x + @a * x + @b, @p)

    if lhs == rhs do
      {:ok, {x, y}}
    else
      {:error, :public_key_not_on_curve}
    end
  end

  defp validate_curve_point(_x, _y), do: {:error, :public_key_not_on_curve}

  defp get_opt(opts, key, default) when is_list(opts), do: Keyword.get(opts, key, default)
  defp get_opt(opts, key, default) when is_map(opts), do: Map.get(opts, key, default)
  defp get_opt(_opts, _key, default), do: default
end
