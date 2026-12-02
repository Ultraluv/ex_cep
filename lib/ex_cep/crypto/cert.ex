defmodule ExCEP.Crypto.Cert do
  @moduledoc """
  Pure-Elixir **SM2 X.509 Certificate & Key Parser/Encoder** (GM/T 0015, GB/T 32918, RFC 5280).

  Supports parsing and generating standard Chinese National Cryptography (国密 SM2/SM3)
  certificates and key files in both **PEM** (`.pem`, `.crt`, `.cer`, `.key`, `.pub`) and
  raw **ASN.1 DER** formats, with zero external NIF dependencies.

  ## Supported Formats
  - **X.509 Certificates** (`CERTIFICATE` PEM / DER):
    - Extracts SM2 public key (uncompressed `04||X||Y` or compressed `02/03||X`) as 64-byte raw `<<X::256, Y::256>>`
    - Validates curve OID (`sm2p256v1` = `1.2.156.10197.1.301`) and on-curve coordinates
    - Extracts `version`, `serial_number`, `subject`, `issuer`, `not_before`, `not_after`, `signature_algorithm`, `tbs_der`, `signature`
    - Verifies SM2-with-SM3 (`1.2.156.10197.1.501`) certificate signatures via `verify_cert/3`
  - **Private Keys** (PEM / DER):
    - PKCS#8 `PRIVATE KEY` (`PrivateKeyInfo` wrapping SM2 `ECPrivateKey`)
    - SEC1 `EC PRIVATE KEY` / `SM2 PRIVATE KEY`
    - Raw 32-byte binary or 64-character hex string
  - **Public Keys** (PEM / DER):
    - SPKI `PUBLIC KEY` (`SubjectPublicKeyInfo` with `sm2p256v1`)
    - X.509 `CERTIFICATE`
    - Raw 64/65-byte uncompressed or 33-byte compressed binary, or hex string

  ## Quick Example

      {:ok, signer} =
        ExCEP.Crypto.Cert.build_signer(
          private_key_file: "/etc/cep/gateway.key",
          cert_file: "/etc/cep/gateway.crt",
          peer_cert_file: "/etc/cep/cluster.crt"
        )

      # Pass directly to ExCEP.start_gateway(..., signer: signer)
  """

  import Bitwise
  alias ExCEP.Crypto.SM2

  @oid_ec_public_key {1, 2, 840, 10045, 2, 1}
  @oid_sm2_curve {1, 2, 156, 10197, 1, 301}
  @oid_sm2_with_sm3 {1, 2, 156, 10197, 1, 501}

  @rdn_names %{
    {2, 5, 4, 3} => "CN",
    {2, 5, 4, 6} => "C",
    {2, 5, 4, 7} => "L",
    {2, 5, 4, 8} => "ST",
    {2, 5, 4, 10} => "O",
    {2, 5, 4, 11} => "OU"
  }

  @rdn_oids Map.new(@rdn_names, fn {oid, name} -> {name, oid} end)

  defstruct [
    :version,
    :serial_number,
    :signature_algorithm,
    :issuer,
    :subject,
    :not_before,
    :not_after,
    :public_key,
    :curve_oid,
    :tbs_der,
    :signature,
    :der
  ]

  @type t :: %__MODULE__{
          version: 1 | 2 | 3,
          serial_number: non_neg_integer(),
          signature_algorithm: tuple(),
          issuer: %{String.t() => String.t()},
          subject: %{String.t() => String.t()},
          not_before: DateTime.t(),
          not_after: DateTime.t(),
          public_key: <<_::512>>,
          curve_oid: tuple(),
          tbs_der: binary(),
          signature: binary(),
          der: binary()
        }

  @doc "Returns the `sm2p256v1` curve OID `{1, 2, 156, 10197, 1, 301}`."
  @spec sm2_curve_oid() :: tuple()
  def sm2_curve_oid, do: @oid_sm2_curve

  @doc "Returns the `SM2-with-SM3` signature algorithm OID `{1, 2, 156, 10197, 1, 501}`."
  @spec sm2_with_sm3_oid() :: tuple()
  def sm2_with_sm3_oid, do: @oid_sm2_with_sm3

  # ---------------------------------------------------------------------------
  # Certificate Parsing & Verification
  # ---------------------------------------------------------------------------

  @doc "Loads and parses an SM2 X.509 certificate from a PEM or DER file."
  @spec parse_cert_file(Path.t()) :: {:ok, t()} | {:error, term()}
  def parse_cert_file(path) when is_binary(path) do
    with {:ok, bin} <- File.read(path) do
      parse_cert(bin)
    end
  end

  @doc "Parses an SM2 X.509 certificate from a PEM string or raw DER binary."
  @spec parse_cert(binary()) :: {:ok, t()} | {:error, term()}
  def parse_cert(bin) when is_binary(bin) do
    with {:ok, der} <- maybe_decode_pem(bin, [:Certificate]),
         {:ok, 0x30, cert_body, <<>>} <- decode_tlv(der),
         {:ok, [tbs_tlv, sig_alg_tlv, sig_val_tlv]} <- decode_tlvs_with_raw(cert_body),
         {0x30, tbs_content, tbs_raw} <- tbs_tlv,
         {0x30, sig_alg_content, _} <- sig_alg_tlv,
         {0x03, sig_bits, _} <- sig_val_tlv,
         {:ok, sig_alg_oid, _} <- parse_algorithm_identifier(sig_alg_content),
         {:ok, sig_der} <- unwrap_bit_string(sig_bits),
         {:ok, sig_raw} <- decode_sm2_signature(sig_der),
         {:ok, tbs} <- parse_tbs_certificate(tbs_content) do
      {:ok,
       %__MODULE__{
         version: tbs.version,
         serial_number: tbs.serial_number,
         signature_algorithm: sig_alg_oid,
         issuer: tbs.issuer,
         subject: tbs.subject,
         not_before: tbs.not_before,
         not_after: tbs.not_after,
         public_key: tbs.public_key,
         curve_oid: tbs.curve_oid,
         tbs_der: tbs_raw,
         signature: sig_raw,
         der: der
       }}
    else
      {:error, _} = err -> err
      _ -> {:error, :invalid_x509_certificate}
    end
  end

  @doc "Checks whether the certificate is valid at `datetime` (defaults to `DateTime.utc_now/0`)."
  @spec valid_at?(t(), DateTime.t()) :: boolean()
  def valid_at?(
        %__MODULE__{not_before: nb, not_after: na},
        %DateTime{} = now \\ DateTime.utc_now()
      ) do
    DateTime.compare(now, nb) != :lt and DateTime.compare(now, na) != :gt
  end

  @doc """
  Verifies an SM2-with-SM3 X.509 certificate's signature against an issuer certificate
  (`%ExCEP.Crypto.Cert{}`) or raw 64/65-byte issuer public key.

  ## Options
  - `:user_id` - SM2 user ID (default `"1234567812345678"`)
  - `:check_validity` - verify `not_before <= now <= not_after` (default `true`)
  - `:now` - reference `DateTime.t()` (default `DateTime.utc_now/0`)
  """
  @spec verify_cert(t(), t() | binary(), keyword()) :: :ok | {:error, term()}
  def verify_cert(%__MODULE__{} = cert, issuer, opts \\ []) do
    issuer_pub =
      case issuer do
        %__MODULE__{public_key: pub} -> pub
        bin when is_binary(bin) -> bin
      end

    check_validity? = Keyword.get(opts, :check_validity, true)
    now = Keyword.get(opts, :now, DateTime.utc_now())
    user_id = Keyword.get(opts, :user_id, "1234567812345678")

    cond do
      cert.signature_algorithm != @oid_sm2_with_sm3 ->
        {:error, {:unsupported_signature_algorithm, cert.signature_algorithm}}

      check_validity? and not valid_at?(cert, now) ->
        {:error, :certificate_expired_or_not_yet_valid}

      match?(%__MODULE__{}, issuer) and check_validity? and not valid_at?(issuer, now) ->
        {:error, :issuer_certificate_expired_or_not_yet_valid}

      match?(%__MODULE__{}, issuer) and cert.issuer != issuer.subject ->
        {:error, :issuer_subject_mismatch}

      true ->
        SM2.verify(cert.tbs_der, cert.signature, peer_public_key: issuer_pub, user_id: user_id)
    end
  end

  # ---------------------------------------------------------------------------
  # Private & Public Key Parsing
  # ---------------------------------------------------------------------------

  @doc "Loads and parses an SM2 private key from a PEM, DER, raw, or hex file."
  @spec parse_private_key_file(Path.t()) :: {:ok, <<_::256>>} | {:error, term()}
  def parse_private_key_file(path) when is_binary(path) do
    with {:ok, bin} <- File.read(path) do
      parse_private_key(bin)
    end
  end

  @doc """
  Parses an SM2 private key into a 32-byte raw big-endian scalar.

  Accepts:
  - Raw 32-byte binary
  - 64-character hex string (with optional whitespace)
  - PEM or DER PKCS#8 `PRIVATE KEY`
  - PEM or DER SEC1 `EC PRIVATE KEY` / `SM2 PRIVATE KEY`
  """
  @spec parse_private_key(binary()) :: {:ok, <<_::256>>} | {:error, term()}
  def parse_private_key(<<_::256>> = raw), do: validate_private_key(raw)

  def parse_private_key(bin) when is_binary(bin) do
    trimmed = String.trim(bin)

    cond do
      byte_size(trimmed) == 64 and Regex.match?(~r/\A[0-9a-fA-F]{64}\z/, trimmed) ->
        case Base.decode16(trimmed, case: :mixed) do
          {:ok, raw} -> validate_private_key(raw)
          :error -> {:error, :invalid_private_key}
        end

      String.starts_with?(trimmed, "-----BEGIN ") ->
        case safe_pem_decode(trimmed) do
          [{:PrivateKeyInfo, der, :not_encrypted} | _] ->
            parse_pkcs8_private_key(der)

          [{:ECPrivateKey, der, :not_encrypted} | _] ->
            parse_sec1_private_key(der)

          [{_, _der, cipher} | _] when cipher != :not_encrypted ->
            {:error, :encrypted_key_unsupported}

          _ ->
            {:error, :invalid_private_key_pem}
        end

      true ->
        case parse_pkcs8_private_key(bin) do
          {:ok, _} = ok -> ok
          {:error, _} -> parse_sec1_private_key(bin)
        end
    end
  end

  @doc "Loads and parses an SM2 public key (or certificate) from a file into a 64-byte raw key."
  @spec parse_public_key_file(Path.t()) :: {:ok, <<_::512>>} | {:error, term()}
  def parse_public_key_file(path) when is_binary(path) do
    with {:ok, bin} <- File.read(path) do
      parse_public_key(bin)
    end
  end

  @doc """
  Parses an SM2 public key into a 64-byte raw uncompressed binary `<<X::256, Y::256>>`.

  Accepts:
  - `%ExCEP.Crypto.Cert{}`
  - Raw 64-byte (`X||Y`), 65-byte (`04||X||Y`), or 33-byte compressed (`02/03||X`) binary
  - Hex-encoded 64/65/33-byte public key string
  - PEM or DER `PUBLIC KEY` (SubjectPublicKeyInfo)
  - PEM or DER `CERTIFICATE` (X.509)
  """
  @spec parse_public_key(t() | binary()) :: {:ok, <<_::512>>} | {:error, term()}
  def parse_public_key(%__MODULE__{public_key: pub}), do: {:ok, pub}

  def parse_public_key(bin) when is_binary(bin) do
    trimmed = String.trim(bin)

    cond do
      byte_size(bin) in [33, 64, 65] ->
        SM2.normalize_public_key(bin)

      byte_size(trimmed) in [66, 128, 130] and Regex.match?(~r/\A[0-9a-fA-F]+\z/, trimmed) ->
        case Base.decode16(trimmed, case: :mixed) do
          {:ok, raw} -> SM2.normalize_public_key(raw)
          :error -> {:error, :invalid_public_key}
        end

      String.starts_with?(trimmed, "-----BEGIN ") ->
        case safe_pem_decode(trimmed) do
          [{:Certificate, der, :not_encrypted} | _] ->
            with {:ok, cert} <- parse_cert(der), do: {:ok, cert.public_key}

          [{:SubjectPublicKeyInfo, der, :not_encrypted} | _] ->
            parse_spki_public_key(der)

          _ ->
            {:error, :invalid_public_key_pem}
        end

      true ->
        case parse_spki_public_key(bin) do
          {:ok, _} = ok ->
            ok

          {:error, _} ->
            with {:ok, cert} <- parse_cert(bin), do: {:ok, cert.public_key}
        end
    end
  end

  # ---------------------------------------------------------------------------
  # Signer Helper (Bridges Cert/Key files -> {ExCEP.Crypto.SM2, opts})
  # ---------------------------------------------------------------------------

  @doc """
  Builds a ready-to-use `{ExCEP.Crypto.SM2, opts}` signer tuple from certificate/key files,
  PEM/DER binaries, or raw keys.

  All files and PEMs are decoded once upfront so signing/verifying incurs zero disk/ASN.1 overhead.

  ## Options
  - `:private_key` | `:private_key_pem` | `:private_key_file` - local SM2 private key
  - `:public_key` | `:public_key_pem` | `:public_key_file` | `:cert` | `:cert_pem` | `:cert_file` - local SM2 public key/cert (optional; derived from private key if omitted)
  - `:peer_public_key` | `:peer_public_key_pem` | `:peer_public_key_file` | `:peer_cert` | `:peer_cert_pem` | `:peer_cert_file` - remote peer SM2 public key/cert
  - `:ca_cert` | `:ca_cert_pem` | `:ca_cert_file` - optional CA cert; if provided together with a peer cert, verifies the peer cert signature and validity period before accepting it
  - `:user_id` - SM2 user ID (default `"1234567812345678"`)
  """
  @spec build_signer(keyword()) :: {:ok, {module(), keyword()}} | {:error, term()}
  def build_signer(opts) when is_list(opts) do
    with {:ok, priv} <- resolve_optional_private_key(opts),
         {:ok, local_pub} <- resolve_optional_local_pub(opts),
         {:ok, peer_cert_or_pub} <- resolve_optional_peer(opts),
         :ok <- maybe_verify_peer_with_ca(peer_cert_or_pub, opts) do
      peer_pub =
        case peer_cert_or_pub do
          %__MODULE__{public_key: pub} -> pub
          pub -> pub
        end

      sm2_opts =
        []
        |> maybe_put(:private_key, priv)
        |> maybe_put(:public_key, local_pub)
        |> maybe_put(:peer_public_key, peer_pub)
        |> maybe_put(:user_id, Keyword.get(opts, :user_id))

      {:ok, {SM2, sm2_opts}}
    end
  end

  # ---------------------------------------------------------------------------
  # Encoding & Self-Signed / CA-Signed SM2 Certificate Generation
  # ---------------------------------------------------------------------------

  @doc "Encodes a 32-byte SM2 private key as PKCS#8 `PRIVATE KEY` PEM."
  @spec encode_private_key_pem(<<_::256>>, keyword()) :: binary()
  def encode_private_key_pem(<<_::256>> = priv_key, opts \\ []) do
    include_pub? = Keyword.get(opts, :include_public_key, true)
    sec1 = encode_sec1_private_key_der(priv_key, include_pub?)

    alg =
      der_sequence([
        der_oid(@oid_ec_public_key),
        der_oid(@oid_sm2_curve)
      ])

    pkcs8 =
      der_sequence([
        der_integer(0),
        alg,
        der_octet_string(sec1)
      ])

    :public_key.pem_encode([{:PrivateKeyInfo, pkcs8, :not_encrypted}])
  end

  @doc "Encodes a 32-byte SM2 private key as SEC1 `EC PRIVATE KEY` PEM."
  @spec encode_ec_private_key_pem(<<_::256>>, keyword()) :: binary()
  def encode_ec_private_key_pem(<<_::256>> = priv_key, opts \\ []) do
    include_pub? = Keyword.get(opts, :include_public_key, true)
    der = encode_sec1_private_key_der(priv_key, include_pub?)
    :public_key.pem_encode([{:ECPrivateKey, der, :not_encrypted}])
  end

  @doc "Encodes a 64- or 65-byte SM2 public key as SPKI `PUBLIC KEY` PEM."
  @spec encode_public_key_pem(binary()) :: binary()
  def encode_public_key_pem(pub_key) do
    {:ok, <<_::512>> = raw64} = SM2.normalize_public_key(pub_key)
    der = encode_spki_der(raw64)
    :public_key.pem_encode([{:SubjectPublicKeyInfo, der, :not_encrypted}])
  end

  @doc "Encodes a `%ExCEP.Crypto.Cert{}` or raw DER binary as `CERTIFICATE` PEM."
  @spec encode_cert_pem(t() | binary()) :: binary()
  def encode_cert_pem(%__MODULE__{der: der}), do: encode_cert_pem(der)

  def encode_cert_pem(der) when is_binary(der) do
    :public_key.pem_encode([{:Certificate, der, :not_encrypted}])
  end

  @doc """
  Generates a standards-compliant SM2-with-SM3 X.509 v3 certificate (self-signed or CA-signed).

  Returns `{:ok, %ExCEP.Crypto.Cert{}, pem_binary}`.

  ## Options
  - `:subject` - map of RDN fields, e.g. `%{"CN" => "gw-01", "O" => "CSG"}` (default `%{"CN" => "ExCEP"}`)
  - `:issuer` - map of issuer RDN fields (defaults to `:subject`)
  - `:issuer_private_key` - 32-byte CA private key to sign with (defaults to `subject_private_key`)
  - `:serial_number` - positive integer (default random 64-bit positive integer)
  - `:not_before` - `DateTime.t()` (default `DateTime.utc_now/0`)
  - `:not_after` - `DateTime.t()` (default 365 days after `not_before`)
  - `:user_id` - SM2 user ID (default `"1234567812345678"`)
  """
  @spec generate_cert(<<_::256>>, keyword()) :: {:ok, t(), binary()} | {:error, term()}
  def generate_cert(<<_::256>> = subject_priv, opts \\ []) do
    subject_pub = SM2.public_key_from_private(subject_priv)
    issuer_priv = Keyword.get(opts, :issuer_private_key, subject_priv)
    subject = Keyword.get(opts, :subject, %{"CN" => "ExCEP"})
    issuer = Keyword.get(opts, :issuer, subject)
    serial = Keyword.get(opts, :serial_number, random_serial())
    not_before = Keyword.get(opts, :not_before, DateTime.utc_now())
    not_after = Keyword.get(opts, :not_after, DateTime.add(not_before, 365 * 86_400, :second))
    user_id = Keyword.get(opts, :user_id, "1234567812345678")

    sig_alg = der_sequence([der_oid(@oid_sm2_with_sm3)])

    tbs_der =
      der_sequence([
        # [0] EXPLICIT version = v3 (2)
        der_tlv(0xA0, der_integer(2)),
        der_integer(serial),
        sig_alg,
        encode_name(issuer),
        der_sequence([encode_time(not_before), encode_time(not_after)]),
        encode_name(subject),
        encode_spki_der(subject_pub)
      ])

    with {:ok, <<r::unsigned-big-256, s::unsigned-big-256>>} <-
           SM2.sign(tbs_der, private_key: issuer_priv, user_id: user_id) do
      sig_asn1 = der_sequence([der_integer(r), der_integer(s)])
      cert_der = der_sequence([tbs_der, sig_alg, der_bit_string(sig_asn1)])

      with {:ok, cert} <- parse_cert(cert_der) do
        {:ok, cert, encode_cert_pem(cert_der)}
      end
    end
  end

  # ---------------------------------------------------------------------------
  # Internal X.509 / PKCS#8 / SEC1 / SPKI Decoders
  # ---------------------------------------------------------------------------

  defp parse_tbs_certificate(tbs_content) do
    with {:ok, items} <- decode_tlvs(tbs_content),
         {:ok, version, rest} <- extract_tbs_version(items),
         [
           {0x02, serial_bytes},
           {0x30, _sig_alg},
           {0x30, issuer_bytes},
           {0x30, validity_bytes},
           {0x30, subject_bytes},
           {0x30, spki_bytes} | _ext
         ] <- rest,
         {:ok, serial} <- decode_integer(serial_bytes),
         {:ok, issuer} <- parse_name(issuer_bytes),
         {:ok, not_before, not_after} <- parse_validity(validity_bytes),
         {:ok, subject} <- parse_name(subject_bytes),
         {:ok, pub_key, curve_oid} <- parse_spki_body(spki_bytes) do
      {:ok,
       %{
         version: version,
         serial_number: serial,
         issuer: issuer,
         not_before: not_before,
         not_after: not_after,
         subject: subject,
         public_key: pub_key,
         curve_oid: curve_oid
       }}
    else
      {:error, _} = err -> err
      _ -> {:error, :invalid_tbs_certificate}
    end
  end

  defp extract_tbs_version([{0xA0, ver_tlv} | rest]) do
    with {:ok, 0x02, ver_bytes, <<>>} <- decode_tlv(ver_tlv),
         {:ok, v} when v in [0, 1, 2] <- decode_integer(ver_bytes) do
      {:ok, v + 1, rest}
    else
      _ -> {:error, :invalid_certificate_version}
    end
  end

  defp extract_tbs_version(rest), do: {:ok, 1, rest}

  defp parse_spki_public_key(der) do
    with {:ok, 0x30, body, <<>>} <- decode_tlv(der),
         {:ok, pub, _curve} <- parse_spki_body(body) do
      {:ok, pub}
    else
      {:error, _} = err -> err
      _ -> {:error, :invalid_spki_public_key}
    end
  end

  defp parse_spki_body(spki_body) do
    with {:ok, [{0x30, alg_body}, {0x03, pub_bits}]} <- decode_tlvs(spki_body),
         {:ok, alg_oid, param_oid} <- parse_algorithm_identifier(alg_body),
         :ok <- validate_sm2_spki_alg(alg_oid, param_oid),
         {:ok, pub_bytes} <- unwrap_bit_string(pub_bits),
         {:ok, raw64} <- SM2.normalize_public_key(pub_bytes) do
      {:ok, raw64, @oid_sm2_curve}
    else
      {:error, _} = err -> err
      _ -> {:error, :invalid_sm2_public_key}
    end
  end

  defp validate_sm2_spki_alg(@oid_ec_public_key, @oid_sm2_curve), do: :ok
  defp validate_sm2_spki_alg(@oid_sm2_curve, _), do: :ok
  defp validate_sm2_spki_alg(alg, param), do: {:error, {:unsupported_key_algorithm, alg, param}}

  defp parse_pkcs8_private_key(der) do
    with {:ok, 0x30, body, <<>>} <- decode_tlv(der),
         {:ok, [{0x02, ver}, {0x30, alg_body}, {0x04, octets} | _]} <- decode_tlvs(body),
         {:ok, 0} <- decode_integer(ver),
         {:ok, alg_oid, param_oid} <- parse_algorithm_identifier(alg_body),
         :ok <- validate_sm2_spki_alg(alg_oid, param_oid) do
      case parse_sec1_private_key(octets) do
        {:ok, _} = ok -> ok
        {:error, _} -> normalize_private_scalar(octets)
      end
    else
      {:error, _} = err -> err
      _ -> {:error, :invalid_pkcs8_private_key}
    end
  end

  defp parse_sec1_private_key(der) do
    with {:ok, 0x30, body, <<>>} <- decode_tlv(der),
         {:ok, [{0x02, ver_bytes}, {0x04, key_bytes} | rest]} <- decode_tlvs(body),
         {:ok, 1} <- decode_integer(ver_bytes),
         :ok <- validate_optional_sec1_curve(rest) do
      normalize_private_scalar(key_bytes)
    else
      {:error, _} = err -> err
      _ -> {:error, :invalid_sec1_private_key}
    end
  end

  defp validate_optional_sec1_curve(rest) do
    case Enum.find(rest, fn {tag, _} -> tag == 0xA0 end) do
      nil ->
        :ok

      {0xA0, inner} ->
        case decode_tlv(inner) do
          {:ok, 0x06, oid_bytes, <<>>} ->
            case decode_oid(oid_bytes) do
              {:ok, @oid_sm2_curve} -> :ok
              {:ok, other} -> {:error, {:unsupported_curve, other}}
              err -> err
            end

          _ ->
            {:error, :invalid_curve_parameter}
        end
    end
  end

  defp normalize_private_scalar(bin) when byte_size(bin) == 32, do: validate_private_key(bin)

  defp normalize_private_scalar(<<0x00, rest::binary-size(32)>>), do: validate_private_key(rest)

  defp normalize_private_scalar(bin) when byte_size(bin) > 0 and byte_size(bin) < 32 do
    pad = 32 - byte_size(bin)
    validate_private_key(<<0::size(pad * 8), bin::binary>>)
  end

  defp normalize_private_scalar(_), do: {:error, :invalid_private_key_length}

  @sm2_n 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123

  defp validate_private_key(<<d::unsigned-big-256>> = raw)
       when d >= 1 and d < @sm2_n - 1 do
    {:ok, raw}
  end

  defp validate_private_key(_), do: {:error, :invalid_private_key}

  defp parse_algorithm_identifier(body) do
    case decode_tlvs(body) do
      {:ok, [{0x06, oid_bytes}]} ->
        with {:ok, oid} <- decode_oid(oid_bytes), do: {:ok, oid, nil}

      {:ok, [{0x06, oid_bytes}, {0x06, param_bytes}]} ->
        with {:ok, oid} <- decode_oid(oid_bytes),
             {:ok, param} <- decode_oid(param_bytes) do
          {:ok, oid, param}
        end

      {:ok, [{0x06, oid_bytes}, _other_param]} ->
        with {:ok, oid} <- decode_oid(oid_bytes), do: {:ok, oid, nil}

      _ ->
        {:error, :invalid_algorithm_identifier}
    end
  end

  defp decode_sm2_signature(der) do
    with {:ok, 0x30, body, <<>>} <- decode_tlv(der),
         {:ok, [{0x02, r_bytes}, {0x02, s_bytes}]} <- decode_tlvs(body),
         {:ok, r} when r >= 1 and r < @sm2_n <- decode_integer(r_bytes),
         {:ok, s} when s >= 1 and s < @sm2_n <- decode_integer(s_bytes) do
      {:ok, <<r::unsigned-big-256, s::unsigned-big-256>>}
    else
      _ -> {:error, :invalid_asn1_signature}
    end
  end

  defp parse_name(name_bytes) do
    with {:ok, sets} <- decode_tlvs(name_bytes) do
      result =
        Enum.reduce(sets, %{}, fn
          {0x31, set_body}, acc ->
            case decode_tlvs(set_body) do
              {:ok, [{0x30, atv_body} | _]} ->
                case decode_tlvs(atv_body) do
                  {:ok, [{0x06, oid_bytes}, {_str_tag, val}]} ->
                    case decode_oid(oid_bytes) do
                      {:ok, oid} ->
                        key = Map.get(@rdn_names, oid, oid_to_string(oid))
                        Map.put(acc, key, val)

                      _ ->
                        acc
                    end

                  _ ->
                    acc
                end

              _ ->
                acc
            end

          _, acc ->
            acc
        end)

      {:ok, result}
    end
  end

  defp parse_validity(validity_bytes) do
    with {:ok, [nb_tlv, na_tlv]} <- decode_tlvs(validity_bytes),
         {:ok, nb} <- decode_asn1_time(nb_tlv),
         {:ok, na} <- decode_asn1_time(na_tlv) do
      {:ok, nb, na}
    else
      _ -> {:error, :invalid_validity_period}
    end
  end

  # UTCTime: YYMMDDHHMMSSZ
  defp decode_asn1_time(
         {0x17,
          <<y::binary-size(2), m::binary-size(2), d::binary-size(2), hh::binary-size(2),
            mm::binary-size(2), ss::binary-size(2), "Z">>}
       ) do
    with {:ok, yi} <- parse_uint_digits(y) do
      year = if yi >= 50, do: 1900 + yi, else: 2000 + yi
      build_utc_datetime(year, m, d, hh, mm, ss)
    end
  end

  # GeneralizedTime: YYYYMMDDHHMMSSZ
  defp decode_asn1_time(
         {0x18,
          <<y::binary-size(4), m::binary-size(2), d::binary-size(2), hh::binary-size(2),
            mm::binary-size(2), ss::binary-size(2), "Z">>}
       ) do
    with {:ok, year} <- parse_uint_digits(y) do
      build_utc_datetime(year, m, d, hh, mm, ss)
    end
  end

  defp decode_asn1_time(_), do: {:error, :invalid_asn1_time}

  defp build_utc_datetime(year, m, d, hh, mm, ss) do
    with {:ok, mi} <- parse_uint_digits(m),
         {:ok, di} <- parse_uint_digits(d),
         {:ok, hhi} <- parse_uint_digits(hh),
         {:ok, mmi} <- parse_uint_digits(mm),
         {:ok, ssi} <- parse_uint_digits(ss),
         {:ok, ndt} <- NaiveDateTime.new(year, mi, di, hhi, mmi, ssi) do
      DateTime.from_naive(ndt, "Etc/UTC")
    end
  end

  defp parse_uint_digits(bin) do
    case Integer.parse(bin) do
      {n, ""} when n >= 0 -> {:ok, n}
      _ -> {:error, :invalid_asn1_time}
    end
  end

  # ---------------------------------------------------------------------------
  # Signer Option Resolvers
  # ---------------------------------------------------------------------------

  defp resolve_optional_private_key(opts) do
    cond do
      key = Keyword.get(opts, :private_key) -> parse_private_key(key)
      pem = Keyword.get(opts, :private_key_pem) -> parse_private_key(pem)
      file = Keyword.get(opts, :private_key_file) -> parse_private_key_file(file)
      true -> {:ok, nil}
    end
  end

  defp resolve_optional_local_pub(opts) do
    cond do
      pub = Keyword.get(opts, :public_key) -> parse_public_key(pub)
      pem = Keyword.get(opts, :public_key_pem) -> parse_public_key(pem)
      file = Keyword.get(opts, :public_key_file) -> parse_public_key_file(file)
      cert = Keyword.get(opts, :cert) -> parse_public_key(cert)
      pem = Keyword.get(opts, :cert_pem) -> parse_public_key(pem)
      file = Keyword.get(opts, :cert_file) -> parse_public_key_file(file)
      true -> {:ok, nil}
    end
  end

  defp resolve_optional_peer(opts) do
    cond do
      cert = Keyword.get(opts, :peer_cert) ->
        if match?(%__MODULE__{}, cert), do: {:ok, cert}, else: parse_cert(cert)

      pem = Keyword.get(opts, :peer_cert_pem) ->
        parse_cert(pem)

      file = Keyword.get(opts, :peer_cert_file) ->
        parse_cert_file(file)

      pub = Keyword.get(opts, :peer_public_key) ->
        parse_public_key(pub)

      pem = Keyword.get(opts, :peer_public_key_pem) ->
        parse_public_key(pem)

      file = Keyword.get(opts, :peer_public_key_file) ->
        parse_public_key_file(file)

      true ->
        {:ok, nil}
    end
  end

  defp maybe_verify_peer_with_ca(%__MODULE__{} = peer_cert, opts) do
    ca = resolve_ca_cert(opts)

    case ca do
      :none ->
        :ok

      {:ok, ca_cert} ->
        verify_cert(peer_cert, ca_cert, user_id: Keyword.get(opts, :user_id, "1234567812345678"))

      {:error, _} = err ->
        err
    end
  end

  defp maybe_verify_peer_with_ca(_peer, opts) do
    case resolve_ca_cert(opts) do
      :none -> :ok
      {:ok, _} -> {:error, :ca_verification_requires_peer_cert}
      {:error, _} = err -> err
    end
  end

  defp resolve_ca_cert(opts) do
    cond do
      match?(%__MODULE__{}, Keyword.get(opts, :ca_cert)) ->
        {:ok, Keyword.get(opts, :ca_cert)}

      is_binary(Keyword.get(opts, :ca_cert)) ->
        parse_cert(Keyword.get(opts, :ca_cert))

      pem = Keyword.get(opts, :ca_cert_pem) ->
        parse_cert(pem)

      file = Keyword.get(opts, :ca_cert_file) ->
        parse_cert_file(file)

      true ->
        :none
    end
  end

  defp maybe_put(opts, _key, nil), do: opts
  defp maybe_put(opts, key, val), do: Keyword.put(opts, key, val)

  # ---------------------------------------------------------------------------
  # Minimal ASN.1 DER Codec
  # ---------------------------------------------------------------------------

  defp safe_pem_decode(pem) do
    try do
      :public_key.pem_decode(pem)
    rescue
      _ -> []
    catch
      _, _ -> []
    end
  end

  defp maybe_decode_pem(bin, expected_types) do
    trimmed = String.trim(bin)

    if String.starts_with?(trimmed, "-----BEGIN ") do
      case safe_pem_decode(trimmed) do
        [{type, der, :not_encrypted} | _] ->
          if type in expected_types do
            {:ok, der}
          else
            {:error, {:unexpected_pem_type, type}}
          end

        _ ->
          {:error, :invalid_pem}
      end
    else
      {:ok, bin}
    end
  end

  defp decode_tlv(<<tag, len_byte, rest::binary>>) do
    cond do
      (len_byte &&& 0x80) == 0 ->
        if byte_size(rest) >= len_byte do
          <<content::binary-size(^len_byte), tail::binary>> = rest
          {:ok, tag, content, tail}
        else
          {:error, :truncated_der}
        end

      true ->
        num_len_bytes = len_byte &&& 0x7F

        if num_len_bytes > 0 and num_len_bytes <= 4 and byte_size(rest) >= num_len_bytes do
          <<len_bytes::binary-size(^num_len_bytes), after_len::binary>> = rest
          len = :binary.decode_unsigned(len_bytes)

          if byte_size(after_len) >= len do
            <<content::binary-size(^len), tail::binary>> = after_len
            {:ok, tag, content, tail}
          else
            {:error, :truncated_der}
          end
        else
          {:error, :invalid_der_length}
        end
    end
  end

  defp decode_tlv(_), do: {:error, :invalid_der}

  defp decode_tlvs(bin), do: do_decode_tlvs(bin, [])

  defp do_decode_tlvs(<<>>, acc), do: {:ok, Enum.reverse(acc)}

  defp do_decode_tlvs(bin, acc) do
    case decode_tlv(bin) do
      {:ok, tag, content, rest} -> do_decode_tlvs(rest, [{tag, content} | acc])
      err -> err
    end
  end

  defp decode_tlvs_with_raw(bin), do: do_decode_tlvs_with_raw(bin, [])

  defp do_decode_tlvs_with_raw(<<>>, acc), do: {:ok, Enum.reverse(acc)}

  defp do_decode_tlvs_with_raw(bin, acc) do
    case decode_tlv(bin) do
      {:ok, tag, content, rest} ->
        raw_len = byte_size(bin) - byte_size(rest)
        <<raw::binary-size(^raw_len), _::binary>> = bin
        do_decode_tlvs_with_raw(rest, [{tag, content, raw} | acc])

      err ->
        err
    end
  end

  defp unwrap_bit_string(<<0x00, bytes::binary>>), do: {:ok, bytes}
  defp unwrap_bit_string(_), do: {:error, :invalid_bit_string}

  defp decode_integer(<<>>), do: {:error, :invalid_integer}

  defp decode_integer(<<first, _::binary>>) when (first &&& 0x80) != 0,
    do: {:error, :negative_integer}

  defp decode_integer(<<first, _::binary>>) when (first &&& 0x80) != 0,
    do: {:error, :negative_integer}

  defp decode_integer(bytes), do: {:ok, :binary.decode_unsigned(bytes)}

  defp decode_oid(<<first, rest::binary>>) do
    a = div(first, 40)
    b = rem(first, 40)
    decode_oid_arcs(rest, 0, [b, a])
  end

  defp decode_oid(_), do: {:error, :invalid_oid}

  defp decode_oid_arcs(<<>>, 0, acc), do: {:ok, acc |> Enum.reverse() |> List.to_tuple()}
  defp decode_oid_arcs(<<>>, _cur, _acc), do: {:error, :truncated_oid}

  defp decode_oid_arcs(<<byte, rest::binary>>, cur, acc) do
    val = cur <<< 7 ||| (byte &&& 0x7F)

    if (byte &&& 0x80) == 0 do
      decode_oid_arcs(rest, 0, [val | acc])
    else
      decode_oid_arcs(rest, val, acc)
    end
  end

  defp oid_to_string(oid), do: oid |> Tuple.to_list() |> Enum.join(".")

  # --- DER Encoders ---

  defp encode_sec1_private_key_der(<<_::256>> = priv_key, include_pub?) do
    fields = [
      der_integer(1),
      der_octet_string(priv_key),
      der_tlv(0xA0, der_oid(@oid_sm2_curve))
    ]

    fields =
      if include_pub? do
        pub = SM2.public_key_from_private(priv_key)
        fields ++ [der_tlv(0xA1, der_bit_string(<<0x04, pub::binary>>))]
      else
        fields
      end

    der_sequence(fields)
  end

  defp encode_spki_der(<<_::512>> = pub64) do
    alg = der_sequence([der_oid(@oid_ec_public_key), der_oid(@oid_sm2_curve)])
    der_sequence([alg, der_bit_string(<<0x04, pub64::binary>>)])
  end

  defp encode_name(rdn_map) when is_map(rdn_map) do
    rdns =
      rdn_map
      |> Enum.sort_by(fn {k, _} -> k end)
      |> Enum.flat_map(fn {k, v} ->
        case Map.fetch(@rdn_oids, k) do
          {:ok, oid} ->
            str_tag = if k == "C", do: 0x13, else: 0x0C
            atv = der_sequence([der_oid(oid), der_tlv(str_tag, to_string(v))])
            [der_tlv(0x31, atv)]

          :error ->
            []
        end
      end)

    der_sequence(rdns)
  end

  defp encode_time(%DateTime{} = dt) do
    utc = DateTime.shift_zone!(dt, "Etc/UTC")
    y = utc.year
    m = pad2(utc.month)
    d = pad2(utc.day)
    hh = pad2(utc.hour)
    mm = pad2(utc.minute)
    ss = pad2(utc.second)

    if y >= 1950 and y <= 2049 do
      der_tlv(0x17, "#{pad2(rem(y, 100))}#{m}#{d}#{hh}#{mm}#{ss}Z")
    else
      der_tlv(0x18, "#{y}#{m}#{d}#{hh}#{mm}#{ss}Z")
    end
  end

  defp pad2(n), do: n |> Integer.to_string() |> String.pad_leading(2, "0")

  defp der_tlv(tag, content) when is_binary(content) do
    <<tag, encode_der_length(byte_size(content))::binary, content::binary>>
  end

  defp der_sequence(items) when is_list(items) do
    der_tlv(0x30, IO.iodata_to_binary(items))
  end

  defp der_octet_string(bin), do: der_tlv(0x04, bin)
  defp der_bit_string(bin), do: der_tlv(0x03, <<0x00, bin::binary>>)

  defp der_integer(0), do: der_tlv(0x02, <<0x00>>)

  defp der_integer(n) when is_integer(n) and n > 0 do
    raw = :binary.encode_unsigned(n)
    bytes = if (:binary.first(raw) &&& 0x80) != 0, do: <<0x00, raw::binary>>, else: raw
    der_tlv(0x02, bytes)
  end

  defp der_oid(oid) when is_tuple(oid) do
    [a, b | rest] = Tuple.to_list(oid)
    first = a * 40 + b
    rest_bytes = Enum.map(rest, &encode_oid_arc/1)
    der_tlv(0x06, IO.iodata_to_binary([<<first>> | rest_bytes]))
  end

  defp encode_oid_arc(n) when n < 128, do: <<n>>

  defp encode_oid_arc(n) do
    encode_oid_arc_bytes(n, [])
  end

  defp encode_oid_arc_bytes(0, acc), do: IO.iodata_to_binary(acc)

  defp encode_oid_arc_bytes(n, []) do
    encode_oid_arc_bytes(n >>> 7, [<<n &&& 0x7F>>])
  end

  defp encode_oid_arc_bytes(n, acc) do
    encode_oid_arc_bytes(n >>> 7, [<<(n &&& 0x7F) ||| 0x80>> | acc])
  end

  defp encode_der_length(len) when len < 128, do: <<len>>

  defp encode_der_length(len) do
    bytes = :binary.encode_unsigned(len)
    <<0x80 ||| byte_size(bytes), bytes::binary>>
  end

  defp random_serial do
    <<s::unsigned-big-64>> = :crypto.strong_rand_bytes(8)
    max(s, 1)
  end
end
