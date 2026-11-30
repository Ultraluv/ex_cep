defmodule ExCEP.Codec.AuthAsdu do
  @moduledoc """
  Binary Authentication ASDU codec per CSG CEP TS2.2 Section 5 (Tables 3, 4, 5).

  ## Three-Way Handshake
  1. Gateway -> Cluster: `AuthRequest` (`0x01`) with gateway IP, 64-byte UTF-8 name, 8-byte `r1`
  2. Cluster -> Gateway: `AuthResponse` (`0x02`) with cluster IP, 64-byte UTF-8 name, `r1`, 8-byte `r2`
  3. Gateway -> Cluster: `AuthConfirm` (`0x03`) with `r2`

  All three frames carry `auth?: true, signed?: true` in the APDU control byte and a 64-byte
  SM2 signature covering the 32-byte APDU header and the binary ASDU payload.
  """

  @type_request 0x01
  @type_response 0x02
  @type_confirm 0x03

  @ip_v4 0x01
  @ip_v6 0x02

  defmodule Request do
    @moduledoc "Authentication Request ASDU (`0x01`, Table 3)."
    defstruct [:ip_type, :ip_address, :gateway_name, :r1]

    @type t :: %__MODULE__{
            ip_type: :ipv4 | :ipv6 | nil,
            ip_address: :inet.ip_address() | String.t(),
            gateway_name: String.t(),
            r1: <<_::64>>
          }
  end

  defmodule Response do
    @moduledoc "Authentication Response ASDU (`0x02`, Table 4)."
    defstruct [:ip_type, :ip_address, :master_name, :r1, :r2]

    @type t :: %__MODULE__{
            ip_type: :ipv4 | :ipv6 | nil,
            ip_address: :inet.ip_address() | String.t(),
            master_name: String.t(),
            r1: <<_::64>>,
            r2: <<_::64>>
          }
  end

  defmodule Confirm do
    @moduledoc "Authentication Confirm ASDU (`0x03`, Table 5)."
    defstruct [:r2]

    @type t :: %__MODULE__{
            r2: <<_::64>>
          }
  end

  @type t :: Request.t() | Response.t() | Confirm.t()

  @doc "Generates an 8-byte cryptographically random challenge (`r1` or `r2`)."
  @spec random_nonce() :: <<_::64>>
  def random_nonce, do: :crypto.strong_rand_bytes(8)

  @doc "Encodes an authentication ASDU struct into binary (excluding the trailing 64B APDU signature)."
  @spec encode(t()) :: {:ok, binary()} | {:error, term()}
  def encode(%Request{ip_address: ip, gateway_name: name, r1: <<r1::binary-size(8)>>}) do
    with {:ok, ip_type_byte, ip_bin} <- encode_ip(ip),
         {:ok, name_bin} <- encode_fixed_string(name, 64) do
      {:ok,
       <<@type_request, ip_type_byte, ip_bin::binary-size(16), name_bin::binary-size(64),
         r1::binary-size(8)>>}
    end
  end

  def encode(%Response{
        ip_address: ip,
        master_name: name,
        r1: <<r1::binary-size(8)>>,
        r2: <<r2::binary-size(8)>>
      }) do
    with {:ok, ip_type_byte, ip_bin} <- encode_ip(ip),
         {:ok, name_bin} <- encode_fixed_string(name, 64) do
      {:ok,
       <<@type_response, ip_type_byte, ip_bin::binary-size(16), name_bin::binary-size(64),
         r1::binary-size(8), r2::binary-size(8)>>}
    end
  end

  def encode(%Confirm{r2: <<r2::binary-size(8)>>}) do
    {:ok, <<@type_confirm, r2::binary-size(8)>>}
  end

  def encode(_), do: {:error, :invalid_auth_asdu}

  @doc """
  Decodes a binary authentication ASDU.

  Accepts both the standard body-only form (when the 64-byte SM2 signature is carried as the
  APDU trailer with `bit0 = 1`) and the embedded-signature form (trailing 64 bytes inside ASDU).
  """
  @spec decode(binary()) :: {:ok, t()} | {:error, term()}
  def decode(
        <<@type_request, ip_type_byte, ip_bin::binary-size(16), name_bin::binary-size(64),
          r1::binary-size(8), rest::binary>>
      )
      when rest == <<>> or byte_size(rest) == 64 do
    with {:ok, ip_type, ip} <- decode_ip(ip_type_byte, ip_bin) do
      {:ok,
       %Request{
         ip_type: ip_type,
         ip_address: ip,
         gateway_name: decode_fixed_string(name_bin),
         r1: r1
       }}
    end
  end

  def decode(
        <<@type_response, ip_type_byte, ip_bin::binary-size(16), name_bin::binary-size(64),
          r1::binary-size(8), r2::binary-size(8), rest::binary>>
      )
      when rest == <<>> or byte_size(rest) == 64 do
    with {:ok, ip_type, ip} <- decode_ip(ip_type_byte, ip_bin) do
      {:ok,
       %Response{
         ip_type: ip_type,
         ip_address: ip,
         master_name: decode_fixed_string(name_bin),
         r1: r1,
         r2: r2
       }}
    end
  end

  def decode(<<@type_confirm, r2::binary-size(8), rest::binary>>)
      when rest == <<>> or byte_size(rest) == 64 do
    {:ok, %Confirm{r2: r2}}
  end

  def decode(_), do: {:error, :invalid_auth_asdu}

  @doc """
  Verifies an embedded 64-byte SM2 signature when a peer places the auth signature inside
  the ASDU body (`frame.signed? == false`) instead of as the APDU trailer (`frame.signed? == true`).
  If `frame.signed? == true`, verification was already performed by `ExCEP.Codec.Frame`.
  """
  @spec verify_embedded_signature(ExCEP.Codec.Frame.t(), {module(), term()} | nil) ::
          :ok | {:error, term()}
  def verify_embedded_signature(%ExCEP.Codec.Frame{signed?: true}, _signer), do: :ok
  def verify_embedded_signature(_frame, nil), do: :ok

  def verify_embedded_signature(
        %ExCEP.Codec.Frame{signed?: false, asdu: asdu, raw_signed_data: raw},
        signer
      )
      when is_binary(raw) and byte_size(asdu) > 64 do
    sig_offset = byte_size(raw) - 64
    <<signed_body::binary-size(^sig_offset), sig::binary-size(64)>> = raw
    ExCEP.Crypto.Signer.verify(signer, signed_body, sig)
  end

  def verify_embedded_signature(_frame, _signer), do: {:error, :missing_auth_signature}

  # ---------------------------------------------------------------------------
  # IP & Fixed-Length String Helpers
  # ---------------------------------------------------------------------------

  defp encode_ip({a, b, c, d})
       when a in 0..255 and b in 0..255 and c in 0..255 and d in 0..255 do
    # Table 3 & 4: IPv4 uses the low 4 bytes of the 16-byte field in network byte order
    {:ok, @ip_v4, <<0::96, a::8, b::8, c::8, d::8>>}
  end

  defp encode_ip({a, b, c, d, e, f, g, h}) do
    {:ok, @ip_v6,
     <<a::unsigned-big-16, b::unsigned-big-16, c::unsigned-big-16, d::unsigned-big-16,
       e::unsigned-big-16, f::unsigned-big-16, g::unsigned-big-16, h::unsigned-big-16>>}
  end

  defp encode_ip(ip_str) when is_binary(ip_str) do
    case :inet.parse_address(String.to_charlist(ip_str)) do
      {:ok, tuple} -> encode_ip(tuple)
      {:error, _} -> {:error, :invalid_ip_address}
    end
  end

  defp encode_ip(_), do: {:error, :invalid_ip_address}

  defp decode_ip(@ip_v4, <<_::binary-size(12), a::8, b::8, c::8, d::8>>) do
    {:ok, :ipv4, {a, b, c, d}}
  end

  defp decode_ip(
         @ip_v6,
         <<a::unsigned-big-16, b::unsigned-big-16, c::unsigned-big-16, d::unsigned-big-16,
           e::unsigned-big-16, f::unsigned-big-16, g::unsigned-big-16, h::unsigned-big-16>>
       ) do
    {:ok, :ipv6, {a, b, c, d, e, f, g, h}}
  end

  defp decode_ip(_, _), do: {:error, :invalid_ip_type}

  defp encode_fixed_string(str, size) when is_binary(str) do
    len = byte_size(str)

    if len > size do
      {:error, {:string_too_long, len, size}}
    else
      pad = size - len
      {:ok, <<str::binary, 0::size(pad * 8)>>}
    end
  end

  defp encode_fixed_string(_, _), do: {:error, :invalid_string}

  defp decode_fixed_string(bin) do
    case :binary.split(bin, <<0>>) do
      [head | _] -> head
      [] -> ""
    end
  end
end
