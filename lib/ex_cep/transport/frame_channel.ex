defmodule ExCEP.Transport.FrameChannel do
  @moduledoc """
  Shared frame encoding/sending helpers for both Gateway clients and Cluster sessions.
  """

  alias ExCEP.Codec.{AuthAsdu, DataAsdu, Frame}
  alias ExCEP.Config
  alias ExCEP.Crypto.Signer
  alias ExCEP.Telemetry
  alias ExCEP.Transport.Socket

  @doc "Encodes and sends an authentication binary ASDU frame (`auth?: true`)."
  @spec send_auth(Socket.t(), String.t(), AuthAsdu.t(), keyword()) :: :ok | {:error, term()}
  def send_auth(socket, gateway_id, auth_asdu, opts \\ []) do
    signer = Keyword.get(opts, :signer)
    signed? = Keyword.get(opts, :signed?, signer != nil)
    auth_signature_mode = Keyword.get(opts, :auth_signature_mode, :trailer)
    channel = Keyword.get(opts, :channel, :business)

    with {:ok, bin} <- AuthAsdu.encode(auth_asdu),
         {:ok, wire} <- encode_auth_wire(gateway_id, bin, signer, signed?, auth_signature_mode),
         :ok <- Socket.send(socket, wire) do
      Telemetry.raw_frame(:tx, elem(socket, 0), wire, true)

      Telemetry.execute(
        [:ex_cep, :frame, :sent],
        %{bytes: byte_size(wire)},
        %{gateway_id: gateway_id, channel: channel, auth?: true, signed?: signed?}
      )

      :ok
    end
  end

  defp encode_auth_wire(gateway_id, bin, signer, true, :embedded) when not is_nil(signer) do
    len = byte_size(bin) + 64

    with {:ok, gw_bin} <- encode_gateway_id_24(gateway_id) do
      # ctrl = 0x02 (auth?: true, signed?: false, compressed?: false)
      header =
        <<Frame.sync_bytes()::binary, len::unsigned-big-16, 0x02::unsigned-8, 0::unsigned-8,
          gw_bin::binary>>

      signed_body = <<header::binary, bin::binary>>

      case Signer.sign(signer, signed_body) do
        {:ok, sig} when byte_size(sig) == 64 -> {:ok, <<signed_body::binary, sig::binary>>}
        {:ok, _} -> {:error, :invalid_signature_size}
        {:error, _} = err -> err
      end
    end
  end

  defp encode_auth_wire(gateway_id, bin, signer, signed?, _mode) do
    frame = %Frame{
      gateway_id: gateway_id,
      asdu: bin,
      auth?: true,
      signed?: signed?,
      compressed?: false
    }

    Frame.encode(frame, signer: signer)
  end

  defp encode_gateway_id_24(id) when is_binary(id) and byte_size(id) in 1..23 do
    pad_len = 24 - byte_size(id)
    {:ok, <<id::binary, 0::size(pad_len * 8)>>}
  end

  defp encode_gateway_id_24(_), do: {:error, :invalid_gateway_id}

  @doc "Encodes and sends a JSON `%DataAsdu{}` frame with automatic compression & signing policy."
  @spec send_data(Socket.t(), String.t(), DataAsdu.t(), keyword()) :: :ok | {:error, term()}
  def send_data(socket, gateway_id, %DataAsdu{} = asdu, opts \\ []) do
    signer = Keyword.get(opts, :signer)
    cipher = Keyword.get(opts, :cipher)
    deflate_mode = Keyword.get(opts, :deflate_mode, :zlib)
    sign_control? = Keyword.get(opts, :sign_control, true)
    compress_mode = Keyword.get(opts, :compress, :auto)
    threshold = Keyword.get(opts, :compress_threshold_bytes, 1024)
    channel = Keyword.get(opts, :channel, :business)

    with {:ok, json} <- DataAsdu.encode(asdu) do
      compressed? = should_compress?(compress_mode, byte_size(json), threshold)

      signed? =
        case Keyword.get(opts, :signed?) do
          val when is_boolean(val) ->
            val

          nil ->
            signer != nil and
              (cipher != nil or
                 (sign_control? and DataAsdu.requires_signature?(asdu.head.fun_name)))
        end

      frame = %Frame{
        gateway_id: gateway_id,
        asdu: json,
        auth?: false,
        compressed?: compressed?,
        signed?: signed?
      }

      with {:ok, wire} <-
             Frame.encode(frame, signer: signer, cipher: cipher, deflate_mode: deflate_mode),
           :ok <- Socket.send(socket, wire) do
        Telemetry.raw_frame(:tx, elem(socket, 0), wire, false)

        Telemetry.execute(
          [:ex_cep, :frame, :sent],
          %{bytes: byte_size(wire)},
          %{
            gateway_id: gateway_id,
            channel: channel,
            fun_name: asdu.head.fun_name,
            mid: asdu.head.mid,
            compressed?: compressed?,
            signed?: signed?
          }
        )

        :ok
      end
    end
  end

  @doc """
  Synchronously receives one complete `%Frame{}` from a passive (`active: false`) socket.
  Used during the 3-way authentication handshake before switching to `{:active, :once}`.
  """
  @spec recv_frame(Socket.t(), binary(), keyword()) ::
          {:ok, Frame.t(), binary()} | {:error, term()}
  def recv_frame(socket, buffer \\ <<>>, opts \\ []) do
    timeout = Keyword.get(opts, :timeout, Config.get(:request_timeout_ms))
    deadline_ms = System.monotonic_time(:millisecond) + timeout
    do_recv_frame(socket, buffer, opts, deadline_ms)
  end

  defp do_recv_frame(socket, buffer, opts, deadline_ms) do
    case Frame.decode_next(buffer, opts) do
      {:ok, frame, rest} ->
        capture_received(socket, frame, true)

        Telemetry.execute(
          [:ex_cep, :frame, :received],
          %{bytes: byte_size(frame.asdu)},
          %{
            gateway_id: frame.gateway_id,
            auth?: frame.auth?,
            signed?: frame.signed?
          }
        )

        {:ok, frame, rest}

      {:more, partial} ->
        remaining = deadline_ms - System.monotonic_time(:millisecond)

        if remaining <= 0 do
          {:error, :timeout}
        else
          case Socket.recv(socket, 0, remaining) do
            {:ok, chunk} ->
              do_recv_frame(socket, <<partial::binary, chunk::binary>>, opts, deadline_ms)

            {:error, _} = err ->
              err
          end
        end

      {:error, _} = err ->
        if buffer != <<>> and Telemetry.raw_frame_enabled?() do
          Telemetry.raw_frame(:rx, elem(socket, 0), buffer, true)
        end

        err
    end
  end

  @doc false
  def capture_received(socket, frame, handshake? \\ false) do
    if Telemetry.raw_frame_enabled?() do
      Telemetry.raw_frame(:rx, elem(socket, 0), Frame.raw_wire(frame), handshake? or frame.auth?)
    end
  end

  defp should_compress?(true, _len, _threshold), do: true
  defp should_compress?(false, _len, _threshold), do: false
  defp should_compress?(:auto, len, threshold), do: len >= threshold
end
