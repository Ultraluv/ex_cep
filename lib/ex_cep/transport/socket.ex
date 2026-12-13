defmodule ExCEP.Transport.Socket do
  @moduledoc """
  Unified TCP / TLS socket wrapper over Erlang `:gen_tcp` and `:ssl` (IPv4 & IPv6).
  """

  alias ExCEP.Config

  @type transport :: :tcp | :tls
  @type t ::
          {:tcp, :gen_tcp.socket()} | {:tls, :ssl.sslsocket()} | {:tls_pending, :ssl.sslsocket()}

  @default_tls_versions [:"tlsv1.2", :"tlsv1.3"]

  @spec connect(String.t() | :inet.ip_address(), :inet.port_number(), keyword()) ::
          {:ok, t()} | {:error, term()}
  def connect(host, port, opts \\ []) do
    timeout = Keyword.get(opts, :connect_timeout_ms, Config.get(:connect_timeout_ms))
    tls_opts = Keyword.get(opts, :tls_options)
    keepalive = Keyword.get(opts, :keepalive, Config.get(:tcp_keepalive))

    host_arg = normalize_host(host)
    inet_opts = inet_family_opt(host_arg)
    base_opts = [:binary, {:packet, :raw}, {:active, false}, {:keepalive, keepalive}] ++ inet_opts

    if is_list(tls_opts) do
      hardened_tls = resolve_tls_options(host_arg, tls_opts)

      case :ssl.connect(host_arg, port, base_opts ++ hardened_tls, timeout) do
        {:ok, sock} -> {:ok, {:tls, sock}}
        {:error, _} = err -> err
      end
    else
      case :gen_tcp.connect(host_arg, port, base_opts, timeout) do
        {:ok, sock} -> {:ok, {:tcp, sock}}
        {:error, _} = err -> err
      end
    end
  end

  @doc false
  @spec resolve_tls_options(charlist() | :inet.ip_address(), keyword()) :: keyword()
  def resolve_tls_options(host_arg, tls_opts) when is_list(tls_opts) do
    opts = Keyword.put_new(tls_opts, :versions, @default_tls_versions)

    has_verify? = Keyword.has_key?(opts, :verify)
    has_ca? = Keyword.has_key?(opts, :cacerts) or Keyword.has_key?(opts, :cacertfile)

    opts =
      cond do
        has_verify? ->
          opts

        has_ca? ->
          Keyword.put(opts, :verify, :verify_peer)

        true ->
          default_ca_opts() ++ [verify: :verify_peer] ++ opts
      end

    if is_list(host_arg) and not Keyword.has_key?(opts, :server_name_indication) do
      sni = :string.trim(host_arg, :trailing, ~c".")
      Keyword.put(opts, :server_name_indication, sni)
    else
      opts
    end
  end

  defp default_ca_opts do
    if function_exported?(:public_key, :cacerts_get, 0) do
      try do
        [cacerts: :public_key.cacerts_get()]
      rescue
        _ -> []
      end
    else
      []
    end
  end

  @spec listen(:inet.port_number(), keyword()) :: {:ok, t()} | {:error, term()}
  def listen(port, opts \\ []) do
    tls_opts = Keyword.get(opts, :tls_options)

    ip_opt =
      case Keyword.get(opts, :ip) do
        nil -> []
        ip -> [{:ip, ip}]
      end

    inet_opts = if Keyword.get(opts, :ipv6, false), do: [:inet6], else: []

    base_opts =
      [:binary, {:packet, :raw}, {:active, false}, {:reuseaddr, true}, {:backlog, 128}] ++
        ip_opt ++ inet_opts

    if is_list(tls_opts) do
      case :ssl.listen(port, base_opts ++ tls_opts) do
        {:ok, sock} -> {:ok, {:tls, sock}}
        {:error, _} = err -> err
      end
    else
      case :gen_tcp.listen(port, base_opts) do
        {:ok, sock} -> {:ok, {:tcp, sock}}
        {:error, _} = err -> err
      end
    end
  end

  @spec accept(t(), timeout()) :: {:ok, t()} | {:error, term()}
  def accept(socket, timeout \\ :infinity)

  def accept({:tcp, listen_sock}, timeout) do
    case :gen_tcp.accept(listen_sock, timeout) do
      {:ok, sock} -> {:ok, {:tcp, sock}}
      {:error, _} = err -> err
    end
  end

  def accept({:tls, listen_sock}, timeout) do
    case :ssl.transport_accept(listen_sock, timeout) do
      {:ok, transport_sock} -> {:ok, {:tls_pending, transport_sock}}
      {:error, _} = err -> err
    end
  end

  @doc "Completes a deferred server-side TLS handshake inside the session process."
  @spec handshake(t(), timeout()) :: {:ok, t()} | {:error, term()}
  def handshake(socket, timeout \\ 10_000)
  def handshake({:tcp, _} = sock, _timeout), do: {:ok, sock}
  def handshake({:tls, _} = sock, _timeout), do: {:ok, sock}

  def handshake({:tls_pending, transport_sock}, timeout) do
    case :ssl.handshake(transport_sock, timeout) do
      {:ok, ssl_sock} ->
        {:ok, {:tls, ssl_sock}}

      {:error, _} = err ->
        _ = :ssl.close(transport_sock)
        err
    end
  end

  @spec send(t(), iodata()) :: :ok | {:error, term()}
  def send({:tcp, sock}, data), do: :gen_tcp.send(sock, data)
  def send({:tls, sock}, data), do: :ssl.send(sock, data)

  @spec recv(t(), non_neg_integer(), timeout()) :: {:ok, binary()} | {:error, term()}
  def recv({:tcp, sock}, len, timeout), do: :gen_tcp.recv(sock, len, timeout)
  def recv({:tls, sock}, len, timeout), do: :ssl.recv(sock, len, timeout)

  @spec setopts(t(), keyword()) :: :ok | {:error, term()}
  def setopts({:tcp, sock}, opts), do: :inet.setopts(sock, opts)
  def setopts({:tls, sock}, opts), do: :ssl.setopts(sock, opts)

  @spec controlling_process(t(), pid()) :: :ok | {:error, term()}
  def controlling_process({:tcp, sock}, pid), do: :gen_tcp.controlling_process(sock, pid)
  def controlling_process({:tls, sock}, pid), do: :ssl.controlling_process(sock, pid)
  def controlling_process({:tls_pending, sock}, pid), do: :ssl.controlling_process(sock, pid)

  @spec sockname(t()) :: {:ok, {:inet.ip_address(), :inet.port_number()}} | {:error, term()}
  def sockname({:tcp, sock}), do: :inet.sockname(sock)
  def sockname({:tls, sock}), do: :ssl.sockname(sock)
  def sockname({:tls_pending, sock}), do: :ssl.sockname(sock)

  @spec peername(t()) :: {:ok, {:inet.ip_address(), :inet.port_number()}} | {:error, term()}
  def peername({:tcp, sock}), do: :inet.peername(sock)
  def peername({:tls, sock}), do: :ssl.peername(sock)
  def peername({:tls_pending, sock}), do: :ssl.peername(sock)

  @spec close(t()) :: :ok
  def close({:tcp, sock}), do: :gen_tcp.close(sock)
  def close({:tls, sock}), do: :ssl.close(sock)
  def close({:tls_pending, sock}), do: :ssl.close(sock)

  defp normalize_host(host) when is_binary(host) do
    cl = String.to_charlist(host)

    case :inet.parse_address(cl) do
      {:ok, tuple} -> tuple
      {:error, _} -> cl
    end
  end

  defp normalize_host(host), do: host

  defp inet_family_opt(tuple) when is_tuple(tuple) and tuple_size(tuple) == 8, do: [:inet6]
  defp inet_family_opt(_), do: []
end
