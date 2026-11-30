defmodule ExCEP.Transport.Socket do
  @moduledoc """
  Unified TCP / TLS socket wrapper over Erlang `:gen_tcp` and `:ssl` (IPv4 & IPv6).
  """

  @type transport :: :tcp | :tls
  @type t :: {:tcp, :gen_tcp.socket()} | {:tls, :ssl.sslsocket()}

  @spec connect(String.t() | :inet.ip_address(), :inet.port_number(), keyword()) ::
          {:ok, t()} | {:error, term()}
  def connect(host, port, opts \\ []) do
    timeout = Keyword.get(opts, :connect_timeout_ms, 10_000)
    tls_opts = Keyword.get(opts, :tls_options)
    keepalive = Keyword.get(opts, :keepalive, true)

    host_arg = normalize_host(host)
    inet_opts = inet_family_opt(host_arg)
    base_opts = [:binary, {:packet, :raw}, {:active, false}, {:keepalive, keepalive}] ++ inet_opts

    if is_list(tls_opts) do
      case :ssl.connect(host_arg, port, base_opts ++ tls_opts, timeout) do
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
    with {:ok, transport_sock} <- :ssl.transport_accept(listen_sock, timeout),
         {:ok, ssl_sock} <- :ssl.handshake(transport_sock, 10_000) do
      {:ok, {:tls, ssl_sock}}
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

  @spec sockname(t()) :: {:ok, {:inet.ip_address(), :inet.port_number()}} | {:error, term()}
  def sockname({:tcp, sock}), do: :inet.sockname(sock)
  def sockname({:tls, sock}), do: :ssl.sockname(sock)

  @spec peername(t()) :: {:ok, {:inet.ip_address(), :inet.port_number()}} | {:error, term()}
  def peername({:tcp, sock}), do: :inet.peername(sock)
  def peername({:tls, sock}), do: :ssl.peername(sock)

  @spec close(t()) :: :ok
  def close({:tcp, sock}), do: :gen_tcp.close(sock)
  def close({:tls, sock}), do: :ssl.close(sock)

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
