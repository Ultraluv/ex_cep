defmodule ExCEP.Crypto.Signer do
  @moduledoc """
  Pluggable signing and verification behaviour for CEP APDU 64-byte SM2 signatures.

  CEP TS2.2 Section 4.8 specifies 64-byte SM2 signatures over `header <> asdu`.
  Built-in implementations:
  - `ExCEP.Crypto.SM2` — Pure Elixir GB/T 32918.2 SM2 signer/verifier.
  - `ExCEP.Crypto.NoopSigner` — Development/test stub that produces/accepts 64-byte zero signatures.

  Custom hardware/HSM/NIF implementations can implement this behaviour and be passed via
  `signer: {MySigner, opts}` in connection/server parameters.
  """

  @type signature :: <<_::512>>
  @type opts :: keyword() | map() | term()

  @doc "Signs `payload` (`header <> asdu`) and returns a 64-byte signature."
  @callback sign(payload :: binary(), opts :: opts()) ::
              {:ok, signature()} | {:error, term()}

  @doc "Verifies a 64-byte `signature` over `payload`."
  @callback verify(payload :: binary(), signature :: binary(), opts :: opts()) ::
              :ok | {:error, term()}

  @doc "Helper that invokes a `{module, opts}` signer tuple or `nil`."
  @spec sign({module(), opts()} | nil, binary()) :: {:ok, signature()} | {:error, term()}
  def sign(nil, _payload), do: {:error, :no_signer_configured}
  def sign({mod, opts}, payload) when is_atom(mod), do: mod.sign(payload, opts)

  @doc "Helper that invokes a `{module, opts}` verifier tuple or `nil`."
  @spec verify({module(), opts()} | nil, binary(), binary()) :: :ok | {:error, term()}
  def verify(nil, _payload, _sig), do: {:error, :no_signer_configured}

  def verify({mod, opts}, payload, sig) when is_atom(mod) and byte_size(sig) == 64 do
    mod.verify(payload, sig, opts)
  end

  def verify(_signer, _payload, _sig), do: {:error, :invalid_signature_length}
end

defmodule ExCEP.Crypto.NoopSigner do
  @moduledoc """
  No-op signer for development and plaintext/stubbed testing.

  Produces a 64-byte zeroed signature and accepts any 64-byte signature on verify.
  Do **not** use in production.
  """

  @behaviour ExCEP.Crypto.Signer

  @zero_sig <<0::512>>

  @impl true
  def sign(_payload, _opts), do: {:ok, @zero_sig}

  @impl true
  def verify(_payload, sig, _opts) when byte_size(sig) == 64, do: :ok
  def verify(_payload, _sig, _opts), do: {:error, :invalid_signature_length}
end
