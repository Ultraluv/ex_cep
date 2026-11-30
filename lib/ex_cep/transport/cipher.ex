defmodule ExCEP.Transport.Cipher do
  @moduledoc """
  Pluggable payload encryption behaviour for CSG CEP TS6.3 encrypted communication.

  Built-in implementations:
  - `ExCEP.Crypto.SM4` — Pure Elixir GB/T 32907 SM4-CBC / SM4-CTR encryption.
  - `ExCEP.Transport.NoopCipher` — Plaintext pass-through.

  Pass `cipher: {ExCEP.Crypto.SM4, key: key_16b, mode: :cbc}` in connection or server
  options to enable transparent SM4 encryption of all APDU ASDU payloads.
  """

  @callback encrypt(plaintext :: binary(), opts :: keyword()) ::
              {:ok, binary()} | {:error, term()}

  @callback decrypt(ciphertext :: binary(), opts :: keyword()) ::
              {:ok, binary()} | {:error, term()}
end

defmodule ExCEP.Transport.NoopCipher do
  @moduledoc "Plaintext pass-through `ExCEP.Transport.Cipher`."
  @behaviour ExCEP.Transport.Cipher

  @impl true
  def encrypt(plaintext, _opts), do: {:ok, plaintext}

  @impl true
  def decrypt(ciphertext, _opts), do: {:ok, ciphertext}
end
