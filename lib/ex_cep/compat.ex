defmodule ExCEP.Compat do
  @moduledoc """
  Vendor and provincial grid interoperability profile for CSG CEP TS2.2.

  The trial edition of CSG CEP TS2.2 contains a few minor discrepancies between tables and
  JSON examples, as well as vendor-specific conventions. `ExCEP.Compat` centralizes all
  compatibility switches in one struct so field deployments can tune interop without
  forking protocol code.

  ## Fields
  - `:dev_del_resp_name` — `"DevDelResp"` (clean) or `"DevDelRsep"` (Table 107 literal)
  - `:periodic_trans_cot` — `"peroid"` (Table 112 literal) or `"period"` (clean)
  - `:para_read_all_key` — `"DataAll"` (JSON example) or `"All"` (Table 116)
  - `:auth_signature_mode` — `:trailer` (`bit0 = 1`, standard APDU trailer) or `:embedded`
    (`bit0 = 0`, 64-byte SM2 signature appended inside the Auth ASDU body)
  - `:deflate_mode` — `:zlib` (RFC 1950 zlib wrapper) or `:raw` (RFC 1951 raw deflate)
  - `:sm2_user_id` — SM2 user ID binary (default `"1234567812345678"`)
  """

  defstruct dev_del_resp_name: "DevDelResp",
            periodic_trans_cot: "peroid",
            para_read_all_key: "DataAll",
            auth_signature_mode: :trailer,
            deflate_mode: :zlib,
            sm2_user_id: "1234567812345678"

  @type auth_signature_mode :: :trailer | :embedded
  @type deflate_mode :: :zlib | :raw

  @type t :: %__MODULE__{
          dev_del_resp_name: String.t(),
          periodic_trans_cot: String.t(),
          para_read_all_key: String.t(),
          auth_signature_mode: auth_signature_mode(),
          deflate_mode: deflate_mode(),
          sm2_user_id: binary()
        }

  @doc "Default balanced profile."
  @spec new(keyword()) :: t()
  def new(opts \\ []), do: struct(__MODULE__, opts)

  @doc "Strict literal TS2.2 trial-edition profile (uses `DevDelRsep`, `peroid`, `All`)."
  @spec strict_spec() :: t()
  def strict_spec do
    %__MODULE__{
      dev_del_resp_name: "DevDelRsep",
      periodic_trans_cot: "peroid",
      para_read_all_key: "All",
      auth_signature_mode: :trailer,
      deflate_mode: :zlib
    }
  end

  @doc "Clean modern profile (uses `DevDelResp`, `period`, `DataAll`)."
  @spec clean_modern() :: t()
  def clean_modern do
    %__MODULE__{
      dev_del_resp_name: "DevDelResp",
      periodic_trans_cot: "period",
      para_read_all_key: "DataAll",
      auth_signature_mode: :trailer,
      deflate_mode: :zlib
    }
  end

  @doc "Applies `compat.sm2_user_id` to an `{ExCEP.Crypto.SM2, opts}` signer when `:user_id` is unset."
  @spec apply_signer({module(), term()} | nil, t()) :: {module(), term()} | nil
  def apply_signer({ExCEP.Crypto.SM2, opts}, %__MODULE__{sm2_user_id: uid})
      when is_list(opts) and is_binary(uid) do
    {ExCEP.Crypto.SM2, Keyword.put_new(opts, :user_id, uid)}
  end

  def apply_signer(signer, _compat), do: signer
end
