defmodule ExCEP.Common.Types do
  @moduledoc """
  Shared protocol enumerations and helpers defined in CSG CEP TS2.2.
  """

  @doc """
  Cause of Transmission (`Head/Cot`, Table 2):
  - `"1"` (`:request`) - 主动请求
  - `"2"` (`:response`) - 应答请求
  - `"3"` (`:periodic`) - 周期上送
  - `"4"` (`:spontaneous`) - 变化上送
  - `"5"` (`:confirm`) - 主动确认
  """
  @type cot :: :request | :response | :periodic | :spontaneous | :confirm | String.t()

  @spec encode_cot(cot()) :: String.t()
  def encode_cot(:request), do: "1"
  def encode_cot(:response), do: "2"
  def encode_cot(:periodic), do: "3"
  def encode_cot(:spontaneous), do: "4"
  def encode_cot(:confirm), do: "5"
  def encode_cot(str) when is_binary(str), do: str

  @spec decode_cot(String.t()) :: cot()
  def decode_cot("1"), do: :request
  def decode_cot("2"), do: :response
  def decode_cot("3"), do: :periodic
  def decode_cot("4"), do: :spontaneous
  def decode_cot("5"), do: :confirm
  def decode_cot(other), do: other

  @doc """
  Control command types (`CtrlCmd`, Table 122):
  - `"0"` (`:yk_select`) - 遥控选择
  - `"1"` (`:yk_execute`) - 遥控执行
  - `"2"` (`:yk_cancel`) - 遥控取消
  - `"3"` (`:yt_select`) - 遥调选择
  - `"4"` (`:yt_execute`) - 遥调执行
  - `"5"` (`:yt_cancel`) - 遥调取消
  - `"6"` (`:yk_direct`) - 遥控直接控制
  - `"7"` (`:yt_direct`) - 遥调直接控制
  """
  @type ctrl_type ::
          :yk_select
          | :yk_execute
          | :yk_cancel
          | :yt_select
          | :yt_execute
          | :yt_cancel
          | :yk_direct
          | :yt_direct

  @spec encode_ctrl_type(ctrl_type() | String.t()) :: String.t()
  def encode_ctrl_type(:yk_select), do: "0"
  def encode_ctrl_type(:yk_execute), do: "1"
  def encode_ctrl_type(:yk_cancel), do: "2"
  def encode_ctrl_type(:yt_select), do: "3"
  def encode_ctrl_type(:yt_execute), do: "4"
  def encode_ctrl_type(:yt_cancel), do: "5"
  def encode_ctrl_type(:yk_direct), do: "6"
  def encode_ctrl_type(:yt_direct), do: "7"
  def encode_ctrl_type(str) when is_binary(str), do: str

  @spec decode_ctrl_type(String.t()) :: {:ok, ctrl_type()} | {:error, :invalid_ctrl_type}
  def decode_ctrl_type("0"), do: {:ok, :yk_select}
  def decode_ctrl_type("1"), do: {:ok, :yk_execute}
  def decode_ctrl_type("2"), do: {:ok, :yk_cancel}
  def decode_ctrl_type("3"), do: {:ok, :yt_select}
  def decode_ctrl_type("4"), do: {:ok, :yt_execute}
  def decode_ctrl_type("5"), do: {:ok, :yt_cancel}
  def decode_ctrl_type("6"), do: {:ok, :yk_direct}
  def decode_ctrl_type("7"), do: {:ok, :yt_direct}
  def decode_ctrl_type(_), do: {:error, :invalid_ctrl_type}

  @doc """
  Encodes data quality (`"00"` = valid & not substituted; digit 1: 0 valid / 1 invalid;
  digit 2: 0 not substituted / 1 substituted).
  """
  @spec encode_quality(boolean(), boolean()) :: String.t()
  def encode_quality(valid?, substituted? \\ false) do
    d1 = if valid?, do: "0", else: "1"
    d2 = if substituted?, do: "1", else: "0"
    d1 <> d2
  end

  @spec decode_quality(String.t()) :: %{
          valid?: boolean(),
          substituted?: boolean(),
          raw: String.t()
        }
  def decode_quality(<<d1::binary-size(1), d2::binary-size(1), _rest::binary>> = raw) do
    %{valid?: d1 == "0", substituted?: d2 == "1", raw: raw}
  end

  def decode_quality(raw) when is_binary(raw) do
    %{valid?: false, substituted?: false, raw: raw}
  end

  @doc "Formats a CRC32 integer as protocol hex string, e.g. `\"0x12345678\"`."
  @spec crc32_hex(iodata()) :: String.t()
  def crc32_hex(data) do
    crc = :erlang.crc32(data)
    "0x" <> (:io_lib.format("~8.16.0b", [crc]) |> IO.iodata_to_binary())
  end

  @doc "Parses a protocol CRC32 hex string (`\"0x12345678\"`) to integer."
  @spec parse_crc32_hex(term()) :: {:ok, non_neg_integer()} | {:error, :invalid_crc}
  def parse_crc32_hex("0x" <> hex), do: parse_hex_int(hex)
  def parse_crc32_hex("0X" <> hex), do: parse_hex_int(hex)
  def parse_crc32_hex(hex) when is_binary(hex), do: parse_hex_int(hex)
  def parse_crc32_hex(_), do: {:error, :invalid_crc}

  defp parse_hex_int(hex) do
    case Integer.parse(hex, 16) do
      {val, ""} -> {:ok, val}
      _ -> {:error, :invalid_crc}
    end
  end

  @doc "Generates a unique message ID (`Head/Mid`)."
  @spec next_mid() :: String.t()
  def next_mid do
    Integer.to_string(System.unique_integer([:positive, :monotonic]))
  end

  @doc "Generates a `CmdId` / `SetId` within protocol range `0..4294967295`."
  @spec next_uint32_id() :: String.t()
  def next_uint32_id do
    id = rem(System.unique_integer([:positive, :monotonic]), 4_294_967_295)
    Integer.to_string(id)
  end
end
