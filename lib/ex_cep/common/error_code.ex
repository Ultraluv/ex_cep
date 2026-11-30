defmodule ExCEP.Common.ErrorCode do
  @moduledoc """
  Normative error codes defined in Appendix A (Table A.1) of CSG CEP TS2.2.

  Codes `0`..`10` are standard protocol error codes; codes `> 100` are user-defined.
  """

  @codes %{
    "0" => {:no_error, "no-error", "无错误"},
    "1" => {:model_no_exist, "model-no-exist", "模型不存在"},
    "2" => {:device_no_exist, "device-no-exist", "装置不存在"},
    "3" => {:data_no_exist, "data-no-exist", "数据不存在"},
    "4" => {:file_no_exist, "file-no-exist", "文件不存在"},
    "5" => {:control_type_error, "control-type-error", "控制类型错误"},
    "6" => {:set_id_error, "set-id-error", "预置id错误"},
    "7" => {:parse_cmd_error, "parse-cmd-error", "解析命令失败"},
    "8" => {:exec_cmd_error, "exec-cmd-error", "执行命令失败"},
    "9" => {:file_format_error, "file-format-error", "文件格式错误"},
    "10" => {:data_format_error, "data-format-error", "数据格式错误"}
  }

  @atom_to_code Map.new(@codes, fn {code, {atom, _, _}} -> {atom, code} end)

  @type t ::
          :no_error
          | :model_no_exist
          | :device_no_exist
          | :data_no_exist
          | :file_no_exist
          | :control_type_error
          | :set_id_error
          | :parse_cmd_error
          | :exec_cmd_error
          | :file_format_error
          | :data_format_error
          | {:custom, String.t()}

  @doc "Encodes an error code atom, integer, or string into its protocol string form."
  @spec encode(t() | integer() | String.t()) :: String.t()
  def encode(atom) when is_atom(atom) do
    Map.get(@atom_to_code, atom, "8")
  end

  def encode({:custom, code}), do: to_string(code)
  def encode(code) when is_integer(code), do: Integer.to_string(code)
  def encode(code) when is_binary(code), do: code

  @doc "Decodes a protocol error code string or integer into a typed atom or `{:custom, code}`."
  @spec decode(String.t() | integer()) :: t()
  def decode(code) when is_integer(code), do: decode(Integer.to_string(code))

  def decode(code) when is_binary(code) do
    case Map.get(@codes, code) do
      {atom, _en, _zh} -> atom
      nil -> {:custom, code}
    end
  end

  @doc "Returns `{en_desc, zh_desc}` for a standard error code."
  @spec describe(t() | String.t() | integer()) :: {String.t(), String.t()}
  def describe(code) do
    str = encode(code)

    case Map.get(@codes, str) do
      {_atom, en, zh} -> {en, zh}
      nil -> {"custom-error-#{str}", "自定义错误(#{str})"}
    end
  end
end
