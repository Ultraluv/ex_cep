defmodule ExCEP.Common.AlarmEvent do
  @moduledoc """
  Standard Alarm Event codes defined in CSG CEP TS2.2:
  - Table 46: Device resource alarms (`1001`..`1005`)
  - Table 47: Device fault alarms (`2001`..`2003`, `3004`)
  - Table 65: Container alarms (`4001`..`4007`)
  - Table 91: Application alarms (`5001`..`5005`)
  """

  @events %{
    # Table 46: Device Resource Alarms (SysAlarm)
    "1001" => {:sys_cpu_high, :normal, "cpu利用率超过阀值"},
    "1002" => {:sys_cpu_recovered, :normal, "cpu利用率超过阀值恢复"},
    "1003" => {:sys_mem_high, :normal, "内存使用率超过阀值"},
    "1004" => {:sys_mem_recovered, :normal, "内存使用率超过阀值恢复"},
    "1005" => {:sys_disk_high, :normal, "磁盘空间使用率超过阀值"},
    # Table 47: Device Fault Alarms (SysAlarm)
    "2001" => {:sys_temp_high, :normal, "超高温"},
    "2002" => {:sys_temp_high_recovered, :normal, "超高温恢复"},
    "2003" => {:sys_temp_low, :normal, "超低温"},
    "3004" => {:sys_temp_low_recovered, :normal, "超低温恢复"},
    # Table 65: Container Alarms (ConAlarm)
    "4001" => {:con_cpu_high, :normal, "cpu利用率超过阀值"},
    "4002" => {:con_cpu_recovered, :normal, "cpu利用率超过阀值恢复"},
    "4003" => {:con_mem_high, :normal, "内存使用率超过阀值"},
    "4004" => {:con_mem_recovered, :normal, "内存使用率超过阀值恢复"},
    "4005" => {:con_disk_high, :normal, "磁盘空间使用率超过阀值"},
    "4006" => {:con_abnormal_restart, :critical, "容器异常重启"},
    "4007" => {:con_fault, :critical, "容器故障"},
    # Table 91: Application Alarms (AppAlarm)
    "5001" => {:app_cpu_high, :normal, "cpu利用率超过阀值"},
    "5002" => {:app_cpu_recovered, :normal, "cpu利用率超过阀值恢复"},
    "5003" => {:app_mem_high, :normal, "内存使用率超过阀值"},
    "5004" => {:app_mem_recovered, :normal, "内存使用率超过阀值恢复"},
    "5005" => {:app_abnormal_restart, :critical, "应用异常重启"}
  }

  @atom_to_code Map.new(@events, fn {code, {atom, _, _}} -> {atom, code} end)

  @type severity :: :normal | :critical
  @type t :: atom() | {:custom, String.t()}

  @spec encode(t() | integer() | String.t()) :: String.t()
  def encode(atom) when is_atom(atom), do: Map.fetch!(@atom_to_code, atom)
  def encode({:custom, code}), do: to_string(code)
  def encode(code) when is_integer(code), do: Integer.to_string(code)
  def encode(code) when is_binary(code), do: code

  @spec decode(String.t() | integer()) ::
          {:ok, %{code: String.t(), event: atom(), severity: severity(), description: String.t()}}
          | {:error, :unknown_alarm_code}
  def decode(code) when is_integer(code), do: decode(Integer.to_string(code))

  def decode(code) when is_binary(code) do
    case Map.get(@events, code) do
      {atom, severity, desc} ->
        {:ok, %{code: code, event: atom, severity: severity, description: desc}}

      nil ->
        {:error, :unknown_alarm_code}
    end
  end

  @spec all() :: map()
  def all, do: @events
end
