defmodule ExCEP.Common.Timestamp do
  @moduledoc """
  Timestamp formatting and parsing per CSG CEP TS2.2 (`"YYYY-MM-DD HH:MM:SS.AAA"`, local time).
  """

  @doc "Returns the current local timestamp formatted as `YYYY-MM-DD HH:MM:SS.AAA`."
  @spec now() :: String.t()
  def now do
    ms = System.os_time(:millisecond)
    secs = Integer.floor_div(ms, 1000)
    millis = Integer.mod(ms, 1000)
    utc_dt = :calendar.gregorian_seconds_to_datetime(secs + 62_167_219_200)
    {{y, mo, d}, {h, mi, s}} = :calendar.universal_time_to_local_time(utc_dt)

    :io_lib.format(
      "~4..0B-~2..0B-~2..0B ~2..0B:~2..0B:~2..0B.~3..0B",
      [y, mo, d, h, mi, s, millis]
    )
    |> IO.iodata_to_binary()
  end

  @doc "Formats a `NaiveDateTime` or `DateTime` into `YYYY-MM-DD HH:MM:SS.AAA`."
  @spec format(NaiveDateTime.t() | DateTime.t()) :: String.t()
  def format(%DateTime{} = dt) do
    dt |> DateTime.to_naive() |> format()
  end

  def format(%NaiveDateTime{} = ndt) do
    {micro, _} = ndt.microsecond
    millis = div(micro, 1000)

    :io_lib.format(
      "~4..0B-~2..0B-~2..0B ~2..0B:~2..0B:~2..0B.~3..0B",
      [ndt.year, ndt.month, ndt.day, ndt.hour, ndt.minute, ndt.second, millis]
    )
    |> IO.iodata_to_binary()
  end

  @doc "Parses `YYYY-MM-DD HH:MM:SS.AAA` or `YYYY-MM-DD HH:MM:SS` into `{:ok, NaiveDateTime.t()}`."
  @spec parse(String.t()) :: {:ok, NaiveDateTime.t()} | {:error, term()}
  def parse(str) when is_binary(str) do
    str
    |> String.trim()
    |> String.replace(" ", "T")
    |> NaiveDateTime.from_iso8601()
  end
end
