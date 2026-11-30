defmodule ExCEP.Codec.DataAsdu do
  @moduledoc """
  JSON Data ASDU envelope codec per CSG CEP TS2.2 Section 4.7 (Table 2).

  Every management-channel and business-channel ASDU shares the envelope:

  ```json
  {
    "Head": {
      "FunName": "DataRead",
      "NodeId": "GW-001",
      "Cot": "1",
      "Mid": "1001",
      "Timestamp": "2026-11-30 12:00:00.000"
    },
    "Data": { ... }
  }
  ```
  """

  alias ExCEP.Common.{Timestamp, Types}

  defstruct [
    :fun_name,
    :node_id,
    :mid,
    :timestamp,
    cot: :request,
    data: %{}
  ]

  @type t :: %__MODULE__{
          fun_name: String.t(),
          node_id: String.t(),
          cot: Types.cot(),
          mid: String.t(),
          timestamp: String.t(),
          data: map()
        }

  @control_fun_names MapSet.new([
                       "CtrlCmd",
                       "ParaSet",
                       "ParaActivate",
                       "ParaCancel",
                       "DeviceCtrlReq",
                       "DeviceUpdateReq",
                       "DeviceConfigReq",
                       "ConInstallReq",
                       "ConStartReq",
                       "ConStopReq",
                       "ConRestartReq",
                       "ConRemoveReq",
                       "ConSetConfigReq",
                       "AppInstallReq",
                       "AppStartReq",
                       "AppStopReq",
                       "AppRemoveReq",
                       "AppEnableReq",
                       "AppDisableReq",
                       "AppSetConfigReq",
                       "TimeSyncReq"
                     ])

  @doc "Builds a new `%DataAsdu{}` with auto-populated `Mid` and `Timestamp` if omitted."
  @spec new(String.t(), String.t(), Types.cot(), map(), keyword()) :: t()
  def new(fun_name, node_id, cot \\ :request, data \\ %{}, opts \\ []) do
    %__MODULE__{
      fun_name: fun_name,
      node_id: node_id,
      cot: cot,
      mid: Keyword.get_lazy(opts, :mid, &Types.next_mid/0),
      timestamp: Keyword.get_lazy(opts, :timestamp, &Timestamp.now/0),
      data: data
    }
  end

  @doc "Builds a response `%DataAsdu{}` mirroring the request's `Mid` and `NodeId`."
  @spec reply(t(), String.t(), map(), keyword()) :: t()
  def reply(%__MODULE__{} = req, resp_fun_name, data \\ %{}, opts \\ []) do
    cot = Keyword.get(opts, :cot, :response)

    %__MODULE__{
      fun_name: resp_fun_name,
      node_id: Keyword.get(opts, :node_id, req.node_id),
      cot: cot,
      mid: req.mid,
      timestamp: Keyword.get_lazy(opts, :timestamp, &Timestamp.now/0),
      data: data
    }
  end

  @doc "Returns `true` if `fun_name` is a control/mutation command that should be SM2-signed."
  @spec requires_signature?(String.t()) :: boolean()
  def requires_signature?(fun_name) when is_binary(fun_name) do
    MapSet.member?(@control_fun_names, fun_name)
  end

  @doc "Encodes a `%DataAsdu{}` to JSON binary using `Jason`."
  @spec encode(t()) :: {:ok, binary()} | {:error, term()}
  def encode(%__MODULE__{} = asdu) do
    payload = %{
      "Head" => %{
        "FunName" => asdu.fun_name,
        "NodeId" => asdu.node_id,
        "Cot" => Types.encode_cot(asdu.cot),
        "Mid" => asdu.mid || Types.next_mid(),
        "Timestamp" => asdu.timestamp || Timestamp.now()
      },
      "Data" => asdu.data || %{}
    }

    Jason.encode(payload)
  end

  @doc "Decodes a JSON binary into `%DataAsdu{}`."
  @spec decode(binary()) :: {:ok, t()} | {:error, term()}
  def decode(json) when is_binary(json) do
    with {:ok, %{"Head" => head} = map} when is_map(head) <- Jason.decode(json),
         {:ok, fun_name} <- fetch_required_str(head, "FunName"),
         {:ok, node_id} <- fetch_required_str(head, "NodeId"),
         {:ok, cot_str} <- fetch_required_str(head, "Cot"),
         {:ok, mid} <- fetch_required_str(head, "Mid"),
         {:ok, ts} <- fetch_required_str(head, "Timestamp") do
      data =
        case Map.get(map, "Data") do
          m when is_map(m) -> m
          nil -> %{}
          "" -> %{}
          other -> %{"value" => other}
        end

      {:ok,
       %__MODULE__{
         fun_name: fun_name,
         node_id: node_id,
         cot: Types.decode_cot(cot_str),
         mid: mid,
         timestamp: ts,
         data: data
       }}
    else
      {:ok, _} -> {:error, :invalid_asdu_envelope}
      {:error, _} = err -> err
    end
  end

  defp fetch_required_str(map, key) do
    case Map.get(map, key) do
      val when is_binary(val) and byte_size(val) > 0 -> {:ok, val}
      val when is_integer(val) -> {:ok, Integer.to_string(val)}
      _ -> {:error, {:missing_head_field, key}}
    end
  end
end
