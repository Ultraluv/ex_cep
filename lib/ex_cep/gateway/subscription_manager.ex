defmodule ExCEP.Gateway.SubscriptionManager do
  @moduledoc """
  Data Subscription rule engine per CSG CEP TS2.2 Section 8.7 & 8.8.

  Implements the exact precedence rules:
  1. Model-level subscription (`AllDev == "1"`): applies to all devices of that model
     (both existing and newly onboarded), overwriting prior subscriptions for that `{model, service_id}`.
  2. Device-level subscription (`AllDev == "0"`): applies only to the listed `DeviceList`,
     overwriting prior subscriptions for each `{model, service_id, device_id}`.
  """

  @max_period_sec 4_294_967

  defstruct model_rules: %{}, device_rules: %{}

  @type rule :: %{
          model: String.t(),
          service_id: String.t(),
          spont?: boolean(),
          period_sec: non_neg_integer(),
          all_data?: boolean(),
          data_list: [String.t()]
        }

  @type t :: %__MODULE__{
          model_rules: %{{String.t(), String.t()} => rule()},
          device_rules: %{{String.t(), String.t(), String.t()} => rule()}
        }

  @spec new() :: t()
  def new, do: %__MODULE__{}

  @doc "Applies a `DataSubs` `Subs` list and returns `{updated_manager, resp_subs_list}`."
  @spec apply_subscriptions(t(), term()) :: {t(), [map()]}
  def apply_subscriptions(%__MODULE__{} = mgr, subs_list) when is_list(subs_list) do
    {resp_list, final_mgr} =
      Enum.map_reduce(subs_list, mgr, fn
        sub, acc_mgr when is_map(sub) ->
          model = Map.get(sub, "Model", "")

          services =
            case Map.get(sub, "Services") do
              l when is_list(l) -> l
              _ -> []
            end

          {svc_resps, new_mgr} =
            Enum.map_reduce(services, acc_mgr, fn
              svc, m when is_map(svc) -> apply_service_sub(m, model, svc)
              _other, m -> {%{"Status" => "1"}, m}
            end)

          {%{"Model" => model, "Services" => svc_resps}, new_mgr}

        _other, acc_mgr ->
          {%{"Model" => "", "Services" => []}, acc_mgr}
      end)

    {final_mgr, resp_list}
  end

  def apply_subscriptions(%__MODULE__{} = mgr, _other), do: {mgr, []}

  defp apply_service_sub(mgr, model, svc) do
    service_id = to_string(Map.get(svc, "ServiceId", "analog"))
    all_dev? = Map.get(svc, "AllDev") == "1"
    all_data? = Map.get(svc, "AllData") == "1"
    spont? = Map.get(svc, "Spont") == "1"
    period_sec = parse_non_neg_int(Map.get(svc, "Period", "0"))
    data_list = normalize_string_list(Map.get(svc, "DataList"))

    rule = %{
      model: model,
      service_id: service_id,
      spont?: spont?,
      period_sec: period_sec,
      all_data?: all_data?,
      data_list: data_list
    }

    if all_dev? do
      # Model-wide subscription overrides all per-device rules for this {model, service_id}
      pruned_devices =
        Map.reject(mgr.device_rules, fn {{m, s, _d}, _} -> m == model and s == service_id end)

      new_mgr = %{
        mgr
        | model_rules: Map.put(mgr.model_rules, {model, service_id}, rule),
          device_rules: pruned_devices
      }

      resp = %{"ServiceId" => service_id, "Status" => "0", "DeviceList" => []}
      {resp, new_mgr}
    else
      dev_list = normalize_string_list(Map.get(svc, "DeviceList"))

      new_dev_rules =
        Enum.reduce(dev_list, mgr.device_rules, fn dev_id, acc ->
          Map.put(acc, {model, service_id, dev_id}, rule)
        end)

      dev_resps = Enum.map(dev_list, fn d -> %{"DeviceId" => d, "Status" => "0"} end)

      resp = %{"ServiceId" => service_id, "Status" => "0", "DeviceList" => dev_resps}
      {resp, %{mgr | device_rules: new_dev_rules}}
    end
  end

  @doc "Resolves the effective subscription rule for `{model, service_id, device_id}`."
  @spec resolve(t(), String.t(), String.t(), String.t()) :: rule() | nil
  def resolve(%__MODULE__{} = mgr, model, service_id, device_id) do
    Map.get(mgr.device_rules, {model, service_id, device_id}) ||
      Map.get(mgr.model_rules, {model, service_id})
  end

  @doc "Returns `true` if a spontaneous change for `data_refer` should be uploaded."
  @spec should_report_spont?(t(), String.t(), String.t(), String.t(), String.t()) :: boolean()
  def should_report_spont?(%__MODULE__{} = mgr, model, service_id, device_id, data_refer) do
    case resolve(mgr, model, service_id, device_id) do
      nil -> false
      %{spont?: false} -> false
      %{spont?: true, all_data?: true} -> true
      %{spont?: true, data_list: list} -> data_refer in list
    end
  end

  @doc "Handles `GetDataSubs` queries and returns the `Subs` array for `GetDataSubsResp`."
  @spec query_subscriptions(t(), term()) :: [map()]
  def query_subscriptions(%__MODULE__{} = mgr, query_subs) when is_list(query_subs) do
    Enum.flat_map(query_subs, fn
      sub when is_map(sub) ->
        model = to_string(Map.get(sub, "Model", ""))

        raw_services =
          case Map.get(sub, "Services") do
            l when is_list(l) -> l
            _ -> []
          end

        services =
          Enum.flat_map(raw_services, fn
            svc when is_map(svc) ->
              service_id = to_string(Map.get(svc, "ServiceId", "analog"))
              all_dev? = Map.get(svc, "AllDev") == "1"

              if all_dev? do
                case Map.get(mgr.model_rules, {model, service_id}) do
                  nil -> []
                  rule -> [format_rule(rule, true, [])]
                end
              else
                dev_list = normalize_string_list(Map.get(svc, "DeviceList"))

                Enum.flat_map(dev_list, fn dev_id ->
                  case resolve(mgr, model, service_id, dev_id) do
                    nil -> []
                    rule -> [format_rule(rule, false, [dev_id])]
                  end
                end)
              end

            _other ->
              []
          end)

        [%{"Model" => model, "Services" => services}]

      _other ->
        []
    end)
  end

  def query_subscriptions(%__MODULE__{}, _other), do: []

  @doc "Returns all subscribed `service_id` values relevant to `{model, device_id}`."
  @spec subscribed_services(t(), String.t(), String.t()) :: [String.t()]
  def subscribed_services(%__MODULE__{} = mgr, model, device_id) do
    model_svcs =
      for {{m, s}, _rule} <- mgr.model_rules, m == model, do: s

    dev_svcs =
      for {{m, s, d}, _rule} <- mgr.device_rules, m == model and d == device_id, do: s

    Enum.uniq(model_svcs ++ dev_svcs)
  end

  defp normalize_string_list(list) when is_list(list) do
    list
    |> Enum.filter(&(is_binary(&1) or is_integer(&1) or is_atom(&1)))
    |> Enum.map(&to_string/1)
  end

  defp normalize_string_list(_), do: []

  defp format_rule(rule, all_dev?, dev_list) do
    %{
      "ServiceId" => rule.service_id,
      "Spont" => if(rule.spont?, do: "1", else: "0"),
      "Period" => Integer.to_string(rule.period_sec),
      "AllDev" => if(all_dev?, do: "1", else: "0"),
      "DeviceList" => dev_list,
      "AllData" => if(rule.all_data?, do: "1", else: "0"),
      "DataList" => rule.data_list
    }
  end

  defp parse_non_neg_int(val) when is_integer(val) and val >= 0, do: min(val, @max_period_sec)

  defp parse_non_neg_int(val) when is_binary(val) do
    case Integer.parse(String.trim(val)) do
      {n, ""} when n >= 0 -> min(n, @max_period_sec)
      _ -> 0
    end
  end

  defp parse_non_neg_int(_), do: 0
end
