defmodule ExCEP.ExtensionsTest do
  use ExUnit.Case, async: false

  alias ExCEP.Cluster.{ControlClient, Server}
  alias ExCEP.Codec.DataAsdu
  alias ExCEP.Compat
  alias ExCEP.Crypto.{SM2, SM4}
  alias ExCEP.Gateway.ReconnectWorker
  alias ExCEP.Model
  alias ExCEP.Model.{Catalog, Parser, Point}

  describe "SM4 (GB/T 32907-2016)" do
    test "matches official GB/T 32907 single-block test vector" do
      key = Base.decode16!("0123456789ABCDEFFEDCBA9876543210")
      pt = Base.decode16!("0123456789ABCDEFFEDCBA9876543210")
      expected_ct = Base.decode16!("681EDF34D206965E86B3E94F536E4246")

      ct = SM4.encrypt_block(pt, key)
      assert ct == expected_ct
      assert SM4.decrypt_block(ct, key) == pt
    end

    test "roundtrips SM4-CBC and SM4-CTR via ExCEP.Transport.Cipher" do
      key = :crypto.strong_rand_bytes(16)
      wrong_key = :crypto.strong_rand_bytes(16)
      msg = "CSG CEP TS6.3 encrypted payload 测试报文"

      {:ok, ct_cbc} = SM4.encrypt(msg, key: key, mode: :cbc)
      assert {:ok, ^msg} = SM4.decrypt(ct_cbc, key: key, mode: :cbc)
      assert {:error, _} = SM4.decrypt(ct_cbc, key: wrong_key, mode: :cbc)

      {:ok, ct_ctr} = SM4.encrypt(msg, key: key, mode: :ctr)
      assert {:ok, ^msg} = SM4.decrypt(ct_ctr, key: key, mode: :ctr)
    end
  end

  describe "SM4 encrypted link + Compat raw deflate end-to-end" do
    test "runs SM2 auth + SM4-CBC encrypted frames + raw deflate over TCP" do
      {c_pub, c_priv} = SM2.generate_keypair()
      {g_pub, g_priv} = SM2.generate_keypair()
      sm4_key = :crypto.strong_rand_bytes(16)

      compat = Compat.new(deflate_mode: :raw, periodic_trans_cot: "period")
      cipher = {SM4, key: sm4_key, mode: :cbc}

      {:ok, server} =
        ExCEP.start_server(
          channel: :business,
          port: 0,
          signer: {SM2, private_key: c_priv, peer_public_key: g_pub},
          cipher: cipher,
          compat: compat,
          compress: true
        )

      {:ok, gw} =
        ExCEP.connect("127.0.0.1", Server.port(server),
          channel: :business,
          gateway_id: "GW-SM4-01",
          signer: {SM2, private_key: g_priv, peer_public_key: c_pub},
          cipher: cipher,
          compat: compat,
          compress: true
        )

      Process.sleep(50)

      {:ok, %DataAsdu{fun_name: "CtrlCmdResp", data: %{"Status" => "0"}}} =
        ControlClient.sbo_control(server, "GW-SM4-01", "INV-1", "CB1", :yk, "1")

      :ok = ExCEP.disconnect(gw)
      :ok = ExCEP.stop_server(server)
    end
  end

  describe "CEP Device Model Parser & Validator (TS2.1 Tables 27-28 & Appendix B)" do
    test "parses official TS2.1 Appendix B wind turbine JSON model, computes DataRefer & deadband" do
      assert :ok == Model.validate_model_name("AABB_ABC-1122C_J_V1.00")
      assert :ok == Model.validate_filename("/data/app/model/AABB_ABC-1122C_J_V1.00.json")
      assert :ok == Model.validate_filename("/data/app/model/AABB_ABC-1122C_I_V1.00.icd")
      assert {:error, :invalid_model_name} == Model.validate_model_name("TOOLONGMFG_DEV_J_V1.00")

      assert {:error, :invalid_model_filename} ==
               Model.validate_filename("AABB_ABC-1122C_I_V1.00.json")

      sample_path = Path.expand("../../examples/AABB_ABC-1122C_J_V1.00.json", __DIR__)
      {:ok, model} = ExCEP.parse_model(sample_path)

      assert model.model == "AABB_ABC-1122C_J_V1.00"
      assert model.manufacturer_id == "AABB"
      assert model.dev_type == "ABC-1122C"
      assert model.version == "V1.00"
      assert length(Model.list_points(model, nil)) == 10

      # Exact TS2.1 Section 8.1 DataRefer lookup
      {:ok, fan_stop} = Model.find_point(model, "discrete", "PROT.WndGGIO1.1.Fan_Stop")
      assert Point.data_refer(fan_stop) == "PROT.WndGGIO1.1.Fan_Stop"
      assert fan_stop.do_type == "SPS"
      assert fan_stop.datatype == "Boolean"

      # Relative percentage deadband ("0", 0.01 = 1%)
      {:ok, env_tmp} = Model.find_point(model, "analog", "PROT.WndSTMP1.1.EnvTmp")
      refute Point.exceeds_deadband?(env_tmp, 100.0, 100.5)
      assert Point.exceeds_deadband?(env_tmp, 100.0, 101.5)

      # Absolute deadband ("1", 0.01)
      {:ok, sup_wh} = Model.find_point(model, "accumulator", "PROT.WndMMXU1.1.SupWh")
      refute Point.exceeds_deadband?(sup_wh, 50.0, 50.005)
      assert Point.exceeds_deadband?(sup_wh, 50.0, 50.02)

      # Serialization roundtrip + GetModelResp metadata
      {:ok, re_encoded} = Parser.to_json(model)
      {:ok, model2} = Parser.parse_json(re_encoded)
      assert model2.model == model.model
      assert length(Model.list_points(model2, nil)) == 10

      meta =
        Model.build_model_meta(model, "/data/app/model/AABB_ABC-1122C_J_V1.00.json", re_encoded)

      assert meta["ModelName"] == "AABB_ABC-1122C_J_V1.00"
      assert String.starts_with?(meta["FileCrc"], "0x")
    end

    test "enforces TS2.1 Section 9.2 strict key, datatype, LDname, and duplicate DataRefer checks" do
      base_do = %{
        "LDname" => "PROT",
        "LNtype" => "WndGGIO1",
        "LNinst" => "1",
        "DOname" => "Fan_Stop",
        "description" => "停机",
        "DOtype" => "SPS",
        "datatype" => "Boolean"
      }

      base_model = %{
        "schema" => "Q/CSG simplified model",
        "profile" => %{
          "model" => "AABB_DEV1_J_V1.00",
          "modelDesc" => "test",
          "version" => "V1.00",
          "manufacturerId" => "AABB",
          "manufacturerDesc" => "test",
          "devType" => "DEV1"
        },
        "services" => [
          %{"serviceId" => "discrete", "description" => "遥信", "DOs" => [base_do]}
        ]
      }

      # Unknown root key rejected
      bad_root = Map.put(base_model, "extraKey", 123)

      assert {:error, {:unknown_keys, :root, ["extraKey"]}} =
               Parser.parse_json(Jason.encode!(bad_root))

      # Duplicate DataRefer rejected
      dup_model =
        put_in(base_model, ["services"], [
          %{"serviceId" => "discrete", "description" => "遥信", "DOs" => [base_do, base_do]}
        ])

      assert {:error, {:duplicate_data_refer, "discrete", "PROT.WndGGIO1.1.Fan_Stop"}} =
               Parser.parse_json(Jason.encode!(dup_model))

      # LDname > 6 chars rejected
      bad_ld =
        put_in(base_model, ["services"], [
          %{
            "serviceId" => "discrete",
            "description" => "遥信",
            "DOs" => [%{base_do | "LDname" => "TOOLONG"}]
          }
        ])

      assert {:error, {:invalid_ld_name, "TOOLONG"}} = Parser.parse_json(Jason.encode!(bad_ld))

      # Invalid datatype rejected
      bad_dt =
        put_in(base_model, ["services"], [
          %{
            "serviceId" => "discrete",
            "description" => "遥信",
            "DOs" => [%{base_do | "datatype" => "BadType"}]
          }
        ])

      assert {:error, {:invalid_datatype, "BadType"}} = Parser.parse_json(Jason.encode!(bad_dt))
    end

    test "parses DL/T 860 .icd file via :xmerl and verifies TS2.1 Section 9.3 ICD-JSON consistency" do
      icd_path = Path.expand("../../examples/AABB_ABC-1122C_I_V1.00.icd", __DIR__)
      json_path = Path.expand("../../examples/AABB_ABC-1122C_J_V1.00.json", __DIR__)

      {:ok, icd_model} = ExCEP.parse_model(icd_path)
      {:ok, json_model} = ExCEP.parse_model(json_path)

      assert icd_model.model == "AABB_ABC-1122C_I_V1.00"
      assert length(Model.list_points(icd_model, nil)) == 10
      assert :ok == ExCEP.verify_model_consistency(icd_model, json_model)

      # Mutating a DO description or DOtype must be caught by consistency check
      [first_svc | rest_svcs] = json_model.services
      [first_do | rest_dos] = first_svc.dos
      bad_do = %{first_do | description: "篡改描述", do_type: "SPS"}
      bad_json = %{json_model | services: [%{first_svc | dos: [bad_do | rest_dos]} | rest_svcs]}

      {:error, diffs} = ExCEP.verify_model_consistency(icd_model, bad_json)
      assert Enum.any?(diffs, &match?({:description_mismatch, _, _, "篡改描述"}, &1))
      assert Enum.any?(diffs, &match?({:do_type_mismatch, _, "DPL", "SPS"}, &1))
    end

    test "ExCEP.Model.Catalog provides all 5 domains, 26 devices, 168 LNs (SlrBrkMMXU etc.), builder & mandatory check" do
      assert Catalog.domains() == [:solar, :storage, :charging, :wind, :distribution]
      assert length(Catalog.list_devices()) == 26
      assert length(Catalog.list_logical_nodes()) == 168

      # Verify representative LNs across all 5 domains
      for ln <- ~w(SlrBrkMMXU SlrInvMMXU StoBatMMXU ChgPilZBAT WndFanMMXU TtuLinMMXU) do
        assert {:ok, %{"ln_name" => ^ln, "dos" => dos}} = ExCEP.lookup_logical_node(ln)
        assert is_list(dos) and dos != []
      end

      # Search standard DOs by Chinese description
      matches = Catalog.search_dos("并网点")
      assert matches != []

      # Build a standard solar grid_breaker model, serialize to JSON, re-parse with strict TS2.1 validation
      {:ok, brk_model} =
        ExCEP.build_standard_model(:solar, :grid_breaker,
          model: "CSG_BRK01_J_V1.00",
          manufacturer_id: "CSG",
          dev_type: "BRK01"
        )

      {:ok, brk_json} = Parser.to_json(brk_model)
      assert {:ok, parsed_brk} = Parser.parse_json(brk_json)
      assert :ok == Catalog.check_mandatory_points(parsed_brk, :solar, :grid_breaker)

      # Empty model fails mandatory DO check
      empty_model = %{parsed_brk | services: []}

      assert {:error, {:missing_mandatory_dos, [_ | _]}} =
               Catalog.check_mandatory_points(empty_model, :solar, :grid_breaker)
    end
  end

  describe "ExCEP.Supervisor" do
    test "supervises Cluster server and auto-reconnecting Gateway client" do
      {c_pub, c_priv} = SM2.generate_keypair()
      {g_pub, g_priv} = SM2.generate_keypair()

      {:ok, srv_sup} =
        ExCEP.Supervisor.start_link(
          servers: [
            [
              channel: :business,
              port: 0,
              name: :sup_test_biz_srv,
              signer: {SM2, private_key: c_priv, peer_public_key: g_pub}
            ]
          ]
        )

      port = Server.port(:sup_test_biz_srv)

      {:ok, cli_sup} =
        ExCEP.Supervisor.start_link(
          reconnect_clients: [
            [
              host: "127.0.0.1",
              port: port,
              channel: :business,
              gateway_id: "GW-SUP-01",
              name: :sup_test_gw_cli,
              signer: {SM2, private_key: g_priv, peer_public_key: c_pub},
              initial_backoff_ms: 50
            ]
          ]
        )

      Process.sleep(150)
      assert ReconnectWorker.connected?(:sup_test_gw_cli)
      assert "GW-SUP-01" in ExCEP.list_gateways(:sup_test_biz_srv)

      Supervisor.stop(cli_sup)
      Supervisor.stop(srv_sup)
    end
  end
end
