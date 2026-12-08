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

      {:ok, %DataAsdu{head: %{fun_name: "CtrlCmdResp"}, data: %{"Status" => "0"}}} =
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

      sample_path = Path.expand("../fixtures/AABB_ABC-1122C_J_V1.00.json", __DIR__)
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
      icd_path = Path.expand("../fixtures/AABB_ABC-1122C_I_V1.00.icd", __DIR__)
      json_path = Path.expand("../fixtures/AABB_ABC-1122C_J_V1.00.json", __DIR__)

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

  describe "ExCEP top-level complete facade delegates" do
    test "exposes all management, business, reporting, dual-channel, and catalog APIs on ExCEP" do
      {:ok, mgmt} = ExCEP.start_server(channel: :management, port: 0)
      {:ok, biz} = ExCEP.start_server(channel: :business, port: 0)

      {:ok, dual} =
        ExCEP.connect_dual(
          host: "127.0.0.1",
          management_port: ExCEP.server_port(mgmt),
          business_port: ExCEP.server_port(biz),
          gateway_id: "GW-FACADE-01",
          handler_opts: [
            gateway_id: "GW-FACADE-01",
            containers: %{"c1" => %{"Container" => "c1", "State" => "running"}},
            files: %{"/var/log/dev.tar.gz" => "log-bytes", "/tmp/gw.bin" => "gw-file"},
            log_files: %{:device => "/var/log/dev.tar.gz"}
          ]
        )

      Process.sleep(50)
      assert {:ok, _} = ExCEP.get_session(mgmt, "GW-FACADE-01")
      assert ExCEP.connected?(ExCEP.dual_business(dual))

      # Management APIs directly on ExCEP
      assert {:ok, %{head: %{fun_name: "DeviceConfigResp"}}} =
               ExCEP.device_config(mgmt, "GW-FACADE-01", %{"DevName" => "GW-X", "CpuLmt" => "90"})

      assert {:ok,
              %{
                head: %{fun_name: "DeviceInfoResp"},
                data: %{"Dev" => %{"DevName" => "GW-X"}, "Cpu" => %{"CpuLmt" => "90"}}
              }} = ExCEP.device_info(mgmt, "GW-FACADE-01")

      assert {:ok, %{head: %{fun_name: "DeviceCtrlResp"}}} =
               ExCEP.device_control(mgmt, "GW-FACADE-01", "reboot")

      assert {:ok, %{head: %{fun_name: "ConStatusResp"}}} =
               ExCEP.container_status(mgmt, "GW-FACADE-01", "c1")

      assert {:ok, %{head: %{fun_name: "ConStopResp"}}} =
               ExCEP.container_stop(mgmt, "GW-FACADE-01", "c1")

      assert {:ok, %{head: %{fun_name: "ConStartResp"}}} =
               ExCEP.container_start(mgmt, "GW-FACADE-01", "c1")

      assert {:ok, %{head: %{fun_name: "DeviceGetLogResp"}, data: %{"Status" => "0"}}} =
               ExCEP.device_get_log(mgmt, "GW-FACADE-01")

      # Business APIs directly on ExCEP
      assert {:ok, %{head: %{fun_name: "GetTopoFileResp"}}} =
               ExCEP.get_topo_files(biz, "GW-FACADE-01")

      assert {:ok, %{head: %{fun_name: "GetMessageResp"}}} =
               ExCEP.get_message_files(
                 biz,
                 "GW-FACADE-01",
                 "2026-01-01 00:00:00",
                 "2026-12-31 23:59:59",
                 10
               )

      assert {:ok, %{head: %{fun_name: "GetHisDataResp"}}} =
               ExCEP.get_history(biz, "GW-FACADE-01", [])

      assert {:ok, %{head: %{fun_name: "ParaSetResp"}}} =
               ExCEP.preset_parameters(biz, "GW-FACADE-01", "DEV-1", "99", [%{"P1" => "10"}])

      assert {:ok, %{head: %{fun_name: "ParaCancelResp"}}} =
               ExCEP.cancel_parameters(biz, "GW-FACADE-01", "DEV-1", "99")

      # Gateway proactive reporting & heartbeat directly on ExCEP
      mgmt_cli = ExCEP.dual_management(dual)
      biz_cli = ExCEP.dual_business(dual)
      assert :ok = ExCEP.send_heartbeat(biz_cli)
      assert :ok = ExCEP.report_sys_alarm(mgmt_cli, "GW-FACADE-01", "1001", "test")

      assert {:ok, %{head: %{fun_name: "DataSpontResp"}}} =
               ExCEP.report_data_spont(biz_cli, "GW-FACADE-01", [
                 %{"DeviceId" => "DEV-1", "TransCot" => "spontaneous", "Services" => []}
               ])

      assert {:ok, "gw-file"} = ExCEP.pull_file(biz, "GW-FACADE-01", "/tmp/gw.bin")

      # Catalog facade
      assert length(ExCEP.list_domains()) == 5
      assert length(ExCEP.list_standard_devices()) == 26
      assert length(ExCEP.list_logical_nodes()) == 168
      assert ExCEP.search_dos("并网点") != []

      :ok = ExCEP.disconnect_dual(dual)
      :ok = ExCEP.stop_server(biz)
      :ok = ExCEP.stop_server(mgmt)
    end
  end

  describe "ExCEP.Telemetry completeness" do
    test "emits gateway.request span, security.rejected, raw frame bytes, and valid metric_specs" do
      test_pid = self()
      handler_id = "test-telemetry-#{System.unique_integer([:positive])}"

      :telemetry.attach_many(
        handler_id,
        [
          [:ex_cep, :gateway, :request, :stop],
          [:ex_cep, :security, :rejected],
          [:ex_cep, :frame, :sent],
          [:ex_cep, :frame, :received],
          [:ex_cep, :raw_frame]
        ],
        fn event, meas, meta, _ -> send(test_pid, {:tel, event, meas, meta}) end,
        nil
      )

      ExCEP.Telemetry.set_raw_frame_owner(self())

      on_exit(fn ->
        ExCEP.Telemetry.set_raw_frame_owner(nil)
        :telemetry.detach(handler_id)
      end)

      {c_pub, c_priv} = SM2.generate_keypair()
      {g_pub, g_priv} = SM2.generate_keypair()

      {:ok, biz} =
        ExCEP.start_server(
          channel: :business,
          port: 0,
          signer: {SM2, private_key: c_priv, peer_public_key: g_pub}
        )

      {:ok, gw} =
        ExCEP.connect("127.0.0.1", ExCEP.server_port(biz),
          channel: :business,
          gateway_id: "GW-TEL-01",
          signer: {SM2, private_key: g_priv, peer_public_key: c_pub}
        )

      Process.sleep(50)

      # 1. Gateway -> Cluster request emits [:ex_cep, :gateway, :request, :stop]
      assert {:ok, _} =
               ExCEP.report_dev_add(gw, "GW-TEL-01", [
                 %{"DeviceId" => "D1", "DeviceDesc" => "Inv", "Model" => "M1"}
               ])

      assert_receive {:tel, [:ex_cep, :gateway, :request, :stop], %{duration: dur},
                      %{fun_name: "DevAdd", status: :ok}}
                     when is_integer(dur) and dur >= 0

      assert_receive {:tel, [:ex_cep, :raw_frame], %{byte_size: size},
                      %{direction: :tx, bytes: :redacted, redacted?: true}}
                     when size > 0

      assert_receive {:tel, [:ex_cep, :raw_frame], %{byte_size: size},
                      %{direction: :rx, bytes: :redacted, redacted?: true}}
                     when size > 0

      assert_receive {:tel, [:ex_cep, :raw_frame], %{byte_size: _},
                      %{direction: :tx, bytes: <<0xEB, 0x90, 0xEB, 0x90, _::binary>>}}

      assert_receive {:tel, [:ex_cep, :raw_frame], %{byte_size: _},
                      %{direction: :rx, bytes: <<0xEB, 0x90, 0xEB, 0x90, _::binary>>}}

      assert_receive {:tel, [:ex_cep, :frame, :sent], _, summary}
      refute Map.has_key?(summary, :raw)

      assert_receive {:tel, [:ex_cep, :frame, :received], _, summary}
      refute Map.has_key?(summary, :raw)

      # 2. Unsigned CtrlCmd triggers [:ex_cep, :security, :rejected]
      raw_ctrl =
        ExCEP.Codec.Services.Business.ctrl_cmd("GW-TEL-01", "D1", "CB1", :yk_direct, "1")

      assert {:error, :timeout} =
               ExCEP.cluster_request(biz, "GW-TEL-01", raw_ctrl, signed?: false, timeout: 150)

      assert_receive {:tel, [:ex_cep, :security, :rejected], %{},
                      %{role: :gateway, fun_name: "CtrlCmd", reason: :unsigned_control_command}}

      # 3. All metric_specs reference declared Telemetry.events()
      all_events = MapSet.new(ExCEP.Telemetry.events())
      specs = ExCEP.Telemetry.metric_specs()
      assert length(specs) >= 10

      for spec <- specs do
        assert MapSet.member?(all_events, spec.event_name)
      end

      :ok = ExCEP.disconnect(gw)
      :ok = ExCEP.stop_server(biz)
    end
  end

  describe "P0 security & robustness regression tests" do
    test "EX-C1: truncated zlib compressed frame returns error instead of infinite loop" do
      # Valid zlib header (0x78 0x9C) followed by truncated deflate stream
      truncated_zlib = <<0x78, 0x9C, 0x01, 0x05, 0x00>>
      len = byte_size(truncated_zlib)
      # ctrl = 0x04 (compressed?: true)
      wire =
        <<0xEB, 0x90, 0xEB, 0x90, len::16, 0x04, 0x00, "GW-1", 0::size(20 * 8),
          truncated_zlib::binary>>

      assert {:error, :decompression_failed} = ExCEP.Codec.Frame.decode(wire)
    end

    test "EX-C2: IcdParser rejects XXE DOCTYPE/ENTITY declarations" do
      xxe = """
      <?xml version="1.0"?>
      <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
      <SCL><Header id="&xxe;"/></SCL>
      """

      assert {:error, :xxe_not_allowed} = ExCEP.parse_model_icd(xxe)
    end

    test "EX-H3 & EX-H4: FileTransfer enforces size cap and handles malformed JSON safely" do
      alias ExCEP.Gateway.FileTransfer

      xfer = %{path: "/tmp/a", crc: "0x00000000", size: "10", chunks: [], received_bytes: 0}
      # Non-binary Content does not crash
      bad_seg =
        ExCEP.Codec.DataAsdu.new("FileDataTrans", "GW-1", :request, %{
          "FileSegNo" => "1",
          "Content" => 123,
          "Continue" => "0"
        })

      assert {:error, :data_format_error, :invalid_base64} =
               FileTransfer.append_segment(xfer, bad_seg)

      # Exceeding declared FileSize (10 bytes) rejected immediately
      big_seg =
        ExCEP.Codec.DataAsdu.new("FileDataTrans", "GW-1", :request, %{
          "FileSegNo" => "1",
          "Content" => Base.encode64("0123456789ABCDEF"),
          "Continue" => "1"
        })

      assert {:error, :file_format_error, {:file_too_large, 16, 10}} =
               FileTransfer.append_segment(xfer, big_seg)

      # Non-numeric FileSize and non-binary FileCrc do not crash
      assert {:error, :invalid_file_size} =
               FileTransfer.verify_file("abc", "0x12345678", "not-a-num")

      assert {:error, :invalid_crc} = ExCEP.Common.Types.parse_crc32_hex(nil)
    end

    test "EX-H5: encrypted frame without SM2 signature is rejected when signer & cipher are configured" do
      {pub, priv} = SM2.generate_keypair()
      sm4_key = :crypto.strong_rand_bytes(16)
      signer = {SM2, private_key: priv, peer_public_key: pub}
      cipher = {SM4, key: sm4_key, mode: :cbc}

      {:ok, unsigned_enc} =
        ExCEP.Codec.Frame.encode(
          %ExCEP.Codec.Frame{gateway_id: "GW-1", asdu: "secret", signed?: false},
          cipher: cipher
        )

      assert {:error, :unsigned_encrypted_frame} =
               ExCEP.Codec.Frame.decode(unsigned_enc, signer: signer, cipher: cipher)
    end

    test "EX-M1/M2/M7/L3: SM2 d=n-1 rejected, CA requires peer cert, SBO checks CtrlVal, model regex rejects newline" do
      n_minus_1 =
        <<0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54122::unsigned-big-256>>

      assert {:error, :missing_or_invalid_private_key} =
               SM2.sign("test", private_key: n_minus_1)

      assert {:error, :invalid_private_key} = ExCEP.Crypto.Cert.parse_private_key(n_minus_1)

      # Passing ca_cert with raw peer_public_key (instead of peer_cert) must fail
      {ca_pub, ca_priv} = SM2.generate_keypair()
      {:ok, _ca, ca_pem} = ExCEP.Crypto.Cert.generate_cert(ca_priv, subject: %{"CN" => "CA"})

      assert {:error, :ca_verification_requires_peer_cert} =
               ExCEP.build_sm2_signer(peer_public_key: ca_pub, ca_cert: ca_pem)

      # Model name with trailing newline rejected
      assert {:error, :invalid_model_name} = Model.validate_model_name("CSG_BRK01_J_V1.00\n")

      # SBO execute with mismatched CtrlVal rejected
      {:ok, hstate} = ExCEP.Gateway.DefaultHandler.init(gateway_id: "GW-1")

      sel =
        ExCEP.Codec.Services.Business.ctrl_cmd("GW-1", "D1", "CB1", :yk_select, "1")

      {:reply, %{data: %{"Status" => "0"}}, hstate} =
        ExCEP.Gateway.DefaultHandler.handle_asdu(sel, :business, hstate)

      bad_exec =
        ExCEP.Codec.Services.Business.ctrl_cmd("GW-1", "D1", "CB1", :yk_execute, "0")

      {:reply, %{data: %{"Status" => "1"}}, _hstate} =
        ExCEP.Gateway.DefaultHandler.handle_asdu(bad_exec, :business, hstate)
    end

    test "ExCEP.Compat profiles (embedded auth signature, custom sm2_user_id, DevDelRsep, All/DataAll, periodic_trans_cot) work end-to-end" do
      {c_pub, c_priv} = SM2.generate_keypair()
      {g_pub, g_priv} = SM2.generate_keypair()

      compat =
        ExCEP.Compat.strict_spec()
        |> Map.merge(%{auth_signature_mode: :embedded, sm2_user_id: "CUSTOM-GRID-UID"})

      {:ok, server} =
        ExCEP.start_server(
          channel: :business,
          port: 0,
          compat: compat,
          signer: {SM2, private_key: c_priv, peer_public_key: g_pub}
        )

      port = ExCEP.Cluster.Server.port(server)

      {:ok, client} =
        ExCEP.connect("127.0.0.1", port,
          channel: :business,
          gateway_id: "GW-COMPAT",
          compat: compat,
          signer: {SM2, private_key: g_priv, peer_public_key: c_pub}
        )

      # DevDel with strict_spec() emits "DevDelRsep"
      assert {:ok, %{head: %{fun_name: "DevDelRsep"}}} =
               ExCEP.report_dev_del(client, "GW-COMPAT", [%{"DeviceId" => "D1"}])

      # Business.para_read respects compat.para_read_all_key
      pr_strict =
        ExCEP.Codec.Services.Business.para_read(
          "GW-COMPAT",
          [
            %{"DeviceId" => "D1", "Services" => [%{"ServiceId" => "parameter", "DataAll" => "1"}]}
          ],
          compat: ExCEP.Compat.strict_spec()
        )

      assert [%{"Services" => [%{"All" => "1"}]}] = pr_strict.data["Devices"]

      pr_clean =
        ExCEP.Codec.Services.Business.para_read(
          "GW-COMPAT",
          [%{"DeviceId" => "D1", "Services" => [%{"ServiceId" => "parameter", "All" => "1"}]}],
          compat: ExCEP.Compat.clean_modern()
        )

      assert [%{"Services" => [%{"DataAll" => "1"}]}] = pr_clean.data["Devices"]

      # Config :max_asdu_size and :default_compress are respected at runtime
      prev_max = Application.get_env(:ex_cep, :max_asdu_size)
      prev_comp = Application.get_env(:ex_cep, :default_compress)

      on_exit(fn ->
        if prev_max == nil,
          do: Application.delete_env(:ex_cep, :max_asdu_size),
          else: Application.put_env(:ex_cep, :max_asdu_size, prev_max)

        if prev_comp == nil,
          do: Application.delete_env(:ex_cep, :default_compress),
          else: Application.put_env(:ex_cep, :default_compress, prev_comp)
      end)

      Application.put_env(:ex_cep, :max_asdu_size, 100)
      Application.put_env(:ex_cep, :default_compress, :auto)

      assert %ExCEP.Transport.ConnectionParams{compress: :auto} =
               ExCEP.Transport.ConnectionParams.new([])

      assert {:error, {:asdu_too_large, 150}} =
               ExCEP.Codec.Frame.encode(%ExCEP.Codec.Frame{
                 gateway_id: "GW-1",
                 asdu: :binary.copy("x", 150)
               })

      GenServer.stop(client)
      GenServer.stop(server)
    end
  end
end
