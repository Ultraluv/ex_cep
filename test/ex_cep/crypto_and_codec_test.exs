defmodule ExCEP.CryptoAndCodecTest do
  use ExUnit.Case, async: true

  alias ExCEP.Codec.{AuthAsdu, DataAsdu, Frame}
  alias ExCEP.Common.{ErrorCode, Timestamp, Types}
  alias ExCEP.Crypto.{NoopSigner, SM2, SM3}
  alias ExCEP.Gateway.SubscriptionManager

  describe "SM3 (GB/T 32905-2016 test vectors)" do
    test "hashes 'abc' matching official standard vector" do
      digest = SM3.hash("abc") |> Base.encode16(case: :lower)
      assert digest == "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
    end

    test "hashes 64-byte repeated 'abcd' matching official standard vector" do
      input = String.duplicate("abcd", 16)
      digest = SM3.hash(input) |> Base.encode16(case: :lower)
      assert digest == "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"
    end
  end

  describe "SM2 (GB/T 32918.2)" do
    test "generates keypair, signs 64-byte signature, and verifies" do
      {pub, priv} = SM2.generate_keypair()
      assert byte_size(pub) == 64
      assert byte_size(priv) == 32
      assert SM2.public_key_from_private(priv) == pub

      payload = "CSG CEP SM2 test payload"
      {:ok, sig} = SM2.sign(payload, private_key: priv)
      assert byte_size(sig) == 64

      assert :ok == SM2.verify(payload, sig, peer_public_key: pub)
      assert {:error, :invalid_signature} == SM2.verify(payload <> "!", sig, peer_public_key: pub)

      {other_pub, _} = SM2.generate_keypair()
      assert {:error, :invalid_signature} == SM2.verify(payload, sig, peer_public_key: other_pub)

      # Off-curve public key must be rejected
      off_curve_pub = <<1::256, 2::256>>

      assert {:error, :public_key_not_on_curve} ==
               SM2.verify(payload, sig, peer_public_key: off_curve_pub)
    end

    test "NoopSigner produces and accepts 64-byte signatures" do
      {:ok, sig} = NoopSigner.sign("abc", [])
      assert byte_size(sig) == 64
      assert :ok == NoopSigner.verify("abc", sig, [])
    end
  end

  describe "APDU Frame codec" do
    test "encodes and decodes uncompressed unsigned frame with exact 32-byte header" do
      frame = %Frame{gateway_id: "GW-CSG-001", asdu: ~s({"Head":{},"Data":{}})}
      {:ok, wire} = Frame.encode(frame)

      # 32B header + payload
      assert byte_size(wire) == 32 + byte_size(frame.asdu)
      assert <<0xEB, 0x90, 0xEB, 0x90, _::binary>> = wire

      {:ok, decoded} = Frame.decode(wire)
      assert decoded.gateway_id == "GW-CSG-001"
      assert decoded.asdu == frame.asdu
      refute decoded.compressed?
      refute decoded.auth?
      refute decoded.signed?
    end

    test "encodes and decodes compressed + SM2 signed frame" do
      {pub, priv} = SM2.generate_keypair()
      payload = String.duplicate("{\"k\":\"value\"}", 40)

      frame = %Frame{
        gateway_id: "GW-COMP-1",
        asdu: payload,
        compressed?: true,
        signed?: true
      }

      {:ok, wire} = Frame.encode(frame, signer: {SM2, private_key: priv})
      # Control byte: bit2 (0x04) | bit0 (0x01) = 0x05
      assert <<0xEB, 0x90, 0xEB, 0x90, _len::16, 0x05, 0x00, _::binary>> = wire

      {:ok, decoded} = Frame.decode(wire, signer: {SM2, peer_public_key: pub})
      assert decoded.asdu == payload
      assert decoded.compressed?
      assert decoded.signed?
      assert byte_size(decoded.signature) == 64

      # Tampering fails SM2 verification
      <<head::binary-size(35), b, tail::binary>> = wire
      tampered = <<head::binary, Bitwise.bxor(b, 0xFF), tail::binary>>

      assert {:error, :invalid_signature} ==
               Frame.decode(tampered, signer: {SM2, peer_public_key: pub})
    end

    test "handles sticky packets, split chunks, and leading garbage in decode_stream/2" do
      {:ok, w1} = Frame.encode(%Frame{gateway_id: "GW-1", asdu: "one"})
      {:ok, w2} = Frame.encode(%Frame{gateway_id: "GW-2", asdu: "two"})

      combined = <<0xAA, 0xBB, w1::binary, w2::binary>>
      half = div(byte_size(combined), 2)
      <<part1::binary-size(^half), part2::binary>> = combined

      {:ok, frames1, rest1} = Frame.decode_stream(part1)
      {:ok, frames2, rest2} = Frame.decode_stream(<<rest1::binary, part2::binary>>)

      assert rest2 == <<>>
      all = frames1 ++ frames2
      assert Enum.map(all, & &1.asdu) == ["one", "two"]
    end

    test "rejects empty or non-NUL-terminated 24-byte GatewayId on decode" do
      empty_gw = <<0xEB, 0x90, 0xEB, 0x90, 0::16, 0, 0, 0::size(24 * 8)>>
      assert {:error, :invalid_gateway_id} = Frame.decode(empty_gw)

      no_nul_gw = <<0xEB, 0x90, 0xEB, 0x90, 0::16, 0, 0, String.duplicate("A", 24)::binary>>
      assert {:error, :invalid_gateway_id} = Frame.decode(no_nul_gw)
    end
  end

  describe "Binary Auth ASDU (Section 5)" do
    test "roundtrips Request (IPv4 & IPv6 UTF-8), Response, and Confirm" do
      r1 = AuthAsdu.random_nonce()
      r2 = AuthAsdu.random_nonce()

      req_v4 = %AuthAsdu.Request{
        ip_address: {192, 168, 1, 10},
        gateway_name: "南方电网边缘网关01",
        r1: r1
      }

      {:ok, bin1} = AuthAsdu.encode(req_v4)
      assert byte_size(bin1) == 1 + 1 + 16 + 64 + 8
      {:ok, dec1} = AuthAsdu.decode(bin1)
      assert dec1.ip_type == :ipv4
      assert dec1.ip_address == {192, 168, 1, 10}
      assert dec1.gateway_name == "南方电网边缘网关01"
      assert dec1.r1 == r1

      resp_v6 = %AuthAsdu.Response{
        ip_address: {0xFE80, 0, 0, 0, 0, 0, 0, 1},
        master_name: "边缘集群主站",
        r1: r1,
        r2: r2
      }

      {:ok, bin2} = AuthAsdu.encode(resp_v6)
      assert byte_size(bin2) == 1 + 1 + 16 + 64 + 8 + 8
      {:ok, dec2} = AuthAsdu.decode(bin2)
      assert dec2.ip_type == :ipv6
      assert dec2.ip_address == {0xFE80, 0, 0, 0, 0, 0, 0, 1}
      assert dec2.master_name == "边缘集群主站"
      assert dec2.r1 == r1
      assert dec2.r2 == r2

      {:ok, bin3} = AuthAsdu.encode(%AuthAsdu.Confirm{r2: r2})
      assert byte_size(bin3) == 9
      {:ok, %AuthAsdu.Confirm{r2: ^r2}} = AuthAsdu.decode(bin3)
    end
  end

  describe "JSON Data ASDU & Common Types" do
    test "encodes/decodes DataAsdu with Jason" do
      asdu = DataAsdu.new("DataRead", "GW-01", :request, %{"Devices" => []}, mid: "42")
      {:ok, json} = DataAsdu.encode(asdu)
      {:ok, dec} = DataAsdu.decode(json)

      assert dec.head.fun_name == "DataRead"
      assert dec.head.node_id == "GW-01"
      assert dec.head.cot == :request
      assert dec.head.mid == "42"
      assert dec.data == %{"Devices" => []}
      assert DataAsdu.requires_signature?("CtrlCmd")
      refute DataAsdu.requires_signature?("Health")
    end

    test "error codes, timestamps, quality, and crc32 helpers" do
      assert ErrorCode.decode("6") == :set_id_error
      assert ErrorCode.encode(:control_type_error) == "5"
      assert ErrorCode.decode("105") == {:custom, "105"}

      ts = Timestamp.now()
      assert {:ok, _ndt} = Timestamp.parse(ts)

      assert Types.decode_quality(Types.encode_quality(true, false)) == %{
               valid?: true,
               substituted?: false,
               raw: "00"
             }

      crc = Types.crc32_hex("hello cep")
      assert String.starts_with?(crc, "0x")
      assert {:ok, val} = Types.parse_crc32_hex(crc)
      assert val == :erlang.crc32("hello cep")
    end
  end

  describe "SubscriptionManager (Section 8.7/8.8)" do
    test "enforces model-wide vs per-device precedence and overwrite rules" do
      mgr = SubscriptionManager.new()

      # 1. Model-wide rule: all devices of ModelA report analog spontaneously
      {mgr, _resp} =
        SubscriptionManager.apply_subscriptions(mgr, [
          %{
            "Model" => "ModelA",
            "Services" => [
              %{
                "ServiceId" => "analog",
                "Spont" => "1",
                "Period" => "60",
                "AllDev" => "1",
                "DeviceList" => [],
                "AllData" => "1",
                "DataList" => []
              }
            ]
          }
        ])

      assert SubscriptionManager.should_report_spont?(mgr, "ModelA", "analog", "DEV-1", "Ia")
      assert SubscriptionManager.should_report_spont?(mgr, "ModelA", "analog", "DEV-2", "Ua")

      # 2. Override DEV-1 to only report "Ia"
      {mgr, _resp} =
        SubscriptionManager.apply_subscriptions(mgr, [
          %{
            "Model" => "ModelA",
            "Services" => [
              %{
                "ServiceId" => "analog",
                "Spont" => "1",
                "Period" => "120",
                "AllDev" => "0",
                "DeviceList" => ["DEV-1"],
                "AllData" => "0",
                "DataList" => ["Ia"]
              }
            ]
          }
        ])

      assert SubscriptionManager.should_report_spont?(mgr, "ModelA", "analog", "DEV-1", "Ia")
      refute SubscriptionManager.should_report_spont?(mgr, "ModelA", "analog", "DEV-1", "Ib")
      assert SubscriptionManager.should_report_spont?(mgr, "ModelA", "analog", "DEV-2", "Ib")
    end
  end
end
