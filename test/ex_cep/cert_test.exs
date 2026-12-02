defmodule ExCEP.Crypto.CertTest do
  use ExUnit.Case, async: true

  alias ExCEP.Crypto.{Cert, SM2, Signer}

  describe "SM2 X.509 certificate generation, parsing & verification" do
    test "generates and parses self-signed SM2-with-SM3 X.509 v3 cert (PEM & DER) compatible with OTP :public_key" do
      {pub, priv} = SM2.generate_keypair()

      {:ok, cert, pem} =
        Cert.generate_cert(priv,
          subject: %{"CN" => "gw-solar-01", "O" => "CSG", "C" => "CN"},
          serial_number: 0x123456789ABCDEF
        )

      assert String.starts_with?(pem, "-----BEGIN CERTIFICATE-----")
      assert cert.version == 3
      assert cert.serial_number == 0x123456789ABCDEF
      assert cert.subject == %{"CN" => "gw-solar-01", "O" => "CSG", "C" => "CN"}
      assert cert.issuer == cert.subject
      assert cert.public_key == pub
      assert cert.curve_oid == Cert.sm2_curve_oid()
      assert cert.signature_algorithm == Cert.sm2_with_sm3_oid()
      assert Cert.valid_at?(cert)
      assert :ok == Cert.verify_cert(cert, cert)

      # Re-parse from both PEM and raw DER
      assert {:ok, from_pem} = ExCEP.parse_cert(pem)
      assert {:ok, from_der} = ExCEP.parse_cert(cert.der)
      assert from_pem.public_key == pub
      assert from_der.public_key == pub
      assert from_pem.serial_number == cert.serial_number

      # Verify OTP :public_key.pkix_decode_cert/2 accepts our DER structure
      otp_cert = :public_key.pkix_decode_cert(cert.der, :plain)
      assert elem(otp_cert, 0) == :Certificate
    end

    test "verifies CA-signed certificate chain and rejects tampered, wrong-CA, or expired certs" do
      {_ca_pub, ca_priv} = SM2.generate_keypair()
      {other_pub, _other_priv} = SM2.generate_keypair()
      {gw_pub, gw_priv} = SM2.generate_keypair()

      {:ok, ca_cert, _ca_pem} =
        Cert.generate_cert(ca_priv, subject: %{"CN" => "CSG-Root-CA", "O" => "CSG"})

      {:ok, gw_cert, _gw_pem} =
        Cert.generate_cert(gw_priv,
          subject: %{"CN" => "GW-001", "O" => "CSG"},
          issuer: ca_cert.subject,
          issuer_private_key: ca_priv
        )

      assert gw_cert.public_key == gw_pub
      assert :ok == Cert.verify_cert(gw_cert, ca_cert)
      assert :ok == Cert.verify_cert(gw_cert, ca_cert.public_key)

      # Wrong issuer key must fail
      assert {:error, :invalid_signature} = Cert.verify_cert(gw_cert, other_pub)

      # Tampered TBS bytes must fail
      <<first, rest::binary>> = gw_cert.tbs_der
      tampered = %{gw_cert | tbs_der: <<Bitwise.bxor(first, 0xFF), rest::binary>>}
      assert {:error, :invalid_signature} = Cert.verify_cert(tampered, ca_cert)

      # Expired certificate fails unless check_validity: false
      past = DateTime.add(DateTime.utc_now(), -7200, :second)
      expired_end = DateTime.add(DateTime.utc_now(), -3600, :second)

      {:ok, expired_cert, _} =
        Cert.generate_cert(gw_priv,
          issuer: ca_cert.subject,
          issuer_private_key: ca_priv,
          not_before: past,
          not_after: expired_end
        )

      assert {:error, :certificate_expired_or_not_yet_valid} =
               Cert.verify_cert(expired_cert, ca_cert)

      assert :ok == Cert.verify_cert(expired_cert, ca_cert, check_validity: false)
    end
  end

  describe "SM2 private/public key parsing & compressed point decompression" do
    test "parses PKCS#8, SEC1 EC, raw, and hex private keys" do
      {_pub, priv} = SM2.generate_keypair()

      pkcs8_pem = Cert.encode_private_key_pem(priv)
      sec1_pem = Cert.encode_ec_private_key_pem(priv)
      sec1_no_pub_pem = Cert.encode_ec_private_key_pem(priv, include_public_key: false)
      hex = Base.encode16(priv, case: :lower)

      assert {:ok, ^priv} = Cert.parse_private_key(pkcs8_pem)
      assert {:ok, ^priv} = Cert.parse_private_key(sec1_pem)
      assert {:ok, ^priv} = Cert.parse_private_key(sec1_no_pub_pem)
      assert {:ok, ^priv} = Cert.parse_private_key(priv)
      assert {:ok, ^priv} = Cert.parse_private_key(hex <> "\n")

      # Also accept raw DER directly
      [{:PrivateKeyInfo, pkcs8_der, :not_encrypted}] = :public_key.pem_decode(pkcs8_pem)
      [{:ECPrivateKey, sec1_der, :not_encrypted}] = :public_key.pem_decode(sec1_pem)
      assert {:ok, ^priv} = Cert.parse_private_key(pkcs8_der)
      assert {:ok, ^priv} = Cert.parse_private_key(sec1_der)

      # Reject zero key
      assert {:error, :invalid_private_key} = Cert.parse_private_key(<<0::256>>)
    end

    test "parses SPKI PEM/DER, X.509 cert, uncompressed, and compressed (0x02/0x03) public keys" do
      {pub, priv} = SM2.generate_keypair()
      <<x::binary-size(32), y::unsigned-big-256>> = pub
      prefix = if rem(y, 2) == 1, do: 0x03, else: 0x02
      compressed = <<prefix, x::binary>>

      spki_pem = Cert.encode_public_key_pem(pub)
      [{:SubjectPublicKeyInfo, spki_der, :not_encrypted}] = :public_key.pem_decode(spki_pem)
      {:ok, cert, cert_pem} = Cert.generate_cert(priv)

      assert {:ok, ^pub} = Cert.parse_public_key(spki_pem)
      assert {:ok, ^pub} = Cert.parse_public_key(spki_der)
      assert {:ok, ^pub} = Cert.parse_public_key(cert_pem)
      assert {:ok, ^pub} = Cert.parse_public_key(cert)
      assert {:ok, ^pub} = Cert.parse_public_key(pub)
      assert {:ok, ^pub} = Cert.parse_public_key(<<0x04, pub::binary>>)
      assert {:ok, ^pub} = Cert.parse_public_key(compressed)
      assert {:ok, ^pub} = Cert.parse_public_key(Base.encode16(compressed, case: :upper))

      # SM2 directly accepts compressed public key and %Cert{} for verification
      {:ok, sig} = SM2.sign("hello sm2", private_key: priv)
      assert :ok == SM2.verify("hello sm2", sig, peer_public_key: compressed)
      assert :ok == SM2.verify("hello sm2", sig, peer_public_key: cert)
    end
  end

  describe "build_sm2_signer/1 with PEM files and end-to-end CEP handshake" do
    @tag :tmp_dir
    test "loads PEM files from disk, verifies peer cert against CA, and completes Gateway <-> Cluster handshake",
         %{tmp_dir: dir} do
      {_ca_pub, ca_priv} = SM2.generate_keypair()
      {_c_pub, c_priv} = SM2.generate_keypair()
      {_g_pub, g_priv} = SM2.generate_keypair()

      {:ok, ca_cert, ca_pem} = Cert.generate_cert(ca_priv, subject: %{"CN" => "CSG-CA"})

      {:ok, _c_cert, c_cert_pem} =
        Cert.generate_cert(c_priv,
          subject: %{"CN" => "CLUSTER-01"},
          issuer: ca_cert.subject,
          issuer_private_key: ca_priv
        )

      {:ok, _g_cert, g_cert_pem} =
        Cert.generate_cert(g_priv,
          subject: %{"CN" => "GW-CERT-01"},
          issuer: ca_cert.subject,
          issuer_private_key: ca_priv
        )

      ca_path = Path.join(dir, "ca.crt")
      c_cert_path = Path.join(dir, "cluster.crt")
      c_key_path = Path.join(dir, "cluster.key")
      g_cert_path = Path.join(dir, "gateway.crt")
      g_key_path = Path.join(dir, "gateway.key")

      File.write!(ca_path, ca_pem)
      File.write!(c_cert_path, c_cert_pem)
      File.write!(c_key_path, Cert.encode_private_key_pem(c_priv))
      File.write!(g_cert_path, g_cert_pem)
      File.write!(g_key_path, Cert.encode_ec_private_key_pem(g_priv))

      {:ok, cluster_signer} =
        ExCEP.build_sm2_signer(
          private_key_file: c_key_path,
          cert_file: c_cert_path,
          peer_cert_file: g_cert_path,
          ca_cert_file: ca_path
        )

      {:ok, gw_signer} =
        ExCEP.build_sm2_signer(
          private_key_file: g_key_path,
          cert_file: g_cert_path,
          peer_cert_file: c_cert_path,
          ca_cert_file: ca_path
        )

      # Direct Signer cross-check
      {:ok, sig} = Signer.sign(gw_signer, "cep-payload")
      assert :ok == Signer.verify(cluster_signer, "cep-payload", sig)

      # Full Gateway <-> Cluster TCP handshake using PEM-loaded signers
      {:ok, server} =
        ExCEP.start_server(channel: :business, port: 0, signer: cluster_signer)

      port = ExCEP.Cluster.Server.port(server)

      {:ok, gw} =
        ExCEP.connect("127.0.0.1", port,
          channel: :business,
          gateway_id: "GW-CERT-01",
          signer: gw_signer
        )

      Process.sleep(50)
      assert ["GW-CERT-01"] == ExCEP.Cluster.Server.list_gateways(server)

      :ok = ExCEP.disconnect(gw)
      :ok = ExCEP.stop_server(server)
    end
  end
end
