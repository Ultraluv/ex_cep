# High-coverage, entropy-seeded decoder fuzzer for ExCEP.
#
# Usage:
#   mix run fuzz/fuzz_decoders.exs [iterations] [--seed <integer>]
#
# Covers all untrusted-input decoders & round-trips:
#   1. Frame.decode_stream (plain, zlib, SM4-CBC, SM2-signed, garbage sync, TCP chunked stream)
#   2. AuthAsdu.decode (+ encode round-trip)
#   3. DataAsdu.decode (+ encode round-trip)
#   4. Model.Parser.parse_json (+ to_json round-trip)
#   5. Model.IcdParser.parse_xml (+ Consistency.verify)
#   6. Crypto.Cert.parse_cert (+ verify_cert), parse_private_key, parse_public_key
#   7. Crypto.SM2.normalize_public_key & Crypto.SM4.decrypt_cbc / crypt_ctr
#   8. Gateway.SubscriptionManager (apply_subscriptions / query_subscriptions on mutated DataAsdu & JSON)
#   9. Gateway.FileTransfer (init_pull_state / append_segment incl. 0-byte file, bad FileSegNo, bad Base64)
#  10. AuthAsdu.verify_embedded_signature & Frame.verify_signature on mutated auth/data frames

defmodule ExCEP.FuzzRunner do
  import Bitwise

  alias ExCEP.Codec.{AuthAsdu, DataAsdu, Frame}
  alias ExCEP.Crypto.{Cert, NoopSigner, SM2, SM4}
  alias ExCEP.Gateway.{FileTransfer, SubscriptionManager}
  alias ExCEP.Model.{Consistency, IcdParser, Parser}

  @interesting_bytes [
    0x00,
    0x01,
    0x02,
    0x03,
    0x04,
    0x07,
    0x1F,
    0x20,
    0x7F,
    0x80,
    0x90,
    0xEB,
    0xFE,
    0xFF
  ]

  def run(argv) do
    {iterations, seed} = parse_args(argv)

    :rand.seed(
      :exsss,
      {seed, bxor(seed, 0x9E3779B97F4A7C15), bxor(seed, 0xBF58476D1CE4E5B9)}
    )

    IO.puts("=== ExCEP: Fuzzing all decoders (#{iterations} iterations, seed=#{seed}) ===")

    {_ca_pub, ca_priv} = SM2.generate_keypair()
    {:ok, ref_ca, _} = Cert.generate_cert(ca_priv, subject: %{"CN" => "FUZZ-CA", "O" => "CSG"})

    corpus = build_seed_corpus()
    stats = init_stats()

    # Pass 1: run all structured seeds directly
    stats =
      Enum.reduce(corpus, stats, fn bin, acc ->
        fuzz_one(bin, ref_ca, acc)
      end)

    # Pass 2: mutated corpus (75%) + pure random blobs (25%)
    corpus_tuple = List.to_tuple(corpus)
    corpus_size = tuple_size(corpus_tuple)

    stats =
      Enum.reduce(1..iterations, stats, fn i, acc ->
        input =
          if rem(i, 4) != 0 do
            seed_bin = elem(corpus_tuple, :rand.uniform(corpus_size) - 1)
            mutate(seed_bin, corpus_tuple)
          else
            :crypto.strong_rand_bytes(:rand.uniform(1024))
          end

        fuzz_one(input, ref_ca, acc)
      end)

    IO.puts("Fuzzing completed: #{iterations} iterations with 0 crashes.")

    IO.puts(
      "Deep-path hits: frame=#{stats.frame} stream_frames=#{stats.stream_frames} " <>
        "auth=#{stats.auth} embedded_auth=#{stats.embedded_auth} asdu=#{stats.asdu} " <>
        "sub=#{stats.sub} file_xfer=#{stats.file_xfer} " <>
        "model=#{stats.model} icd=#{stats.icd} " <>
        "cert=#{stats.cert} priv=#{stats.priv} pub=#{stats.pub}"
    )
  end

  defp parse_args(argv) do
    {iters, seed} = do_parse_args(argv, 1000, nil)

    seed =
      seed ||
        (
          <<s::unsigned-64>> = :crypto.strong_rand_bytes(8)
          s
        )

    {iters, seed}
  end

  defp do_parse_args([], iters, seed), do: {iters, seed}

  defp do_parse_args(["--seed", s | rest], iters, _seed),
    do: do_parse_args(rest, iters, String.to_integer(s))

  defp do_parse_args([n | rest], _iters, seed),
    do: do_parse_args(rest, max(1, String.to_integer(n)), seed)

  defp init_stats do
    %{
      frame: 0,
      stream_frames: 0,
      auth: 0,
      embedded_auth: 0,
      asdu: 0,
      sub: 0,
      file_xfer: 0,
      model: 0,
      icd: 0,
      cert: 0,
      priv: 0,
      pub: 0
    }
  end

  defp build_seed_corpus do
    asdu_json =
      ~s({"Head":{"FunName":"CtrlCmd","NodeId":"GW-1","Cot":"6","Mid":"1001","Timestamp":"2026-12-01 12:00:00.000"},"Data":{"DeviceId":"BRK_01","DataRefer":"PROT.SlrBrkCtlGGIO.1.YouGongYaoTiao","CtrlMode":1,"CtrlVal":"1000"}})

    subs_asdu_json =
      ~s({"Head":{"FunName":"DataSubs","NodeId":"GW-1","Cot":"6","Mid":"1002","Timestamp":"2026-12-01 12:00:00.000"},"Data":{"Subs":[{"Model":"CSG_BRK01_J_V1.00","Services":[{"ServiceId":"analog","AllDev":"0","DeviceList":["D1"],"AllData":"0","DataList":["PROT.MMXU.1.Ua"],"Spont":"1","Period":"60"}]}]}})

    file_get_resp_json =
      ~s({"Head":{"FunName":"FileGetResp","NodeId":"GW-1","Cot":"7","Mid":"1003","Timestamp":"2026-12-01 12:00:00.000"},"Data":{"CmdId":"1","Status":"0","FileCrc":"00000000","FileSize":"0","ModifyTime":"2026-12-01 12:00:00"}})

    file_data_trans_json =
      ~s({"Head":{"FunName":"FileDataTrans","NodeId":"GW-1","Cot":"6","Mid":"1004","Timestamp":"2026-12-01 12:00:00.000"},"Data":{"CmdId":"1","FileSegNo":"1","Content":"aGVsbG8=","Continue":"0"}})

    model_json =
      ~s({"schema":"Q/CSG XXXXXXX.1-202X simplified model","profile":{"model":"CSG_BRK01_J_V1.00","modelDesc":"Breaker","version":"V1.00","manufacturerId":"CSG","manufacturerDesc":"CSG","devType":"BRK01"},"services":[{"serviceId":"analog","description":"YC","DOs":[{"LDname":"PROT","LNtype":"SlrBrkMMXU","LNinst":"1","DOname":"GridActPwr","description":"P","DOtype":"MV","datatype":"Float","min":"","max":"","maxlength":"","step":"","unit":"kW","deadzonetype":"0","deadzoneval":"0.01"}]}]})

    icd_xml =
      ~s(<?xml version="1.0" encoding="UTF-8"?><SCL><Header id="CSG_A_I_V1.00"/><IED name="I1"><AccessPoint name="A1"><Server><LDevice inst="PROT"><LN lnClass="MMXU" inst="1" lnType="SlrBrkMMXU"/></LDevice></Server></AccessPoint></IED><DataTypeTemplates><LNodeType id="SlrBrkMMXU" lnClass="MMXU"><DO name="DWP" type="MV1" desc="P"/></LNodeType><DOType id="MV1" cdc="MV"/></DataTypeTemplates></SCL>)

    {:ok, auth_req} =
      AuthAsdu.encode(%AuthAsdu.Request{
        ip_address: "10.0.1.5",
        gateway_name: "GW-SOLAR",
        r1: AuthAsdu.random_nonce()
      })

    {:ok, auth_resp} =
      AuthAsdu.encode(%AuthAsdu.Response{
        ip_address: "10.0.1.1",
        master_name: "CSG-CLUSTER",
        r1: AuthAsdu.random_nonce(),
        r2: AuthAsdu.random_nonce()
      })

    {:ok, auth_conf} = AuthAsdu.encode(%AuthAsdu.Confirm{r2: AuthAsdu.random_nonce()})

    {pub, priv} = SM2.generate_keypair()
    sm2_signer = {SM2, private_key: priv, peer_public_key: pub}
    sm4_key = <<1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16>>
    sm4_iv = <<16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1>>
    cipher = {SM4, mode: :cbc, key: sm4_key, iv: sm4_iv}

    {:ok, f_plain} = Frame.encode(%Frame{gateway_id: "GW-FUZZ-01", asdu: asdu_json})

    {:ok, f_zlib} =
      Frame.encode(%Frame{gateway_id: "GW-FUZZ-01", asdu: asdu_json, compressed?: true})

    {:ok, f_full} =
      Frame.encode(
        %Frame{gateway_id: "GW-FUZZ-01", asdu: asdu_json, compressed?: true, signed?: true},
        signer: sm2_signer,
        cipher: cipher
      )

    {:ok, auth_sig} = ExCEP.Crypto.Signer.sign(sm2_signer, auth_req)
    auth_req_embedded = <<auth_req::binary, auth_sig::binary>>

    {:ok, f_auth_embedded} =
      Frame.encode(%Frame{
        gateway_id: "GW-FUZZ-01",
        asdu: auth_req_embedded,
        auth?: true,
        signed?: false
      })

    multi_stream = <<0xAA, 0xBB, 0xCC, f_plain::binary, f_zlib::binary>>

    {:ok, cert, cert_pem} = Cert.generate_cert(priv, subject: %{"CN" => "FUZZ-GW", "O" => "CSG"})
    priv_pkcs8_pem = Cert.encode_private_key_pem(priv)
    priv_sec1_pem = Cert.encode_ec_private_key_pem(priv)
    pub_spki_pem = Cert.encode_public_key_pem(pub)
    <<x::binary-size(32), y::unsigned-big-256>> = pub
    comp_pub = <<if(rem(y, 2) == 1, do: 0x03, else: 0x02), x::binary>>

    [
      asdu_json,
      subs_asdu_json,
      file_get_resp_json,
      file_data_trans_json,
      model_json,
      icd_xml,
      String.duplicate("[", 80),
      ~s({"a":"\\uD83D\\uDE00\\n\\t\\"\\\\","n":-1.25e-10,"b":true}),
      auth_req,
      auth_req_embedded,
      auth_resp,
      auth_conf,
      f_plain,
      f_zlib,
      f_full,
      f_auth_embedded,
      multi_stream,
      cert_pem,
      cert.der,
      priv_pkcs8_pem,
      priv_sec1_pem,
      pub_spki_pem,
      priv,
      pub,
      comp_pub
    ]
  end

  defp mutate(bin, corpus_tuple) when byte_size(bin) > 0 do
    ops = :rand.uniform(4)

    Enum.reduce(1..ops, bin, fn _, acc ->
      if byte_size(acc) == 0 do
        <<:rand.uniform(256) - 1>>
      else
        apply_mutator(:rand.uniform(7), acc, corpus_tuple)
      end
    end)
  end

  defp apply_mutator(1, bin, _corpus) do
    # Bit flip
    pos = :rand.uniform(byte_size(bin)) - 1
    <<pre::binary-size(^pos), byte, post::binary>> = bin
    <<pre::binary, bxor(byte, 1 <<< (:rand.uniform(8) - 1)), post::binary>>
  end

  defp apply_mutator(2, bin, _corpus) do
    # Random byte replace
    pos = :rand.uniform(byte_size(bin)) - 1
    <<pre::binary-size(^pos), _, post::binary>> = bin
    <<pre::binary, :rand.uniform(256) - 1, post::binary>>
  end

  defp apply_mutator(3, bin, _corpus) do
    # Interesting boundary byte
    pos = :rand.uniform(byte_size(bin)) - 1
    <<pre::binary-size(^pos), _, post::binary>> = bin
    val = Enum.at(@interesting_bytes, :rand.uniform(length(@interesting_bytes)) - 1)
    <<pre::binary, val, post::binary>>
  end

  defp apply_mutator(4, bin, _corpus) do
    # Delete slice
    len = byte_size(bin)

    if len > 2 do
      pos = :rand.uniform(len) - 1
      del = min(:rand.uniform(len - pos), len - 1)
      <<pre::binary-size(^pos), _::binary-size(^del), post::binary>> = bin
      <<pre::binary, post::binary>>
    else
      bin
    end
  end

  defp apply_mutator(5, bin, _corpus) do
    # Insert random bytes
    if byte_size(bin) < 1024 do
      pos = :rand.uniform(byte_size(bin) + 1) - 1
      <<pre::binary-size(^pos), post::binary>> = bin
      ins = :crypto.strong_rand_bytes(:rand.uniform(16))
      <<pre::binary, ins::binary, post::binary>>
    else
      bin
    end
  end

  defp apply_mutator(6, bin, _corpus) do
    # Truncate
    len = byte_size(bin)
    if len > 1, do: binary_part(bin, 0, :rand.uniform(len)), else: bin
  end

  defp apply_mutator(7, bin, corpus_tuple) do
    # Cross-seed splice
    other = elem(corpus_tuple, :rand.uniform(tuple_size(corpus_tuple)) - 1)
    cut1 = :rand.uniform(byte_size(bin) + 1) - 1
    cut2 = :rand.uniform(byte_size(other)) - 1
    tail_len = min(byte_size(other) - cut2, max(0, 1024 - cut1))
    <<pre::binary-size(^cut1), _::binary>> = bin
    <<_::binary-size(^cut2), tail::binary-size(^tail_len), _::binary>> = other
    <<pre::binary, tail::binary>>
  end

  defp fuzz_one(bin, ref_ca, stats) do
    noop = {NoopSigner, []}
    sm4_key = <<1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16>>
    sm4_iv = <<16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1>>
    cipher = {SM4, mode: :cbc, key: sm4_key, iv: sm4_iv}

    # 1. Frame decoders (direct, SM4, sync-prefixed, and TCP chunked stream) + embedded auth / frame verify
    stats =
      case Frame.decode_stream(bin, signer: noop) do
        {:ok, [_ | _] = fs, _} ->
          emb_hits =
            Enum.reduce(fs, 0, fn f, acc ->
              _ = Frame.verify_signature(f, noop)

              case AuthAsdu.verify_embedded_signature(f, noop) do
                :ok when f.auth? -> acc + 1
                _ -> acc
              end
            end)

          %{
            stats
            | frame: stats.frame + length(fs),
              embedded_auth: stats.embedded_auth + emb_hits
          }

        _ ->
          stats
      end

    stats =
      case Frame.decode_stream(bin, signer: noop, cipher: cipher, verify_signature: false) do
        {:ok, [_ | _] = fs, _} -> %{stats | frame: stats.frame + length(fs)}
        _ -> stats
      end

    _ = Frame.decode_stream(<<Frame.sync_bytes()::binary, bin::binary>>, verify_signature: false)

    step = if byte_size(bin) > 0, do: rem(:binary.first(bin), 23) + 1, else: 7
    stream_hits = fuzz_chunked_stream(bin, step, <<>>, 0)
    stats = %{stats | stream_frames: stats.stream_frames + stream_hits}

    # 2. AuthAsdu
    stats =
      case AuthAsdu.decode(bin) do
        {:ok, auth} ->
          _ = AuthAsdu.encode(auth)
          %{stats | auth: stats.auth + 1}

        _ ->
          stats
      end

    # 3. DataAsdu + Service-layer state machines (SubscriptionManager & FileTransfer)
    stats =
      case DataAsdu.decode(bin) do
        {:ok, asdu} ->
          _ = DataAsdu.encode(asdu)

          # Fuzz SubscriptionManager against untrusted Subs payloads
          subs_payload = Map.get(asdu.data, "Subs")

          {mgr, _resp} =
            SubscriptionManager.apply_subscriptions(SubscriptionManager.new(), subs_payload)

          _ = SubscriptionManager.query_subscriptions(mgr, subs_payload)
          sub_hit = if is_list(subs_payload), do: 1, else: 0

          # Fuzz FileTransfer pull state machine (normal + 0-byte declared limit)
          file_hit =
            case FileTransfer.init_pull_state("/fuzz.bin", asdu, max_bytes: 65_536) do
              {:ok, xfer} ->
                _ = FileTransfer.append_segment(xfer, asdu)
                1

              _ ->
                0
            end

          zero_xfer = %{
            cmd_id: "1",
            path: "/empty.bin",
            crc: "00000000",
            size: "0",
            next_seg_no: 1,
            max_bytes: 65_536,
            chunks: []
          }

          norm_xfer = %{zero_xfer | size: "1024"}
          _ = FileTransfer.append_segment(zero_xfer, asdu)
          _ = FileTransfer.append_segment(norm_xfer, asdu)

          file_hit =
            if asdu.head.fun_name in ["FileGetResp", "FileDataTrans"],
              do: max(file_hit, 1),
              else: file_hit

          %{
            stats
            | asdu: stats.asdu + 1,
              sub: stats.sub + sub_hit,
              file_xfer: stats.file_xfer + file_hit
          }

        _ ->
          stats
      end

    # 4. TS2.1 JSON Model
    stats =
      case Parser.parse_json(bin) do
        {:ok, model} ->
          _ = Parser.to_json(model)
          %{stats | model: stats.model + 1}

        _ ->
          stats
      end

    # 5. DL/T 860 ICD XML Model
    stats =
      case IcdParser.parse_xml(bin) do
        {:ok, icd} ->
          _ = Consistency.verify(icd, icd)
          %{stats | icd: stats.icd + 1}

        _ ->
          stats
      end

    # 6. SM2 Cert & Keys
    stats =
      case Cert.parse_cert(bin) do
        {:ok, cert} ->
          _ = Cert.verify_cert(cert, ref_ca)
          %{stats | cert: stats.cert + 1}

        _ ->
          stats
      end

    stats =
      case Cert.parse_private_key(bin) do
        {:ok, _} -> %{stats | priv: stats.priv + 1}
        _ -> stats
      end

    stats =
      case Cert.parse_public_key(bin) do
        {:ok, _} -> %{stats | pub: stats.pub + 1}
        _ -> stats
      end

    _ = SM2.normalize_public_key(bin)

    # 7. SM4 decrypt
    _ = SM4.decrypt_cbc(bin, sm4_key, sm4_iv)
    _ = SM4.crypt_ctr(bin, sm4_key, sm4_iv)

    stats
  end

  defp fuzz_chunked_stream(<<>>, _step, _buf, hits), do: hits

  defp fuzz_chunked_stream(rem_bin, step, buf, hits) do
    take = min(step, byte_size(rem_bin))
    <<chunk::binary-size(^take), rest::binary>> = rem_bin

    case Frame.decode_stream(<<buf::binary, chunk::binary>>, verify_signature: false) do
      {:ok, frames, tail} ->
        fuzz_chunked_stream(rest, step, tail, hits + length(frames))

      {:error, _reason, tail} ->
        fuzz_chunked_stream(rest, step, tail, hits)
    end
  end
end

ExCEP.FuzzRunner.run(System.argv())
