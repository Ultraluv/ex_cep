# Fuzz test for CEP binary & JSON decoders
# Usage: mix run fuzz/fuzz_decoders.exs [iterations]

alias ExCEP.Codec.{AuthAsdu, DataAsdu, Frame}

iterations =
  case System.argv() do
    [n | _] -> String.to_integer(n)
    [] -> 500
  end

IO.puts("Running ExCEP decoder fuzzer for #{iterations} iterations...")

sync = Frame.sync_bytes()

for i <- 1..iterations do
  len = :rand.uniform(512)
  raw = :crypto.strong_rand_bytes(len)

  # 1. Pure random bytes into Frame.decode_stream, AuthAsdu.decode, DataAsdu.decode
  _ = Frame.decode_stream(raw)
  _ = AuthAsdu.decode(raw)
  _ = DataAsdu.decode(raw)

  # 2. Valid sync prefix + mutated header/body (including compressed & signed flags)
  ctrl = :rand.uniform(256) - 1
  asdu_len = :rand.uniform(1024)
  mutated = <<sync::binary, asdu_len::16, ctrl::8, 0::8, raw::binary>>
  _ = Frame.decode_stream(mutated)

  # 3. Mutated valid AuthAsdu prefixes (0x01, 0x02, 0x03)
  for type <- [0x01, 0x02, 0x03] do
    _ = AuthAsdu.decode(<<type, raw::binary>>)
  end

  # 4. Malformed JSON structures
  _ = DataAsdu.decode(~s({"Head": #{inspect(i)}, "Data": null}))
  _ = DataAsdu.decode(~s({"Head": {"FunName": "X"}, "Data": "bad"}))
end

IO.puts("Fuzzing completed: #{iterations} iterations with 0 crashes.")
