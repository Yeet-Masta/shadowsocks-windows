# Shadowsocks.Net benchmarks

Cross-platform performance checks for the protocol core. Not part of the solution, so the app
build and CI don't build it.

```
cd Shadowsocks.Net.Benchmarks

# BenchmarkDotNet micro benchmarks (all, or pick with --filter)
dotnet run -c Release -- --filter '*'
dotnet run -c Release -- --filter '*TcpDecode*'

# End-to-end loopback relay throughput: [MiB per run] [runs] [method ...]
dotnet run -c Release -- throughput 256 5
```

| Benchmark | What it measures |
|---|---|
| `TcpEncodeBenchmarks` | Client TCP codec encrypting one relay write (16 KiB or 64 KiB) |
| `TcpDecodeBenchmarks` | Client TCP codec decrypting an 8 MiB download fed in socket-sized reads |
| `AeadBenchmarks` | One AEAD seal/open: a 2-byte length frame and a full 16383-byte chunk, for AES-GCM, OS ChaCha20-Poly1305 and the BouncyCastle ChaCha20-Poly1305 that Windows 10 uses |
| `UdpEncryptBenchmarks` / `UdpDecryptBenchmarks` | Per-datagram cost of a 1200-byte packet, including SIP022 identity headers |
| `throughput` | Real sockets on loopback: local client → `TcpRelay` → `ShadowsocksStream` → in-process server (`TcpServerCodec`). The server's crypto runs on the same machine, so compare these numbers only with each other. |
