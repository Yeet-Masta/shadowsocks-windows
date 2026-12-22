using System;
using BenchmarkDotNet.Attributes;
using Shadowsocks.Net.Crypto;
using Shadowsocks.Net.Protocol;

namespace Shadowsocks.Net.Benchmarks
{
    /// <summary>The client TCP codec encrypting one relay write's worth of upload data.</summary>
    [MemoryDiagnoser]
    public class TcpEncodeBenchmarks
    {
        [Params("aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-chacha20-poly1305")]
        public string Method { get; set; } = "";

        /// <summary>
        /// Bytes the relay hands to the codec per upload write: 16384 was TcpRelay's buffer;
        /// 65532 (4 classic chunks) and 65535 (one 2022 chunk) are whole-chunk sizes.
        /// </summary>
        [Params(16384, 65532, 65535, 65536)]
        public int WriteSize { get; set; }

        private ServerKey _key = null!;
        private TcpClientCodec _enc = null!;
        private PooledBufferWriter _out = null!;
        private byte[] _payload = null!;
        private byte[] _socksAddress = null!;

        [GlobalSetup]
        public void Setup()
        {
            _key = Keys.For(Method);
            _payload = new byte[WriteSize];
            new Random(1).NextBytes(_payload);
            _socksAddress = SocksAddress.Encode("example.com", 443);
            _out = new PooledBufferWriter(WriteSize * 2);
            _enc = new TcpClientCodec(_key);
            _enc.EncodeRequest(_socksAddress, ReadOnlySpan<byte>.Empty, _out);

        }

        /// <summary>Time per MiB is Mean × 1048576 / WriteSize.</summary>
        [Benchmark]
        public int Encode()
        {
            _out.Clear();
            _enc.EncodePayload(_payload, _out);
            return _out.WrittenCount;
        }
    }
}

namespace Shadowsocks.Net.Benchmarks
{
    /// <summary>
    /// The client TCP codec decrypting an 8 MiB download fed in 32 KiB socket reads, as
    /// ShadowsocksStream does. A response can only be decoded by the codec whose request it
    /// answers, so each iteration builds a new session outside the measured part.
    /// </summary>
    [MemoryDiagnoser]
    [InvocationCount(1, 1)]
    [MinIterationCount(30), MaxIterationCount(60)]
    public class TcpDecodeBenchmarks
    {
        private const int DownloadBytes = 8 << 20;

        [Params("aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-chacha20-poly1305")]
        public string Method { get; set; } = "";

        /// <summary>Socket read size: ShadowsocksStream read 32 KiB at a time, now 64 KiB.</summary>
        [Params(32768, 65536)]
        public int ReadSize { get; set; }

        private ServerKey _key = null!;
        private byte[] _chunk = null!;
        private byte[] _socksAddress = null!;
        private TcpClientCodec _client = null!;
        private byte[] _download = null!;
        private PooledBufferWriter _plain = null!;

        [GlobalSetup]
        public void Setup()
        {
            _key = Keys.For(Method);
            _chunk = new byte[65536];
            new Random(2).NextBytes(_chunk);
            _socksAddress = SocksAddress.Encode("example.com", 443);
            _plain = new PooledBufferWriter(ReadSize * 2);
        }

        [IterationSetup]
        public void NewSession()
        {
            _client?.Dispose();
            _client = new TcpClientCodec(_key);
            using var req = new PooledBufferWriter();
            _client.EncodeRequest(_socksAddress, ReadOnlySpan<byte>.Empty, req);
            using var server = new TcpServerCodec(_key);
            using var sink = new PooledBufferWriter();
            server.DecodeRequest(req.WrittenSpan, sink);
            using var resp = new PooledBufferWriter(DownloadBytes + 65536);
            for (int sent = 0; sent < DownloadBytes; sent += _chunk.Length) server.EncodeResponse(_chunk, resp);
            _download = resp.WrittenSpan.ToArray();
        }

        [Benchmark]
        public int Decode8MiB()
        {
            int total = 0;
            var data = _download.AsSpan();
            for (int off = 0; off < data.Length; off += ReadSize)
            {
                _plain.Clear();
                _client.DecodeResponse(data.Slice(off, Math.Min(ReadSize, data.Length - off)), _plain);
                total += _plain.WrittenCount;
            }
            if (total != DownloadBytes) throw new InvalidOperationException($"Decoded {total} bytes.");
            return total;
        }
    }
}
