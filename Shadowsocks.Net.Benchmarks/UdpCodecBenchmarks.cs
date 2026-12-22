using System;
using BenchmarkDotNet.Attributes;
using Shadowsocks.Net.Crypto;
using Shadowsocks.Net.Protocol;

namespace Shadowsocks.Net.Benchmarks
{
    internal static class UdpPayload
    {
        public static byte[] Create()
        {
            var addr = SocksAddress.Encode("203.0.113.7", 53);
            var p = new byte[addr.Length + 1200];
            addr.CopyTo(p, 0);
            new Random(4).NextBytes(p.AsSpan(addr.Length));
            return p;
        }
    }

    /// <summary>Encrypting one 1200-byte datagram to the server. "+2eih" adds two SIP022 identity headers.</summary>
    [MemoryDiagnoser]
    public class UdpEncryptBenchmarks
    {
        [Params("aes-256-gcm", "chacha20-ietf-poly1305", "2022-blake3-aes-256-gcm", "2022-blake3-aes-256-gcm+2eih", "2022-blake3-chacha20-poly1305")]
        public string Method { get; set; } = "";

        private UdpClientCodec _client = null!;
        private byte[] _request = null!;
        private byte[] _packet = null!;

        [GlobalSetup]
        public void Setup()
        {
            var key = Method.EndsWith("+2eih", StringComparison.Ordinal)
                ? Keys.WithIdentities(Method.Substring(0, Method.Length - 5), 2)
                : Keys.For(Method);
            _client = new UdpClientCodec(key);
            _request = UdpPayload.Create();
            _packet = new byte[_request.Length + UdpClientCodec.MaxOverhead + 64];
        }

        [Benchmark]
        public int Encrypt() => _client.Encrypt(_request, _packet);
    }

    /// <summary>
    /// Decrypting one 1200-byte reply. Shadowsocks 2022 rejects a replayed packet id, so for the
    /// 2022 methods each call first has the in-process test server encrypt a fresh reply; the
    /// ServerEncrypt benchmark measures that part on its own.
    /// </summary>
    [MemoryDiagnoser]
    public class UdpDecryptBenchmarks
    {
        [Params("aes-256-gcm", "chacha20-ietf-poly1305", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305")]
        public string Method { get; set; } = "";

        private ServerKey _key = null!;
        private UdpClientCodec _client = null!;
        private UdpServerCodec _server = null!;
        private byte[] _request = null!;
        private byte[] _reply = null!;
        private byte[] _out = null!;
        private int _replyLength;

        [GlobalSetup]
        public void Setup()
        {
            _key = Keys.For(Method);
            _client = new UdpClientCodec(_key);
            _server = new UdpServerCodec(_key);
            _request = UdpPayload.Create();
            _reply = new byte[_request.Length + UdpClientCodec.MaxOverhead + 64];
            _out = new byte[_reply.Length];
            int n = _client.Encrypt(_request, _reply);
            _server.DecryptRequest(_reply.AsSpan(0, n), _out);
            _replyLength = _server.EncryptResponse(_request, _reply);
        }

        private bool Is2022 => _key.Cipher.Family == CipherFamily.Aead2022;

        [Benchmark]
        public int Decrypt()
        {
            if (Is2022) _replyLength = _server.EncryptResponse(_request, _reply);
            return _client.Decrypt(_reply.AsSpan(0, _replyLength), _out);
        }

        [Benchmark]
        public int ServerEncrypt() => Is2022 ? _server.EncryptResponse(_request, _reply) : 0;
    }
}
