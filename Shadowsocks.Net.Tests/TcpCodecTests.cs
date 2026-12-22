using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Shadowsocks.Net.Crypto;
using Shadowsocks.Net.Protocol;

namespace Shadowsocks.Net.Tests
{
    [TestClass]
    public class TcpCodecTests
    {
        private static readonly Random Rng = new Random(1234);

        private static byte[] RandomBytes(int n)
        {
            var b = new byte[n];
            Rng.NextBytes(b);
            return b;
        }

        /// <summary>Feeds <paramref name="data"/> to <paramref name="sink"/> in random-sized pieces.</summary>
        private static void Fragmented(byte[] data, Action<byte[]> sink, int maxPiece)
        {
            int i = 0;
            while (i < data.Length)
            {
                int n = Math.Min(data.Length - i, Rng.Next(1, maxPiece + 1));
                sink(data.AsSpan(i, n).ToArray());
                i += n;
            }
        }

        [TestMethod]
        [DynamicData(nameof(Methods.Encrypted), typeof(Methods))]
        public void ResponseSplitAtEveryOffset(string method)
        {
            // Whole frames are decrypted straight from each read and only a frame split across
            // reads is buffered, so cut the response in two (and in three) at every offset.
            var key = ServerKey.Create(method, Methods.Password(method));
            byte[][] replies = { RandomBytes(40), RandomBytes(0), RandomBytes(3), RandomBytes(90) };
            byte[] expected = replies.SelectMany(r => r).ToArray();
            for (int cut = 0; cut < 600; cut++)
            {
                using var client = new TcpClientCodec(key);
                using var server = new TcpServerCodec(key);
                using var wire = new PooledBufferWriter();
                client.EncodeRequest(SocksAddress.Encode("example.com", 443), new byte[] { 1 }, wire);
                using (var sink = new PooledBufferWriter()) server.DecodeRequest(wire.WrittenSpan, sink);
                using var back = new PooledBufferWriter();
                foreach (var r in replies) server.EncodeResponse(r, back);
                byte[] data = back.WrittenSpan.ToArray();
                if (cut > data.Length) break;

                using var got = new PooledBufferWriter();
                int second = Math.Min(data.Length, cut + 1 + cut % 23);
                client.DecodeResponse(data.AsSpan(0, cut), got);
                client.DecodeResponse(data.AsSpan(cut, second - cut), got);
                client.DecodeResponse(data.AsSpan(second), got);
                CollectionAssert.AreEqual(expected, got.WrittenSpan.ToArray(), $"{method} cut at {cut}/{second}");
                Assert.IsFalse(client.HasPartialInput);
            }
        }

        [TestMethod]
        [DynamicData(nameof(Methods.AllRows), typeof(Methods))]
        public void RoundTrip(string method)
        {
            var key = ServerKey.Create(method, Methods.Password(method));
            foreach (int initialSize in new[] { 0, 1, 100, 20000, 70000 })
            {
                foreach (int maxPiece in new[] { 1, 7, 4096, 1 << 20 })
                {
                    if (maxPiece == 1 && initialSize > 100) continue; // keep the test fast
                    using var client = new TcpClientCodec(key);
                    using var server = new TcpServerCodec(key);

                    byte[] initial = RandomBytes(initialSize);
                    byte[] more = RandomBytes(initialSize / 2 + 3);
                    using var wire = new PooledBufferWriter();
                    client.EncodeRequest(SocksAddress.Encode("example.com", 443), initial, wire);
                    client.EncodePayload(more, wire);

                    using var received = new PooledBufferWriter();
                    Fragmented(wire.WrittenSpan.ToArray(), p => server.DecodeRequest(p, received), maxPiece);
                    Assert.AreEqual("example.com", server.TargetHost);
                    Assert.AreEqual(443, server.TargetPort);
                    CollectionAssert.AreEqual(initial.Concat(more).ToArray(), received.WrittenSpan.ToArray(), $"{method} {initialSize}/{maxPiece}");

                    byte[] reply1 = RandomBytes(initialSize + 1);
                    byte[] reply2 = RandomBytes(5000);
                    using var back = new PooledBufferWriter();
                    server.EncodeResponse(reply1, back);
                    server.EncodeResponse(reply2, back);
                    using var got = new PooledBufferWriter();
                    Fragmented(back.WrittenSpan.ToArray(), p => client.DecodeResponse(p, got), maxPiece);
                    CollectionAssert.AreEqual(reply1.Concat(reply2).ToArray(), got.WrittenSpan.ToArray());
                    Assert.IsFalse(client.HasPartialInput);
                }
            }
        }

        [TestMethod]
        [DynamicData(nameof(Methods.Encrypted), typeof(Methods))]
        public void WrongPasswordIsRejected(string method)
        {
            var key = ServerKey.Create(method, Methods.Password(method));
            string other = method.StartsWith("2022-")
                ? Convert.ToBase64String(Hex.Range(99, CipherInfo.Get(method).KeySize))
                : "other password";
            using var client = new TcpClientCodec(key);
            using var server = new TcpServerCodec(ServerKey.Create(method, other));
            using var wire = new PooledBufferWriter();
            client.EncodeRequest(SocksAddress.Encode("1.2.3.4", 80), new byte[10], wire);
            Assert.ThrowsExactly<AuthenticationFailedException>(() => server.DecodeRequest(wire.WrittenSpan, new PooledBufferWriter()));
        }

        [TestMethod]
        [DynamicData(nameof(Methods.Encrypted), typeof(Methods))]
        public void TamperedResponseIsRejected(string method)
        {
            var key = ServerKey.Create(method, Methods.Password(method));
            using var client = new TcpClientCodec(key);
            using var server = new TcpServerCodec(key);
            using var wire = new PooledBufferWriter();
            client.EncodeRequest(SocksAddress.Encode("::1", 80), new byte[10], wire);
            server.DecodeRequest(wire.WrittenSpan, new PooledBufferWriter());
            using var back = new PooledBufferWriter();
            server.EncodeResponse(new byte[100], back);
            byte[] bytes = back.WrittenSpan.ToArray();
            bytes[bytes.Length - 1] ^= 0x80;
            Assert.ThrowsExactly<AuthenticationFailedException>(() => client.DecodeResponse(bytes, new PooledBufferWriter()));
        }

        [TestMethod]
        public void Ss2022RejectsResponseForAnotherRequest()
        {
            string method = "2022-blake3-aes-128-gcm";
            var key = ServerKey.Create(method, Methods.Password(method));
            using var clientA = new TcpClientCodec(key);
            using var clientB = new TcpClientCodec(key);
            using var server = new TcpServerCodec(key);
            using var wire = new PooledBufferWriter();
            clientA.EncodeRequest(SocksAddress.Encode("a.example", 1), Array.Empty<byte>(), wire);
            server.DecodeRequest(wire.WrittenSpan, new PooledBufferWriter());
            wire.Clear();
            clientB.EncodeRequest(SocksAddress.Encode("a.example", 1), Array.Empty<byte>(), wire);
            using var back = new PooledBufferWriter();
            server.EncodeResponse(new byte[1], back);
            // A response bound to A's salt must not be accepted by B (stops replayed responses).
            Assert.ThrowsExactly<ProtocolException>(() => clientB.DecodeResponse(back.WrittenSpan, new PooledBufferWriter()));
        }

        [TestMethod]
        public void Ss2022RejectsStaleTimestamp()
        {
            string method = "2022-blake3-chacha20-poly1305";
            var key = ServerKey.Create(method, Methods.Password(method));
            var old = Ss2022.Clock;
            try
            {
                using var client = new TcpClientCodec(key);
                using var wire = new PooledBufferWriter();
                Ss2022.Clock = () => old() - 60;
                client.EncodeRequest(SocksAddress.Encode("a.example", 1), new byte[3], wire);
                Ss2022.Clock = old;
                using var server = new TcpServerCodec(key);
                Assert.ThrowsExactly<ProtocolException>(() => server.DecodeRequest(wire.WrittenSpan, new PooledBufferWriter()));
            }
            finally
            {
                Ss2022.Clock = old;
            }
        }

        [TestMethod]
        public void Ss2022EmptyRequestIsPadded()
        {
            string method = "2022-blake3-aes-256-gcm";
            var key = ServerKey.Create(method, Methods.Password(method));
            var sizes = new HashSet<int>();
            for (int i = 0; i < 20; i++)
            {
                using var client = new TcpClientCodec(key);
                using var wire = new PooledBufferWriter();
                client.EncodeRequest(SocksAddress.Encode("a.example", 1), Array.Empty<byte>(), wire);
                sizes.Add(wire.WrittenCount);
                using var server = new TcpServerCodec(key);
                using var got = new PooledBufferWriter();
                server.DecodeRequest(wire.WrittenSpan, got);
                Assert.AreEqual(0, got.WrittenCount);
                Assert.IsTrue(server.HeaderReceived);
            }
            Assert.IsTrue(sizes.Count > 1, "padding length should vary");
        }

        [TestMethod]
        public void ClassicChunkLengthLimitEnforced()
        {
            // A classic AEAD chunk length above 0x3FFF is a protocol violation.
            var key = ServerKey.Create("aes-128-gcm", "x");
            using var client = new TcpClientCodec(key);
            using var server = new TcpServerCodec(key);
            using var wire = new PooledBufferWriter();
            client.EncodeRequest(SocksAddress.Encode("h", 1), new byte[1], wire);
            server.DecodeRequest(wire.WrittenSpan, new PooledBufferWriter());

            // Hand-craft a response with an oversized length field.
            var salt = new byte[16];
            var sub = new byte[16];
            Kdf.SessionSubkey(key.Key, salt, sub);
            using var c = new AesGcmCipher(sub);
            var len = new byte[] { 0x40, 0x00 };
            var enc = new byte[18];
            c.Encrypt(new byte[12], len, enc);
            using var fresh = new TcpClientCodec(key);
            fresh.EncodeRequest(SocksAddress.Encode("h", 1), new byte[1], new PooledBufferWriter());
            Assert.ThrowsExactly<ProtocolException>(() => fresh.DecodeResponse(salt.Concat(enc).ToArray(), new PooledBufferWriter()));
        }

        [TestMethod]
        public void IdentityHeadersAddSixteenBytesPerIdentityKey()
        {
            string method = "2022-blake3-aes-256-gcm";
            string upsk = Methods.Password(method);
            string ipsk = Convert.ToBase64String(Hex.Range(77, 32));
            using var single = new TcpClientCodec(ServerKey.Create(method, upsk));
            using var multi = new TcpClientCodec(ServerKey.Create(method, ipsk + ":" + upsk));
            var a = new PooledBufferWriter();
            var b = new PooledBufferWriter();
            single.EncodeRequest(SocksAddress.Encode("h", 1), new byte[5], a);
            multi.EncodeRequest(SocksAddress.Encode("h", 1), new byte[5], b);
            Assert.AreEqual(a.WrittenCount + 16, b.WrittenCount);
        }

        [TestMethod]
        public void SocksAddressEncoding()
        {
            CollectionAssert.AreEqual(new byte[] { 1, 127, 0, 0, 1, 0, 80 }, SocksAddress.Encode("127.0.0.1", 80));
            var v6 = SocksAddress.Encode("[::1]", 443);
            Assert.AreEqual(19, v6.Length);
            Assert.AreEqual(4, v6[0]);
            var dn = SocksAddress.Encode("example.com", 8080);
            Assert.AreEqual(3, dn[0]);
            Assert.AreEqual(11, dn[1]);
            var (h, p) = SocksAddress.Parse(dn, out int n);
            Assert.AreEqual(("example.com", 8080, dn.Length), (h, p, n));
            Assert.AreEqual(0, SocksAddress.GetLength(dn.AsSpan(0, 5)));
            Assert.ThrowsExactly<ProtocolException>(() => SocksAddress.GetLength(new byte[] { 9, 0, 0 }));
            Assert.ThrowsExactly<ArgumentException>(() => SocksAddress.Encode(new string('a', 256), 1));
        }
    }
}
