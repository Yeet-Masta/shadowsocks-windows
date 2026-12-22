using System;
using System.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Shadowsocks.Net.Crypto;
using Shadowsocks.Net.Protocol;

namespace Shadowsocks.Net.Tests
{
    [TestClass]
    public class UdpCodecTests
    {
        private static byte[] Datagram(string host, int port, int payload)
        {
            var addr = SocksAddress.Encode(host, port);
            var data = new byte[addr.Length + payload];
            addr.CopyTo(data, 0);
            new Random(payload).NextBytes(data.AsSpan(addr.Length));
            return data;
        }

        [TestMethod]
        public void OverheadCoversEveryIdentityHeader()
        {
            // Ten identity PSKs plus the user PSK: more than MaxOverhead alone allows for.
            var psks = Enumerable.Range(1, 11).Select(i => Convert.ToBase64String(Enumerable.Repeat((byte)i, 16).ToArray()));
            var key = ServerKey.Create("2022-blake3-aes-128-gcm", string.Join(":", psks));
            using var client = new UdpClientCodec(key);
            Assert.IsTrue(client.Overhead > UdpClientCodec.MaxOverhead);
            var dgram = Datagram("8.8.8.8", 53, 1200);
            var output = new byte[dgram.Length + client.Overhead];
            int n = client.Encrypt(dgram, output);
            Assert.IsTrue(n > dgram.Length + UdpClientCodec.MaxOverhead, "test should exceed the fixed bound");
            Assert.IsTrue(n <= output.Length);
        }

        [TestMethod]
        [DynamicData(nameof(Methods.AllRows), typeof(Methods))]
        public void RoundTrip(string method)
        {
            var key = ServerKey.Create(method, Methods.Password(method));
            using var client = new UdpClientCodec(key);
            using var server = new UdpServerCodec(key);
            foreach (int size in new[] { 0, 1, 512, 1400, 60000 })
            {
                var dgram = Datagram("8.8.8.8", 53, size);
                var wire = new byte[dgram.Length + UdpClientCodec.MaxOverhead];
                int n = client.Encrypt(dgram, wire);
                var plain = new byte[n];
                int m = server.DecryptRequest(wire.AsSpan(0, n), plain);
                CollectionAssert.AreEqual(dgram, plain.AsSpan(0, m).ToArray());

                var reply = Datagram("8.8.8.8", 53, size + 3);
                var back = new byte[reply.Length + UdpClientCodec.MaxOverhead];
                int k = server.EncryptResponse(reply, back);
                var got = new byte[k];
                int g = client.Decrypt(back.AsSpan(0, k), got);
                CollectionAssert.AreEqual(reply, got.AsSpan(0, g).ToArray());
            }
        }

        [TestMethod]
        [DataRow("2022-blake3-aes-128-gcm")]
        [DataRow("2022-blake3-chacha20-poly1305")]
        public void Ss2022RejectsReplayedReply(string method)
        {
            var key = ServerKey.Create(method, Methods.Password(method));
            using var client = new UdpClientCodec(key);
            using var server = new UdpServerCodec(key);
            var dgram = Datagram("1.1.1.1", 53, 10);
            var wire = new byte[200];
            int n = client.Encrypt(dgram, wire);
            server.DecryptRequest(wire.AsSpan(0, n), new byte[200]);
            var back = new byte[200];
            int k = server.EncryptResponse(dgram, back);
            client.Decrypt(back.AsSpan(0, k), new byte[200]);
            Assert.ThrowsExactly<ProtocolException>(() => client.Decrypt(back.AsSpan(0, k), new byte[200]));
        }

        [TestMethod]
        [DynamicData(nameof(Methods.Encrypted), typeof(Methods))]
        public void TamperedReplyIsRejected(string method)
        {
            var key = ServerKey.Create(method, Methods.Password(method));
            using var client = new UdpClientCodec(key);
            using var server = new UdpServerCodec(key);
            var dgram = Datagram("1.1.1.1", 53, 10);
            var wire = new byte[200];
            int n = client.Encrypt(dgram, wire);
            server.DecryptRequest(wire.AsSpan(0, n), new byte[200]);
            var back = new byte[200];
            int k = server.EncryptResponse(dgram, back);
            back[k - 3] ^= 1;
            Assert.ThrowsExactly<AuthenticationFailedException>(() => client.Decrypt(back.AsSpan(0, k), new byte[200]));
        }

        [TestMethod]
        public void ReplayWindow()
        {
            var w = new Shadowsocks.Net.Protocol.ReplayWindow();
            Assert.IsTrue(w.Check(5));
            Assert.IsFalse(w.Check(5));
            Assert.IsTrue(w.Check(3));
            Assert.IsTrue(w.Check(2000));
            Assert.IsFalse(w.Check(3), "too old after window moved");
            Assert.IsTrue(w.Check(1999));
            Assert.IsFalse(w.Check(1999));
            Assert.IsTrue(w.Check(2001));
        }
    }
}
