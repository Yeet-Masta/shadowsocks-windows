using System;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Shadowsocks.Net.Crypto;
using static Shadowsocks.Net.Tests.Hex;

namespace Shadowsocks.Net.Tests
{
    /// <summary>
    /// Known-answer tests. Expected values were produced with independent implementations
    /// (Python hashlib/cryptography, the blake3 package and libsodium via PyNaCl), except the
    /// HChaCha20 vector which is from draft-irtf-cfrg-xchacha-03 section 2.2.1.
    /// </summary>
    [TestClass]
    public class CryptoVectorTests
    {
        private static readonly byte[] Key = Range(0, 32);
        private static readonly byte[] Nonce12 = Range(100, 12);
        private static readonly byte[] Nonce24 = Range(200, 24);
        private static readonly byte[] Plain = Encoding.ASCII.GetBytes("The quick brown fox jumps over the lazy dog");

        [TestMethod]
        public void EvpBytesToKey()
        {
            Assert.AreEqual("3858f62230ac3c915f300c664312c63f568378529614d22ddb49237d2f60bfdf", S(Kdf.EvpBytesToKey("foobar", 32)));
            Assert.AreEqual("3858f62230ac3c915f300c664312c63f", S(Kdf.EvpBytesToKey("foobar", 16)));
            Assert.AreEqual("12841e4ba5e37d2fbfc78458c6714ade0201471e53886ae9", S(Kdf.EvpBytesToKey("pässwörd", 24)));
        }

        [TestMethod]
        public void HkdfSha1SessionSubkey()
        {
            var sub = new byte[32];
            Kdf.SessionSubkey(Kdf.EvpBytesToKey("foobar", 32), Range(0, 32), sub);
            Assert.AreEqual("c4f0e9818348b2f30188d82b37a4cddc9f5ea531070ec67225160209faff573c", S(sub));
        }

        [TestMethod]
        public void Blake3()
        {
            var material = new byte[64];
            Key.CopyTo(material, 0);
            Range(0, 32).CopyTo(material, 32);
            var out32 = new byte[32];
            Kdf.Blake3DeriveKey(Kdf.Ss2022SessionSubkeyContext, material, out32);
            Assert.AreEqual("f13347c4d2bfa7841392e196863bc95caf554d8a793628e45ea8bbb1e24fcae1", S(out32));

            var sub16 = new byte[16];
            Kdf.Ss2022SessionSubkey(Range(0, 16), Range(0, 16), sub16);
            Assert.AreEqual("c9f0ab099fbde35a9cda88caa0369328", S(sub16));

            var sub32 = new byte[32];
            Kdf.Ss2022SessionSubkey(Key, Range(0, 32), sub32);
            CollectionAssert.AreEqual(out32, sub32);

            var h16 = new byte[16];
            Kdf.Blake3Hash(Key, h16);
            Assert.AreEqual("e528e95798037df410543d9f31e396ec", S(h16));
            var h32 = new byte[32];
            Kdf.Blake3Hash(Plain, h32);
            Assert.AreEqual("2f1514181aadccd913abd94cfa592701a5686ab23f8df1dff1b74710febc6d4a", S(h32));
        }

        [TestMethod]
        public void HChaCha20DraftVector()
        {
            var nonce = B("000000090000004a0000000031415927");
            var output = new byte[32];
            HChaCha20.Derive(Key, nonce, output);
            Assert.AreEqual("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc", S(output));
        }

        [TestMethod]
        [DataRow(16, "4e0a2b85aa77d199f01e3562e9bd45cc56e700dff8dcb02a874fdee1d980d787d2997248ea625eb1ee3740d6d93c0a82ac4290e4ff9b3090f90435")]
        [DataRow(24, "bd00de5c23da675bb8f180739585f59ebb3626ea90fc1c9ff26327bcd31cb834323127f3396f3d901afc04c81a467cd2b9c6c6b40b97361787c8c7")]
        [DataRow(32, "1c73bb46089c3ffd55423d9ab51204dd24ad7e2ae1199e02d4f1c33e9ed1853cfc8c60ac2d68e224999c1fa1ad44c9eb189d81f689f7f022d32061")]
        public void AesGcm(int keySize, string expected)
        {
            using var c = new AesGcmCipher(Key.AsSpan(0, keySize));
            CheckAead(c, Nonce12, expected);
        }

        private const string ChaChaExpected = "6079deeae9d01f3190fe770d9dfeb6b316a9ea14f52586ddb51f99c49f40ec87a2dc928cce403353fb80addaacc0cb341691f905c750c36bae836a";

        [TestMethod]
        public void ChaCha20Poly1305_Default()
        {
            using var c = new ChaCha20Poly1305Cipher(Key);
            CheckAead(c, Nonce12, ChaChaExpected);
        }

        [TestMethod]
        public void ChaCha20Poly1305_BouncyCastleFallback()
        {
            // The fallback used on Windows 10, where CNG has no ChaCha20-Poly1305.
            ChaCha20Poly1305Cipher.AllowNative = false;
            try
            {
                using var c = new ChaCha20Poly1305Cipher(Key);
                CheckAead(c, Nonce12, ChaChaExpected);
            }
            finally
            {
                ChaCha20Poly1305Cipher.AllowNative = true;
            }
        }

        [TestMethod]
        public void ChaCha20Poly1305_BouncyCastleFallbackKeepsKeyAcrossNonces()
        {
            // The managed cipher is keyed once and then only gets new nonces; every chunk must
            // still match the OS implementation, and decrypt after encrypt on one instance.
            if (!ChaCha20Poly1305Cipher.NativeAvailable) Assert.Inconclusive("No OS ChaCha20-Poly1305 to compare with.");
            ChaCha20Poly1305Cipher managed;
            ChaCha20Poly1305Cipher.AllowNative = false;
            try { managed = new ChaCha20Poly1305Cipher(Key); }
            finally { ChaCha20Poly1305Cipher.AllowNative = true; }
            using (managed)
            using (var native = new ChaCha20Poly1305Cipher(Key))
            {
                var nonce = new byte[12];
                for (int i = 0; i < 5; i++)
                {
                    var plain = new byte[i * 37 + 2];
                    new Random(i).NextBytes(plain);
                    var a = new byte[plain.Length + 16];
                    var b = new byte[plain.Length + 16];
                    managed.Encrypt(nonce, plain, a);
                    native.Encrypt(nonce, plain, b);
                    CollectionAssert.AreEqual(b, a, $"chunk {i}");
                    var back = new byte[plain.Length];
                    managed.Decrypt(nonce, a, back);
                    CollectionAssert.AreEqual(plain, back, $"chunk {i}");
                    nonce[0]++;
                }
            }
        }

        [TestMethod]
        public void XChaCha20Poly1305_MatchesLibsodium()
        {
            using var c = new XChaCha20Poly1305Cipher(Key);
            CheckAead(c, Nonce24, "2d004da433071505338b14c42fb451437ebbbdc7cdee47c150ce197986ccbe4c99d92448d1344330ccd3de1aa701f3eb9500dccb704f381acf2cab");
        }

        private static void CheckAead(AeadCipher c, byte[] nonce, string expected)
        {
            var ct = new byte[Plain.Length + 16];
            c.Encrypt(nonce, Plain, ct);
            Assert.AreEqual(expected, S(ct));

            var pt = new byte[Plain.Length];
            c.Decrypt(nonce, ct, pt);
            CollectionAssert.AreEqual(Plain, pt);

            for (int i = 0; i < ct.Length; i += 7)
            {
                var bad = (byte[])ct.Clone();
                bad[i] ^= 0x01;
                Assert.ThrowsExactly<AuthenticationFailedException>(() => c.Decrypt(nonce, bad, new byte[Plain.Length]), $"flip at {i}");
            }
        }

        [TestMethod]
        public void NonceIncrementIsLittleEndian()
        {
            var n = new byte[] { 0xff, 0xff, 0x00, 0x00 };
            Nonce.Increment(n);
            CollectionAssert.AreEqual(new byte[] { 0, 0, 1, 0 }, n);
            var max = new byte[] { 0xff, 0xff };
            Nonce.Increment(max);
            CollectionAssert.AreEqual(new byte[] { 0, 0 }, max);
        }

        [TestMethod]
        public void ServerKeyParsing()
        {
            var k = ServerKey.Create("aes-256-gcm", "foobar");
            Assert.AreEqual("3858f62230ac3c915f300c664312c63f568378529614d22ddb49237d2f60bfdf", S(k.Key));

            string psk = Convert.ToBase64String(Range(1, 32));
            var k2 = ServerKey.Create("2022-blake3-aes-256-gcm", psk);
            CollectionAssert.AreEqual(Range(1, 32), k2.Key);
            Assert.AreEqual(0, k2.IdentityKeys.Count);

            string ipsk = Convert.ToBase64String(Range(50, 32));
            var k3 = ServerKey.Create("2022-blake3-aes-256-gcm", ipsk + ":" + psk);
            CollectionAssert.AreEqual(Range(1, 32), k3.Key);
            CollectionAssert.AreEqual(Range(50, 32), k3.IdentityKeys[0]);

            Assert.IsNotNull(ServerKey.Validate("2022-blake3-aes-128-gcm", psk), "32-byte key for a 16-byte method");
            Assert.IsNotNull(ServerKey.Validate("2022-blake3-aes-256-gcm", "not a key"));
            Assert.IsNotNull(ServerKey.Validate("2022-blake3-chacha20-poly1305", ipsk + ":" + psk), "chacha has no identity headers");
            Assert.IsNotNull(ServerKey.Validate("rc4-md5", "x"));
            Assert.IsNull(ServerKey.Validate("chacha20-ietf-poly1305", "anything"));
            Assert.IsNull(ServerKey.Validate("2022-blake3-chacha20-poly1305", psk));

            foreach (var m in new[] { "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305", "aes-128-gcm" })
                Assert.IsNull(ServerKey.Validate(m, ServerKey.GeneratePassword(m)), m);
        }
    }
}
