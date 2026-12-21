using System;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;

namespace Shadowsocks.Net.Crypto
{
    public static class Kdf
    {
        private static readonly byte[] SsSubkeyInfo = Encoding.ASCII.GetBytes("ss-subkey");
        public const string Ss2022SessionSubkeyContext = "shadowsocks 2022 session subkey";
        public const string Ss2022IdentitySubkeyContext = "shadowsocks 2022 identity subkey";

        /// <summary>OpenSSL EVP_BytesToKey with MD5 and no salt, as used by classic Shadowsocks.</summary>
        public static byte[] EvpBytesToKey(string password, int keyLength)
        {
            byte[] pass = Encoding.UTF8.GetBytes(password);
            byte[] key = new byte[keyLength];
            byte[] prev = Array.Empty<byte>();
            int offset = 0;
            while (offset < keyLength)
            {
                byte[] input = new byte[prev.Length + pass.Length];
                prev.CopyTo(input, 0);
                pass.CopyTo(input, prev.Length);
                prev = MD5.HashData(input);
                int n = Math.Min(prev.Length, keyLength - offset);
                Array.Copy(prev, 0, key, offset, n);
                offset += n;
            }
            return key;
        }

        /// <summary>Classic AEAD session subkey: HKDF-SHA1(key, salt, "ss-subkey").</summary>
        public static void SessionSubkey(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt, Span<byte> subkey) =>
            HKDF.DeriveKey(HashAlgorithmName.SHA1, masterKey, subkey, salt, SsSubkeyInfo);

        /// <summary>BLAKE3 derive_key(context, material), output length = output.Length.</summary>
        public static void Blake3DeriveKey(string context, ReadOnlySpan<byte> material, Span<byte> output)
        {
            var d = new Blake3Digest(output.Length * 8);
            d.Init(Blake3Parameters.Context(Encoding.UTF8.GetBytes(context)));
            d.BlockUpdate(material);
            d.OutputFinal(output);
        }

        /// <summary>BLAKE3 hash (regular mode).</summary>
        public static void Blake3Hash(ReadOnlySpan<byte> input, Span<byte> output)
        {
            var d = new Blake3Digest(Math.Max(32, output.Length) * 8);
            d.Init(new Blake3Parameters());
            d.BlockUpdate(input);
            if (output.Length >= 32)
            {
                d.OutputFinal(output);
            }
            else
            {
                Span<byte> full = stackalloc byte[32];
                d.OutputFinal(full);
                full.Slice(0, output.Length).CopyTo(output);
            }
        }

        /// <summary>Shadowsocks 2022 session subkey: BLAKE3 derive_key("shadowsocks 2022 session subkey", psk || salt).</summary>
        public static void Ss2022SessionSubkey(ReadOnlySpan<byte> psk, ReadOnlySpan<byte> salt, Span<byte> subkey)
        {
            Span<byte> material = stackalloc byte[psk.Length + salt.Length];
            psk.CopyTo(material);
            salt.CopyTo(material.Slice(psk.Length));
            Blake3DeriveKey(Ss2022SessionSubkeyContext, material, subkey.Slice(0, psk.Length));
            CryptographicOperations.ZeroMemory(material);
        }
    }

    internal static class Nonce
    {
        /// <summary>Increments a little-endian counter in place (libsodium sodium_increment).</summary>
        public static void Increment(Span<byte> nonce)
        {
            for (int i = 0; i < nonce.Length; i++)
            {
                if (++nonce[i] != 0) return;
            }
        }
    }
}
