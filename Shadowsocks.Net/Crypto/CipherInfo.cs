using System;
using System.Collections.Generic;
using System.Linq;

namespace Shadowsocks.Net.Crypto
{
    public enum CipherFamily
    {
        /// <summary>"none"/"plain": no encryption. Only useful behind a plugin that encrypts.</summary>
        Plain,
        /// <summary>SIP004 AEAD ciphers with EVP_BytesToKey + HKDF-SHA1.</summary>
        Aead,
        /// <summary>SIP022 Shadowsocks 2022 (2022-blake3-*).</summary>
        Aead2022,
    }

    public sealed class CipherInfo
    {
        private readonly Func<byte[], AeadCipher>? _factory;
        private readonly Func<byte[], AeadCipher>? _udp2022Factory;

        public string Name { get; }
        public CipherFamily Family { get; }
        public int KeySize { get; }
        public int SaltSize { get; }
        public int NonceSize { get; }
        /// <summary>True for the AES-based 2022 methods (which use AES-ECB header encryption and identity headers).</summary>
        public bool Is2022Aes { get; }

        private CipherInfo(string name, CipherFamily family, int keySize, int nonceSize,
            Func<byte[], AeadCipher>? factory, Func<byte[], AeadCipher>? udp2022Factory = null, bool is2022Aes = false)
        {
            Name = name;
            Family = family;
            KeySize = keySize;
            SaltSize = keySize;
            NonceSize = nonceSize;
            _factory = factory;
            _udp2022Factory = udp2022Factory;
            Is2022Aes = is2022Aes;
        }

        public AeadCipher CreateCipher(byte[] key) =>
            (_factory ?? throw new InvalidOperationException($"{Name} has no cipher."))(key);

        /// <summary>Shadowsocks 2022 ChaCha UDP uses XChaCha20-Poly1305 keyed directly with the PSK.</summary>
        internal AeadCipher CreateUdp2022Cipher(byte[] key) =>
            (_udp2022Factory ?? throw new InvalidOperationException($"{Name} has no 2022 UDP cipher."))(key);

        private static readonly Dictionary<string, CipherInfo> All = new[]
        {
            new CipherInfo("none", CipherFamily.Plain, 0, 0, null),
            new CipherInfo("plain", CipherFamily.Plain, 0, 0, null),
            new CipherInfo("aes-128-gcm", CipherFamily.Aead, 16, 12, k => new AesGcmCipher(k)),
            new CipherInfo("aes-192-gcm", CipherFamily.Aead, 24, 12, k => new AesGcmCipher(k)),
            new CipherInfo("aes-256-gcm", CipherFamily.Aead, 32, 12, k => new AesGcmCipher(k)),
            new CipherInfo("chacha20-ietf-poly1305", CipherFamily.Aead, 32, 12, k => new ChaCha20Poly1305Cipher(k)),
            new CipherInfo("xchacha20-ietf-poly1305", CipherFamily.Aead, 32, 24, k => new XChaCha20Poly1305Cipher(k)),
            new CipherInfo("2022-blake3-aes-128-gcm", CipherFamily.Aead2022, 16, 12, k => new AesGcmCipher(k), null, true),
            new CipherInfo("2022-blake3-aes-256-gcm", CipherFamily.Aead2022, 32, 12, k => new AesGcmCipher(k), null, true),
            new CipherInfo("2022-blake3-chacha20-poly1305", CipherFamily.Aead2022, 32, 12,
                k => new ChaCha20Poly1305Cipher(k), k => new XChaCha20Poly1305Cipher(k)),
        }.ToDictionary(c => c.Name, StringComparer.OrdinalIgnoreCase);

        public static IReadOnlyCollection<string> Names => All.Keys;

        public static bool TryGet(string? name, out CipherInfo info)
        {
            if (name != null && All.TryGetValue(name.Trim(), out var found))
            {
                info = found;
                return true;
            }
            info = null!;
            return false;
        }

        public static CipherInfo Get(string name) =>
            TryGet(name, out var info) ? info : throw new NotSupportedException($"Unsupported encryption method: {name}");
    }

    /// <summary>
    /// The key material for one server: the master key for classic AEAD, or the PSK list for
    /// Shadowsocks 2022 (identity PSKs first, user PSK last, separated by ':').
    /// </summary>
    public sealed class ServerKey
    {
        public CipherInfo Cipher { get; }
        /// <summary>Classic AEAD master key; for 2022 this is the user PSK (the last one).</summary>
        public byte[] Key { get; }
        /// <summary>2022 identity PSKs (empty unless the server uses multi-user identity headers).</summary>
        public IReadOnlyList<byte[]> IdentityKeys { get; }

        private ServerKey(CipherInfo cipher, byte[] key, IReadOnlyList<byte[]> identityKeys)
        {
            Cipher = cipher;
            Key = key;
            IdentityKeys = identityKeys;
        }

        public static ServerKey Create(string method, string password)
        {
            var cipher = CipherInfo.Get(method);
            password ??= "";
            switch (cipher.Family)
            {
                case CipherFamily.Plain:
                    return new ServerKey(cipher, Array.Empty<byte>(), Array.Empty<byte[]>());
                case CipherFamily.Aead:
                    return new ServerKey(cipher, Kdf.EvpBytesToKey(password, cipher.KeySize), Array.Empty<byte[]>());
                default:
                    var parts = password.Split(':');
                    var keys = parts.Select(p => Decode2022Key(cipher, p)).ToList();
                    if (keys.Count > 1 && !cipher.Is2022Aes)
                        throw new FormatException($"{cipher.Name} does not support multi-user identity keys (iPSK:uPSK).");
                    return new ServerKey(cipher, keys[keys.Count - 1], keys.Take(keys.Count - 1).ToArray());
            }
        }

        private static byte[] Decode2022Key(CipherInfo cipher, string text)
        {
            byte[] key;
            try
            {
                key = Convert.FromBase64String(text.Trim());
            }
            catch (FormatException)
            {
                throw new FormatException(
                    $"{cipher.Name} needs a base64-encoded {cipher.KeySize}-byte key as the password, not a passphrase.");
            }
            if (key.Length != cipher.KeySize)
                throw new FormatException($"{cipher.Name} needs a {cipher.KeySize}-byte key, but the password decodes to {key.Length} bytes.");
            return key;
        }

        /// <summary>Checks a password for a method without keeping the key. Returns null if valid, else an error message.</summary>
        public static string? Validate(string method, string password)
        {
            try
            {
                Create(method, password);
                return null;
            }
            catch (Exception e) when (e is FormatException || e is NotSupportedException)
            {
                return e.Message;
            }
        }

        /// <summary>Generates a random password suitable for the method (base64 key for 2022 methods).</summary>
        public static string GeneratePassword(string method)
        {
            var cipher = CipherInfo.Get(method);
            int bytes = cipher.Family == CipherFamily.Aead2022 ? cipher.KeySize : 24;
            byte[] raw = System.Security.Cryptography.RandomNumberGenerator.GetBytes(bytes);
            return Convert.ToBase64String(raw);
        }
    }
}
