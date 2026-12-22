using System;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using BcChaCha20Poly1305 = Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305;

namespace Shadowsocks.Net.Crypto
{
    /// <summary>
    /// An AEAD cipher bound to one key. Output of <see cref="Encrypt"/> is ciphertext followed
    /// by a 16-byte tag, as on the Shadowsocks wire.
    /// </summary>
    public abstract class AeadCipher : IDisposable
    {
        public const int TagSize = 16;

        public abstract int NonceSize { get; }

        /// <summary>Encrypts <paramref name="plaintext"/> into <paramref name="output"/> (plaintext.Length + 16 bytes).</summary>
        public abstract void Encrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> output);

        /// <summary>
        /// Decrypts and authenticates <paramref name="input"/> (ciphertext + tag) into
        /// <paramref name="plaintext"/> (input.Length - 16 bytes). Throws
        /// <see cref="AuthenticationFailedException"/> if the tag does not verify.
        /// </summary>
        public abstract void Decrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> input, Span<byte> plaintext);

        public virtual void Dispose() { }

        protected static void CheckLengths(ReadOnlySpan<byte> nonce, int nonceSize, int inLen, int outLen, int expectedOut)
        {
            if (nonce.Length != nonceSize) throw new ArgumentException($"Nonce must be {nonceSize} bytes.", nameof(nonce));
            if (outLen < expectedOut) throw new ArgumentException("Output buffer too small.");
            if (inLen < 0) throw new ArgumentException("Input too short.");
        }
    }

    /// <summary>Thrown when an AEAD tag does not verify (wrong key, corruption or tampering).</summary>
    public sealed class AuthenticationFailedException : CryptographicException
    {
        public AuthenticationFailedException() : base("AEAD authentication failed.") { }
        public AuthenticationFailedException(Exception inner) : base("AEAD authentication failed.", inner) { }
    }

    public sealed class AesGcmCipher : AeadCipher
    {
        private readonly AesGcm _aes;

        public AesGcmCipher(ReadOnlySpan<byte> key)
        {
            if (key.Length != 16 && key.Length != 24 && key.Length != 32)
                throw new ArgumentException("AES-GCM key must be 16, 24 or 32 bytes.", nameof(key));
            _aes = new AesGcm(key, TagSize);
        }

        public override int NonceSize => 12;

        public override void Encrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> output)
        {
            CheckLengths(nonce, 12, plaintext.Length, output.Length, plaintext.Length + TagSize);
            _aes.Encrypt(nonce, plaintext, output.Slice(0, plaintext.Length), output.Slice(plaintext.Length, TagSize));
        }

        public override void Decrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> input, Span<byte> plaintext)
        {
            int len = input.Length - TagSize;
            CheckLengths(nonce, 12, len, plaintext.Length, len);
            try
            {
                _aes.Decrypt(nonce, input.Slice(0, len), input.Slice(len, TagSize), plaintext.Slice(0, len));
            }
            catch (CryptographicException e)
            {
                throw new AuthenticationFailedException(e);
            }
        }

        public override void Dispose() => _aes.Dispose();
    }

    /// <summary>
    /// ChaCha20-Poly1305 (RFC 8439). Uses the OS implementation when present; Windows only
    /// has it from build 20142 (so not on Windows 10), where BouncyCastle is used instead.
    /// </summary>
    public sealed class ChaCha20Poly1305Cipher : AeadCipher
    {
        private readonly System.Security.Cryptography.ChaCha20Poly1305? _native;
        private readonly BcChaCha20Poly1305? _bc;
        private readonly KeyParameter? _bcKey;
        private bool _bcKeyed;

        /// <summary>Set to false to force the managed BouncyCastle implementation (used by tests).</summary>
        internal static bool AllowNative = true;

        public static bool NativeAvailable => System.Security.Cryptography.ChaCha20Poly1305.IsSupported;

        public ChaCha20Poly1305Cipher(ReadOnlySpan<byte> key)
        {
            if (key.Length != 32) throw new ArgumentException("ChaCha20-Poly1305 key must be 32 bytes.", nameof(key));
            if (AllowNative && NativeAvailable)
            {
                _native = new System.Security.Cryptography.ChaCha20Poly1305(key);
            }
            else
            {
                _bc = new BcChaCha20Poly1305();
                _bcKey = new KeyParameter(key);
            }
        }

        public override int NonceSize => 12;

        public override void Encrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> output)
        {
            CheckLengths(nonce, 12, plaintext.Length, output.Length, plaintext.Length + TagSize);
            if (_native != null)
            {
                _native.Encrypt(nonce, plaintext, output.Slice(0, plaintext.Length), output.Slice(plaintext.Length, TagSize));
                return;
            }
            BcInit(true, nonce);
            int n = _bc!.ProcessBytes(plaintext, output);
            _bc.DoFinal(output.Slice(n));
        }

        public override void Decrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> input, Span<byte> plaintext)
        {
            int len = input.Length - TagSize;
            CheckLengths(nonce, 12, len, plaintext.Length, len);
            if (_native != null)
            {
                try
                {
                    _native.Decrypt(nonce, input.Slice(0, len), input.Slice(len, TagSize), plaintext.Slice(0, len));
                }
                catch (CryptographicException e)
                {
                    throw new AuthenticationFailedException(e);
                }
                return;
            }
            try
            {
                BcInit(false, nonce);
                // BouncyCastle holds back the last 16 bytes (the tag) until DoFinal.
                int n = _bc!.ProcessBytes(input, plaintext);
                _bc.DoFinal(plaintext.Slice(n));
            }
            catch (InvalidCipherTextException e)
            {
                plaintext.Slice(0, len).Clear();
                throw new AuthenticationFailedException(e);
            }
        }

        /// <summary>
        /// Sets the nonce. The key is only passed on the first call: BouncyCastle keeps it, and
        /// passing it again costs a key copy and a key setup on every chunk.
        /// </summary>
        private void BcInit(bool forEncryption, ReadOnlySpan<byte> nonce)
        {
            _bc!.Init(forEncryption, new ParametersWithIV(_bcKeyed ? null : _bcKey, nonce));
            _bcKeyed = true;
        }

        public override void Dispose() => _native?.Dispose();
    }

    /// <summary>
    /// XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha): HChaCha20 derives a subkey from the key and
    /// the first 16 nonce bytes, then ChaCha20-Poly1305 runs with nonce = 0x00000000 || nonce[16..24].
    /// </summary>
    public sealed class XChaCha20Poly1305Cipher : AeadCipher
    {
        private readonly byte[] _key;

        public XChaCha20Poly1305Cipher(ReadOnlySpan<byte> key)
        {
            if (key.Length != 32) throw new ArgumentException("XChaCha20-Poly1305 key must be 32 bytes.", nameof(key));
            _key = key.ToArray();
        }

        public override int NonceSize => 24;

        private ChaCha20Poly1305Cipher Inner(ReadOnlySpan<byte> nonce, Span<byte> innerNonce)
        {
            Span<byte> subkey = stackalloc byte[32];
            HChaCha20.Derive(_key, nonce.Slice(0, 16), subkey);
            innerNonce.Slice(0, 4).Clear();
            nonce.Slice(16, 8).CopyTo(innerNonce.Slice(4));
            var c = new ChaCha20Poly1305Cipher(subkey);
            CryptographicOperations.ZeroMemory(subkey);
            return c;
        }

        public override void Encrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> output)
        {
            CheckLengths(nonce, 24, plaintext.Length, output.Length, plaintext.Length + TagSize);
            Span<byte> n = stackalloc byte[12];
            using var c = Inner(nonce, n);
            c.Encrypt(n, plaintext, output);
        }

        public override void Decrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> input, Span<byte> plaintext)
        {
            CheckLengths(nonce, 24, input.Length - TagSize, plaintext.Length, input.Length - TagSize);
            Span<byte> n = stackalloc byte[12];
            using var c = Inner(nonce, n);
            c.Decrypt(n, input, plaintext);
        }

        public override void Dispose() => CryptographicOperations.ZeroMemory(_key);
    }
}
