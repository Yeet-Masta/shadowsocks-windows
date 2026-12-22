using System;
using BenchmarkDotNet.Attributes;
using Shadowsocks.Net.Crypto;

namespace Shadowsocks.Net.Benchmarks
{
    /// <summary>
    /// One AEAD seal/open of a TCP chunk: 16383 bytes is a full classic AEAD chunk, 2 bytes is the
    /// encrypted length that precedes every chunk. "chacha20-managed" is the BouncyCastle path
    /// that Windows 10 uses (its CNG has no ChaCha20-Poly1305).
    /// </summary>
    [MemoryDiagnoser]
    public class AeadBenchmarks
    {
        [Params("aes-128-gcm", "chacha20-native", "chacha20-managed")]
        public string Cipher { get; set; } = "";

        [Params(2, 16383)]
        public int Size { get; set; }

        private AeadCipher _cipher = null!;
        private byte[] _nonce = null!;
        private byte[] _plain = null!;
        private byte[] _sealed = null!;
        private byte[] _out = null!;

        [GlobalSetup]
        public void Setup()
        {
            var key = new byte[32];
            new Random(3).NextBytes(key);
            bool restore = ChaCha20Poly1305Cipher.AllowNative;
            ChaCha20Poly1305Cipher.AllowNative = Cipher != "chacha20-managed";
            _cipher = Cipher == "aes-128-gcm" ? new AesGcmCipher(key.AsSpan(0, 16)) : new ChaCha20Poly1305Cipher(key);
            ChaCha20Poly1305Cipher.AllowNative = restore;
            _nonce = new byte[12];
            _plain = new byte[Size];
            _sealed = new byte[Size + AeadCipher.TagSize];
            _out = new byte[Size + AeadCipher.TagSize];
            _cipher.Encrypt(_nonce, _plain, _sealed);
        }

        [Benchmark]
        public void Seal()
        {
            // BouncyCastle refuses to encrypt twice with one nonce.
            Nonce.Increment(_nonce);
            _cipher.Encrypt(_nonce, _plain, _out);
        }

        [Benchmark]
        public void Open()
        {
            _nonce.AsSpan().Clear();
            _cipher.Decrypt(_nonce, _sealed, _out.AsSpan(0, Size));
        }
    }
}
