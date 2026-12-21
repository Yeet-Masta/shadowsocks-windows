using System;
using System.Buffers.Binary;
using System.Numerics;

namespace Shadowsocks.Net.Crypto
{
    /// <summary>HChaCha20 (draft-irtf-cfrg-xchacha-03, section 2.2).</summary>
    public static class HChaCha20
    {
        public static void Derive(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce16, Span<byte> output32)
        {
            if (key.Length != 32) throw new ArgumentException("Key must be 32 bytes.", nameof(key));
            if (nonce16.Length != 16) throw new ArgumentException("Nonce must be 16 bytes.", nameof(nonce16));
            if (output32.Length < 32) throw new ArgumentException("Output must be 32 bytes.", nameof(output32));

            Span<uint> s = stackalloc uint[16];
            s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574; // "expand 32-byte k"
            for (int i = 0; i < 8; i++) s[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(i * 4));
            for (int i = 0; i < 4; i++) s[12 + i] = BinaryPrimitives.ReadUInt32LittleEndian(nonce16.Slice(i * 4));

            for (int round = 0; round < 10; round++)
            {
                QuarterRound(s, 0, 4, 8, 12);
                QuarterRound(s, 1, 5, 9, 13);
                QuarterRound(s, 2, 6, 10, 14);
                QuarterRound(s, 3, 7, 11, 15);
                QuarterRound(s, 0, 5, 10, 15);
                QuarterRound(s, 1, 6, 11, 12);
                QuarterRound(s, 2, 7, 8, 13);
                QuarterRound(s, 3, 4, 9, 14);
            }

            for (int i = 0; i < 4; i++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(output32.Slice(i * 4), s[i]);
                BinaryPrimitives.WriteUInt32LittleEndian(output32.Slice(16 + i * 4), s[12 + i]);
            }
            s.Clear();
        }

        private static void QuarterRound(Span<uint> x, int a, int b, int c, int d)
        {
            x[a] += x[b]; x[d] = BitOperations.RotateLeft(x[d] ^ x[a], 16);
            x[c] += x[d]; x[b] = BitOperations.RotateLeft(x[b] ^ x[c], 12);
            x[a] += x[b]; x[d] = BitOperations.RotateLeft(x[d] ^ x[a], 8);
            x[c] += x[d]; x[b] = BitOperations.RotateLeft(x[b] ^ x[c], 7);
        }
    }
}
