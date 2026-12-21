using System;
using System.Security.Cryptography;

namespace Shadowsocks.Encryption
{
    /// <summary>Thin wrapper over the OS CSPRNG (RandomNumberGenerator is thread-safe).</summary>
    public static class RNG
    {
        public static void Init() { }

        public static void Close() { }

        public static void Reload() { }

        public static void GetBytes(byte[] buf) => RandomNumberGenerator.Fill(buf);

        public static void GetBytes(byte[] buf, int len) => RandomNumberGenerator.Fill(buf.AsSpan(0, len));

        public static void GetBytes(Span<byte> buf) => RandomNumberGenerator.Fill(buf);
    }
}
