using System;

namespace Shadowsocks.Net.Tests
{
    internal static class Hex
    {
        public static byte[] B(string hex) => Convert.FromHexString(hex);
        public static string S(ReadOnlySpan<byte> b) => Convert.ToHexString(b).ToLowerInvariant();
        public static byte[] Range(int start, int count)
        {
            var r = new byte[count];
            for (int i = 0; i < count; i++) r[i] = (byte)(start + i);
            return r;
        }
    }
}
