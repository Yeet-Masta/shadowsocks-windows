using System;
using Shadowsocks.Net.Crypto;

namespace Shadowsocks.Net.Benchmarks
{
    internal static class Keys
    {
        public static ServerKey For(string method)
        {
            var info = CipherInfo.Get(method);
            if (info.Family != CipherFamily.Aead2022) return ServerKey.Create(method, "benchmark-password");
            var k = new byte[info.KeySize];
            for (int i = 0; i < k.Length; i++) k[i] = (byte)(i * 7 + 1);
            return ServerKey.Create(method, Convert.ToBase64String(k));
        }

        public static ServerKey WithIdentities(string method, int identities)
        {
            var info = CipherInfo.Get(method);
            var parts = new string[identities + 1];
            for (int p = 0; p <= identities; p++)
            {
                var k = new byte[info.KeySize];
                for (int i = 0; i < k.Length; i++) k[i] = (byte)(i * 7 + 1 + p * 31);
                parts[p] = Convert.ToBase64String(k);
            }
            return ServerKey.Create(method, string.Join(":", parts));
        }
    }
}
