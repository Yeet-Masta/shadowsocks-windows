using System;
using System.Collections.Generic;
using Shadowsocks.Net.Crypto;

namespace Shadowsocks.Net.Tests
{
    internal static class Methods
    {
        public static readonly string[] All =
        {
            "none", "plain",
            "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
            "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
        };

        public static IEnumerable<object[]> AllRows()
        {
            foreach (var m in All) yield return new object[] { m };
        }

        public static IEnumerable<object[]> Encrypted()
        {
            foreach (var m in All) if (m != "none" && m != "plain") yield return new object[] { m };
        }

        public static string Password(string method) =>
            method.StartsWith("2022-")
                ? Convert.ToBase64String(Hex.Range(7, CipherInfo.Get(method).KeySize))
                : "test password";
    }
}
