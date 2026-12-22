using System;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Newtonsoft.Json.Linq;
using Shadowsocks.Controller;
using Shadowsocks.Model;
using Shadowsocks.Util;

namespace Shadowsocks.Net.Tests
{
    /// <summary>Tests for platform-neutral helpers that are compiled in from the Windows app.</summary>
    [TestClass]
    public class AppHelperTests
    {
        [TestMethod]
        public void LegacyStringHashMatchesNetFramework()
        {
            // "" -> 757602046 is the well-known 32-bit .NET Framework value.
            Assert.AreEqual(757602046, LegacyStringHash.Compute(""));
            // Same input, same value, in every process (unlike string.GetHashCode() on modern .NET).
            string path = @"C:\Program Files\Shadowsocks\Shadowsocks.exe";
            Assert.AreEqual(LegacyStringHash.Compute(path), LegacyStringHash.Compute(new string(path.AsSpan())));
            Assert.AreNotEqual(LegacyStringHash.Compute("ab"), LegacyStringHash.Compute("ba"));
            foreach (var s in new[] { "a", "ab", "abc", "abcd", "abcde", "abcdef" }) LegacyStringHash.Compute(s);
        }

        [TestMethod]
        public void PluginPolicyBareNames()
        {
            Assert.IsTrue(PluginPolicy.IsBareName("v2ray-plugin"));
            Assert.IsTrue(PluginPolicy.IsBareName("obfs-local.exe"));
            Assert.IsFalse(PluginPolicy.IsBareName(@"C:\Windows\System32\cmd.exe"));
            Assert.IsFalse(PluginPolicy.IsBareName("../evil"));
            Assert.IsFalse(PluginPolicy.IsBareName("a..b"));
            Assert.IsFalse(PluginPolicy.IsBareName("dir/plugin"));
            Assert.IsFalse(PluginPolicy.IsBareName("cmd.exe /c calc"));
            Assert.IsFalse(PluginPolicy.IsBareName(""));
        }

        [TestMethod]
        public void PluginPolicySanitizesUntrustedServers()
        {
            var s = new Server { server = "h", server_port = 1, plugin = @"\\evil\share\x.exe", plugin_opts = "o", plugin_args = "-x" };
            Assert.IsNotNull(PluginPolicy.SanitizeUntrusted(s));
            Assert.AreEqual("", s.plugin);
            Assert.AreEqual("", s.plugin_opts);
            Assert.AreEqual("", s.plugin_args);

            var ok = new Server { server = "h", server_port = 1, plugin = "v2ray-plugin", plugin_opts = "tls" };
            Assert.IsNull(PluginPolicy.SanitizeUntrusted(ok));
            Assert.AreEqual("v2ray-plugin", ok.plugin);
            Assert.AreEqual("tls", ok.plugin_opts);
        }

        [TestMethod]
        public void PluginPolicyResolvesOnlyAppFolder()
        {
            string dir = Directory.CreateTempSubdirectory("ss-plugins").FullName;
            try
            {
                Directory.CreateDirectory(Path.Combine(dir, "plugins"));
                File.WriteAllText(Path.Combine(dir, "plugins", "my-plugin.exe"), "");
                Assert.AreEqual(Path.Combine(dir, "plugins", "my-plugin.exe"), PluginPolicy.ResolvePluginPath("my-plugin", dir));
                Assert.IsNull(PluginPolicy.ResolvePluginPath("not-there", dir));
                Assert.IsNull(PluginPolicy.ResolvePluginPath("relative/thing", dir));
                string abs = Path.Combine(dir, "plugins", "my-plugin.exe");
                Assert.AreEqual(abs, PluginPolicy.ResolvePluginPath(abs, "/elsewhere"));
            }
            finally
            {
                Directory.Delete(dir, true);
            }
        }

        [TestMethod]
        public void UpdateVerifierParsesReleaseTags()
        {
            Assert.IsTrue(UpdateVerifier.TryParseReleaseVersion("4.4.1.0", out var v));
            Assert.AreEqual(new Version(4, 4, 1, 0), v);
            Assert.IsTrue(UpdateVerifier.TryParseReleaseVersion("v4.5.0", out v));
            Assert.AreEqual(new Version(4, 5, 0), v);
            Assert.IsTrue(UpdateVerifier.TryParseReleaseVersion(" V5.0 ", out v));
            Assert.AreEqual(new Version(5, 0), v);
            foreach (var bad in new[] { null, "", "nightly", "v", "4.5.0-beta" })
                Assert.IsFalse(UpdateVerifier.TryParseReleaseVersion(bad, out _), bad ?? "null");
        }

        [TestMethod]
        public void UpdateVerifierDigests()
        {
            Assert.AreEqual("abc123", UpdateVerifier.DigestFromAsset(JObject.Parse("{\"digest\":\"sha256:ABC123\"}")));
            Assert.IsNull(UpdateVerifier.DigestFromAsset(JObject.Parse("{\"digest\":\"sha512:00\"}")));
            Assert.IsNull(UpdateVerifier.DigestFromAsset(new JObject()));
            string sha = new string('a', 64);
            Assert.AreEqual(sha, UpdateVerifier.DigestFromHashFile($"MD5\r\n0123\r\nSHA-256\r\n{sha.ToUpperInvariant()}\r\nSHA-512\r\n00"));
            Assert.IsNull(UpdateVerifier.DigestFromHashFile("SHA-256\nshort"));

            string f = Path.GetTempFileName();
            try
            {
                File.WriteAllText(f, "abc");
                const string abcSha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
                Assert.AreEqual(abcSha256, UpdateVerifier.Sha256Hex(f));
                Assert.IsTrue(UpdateVerifier.Matches(f, abcSha256.ToUpperInvariant()));
                Assert.IsFalse(UpdateVerifier.Matches(f, sha));
                Assert.IsFalse(UpdateVerifier.Matches(f, null));
            }
            finally
            {
                File.Delete(f);
            }
        }

        [TestMethod]
        public void ConfigStorageAtomicWriteAndFallback()
        {
            string dir = Directory.CreateTempSubdirectory("ss-config").FullName;
            try
            {
                string path = Path.Combine(dir, "gui-config.json");
                ConfigStorage.WriteAtomically(path, "{\"v\":1}");
                ConfigStorage.WriteAtomically(path, "{\"v\":2}");
                Assert.AreEqual("{\"v\":2}", File.ReadAllText(path));
                Assert.AreEqual("{\"v\":1}", File.ReadAllText(ConfigStorage.BackupPath(path)));
                Assert.IsFalse(File.Exists(path + ".tmp"));

                // A corrupted main file falls back to the backup and is kept for inspection.
                File.WriteAllText(path, "{ truncated");
                string warning = null;
                var json = ConfigStorage.ReadWithFallback(path, w => warning = w);
                Assert.AreEqual(1, (int)json["v"]);
                Assert.IsNotNull(warning);
                Assert.AreEqual(1, Directory.GetFiles(dir, "gui-config.json.corrupt-*").Length);
            }
            finally
            {
                Directory.Delete(dir, true);
            }
        }

        [TestMethod]
        public void DpapiPasswordRoundTrip()
        {
            if (!OperatingSystem.IsWindows()) Assert.Inconclusive("DPAPI is Windows-only.");
            var config = JObject.Parse("{\"configs\":[{\"server\":\"h\",\"password\":\"p@ss\"}]}");
            ConfigStorage.ProtectPasswords(config);
            var entry = (JObject)config["configs"][0];
            Assert.AreEqual("", (string)entry["password"] ?? "");
            Assert.IsNotNull(entry[ConfigStorage.ProtectedPasswordField]);
            ConfigStorage.UnprotectPasswords(config, _ => { });
            Assert.AreEqual("p@ss", (string)config["configs"][0]["password"]);
        }
    }
}
