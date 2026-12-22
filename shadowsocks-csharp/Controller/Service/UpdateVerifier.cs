using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using Newtonsoft.Json.Linq;

namespace Shadowsocks.Controller
{
    /// <summary>
    /// Checks a downloaded release file against the SHA-256 published with the release:
    /// GitHub's per-asset "digest" ("sha256:...") or, for older releases, the
    /// "&lt;file&gt;.hash" asset that lists MD5/SHA-1/SHA-256/SHA-512 values.
    /// </summary>
    public static class UpdateVerifier
    {
        public static string Sha256Hex(string path)
        {
            using (var fs = File.OpenRead(path))
                return Convert.ToHexStringLower(SHA256.HashData(fs));
        }

        /// <summary>Gets the expected SHA-256 from the asset's "digest" field, or null.</summary>
        public static string DigestFromAsset(JObject asset)
        {
            var digest = (string)asset?["digest"];
            const string prefix = "sha256:";
            if (digest != null && digest.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                return digest.Substring(prefix.Length).Trim().ToLowerInvariant();
            return null;
        }

        /// <summary>Gets the SHA-256 value from the text of a ".hash" file, or null.</summary>
        public static string DigestFromHashFile(string hashFileText)
        {
            var lines = hashFileText.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                                    .Select(l => l.Trim()).ToList();
            var i = lines.FindIndex(l => l.Equals("SHA-256", StringComparison.OrdinalIgnoreCase));
            if (i >= 0 && i + 1 < lines.Count && lines[i + 1].Length == 64)
                return lines[i + 1].ToLowerInvariant();
            return null;
        }

        /// <summary>
        /// Parses a release tag ("4.5.0.0", "v4.5.0") as a version. Returns false for tags that
        /// are not versions, so callers can skip them instead of failing the whole check.
        /// </summary>
        public static bool TryParseReleaseVersion(string tag, out Version version)
        {
            version = null;
            if (string.IsNullOrWhiteSpace(tag)) return false;
            var t = tag.Trim();
            if (t.StartsWith("v", StringComparison.OrdinalIgnoreCase)) t = t.Substring(1);
            return Version.TryParse(t, out version);
        }

        public static bool Matches(string path, string expectedSha256) =>
            expectedSha256 != null &&
            string.Equals(Sha256Hex(path), expectedSha256, StringComparison.OrdinalIgnoreCase);
    }
}
