using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace Shadowsocks.Model
{
    /// <summary>
    /// Reads and writes the configuration file safely:
    /// - writes go to a temporary file which then replaces the real one, keeping a .bak copy,
    ///   so a crash or power cut can never leave a half-written config;
    /// - if the config is unreadable it is kept aside and the backup is used;
    /// - server passwords can be stored encrypted with Windows DPAPI (current user).
    /// </summary>
    public static class ConfigStorage
    {
        public const string ProtectedPasswordField = "password_protected";
        private const string PasswordField = "password";
        private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("shadowsocks-windows/server-password/v1");

        /// <summary>Set when a stored password could not be decrypted (config copied from another PC or user).</summary>
        public static int UndecryptablePasswords { get; private set; }

        public static string BackupPath(string path) => path + ".bak";

        public static void WriteAtomically(string path, string content)
        {
            var fullPath = Path.GetFullPath(path);
            var tmp = fullPath + ".tmp";
            using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            using (var writer = new StreamWriter(fs, new UTF8Encoding(false)))
            {
                writer.Write(content);
                writer.Flush();
                fs.Flush(true); // make sure the bytes are on disk before we swap files
            }

            if (File.Exists(fullPath))
                File.Replace(tmp, fullPath, BackupPath(fullPath), ignoreMetadataErrors: true);
            else
                File.Move(tmp, fullPath);
        }

        /// <summary>
        /// Returns the config text to use, or null if neither the file nor its backup can be parsed.
        /// A file that exists but cannot be parsed is renamed so it is not overwritten.
        /// </summary>
        public static JObject ReadWithFallback(string path, Action<string> warn)
        {
            foreach (var candidate in new[] { path, BackupPath(path) })
            {
                if (!File.Exists(candidate)) continue;
                try
                {
                    return JObject.Parse(File.ReadAllText(candidate));
                }
                catch (Exception e) when (e is JsonException || e is IOException)
                {
                    var keep = $"{candidate}.corrupt-{DateTime.Now:yyyyMMddHHmmss}";
                    warn?.Invoke($"Cannot read {candidate} ({e.Message}); keeping it as {keep}.");
                    try { File.Copy(candidate, keep, overwrite: true); } catch (IOException) { }
                }
            }
            return null;
        }

        /// <summary>Replaces plain-text passwords in the serialized server list with DPAPI-encrypted ones.</summary>
        public static void ProtectPasswords(JObject config)
        {
            if (!(config["configs"] is JArray servers)) return;
            foreach (var s in servers.OfType())
            {
                var password = (string)s[PasswordField] ?? "";
                s.Remove(PasswordField);
                s[ProtectedPasswordField] = Protect(password);
            }
        }

        /// <summary>Turns encrypted passwords back into plain ones before the config is deserialized.</summary>
        public static void UnprotectPasswords(JObject config, Action<string> warn)
        {
            UndecryptablePasswords = 0;
            if (!(config["configs"] is JArray servers)) return;
            foreach (var s in servers.OfType())
            {
                var protectedValue = (string)s[ProtectedPasswordField];
                if (protectedValue == null) continue;
                s.Remove(ProtectedPasswordField);
                try
                {
                    s[PasswordField] = Unprotect(protectedValue);
                }
                catch (Exception e) when (e is CryptographicException || e is FormatException)
                {
                    UndecryptablePasswords++;
                    s[PasswordField] = "";
                    warn?.Invoke($"Cannot decrypt the password of {(string)s["server"]}:{(string)s["server_port"]} " +
                                 "(the config was probably copied from another PC or Windows user). Please enter it again.");
                }
            }
        }

        public static string Protect(string plain) =>
            Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(plain), Entropy, DataProtectionScope.CurrentUser));

        public static string Unprotect(string protectedValue) =>
            Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(protectedValue), Entropy, DataProtectionScope.CurrentUser));
    }

    internal static class JArrayExtensions
    {
        public static System.Collections.Generic.IEnumerable<JObject> OfType(this JArray array)
        {
            foreach (var t in array)
                if (t is JObject o) yield return o;
        }
    }
}
