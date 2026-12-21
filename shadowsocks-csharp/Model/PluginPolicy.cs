using System;
using System.IO;
using System.Text.RegularExpressions;

namespace Shadowsocks.Model
{
    /// <summary>
    /// Rules for which SIP003 plugin programs may be started.
    ///
    /// Servers can come from untrusted places: online config (SIP008) subscriptions
    /// and ss:// links (clipboard, QR codes, the ss:// protocol handler). Those may only
    /// name a plugin by bare file name, never pass command-line arguments, and the
    /// plugin must be a program that sits in the application folder (or its "plugins"
    /// subfolder). A user who types a full path in the server editor is trusted.
    /// </summary>
    public static class PluginPolicy
    {
        // Letters, digits, dot, dash, underscore; no path separators, no "..".
        private static readonly Regex BareNamePattern = new Regex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$");

        public static bool IsBareName(string plugin) =>
            !string.IsNullOrEmpty(plugin) && BareNamePattern.IsMatch(plugin) && !plugin.Contains("..");

        /// <summary>
        /// Strips anything an untrusted source must not control. Returns a warning
        /// message when something was removed, otherwise null.
        /// </summary>
        public static string SanitizeUntrusted(Server server)
        {
            if (server == null) throw new ArgumentNullException(nameof(server));
            string warning = null;
            if (!string.IsNullOrEmpty(server.plugin_args))
            {
                warning = $"Ignored plugin arguments from an untrusted source for {server.server}:{server.server_port}.";
                server.plugin_args = "";
            }
            if (!string.IsNullOrWhiteSpace(server.plugin) && !IsBareName(server.plugin))
            {
                warning = $"Ignored plugin \"{server.plugin}\" from an untrusted source for {server.server}:{server.server_port}: only a plain plugin file name is allowed.";
                server.plugin = "";
                server.plugin_opts = "";
            }
            return warning;
        }

        /// <summary>
        /// Works out which file to start for a configured plugin, or null if none may be started.
        /// Bare names are looked up only in the application folder and its "plugins" subfolder,
        /// never on PATH or in system folders. Full paths (typed by the user) are used as-is.
        /// </summary>
        public static string ResolvePluginPath(string plugin, string appDirectory)
        {
            if (string.IsNullOrWhiteSpace(plugin)) return null;
            plugin = plugin.Trim();

            if (IsBareName(plugin))
            {
                foreach (var dir in new[] { appDirectory, Path.Combine(appDirectory, "plugins") })
                {
                    foreach (var name in new[] { plugin, plugin + ".exe" })
                    {
                        var candidate = Path.Combine(dir, name);
                        if (File.Exists(candidate)) return candidate;
                    }
                }
                return null;
            }

            // Not a bare name: only accept an absolute path to an existing file.
            if (Path.IsPathRooted(plugin) && File.Exists(plugin)) return Path.GetFullPath(plugin);
            return null;
        }
    }
}
