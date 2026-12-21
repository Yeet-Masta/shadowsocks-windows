namespace Shadowsocks.Util
{
    /// <summary>
    /// The string hash of 32-bit .NET Framework 4.x (what string.GetHashCode() returned in the
    /// official x86 builds). Modern .NET randomises string.GetHashCode() per process, but the app
    /// uses this hash in names that must stay the same across runs and versions: the autostart
    /// registry value, the single-instance mutex, the IPC pipe and the temp folder.
    /// </summary>
    public static class LegacyStringHash
    {
        public static int Compute(string s)
        {
            unchecked
            {
                // .NET Framework strings are null-terminated; the 32-bit code reads two chars per int.
                int len = s.Length;
                int Pair(int i) => (i < len ? s[i] : 0) | ((i + 1 < len ? s[i + 1] : 0) << 16);

                int hash1 = (5381 << 16) + 5381;
                int hash2 = hash1;
                int pos = 0;
                int remaining = len;
                while (remaining > 2)
                {
                    hash1 = ((hash1 << 5) + hash1 + (hash1 >> 27)) ^ Pair(pos);
                    hash2 = ((hash2 << 5) + hash2 + (hash2 >> 27)) ^ Pair(pos + 2);
                    pos += 4;
                    remaining -= 4;
                }
                if (remaining > 0)
                    hash1 = ((hash1 << 5) + hash1 + (hash1 >> 27)) ^ Pair(pos);
                return hash1 + (hash2 * 1566083941);
            }
        }
    }
}
