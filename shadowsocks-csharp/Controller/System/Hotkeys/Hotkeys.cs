using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace Shadowsocks.Controller.Hotkeys
{
    /// <summary>A key plus modifiers, e.g. Ctrl+Shift+K.</summary>
    public sealed class HotKey : IEquatable<HotKey>
    {
        public Keys Key { get; }
        public Keys Modifiers { get; } // any of Keys.Control, Keys.Alt, Keys.Shift

        public HotKey(Keys key, Keys modifiers)
        {
            Key = key & Keys.KeyCode;
            Modifiers = modifiers & (Keys.Control | Keys.Alt | Keys.Shift);
        }

        public bool Equals(HotKey other) => other != null && Key == other.Key && Modifiers == other.Modifiers;
        public override bool Equals(object obj) => Equals(obj as HotKey);
        public override int GetHashCode() => ((int)Key * 397) ^ (int)Modifiers;
        public override string ToString() => HotKeys.HotKey2Str(this);
    }

    /// <summary>
    /// System-wide hotkeys via Win32 RegisterHotKey, delivered to a hidden message-only window
    /// on the UI thread.
    /// </summary>
    public static class HotKeys
    {
        public delegate void HotKeyCallBackHandler();

        private static readonly Dictionary<HotKey, HotKeyCallBackHandler> _keymap = new Dictionary<HotKey, HotKeyCallBackHandler>();
        private static readonly Dictionary<HotKey, int> _ids = new Dictionary<HotKey, int>();
        private static HotKeyWindow _window;
        private static int _nextId = 1;

        public static void Init(ShadowsocksController controller)
        {
            _window = new HotKeyWindow();
            HotkeyCallbacks.InitInstance(controller);
        }

        public static void Destroy()
        {
            foreach (var key in _ids.Keys.ToList()) Unregister(key);
            _window?.DestroyHandle();
            _window = null;
        }

        public static bool RegHotkey(HotKey hotkey, HotKeyCallBackHandler callback)
        {
            UnregExistingHotkey(callback);
            return Register(hotkey, callback);
        }

        public static bool UnregExistingHotkey(HotKeyCallBackHandler cb)
        {
            if (IsCallbackExists(cb, out var existing))
            {
                Unregister(existing);
                return true;
            }
            return false;
        }

        public static bool IsHotkeyExists(HotKey hotKey)
        {
            if (hotKey == null) throw new ArgumentNullException(nameof(hotKey));
            return _keymap.ContainsKey(hotKey);
        }

        public static bool IsCallbackExists(HotKeyCallBackHandler cb, out HotKey hotkey)
        {
            if (cb == null) throw new ArgumentNullException(nameof(cb));
            hotkey = _keymap.FirstOrDefault(v => v.Value == cb).Key;
            return hotkey != null;
        }

        #region Converters

        /// <summary>Display/config name of a key; digits are written as "D1" like before.</summary>
        public static string KeyName(Keys key) => (key & Keys.KeyCode).ToString();

        public static string HotKey2Str(HotKey key)
        {
            if (key == null) throw new ArgumentNullException(nameof(key));
            var parts = new List<string>();
            if (key.Modifiers.HasFlag(Keys.Control)) parts.Add("Ctrl");
            if (key.Modifiers.HasFlag(Keys.Alt)) parts.Add("Alt");
            if (key.Modifiers.HasFlag(Keys.Shift)) parts.Add("Shift");
            parts.Add(KeyName(key.Key));
            return string.Join("+", parts);
        }

        /// <summary>
        /// Parses "Ctrl+Alt+K" style strings (as written by this app, including older versions).
        /// At least one modifier is required. Returns null if the text cannot be parsed.
        /// </summary>
        public static HotKey Str2HotKey(string s)
        {
            if (string.IsNullOrWhiteSpace(s)) return null;
            var parts = s.Split('+').Select(p => p.Trim()).Where(p => p.Length > 0).ToList();
            if (parts.Count < 2) return null;

            Keys modifiers = Keys.None;
            foreach (var m in parts.Take(parts.Count - 1))
            {
                switch (m.ToUpperInvariant())
                {
                    case "CTRL": case "CONTROL": modifiers |= Keys.Control; break;
                    case "ALT": modifiers |= Keys.Alt; break;
                    case "SHIFT": modifiers |= Keys.Shift; break;
                    default: return null;
                }
            }

            var keyText = parts[parts.Count - 1];
            // Older configs were written with WPF key names; a few differ from WinForms names.
            switch (keyText.ToUpperInvariant())
            {
                case "OEMPLUS": keyText = nameof(Keys.Oemplus); break;
                case "OEMCOMMA": keyText = nameof(Keys.Oemcomma); break;
                case "OEMPERIOD": keyText = nameof(Keys.OemPeriod); break;
                case "OEMQUESTION": keyText = nameof(Keys.OemQuestion); break;
                case "OEMTILDE": keyText = nameof(Keys.Oemtilde); break;
                case "OEMOPENBRACKETS": keyText = nameof(Keys.OemOpenBrackets); break;
                case "OEMBACKSLASH": keyText = nameof(Keys.OemBackslash); break;
            }
            if (!Enum.TryParse(keyText, ignoreCase: true, out Keys key) || (key & ~Keys.KeyCode) != 0)
                return null;
            return new HotKey(key, modifiers);
        }

        #endregion

        private static bool Register(HotKey key, HotKeyCallBackHandler callBack)
        {
            if (key == null) throw new ArgumentNullException(nameof(key));
            if (callBack == null) throw new ArgumentNullException(nameof(callBack));
            if (_window == null) return false;

            if (_ids.ContainsKey(key))
            {
                // Already registered by us: just point it at the new callback.
                _keymap[key] = callBack;
                return true;
            }

            uint mods = MOD_NOREPEAT;
            if (key.Modifiers.HasFlag(Keys.Control)) mods |= MOD_CONTROL;
            if (key.Modifiers.HasFlag(Keys.Alt)) mods |= MOD_ALT;
            if (key.Modifiers.HasFlag(Keys.Shift)) mods |= MOD_SHIFT;

            int id = _nextId++;
            if (!RegisterHotKey(_window.Handle, id, mods, (uint)key.Key))
                return false; // taken by another program

            _ids[key] = id;
            _keymap[key] = callBack;
            return true;
        }

        private static void Unregister(HotKey key)
        {
            if (key == null) throw new ArgumentNullException(nameof(key));
            if (_ids.TryGetValue(key, out var id))
            {
                if (_window != null) UnregisterHotKey(_window.Handle, id);
                _ids.Remove(key);
            }
            _keymap.Remove(key);
        }

        private static void OnHotKey(int id)
        {
            var key = _ids.FirstOrDefault(kv => kv.Value == id).Key;
            if (key != null && _keymap.TryGetValue(key, out var callback))
                callback();
        }

        private sealed class HotKeyWindow : NativeWindow
        {
            private static readonly IntPtr HWND_MESSAGE = new IntPtr(-3);

            public HotKeyWindow() => CreateHandle(new CreateParams { Parent = HWND_MESSAGE });

            protected override void WndProc(ref Message m)
            {
                if (m.Msg == WM_HOTKEY)
                    OnHotKey(m.WParam.ToInt32());
                else
                    base.WndProc(ref m);
            }
        }

        private const int WM_HOTKEY = 0x0312;
        private const uint MOD_ALT = 0x1, MOD_CONTROL = 0x2, MOD_SHIFT = 0x4, MOD_NOREPEAT = 0x4000;

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool UnregisterHotKey(IntPtr hWnd, int id);
    }
}
