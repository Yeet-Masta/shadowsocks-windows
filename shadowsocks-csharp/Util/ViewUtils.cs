using NLog;
using Shadowsocks.Controller;
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Linq;
using System.Reflection;
using System.Windows.Forms;

namespace Shadowsocks.Util
{
    public static class ViewUtils
    {
        public static IEnumerable<TControl> GetChildControls<TControl>(this Control control) where TControl : Control
        {
            if (control.Controls.Count == 0)
            {
                return Enumerable.Empty<TControl>();
            }
            var children = control.Controls.OfType<TControl>().ToList();
            return children.SelectMany(GetChildControls<TControl>).Concat(children);
        }

        /// <summary>All menu items in a menu tree (children before parents).</summary>
        public static IEnumerable<ToolStripItem> GetMenuItems(ToolStripItemCollection items)
        {
            if (items == null || items.Count == 0) return Enumerable.Empty<ToolStripItem>();
            var children = items.Cast<ToolStripItem>().Where(i => !(i is ToolStripSeparator)).ToList();
            return children
                .SelectMany(i => i is ToolStripDropDownItem d ? GetMenuItems(d.DropDownItems) : Enumerable.Empty<ToolStripItem>())
                .Concat(children);
        }

        // Workaround NotifyIcon's 63 chars limit
        // https://stackoverflow.com/questions/579665/how-can-i-show-a-systray-tooltip-longer-than-63-chars
        public static void SetNotifyIconText(NotifyIcon ni, string text)
        {
            if (ni == null) return;
            text ??= "";
            if (text.Length > 127) text = text.Substring(0, 127);

            // The public setter accepts up to 63 characters (127 in newer WinForms).
            try
            {
                ni.Text = text;
                return;
            }
            catch (ArgumentOutOfRangeException)
            {
            }

            // The Win32 tooltip holds 127 characters; set the private field directly.
            // Field names differ between .NET Framework ("text", "added") and .NET ("_text", "_added").
            try
            {
                Type t = typeof(NotifyIcon);
                BindingFlags hidden = BindingFlags.NonPublic | BindingFlags.Instance;
                FieldInfo textField = t.GetField("_text", hidden) ?? t.GetField("text", hidden);
                FieldInfo addedField = t.GetField("_added", hidden) ?? t.GetField("added", hidden);
                MethodInfo updateIcon = t.GetMethod("UpdateIcon", hidden, null, new[] { typeof(bool) }, null);
                if (textField != null && addedField != null && updateIcon != null)
                {
                    textField.SetValue(ni, text);
                    if ((bool)addedField.GetValue(ni))
                        updateIcon.Invoke(ni, new object[] { true });
                    return;
                }
            }
            catch (Exception e)
            {
                LogManager.GetCurrentClassLogger().LogUsefulException(e);
            }

            ni.Text = text.Length > 63 ? text.Substring(0, 63) : text;
        }

        public static Bitmap AddBitmapOverlay(Bitmap original, params Bitmap[] overlays)
        {
            Bitmap bitmap = new Bitmap(original.Width, original.Height, PixelFormat.Format64bppArgb);
            Graphics canvas = Graphics.FromImage(bitmap);
            canvas.DrawImage(original, new Point(0, 0));
            foreach (Bitmap overlay in overlays)
            {
                canvas.DrawImage(new Bitmap(overlay, original.Size), new Point(0, 0));
            }
            canvas.Save();
            return bitmap;
        }

        public static Bitmap ChangeBitmapColor(Bitmap original, Color colorMask)
        {
            Bitmap newBitmap = new Bitmap(original);

            for (int x = 0; x < newBitmap.Width; x++)
            {
                for (int y = 0; y < newBitmap.Height; y++)
                {
                    Color color = original.GetPixel(x, y);
                    if (color.A != 0)
                    {
                        int red = color.R * colorMask.R / 255;
                        int green = color.G * colorMask.G / 255;
                        int blue = color.B * colorMask.B / 255;
                        int alpha = color.A * colorMask.A / 255;
                        newBitmap.SetPixel(x, y, Color.FromArgb(alpha, red, green, blue));
                    }
                    else
                    {
                        newBitmap.SetPixel(x, y, color);
                    }
                }
            }
            return newBitmap;
        }

        public static Bitmap ResizeBitmap(Bitmap original, int width, int height)
        {
            Bitmap newBitmap = new Bitmap(width, height);
            using (Graphics g = Graphics.FromImage(newBitmap))
            {
                g.SmoothingMode = SmoothingMode.HighQuality;
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.CompositingQuality = CompositingQuality.HighQuality;
                g.DrawImage(original, new Rectangle(0, 0, width, height));
            }
            return newBitmap;
        }

        public static int GetScreenDpi()
        {
            Graphics graphics = Graphics.FromHwnd(IntPtr.Zero);
            int dpi = (int)graphics.DpiX;
            graphics.Dispose();
            return dpi;
        }
    }
}
