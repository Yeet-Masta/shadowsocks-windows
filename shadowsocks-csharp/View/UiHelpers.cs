using System;
using System.Drawing;
using System.Windows.Forms;

namespace Shadowsocks.View
{
    /// <summary>Small helpers shared by the code-built WinForms windows.</summary>
    internal static class Ui
    {
        /// <summary>Localized text from Localization/Strings.resx, falling back to the key.</summary>
        public static string T(string key) =>
            Localization.Strings.ResourceManager.GetString(key, Localization.Strings.Culture) ?? key;

        public static Label Label(string text) =>
            new Label { Text = text, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(3, 6, 3, 3) };

        public static Button Button(string text, EventHandler onClick)
        {
            var b = new Button { Text = text, AutoSize = true, MinimumSize = new Size(80, 0), Margin = new Padding(3) };
            if (onClick != null) b.Click += onClick;
            return b;
        }

        public static TableLayoutPanel Grid(int columns)
        {
            var grid = new TableLayoutPanel
            {
                ColumnCount = columns,
                Dock = DockStyle.Fill,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                Padding = new Padding(8),
            };
            for (int i = 0; i < columns; i++)
                grid.ColumnStyles.Add(new ColumnStyle(i == columns - 1 ? SizeType.Percent : SizeType.AutoSize, 100));
            return grid;
        }

        public static FlowLayoutPanel ButtonRow(params Control[] buttons)
        {
            var row = new FlowLayoutPanel
            {
                FlowDirection = FlowDirection.RightToLeft,
                Dock = DockStyle.Bottom,
                AutoSize = true,
                Padding = new Padding(8, 0, 8, 8),
            };
            // RightToLeft flow: add in reverse so they read left to right.
            for (int i = buttons.Length - 1; i >= 0; i--) row.Controls.Add(buttons[i]);
            return row;
        }

        /// <summary>Common setup for the small tool windows.</summary>
        public static void SetupToolWindow(Form form, string title, Size minSize)
        {
            form.Text = title;
            form.Icon = Program.MenuController?.AppIcon;
            form.StartPosition = FormStartPosition.CenterScreen;
            form.AutoScaleMode = AutoScaleMode.Dpi;
            form.Font = SystemFonts.MessageBoxFont;
            form.MinimumSize = minSize;
            form.Size = minSize;
            form.ShowInTaskbar = true;
        }

        public static void Error(string message) =>
            MessageBox.Show(message, "Shadowsocks", MessageBoxButtons.OK, MessageBoxIcon.Warning);
    }
}
