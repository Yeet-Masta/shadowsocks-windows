using System;
using System.Drawing;
using System.Windows.Forms;
using Newtonsoft.Json.Linq;
using Shadowsocks.Controller;

namespace Shadowsocks.View
{
    /// <summary>Shows a new release's notes and lets the user update, skip it, or decide later.</summary>
    public sealed class UpdatePromptForm : Form
    {
        public UpdatePromptForm(UpdateChecker updateChecker, JToken release)
        {
            Ui.SetupToolWindow(this, Ui.T("VersionUpdate"), new Size(640, 480));

            var title = new Label
            {
                Text = Ui.T("updatePromptTitle"),
                Font = new Font(SystemFonts.MessageBoxFont.FontFamily, 12, FontStyle.Bold),
                AutoSize = true,
                Dock = DockStyle.Top,
                Padding = new Padding(8, 8, 8, 0),
            };
            var body = new Label { Text = Ui.T("updatePromptBody"), AutoSize = true, Dock = DockStyle.Top, Padding = new Padding(8, 4, 8, 4) };

            bool prerelease = (bool?)release["prerelease"] ?? false;
            var notes = new TextBox
            {
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                Dock = DockStyle.Fill,
                BackColor = SystemColors.Window,
                Text = $"{(prerelease ? "⚠ Pre-release" : "ℹ Release")} {(string)release["tag_name"]}\r\n\r\n" +
                       ((string)release["body"] ?? "").Replace("\r\n", "\n").Replace("\n", "\r\n"),
            };
            var notesPanel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(8) };
            notesPanel.Controls.Add(notes);

            var update = Ui.Button(Ui.T("updateButton_Content"), async (s, e) =>
            {
                Enabled = false;
                try { await updateChecker.DoUpdate(); }
                finally { if (!IsDisposed) Enabled = true; }
            });
            var skip = Ui.Button(Ui.T("skipVersionButton_Content"), (s, e) => updateChecker.SkipUpdate());
            var notNow = Ui.Button(Ui.T("notNowButton_Content"), (s, e) => Close());
            CancelButton = notNow;

            Controls.Add(notesPanel);
            Controls.Add(body);
            Controls.Add(title);
            Controls.Add(Ui.ButtonRow(update, skip, notNow));
        }
    }
}
