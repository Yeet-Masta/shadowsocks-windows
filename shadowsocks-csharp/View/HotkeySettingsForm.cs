using System;
using System.Drawing;
using System.Text;
using System.Windows.Forms;
using Shadowsocks.Controller;
using Shadowsocks.Model;

namespace Shadowsocks.View
{
    /// <summary>Records and registers the global hotkeys.</summary>
    public sealed class HotkeySettingsForm : Form
    {
        private sealed class Row
        {
            public string Callback;
            public TextBox Box;
            public Label Status;
        }

        private readonly ShadowsocksController _controller;
        private readonly Row[] _rows;
        private readonly CheckBox _registerAtStartup = new CheckBox { Text = Ui.T("RegisterHotkeysAtStartup"), AutoSize = true };

        public HotkeySettingsForm(ShadowsocksController controller)
        {
            _controller = controller;
            Ui.SetupToolWindow(this, Ui.T("Hotkeys"), new Size(420, 300));
            var config = controller.GetCurrentConfiguration().hotkey;

            var items = new (string label, string callback, string value)[]
            {
                (Ui.T("ToggleSystemProxy"), "SwitchSystemProxyCallback", config.SwitchSystemProxy),
                (Ui.T("ToggleProxyMode"), "SwitchSystemProxyModeCallback", config.SwitchSystemProxyMode),
                (Ui.T("AllowClientsFromLAN"), "SwitchAllowLanCallback", config.SwitchAllowLan),
                (Ui.T("OpenLogsWindow"), "ShowLogsCallback", config.ShowLogs),
                (Ui.T("SwitchToPreviousServer"), "ServerMoveUpCallback", config.ServerMoveUp),
                (Ui.T("SwitchToNextServer"), "ServerMoveDownCallback", config.ServerMoveDown),
            };

            var grid = Ui.Grid(3);
            grid.ColumnStyles[1] = new ColumnStyle(SizeType.Percent, 100);
            grid.ColumnStyles[2] = new ColumnStyle(SizeType.AutoSize);
            _rows = new Row[items.Length];
            for (int i = 0; i < items.Length; i++)
            {
                var row = new Row
                {
                    Callback = items[i].callback,
                    Box = new TextBox { Dock = DockStyle.Fill, ReadOnly = true, BackColor = SystemColors.Window, Text = items[i].value ?? "" },
                    Status = new Label { AutoSize = true, Margin = new Padding(3, 6, 3, 3), Text = "" },
                };
                row.Box.KeyDown += (s, e) => { RecordKey(row.Box, e); e.SuppressKeyPress = true; };
                row.Box.KeyUp += (s, e) => { if (row.Box.Text.EndsWith("+")) row.Box.Text = ""; };
                _rows[i] = row;
                grid.Controls.Add(Ui.Label(items[i].label), 0, i);
                grid.Controls.Add(row.Box, 1, i);
                grid.Controls.Add(row.Status, 2, i);
            }
            grid.Controls.Add(_registerAtStartup, 0, items.Length);
            grid.SetColumnSpan(_registerAtStartup, 3);
            _registerAtStartup.Checked = config.RegHotkeysAtStartup;

            var registerAll = Ui.Button(Ui.T("registerAllButton_Content"), (s, e) => RegisterAll(save: false));
            var save = Ui.Button(Ui.T("saveButton_Content"), (s, e) => RegisterAll(save: true));
            var cancel = Ui.Button(Ui.T("cancelButton_Content"), (s, e) => Close());
            CancelButton = cancel;

            Controls.Add(grid);
            Controls.Add(Ui.ButtonRow(registerAll, save, cancel));
        }

        /// <summary>Turns a key press into text such as "Ctrl+Alt+K". Backspace/Delete clear the box.</summary>
        private static void RecordKey(TextBox box, KeyEventArgs e)
        {
            if (e.Modifiers == Keys.None && (e.KeyCode == Keys.Back || e.KeyCode == Keys.Delete))
            {
                box.Text = "";
                return;
            }
            var sb = new StringBuilder();
            if (e.Control) sb.Append("Ctrl+");
            if (e.Alt) sb.Append("Alt+");
            if (e.Shift) sb.Append("Shift+");
            bool isModifierKey = e.KeyCode == Keys.ControlKey || e.KeyCode == Keys.ShiftKey || e.KeyCode == Keys.Menu ||
                                 e.KeyCode == Keys.LWin || e.KeyCode == Keys.RWin;
            if (sb.Length > 0 && !isModifierKey)
                sb.Append(Shadowsocks.Controller.Hotkeys.HotKeys.KeyName(e.KeyCode));
            box.Text = sb.ToString();
        }

        private void RegisterAll(bool save)
        {
            bool allOk = true;
            foreach (var row in _rows)
            {
                bool ok = HotkeyReg.RegHotkeyFromString(row.Box.Text, row.Callback);
                row.Status.Text = ok ? "✔" : "❌";
                row.Status.ForeColor = ok ? Color.Green : Color.Red;
                allOk &= ok;
            }
            if (allOk && save)
            {
                _controller.SaveHotkeyConfig(new HotkeyConfig
                {
                    SwitchSystemProxy = _rows[0].Box.Text,
                    SwitchSystemProxyMode = _rows[1].Box.Text,
                    SwitchAllowLan = _rows[2].Box.Text,
                    ShowLogs = _rows[3].Box.Text,
                    ServerMoveUp = _rows[4].Box.Text,
                    ServerMoveDown = _rows[5].Box.Text,
                    RegHotkeysAtStartup = _registerAtStartup.Checked,
                });
                Close();
            }
        }
    }
}
