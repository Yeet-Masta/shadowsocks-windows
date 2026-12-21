using System;
using System.Drawing;
using System.Linq;
using System.Text;
using System.Windows.Forms;
using Shadowsocks.Controller;
using Shadowsocks.Controller.Service;

namespace Shadowsocks.View
{
    /// <summary>Manages SIP008 online config (subscription) URLs.</summary>
    public sealed class OnlineConfigForm : Form
    {
        private readonly ShadowsocksController _controller;
        private readonly ListBox _sources = new ListBox { Dock = DockStyle.Fill, IntegralHeight = false };
        private readonly TextBox _address = new TextBox { Dock = DockStyle.Fill };
        private readonly Button _update, _updateAll, _copy, _remove, _add;
        private readonly Label _hint = new Label { AutoSize = true, ForeColor = Color.DarkRed, Dock = DockStyle.Fill };

        public OnlineConfigForm(ShadowsocksController controller)
        {
            _controller = controller;
            Ui.SetupToolWindow(this, Ui.T("OnlineConfigDelivery"), new Size(520, 420));

            _update = Ui.Button(Ui.T("updateButton_Content"), async (s, e) => await UpdateSelected());
            _updateAll = Ui.Button(Ui.T("updateAllButton_Content"), async (s, e) => await UpdateAll());
            _copy = Ui.Button(Ui.T("copyLinkButton_Content"), (s, e) => Clipboard.SetText(Selected));
            _remove = Ui.Button(Ui.T("removeButton_Content"), (s, e) => RemoveSelected());
            _add = Ui.Button(Ui.T("addButton_Content"), (s, e) => AddAddress());

            var side = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, Dock = DockStyle.Right, AutoSize = true, WrapContents = false };
            side.Controls.AddRange(new Control[] { _update, _updateAll, _copy, _remove });

            var addRow = Ui.Grid(2);
            addRow.Dock = DockStyle.Bottom;
            addRow.ColumnStyles[0] = new ColumnStyle(SizeType.Percent, 100);
            addRow.ColumnStyles[1] = new ColumnStyle(SizeType.AutoSize);
            addRow.Controls.Add(_address, 0, 0);
            addRow.Controls.Add(_add, 1, 0);
            addRow.Controls.Add(_hint, 0, 1);
            addRow.SetColumnSpan(_hint, 2);

            var listPanel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(8, 8, 0, 0) };
            listPanel.Controls.Add(_sources);

            Controls.Add(listPanel);
            Controls.Add(side);
            Controls.Add(addRow);
            AcceptButton = _add;

            foreach (var url in controller.GetCurrentConfiguration().onlineConfigSource)
                _sources.Items.Add(url);

            _sources.SelectedIndexChanged += (s, e) => RefreshButtons();
            _address.TextChanged += (s, e) => RefreshButtons();
            RefreshButtons();
        }

        private string Selected => _sources.SelectedItem as string ?? "";

        private void RefreshButtons()
        {
            bool hasSelection = !string.IsNullOrWhiteSpace(Selected);
            _update.Enabled = _copy.Enabled = _remove.Enabled = hasSelection;
            _updateAll.Enabled = _sources.Items.Count > 0;
            var address = _address.Text.Trim();
            bool valid = OnlineConfigResolver.IsAllowedUrl(address);
            _add.Enabled = valid;
            _hint.Text = address.Length == 0 || valid ? "" : "Online configuration must use https:// (plain HTTP can be tampered with).";
        }

        private void SaveSources() =>
            _controller.SaveOnlineConfigSource(_sources.Items.Cast<string>().ToList());

        private void AddAddress()
        {
            var address = _address.Text.Trim();
            if (!OnlineConfigResolver.IsAllowedUrl(address)) return;
            if (!_sources.Items.Contains(address)) _sources.Items.Add(address);
            _sources.SelectedItem = address;
            SaveSources();
            _address.Text = "";
        }

        private void RemoveSelected()
        {
            var url = Selected;
            while (_sources.Items.Contains(url)) _sources.Items.Remove(url);
            _controller.RemoveOnlineConfig(url);
            RefreshButtons();
        }

        private async System.Threading.Tasks.Task UpdateSelected()
        {
            UseWaitCursor = true;
            try
            {
                bool ok = await _controller.UpdateOnlineConfig(Selected);
                MessageBox.Show(Ui.T(ok ? "sip008UpdateSuccess" : "sip008UpdateFailure"), Text);
            }
            finally { UseWaitCursor = false; }
        }

        private async System.Threading.Tasks.Task UpdateAll()
        {
            UseWaitCursor = true;
            try
            {
                var failed = await _controller.UpdateAllOnlineConfig();
                if (failed.Count == 0)
                {
                    MessageBox.Show(Ui.T("sip008UpdateAllSuccess"), Text);
                }
                else
                {
                    var sb = new StringBuilder(Ui.T("sip008UpdateAllFailure"));
                    foreach (var url in failed) sb.AppendLine(url);
                    MessageBox.Show(sb.ToString(), Text);
                }
            }
            finally { UseWaitCursor = false; }
        }
    }
}
