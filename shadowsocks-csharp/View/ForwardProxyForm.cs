using System;
using System.Drawing;
using System.Windows.Forms;
using Shadowsocks.Controller;
using Shadowsocks.Model;

namespace Shadowsocks.View
{
    /// <summary>Settings for the proxy that Shadowsocks itself connects through.</summary>
    public sealed class ForwardProxyForm : Form
    {
        private readonly ShadowsocksController _controller;
        private readonly RadioButton _none = new RadioButton { Text = Ui.T("NoProxy"), AutoSize = true };
        private readonly RadioButton _socks5 = new RadioButton { Text = Ui.T("SOCKS5"), AutoSize = true };
        private readonly RadioButton _http = new RadioButton { Text = Ui.T("HTTP"), AutoSize = true };
        private readonly TextBox _address = new TextBox { Dock = DockStyle.Fill };
        private readonly NumericUpDown _port = new NumericUpDown { Minimum = 1, Maximum = 65535, Dock = DockStyle.Fill };
        private readonly NumericUpDown _timeout = new NumericUpDown { Minimum = 1, Maximum = 10, Dock = DockStyle.Fill };
        private readonly TextBox _username = new TextBox { Dock = DockStyle.Fill };
        private readonly TextBox _password = new TextBox { Dock = DockStyle.Fill, UseSystemPasswordChar = true };
        private readonly GroupBox _details = new GroupBox { Text = Ui.T("Details"), Dock = DockStyle.Fill, AutoSize = true };

        public ForwardProxyForm(ShadowsocksController controller)
        {
            _controller = controller;
            Ui.SetupToolWindow(this, Ui.T("ForwardProxy"), new Size(320, 420));

            var type = new GroupBox { Text = Ui.T("Type"), Dock = DockStyle.Top, AutoSize = true };
            var typeRow = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true };
            typeRow.Controls.AddRange(new Control[] { _none, _socks5, _http });
            type.Controls.Add(typeRow);

            var grid = Ui.Grid(2);
            grid.Controls.Add(Ui.Label(Ui.T("Address")), 0, 0); grid.Controls.Add(_address, 1, 0);
            grid.Controls.Add(Ui.Label(Ui.T("Port")), 0, 1); grid.Controls.Add(_port, 1, 1);
            grid.Controls.Add(Ui.Label(Ui.T("Timeout")), 0, 2); grid.Controls.Add(_timeout, 1, 2);
            grid.Controls.Add(new Label { Text = Ui.T("CredentialsOptional"), AutoSize = true, Margin = new Padding(3, 10, 3, 3) }, 0, 3);
            grid.SetColumnSpan(grid.GetControlFromPosition(0, 3), 2);
            grid.Controls.Add(Ui.Label(Ui.T("Username")), 0, 4); grid.Controls.Add(_username, 1, 4);
            grid.Controls.Add(Ui.Label(Ui.T("Password")), 0, 5); grid.Controls.Add(_password, 1, 5);
            _details.Controls.Add(grid);

            var save = Ui.Button(Ui.T("saveButton_Content"), (s, e) => SaveAndClose());
            var cancel = Ui.Button(Ui.T("cancelButton_Content"), (s, e) => Close());
            AcceptButton = save;
            CancelButton = cancel;

            Controls.Add(_details);
            Controls.Add(type);
            Controls.Add(Ui.ButtonRow(save, cancel));

            var proxy = controller.GetCurrentConfiguration().proxy;
            if (!proxy.useProxy) _none.Checked = true;
            else if (proxy.proxyType == ForwardProxyConfig.PROXY_SOCKS5) _socks5.Checked = true;
            else _http.Checked = true;
            _address.Text = proxy.proxyServer;
            _port.Value = Math.Min(Math.Max(proxy.proxyPort, 1), 65535);
            _timeout.Value = Math.Min(Math.Max(proxy.proxyTimeout, 1), 10);
            _username.Text = proxy.authUser;
            _password.Text = proxy.authPwd;

            _none.CheckedChanged += (s, e) => _details.Enabled = !_none.Checked;
            _details.Enabled = !_none.Checked;
        }

        private void SaveAndClose()
        {
            if (!_none.Checked)
            {
                if (string.IsNullOrWhiteSpace(_address.Text))
                {
                    Ui.Error("Address can't be empty or whitespaces.");
                    return;
                }
                if (string.IsNullOrWhiteSpace(_username.Text) != string.IsNullOrWhiteSpace(_password.Text))
                {
                    Ui.Error("You must provide both username and password.");
                    return;
                }
            }

            _controller.SaveProxy(new ForwardProxyConfig
            {
                useProxy = !_none.Checked,
                proxyType = _http.Checked ? ForwardProxyConfig.PROXY_HTTP : ForwardProxyConfig.PROXY_SOCKS5,
                proxyServer = _address.Text.Trim(),
                proxyPort = (int)_port.Value,
                proxyTimeout = (int)_timeout.Value,
                authUser = _username.Text,
                authPwd = _password.Text,
            });
            Close();
        }
    }
}
