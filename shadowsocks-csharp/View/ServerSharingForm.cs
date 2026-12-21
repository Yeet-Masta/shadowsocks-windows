using System;
using System.Drawing;
using System.Windows.Forms;
using Shadowsocks.Controller;
using Shadowsocks.Model;

namespace Shadowsocks.View
{
    /// <summary>Shows the ss:// link and QR code of each server.</summary>
    public sealed class ServerSharingForm : Form
    {
        private readonly Configuration _config;
        private readonly ListBox _servers = new ListBox { Dock = DockStyle.Left, Width = 220, IntegralHeight = false };
        private readonly PictureBox _qr = new PictureBox { Dock = DockStyle.Fill, SizeMode = PictureBoxSizeMode.Zoom, BackColor = Color.White };
        private readonly TextBox _url = new TextBox { Dock = DockStyle.Fill, ReadOnly = true };

        public ServerSharingForm(ShadowsocksController controller)
        {
            _config = controller.GetCurrentConfiguration();
            Ui.SetupToolWindow(this, Ui.T("ServerSharing"), new Size(680, 420));

            var urlRow = Ui.Grid(2);
            urlRow.Dock = DockStyle.Bottom;
            urlRow.ColumnStyles[0] = new ColumnStyle(SizeType.Percent, 100);
            urlRow.ColumnStyles[1] = new ColumnStyle(SizeType.AutoSize);
            urlRow.Controls.Add(_url, 0, 0);
            urlRow.Controls.Add(Ui.Button(Ui.T("Copy"), (s, e) => { if (_url.Text.Length > 0) Clipboard.SetText(_url.Text); }), 1, 0);

            var qrPanel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(8) };
            qrPanel.Controls.Add(_qr);

            Controls.Add(qrPanel);
            Controls.Add(_servers);
            Controls.Add(urlRow);

            foreach (var server in _config.configs) _servers.Items.Add(server);
            _servers.SelectedIndexChanged += (s, e) => ShowSelected();
            if (_servers.Items.Count > 0) _servers.SelectedIndex = 0;
        }

        private void ShowSelected()
        {
            if (!(_servers.SelectedItem is Server server)) return;
            _url.Text = server.GetURL(_config.generateLegacyUrl);
            var old = _qr.Image;
            _qr.Image = RenderQrCode(_url.Text);
            old?.Dispose();
        }

        internal static Bitmap RenderQrCode(string text)
        {
            var qrCode = ZXing.QrCode.Internal.Encoder.encode(text, ZXing.QrCode.Internal.ErrorCorrectionLevel.L);
            var matrix = qrCode.Matrix;
            const int quietZone = 2;
            int blockSize = Math.Max(1024 / (matrix.Height + 2 * quietZone), 1);
            var bitmap = new Bitmap((matrix.Width + 2 * quietZone) * blockSize, (matrix.Height + 2 * quietZone) * blockSize);
            using (var g = Graphics.FromImage(bitmap))
            {
                g.Clear(Color.White);
                for (int x = 0; x < matrix.Width; x++)
                    for (int y = 0; y < matrix.Height; y++)
                        if (matrix[x, y] != 0)
                            g.FillRectangle(Brushes.Black, (x + quietZone) * blockSize, (y + quietZone) * blockSize, blockSize, blockSize);
            }
            return bitmap;
        }
    }
}
