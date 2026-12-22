using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Linq;
using System.Windows.Forms;

namespace Shadowsocks.View
{
    /// <summary>
    /// A small line chart of inbound/outbound speed over the last minute.
    /// Replaces System.Windows.Forms.DataVisualization, which does not exist on modern .NET.
    /// </summary>
    public sealed class TrafficChart : Control
    {
        private float[] _inbound = Array.Empty<float>();
        private float[] _outbound = Array.Empty<float>();
        private float _maximum = 1;
        private string _unit = "";
        private string _inboundText = "", _outboundText = "";

        // DefaultValue tells the designer to write these only when changed (WFO1000 on .NET 9+).
        [DefaultValue("Inbound")]
        public string InboundName { get; set; } = "Inbound";
        [DefaultValue("Outbound")]
        public string OutboundName { get; set; } = "Outbound";
        [DefaultValue(61)]
        public int Capacity { get; set; } = 61;
        [DefaultValue(typeof(Color), "255, 128, 0")]
        public Color InboundColor { get; set; } = Color.FromArgb(255, 128, 0);
        [DefaultValue(typeof(Color), "128, 128, 255")]
        public Color OutboundColor { get; set; } = Color.FromArgb(128, 128, 255);

        public TrafficChart()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer |
                     ControlStyles.ResizeRedraw | ControlStyles.UserPaint, true);
            BackColor = Color.White;
        }

        /// <summary>Sets the points (already scaled to <paramref name="unit"/>) and redraws.</summary>
        public void SetData(IEnumerable<float> inbound, IEnumerable<float> outbound, float maximum, string unit,
                            string lastInboundText, string lastOutboundText)
        {
            _inbound = inbound.ToArray();
            _outbound = outbound.ToArray();
            _maximum = maximum > 0 ? maximum : 1;
            _unit = unit ?? "";
            _inboundText = lastInboundText ?? "";
            _outboundText = lastOutboundText ?? "";
            Invalidate();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(BackColor);

            using (var font = new Font(Font.FontFamily, 7.5f))
            {
                var labelWidth = (int)Math.Ceiling(g.MeasureString($"{_maximum:0.##} {_unit}", font).Width) + 4;
                var plot = new Rectangle(labelWidth, 4, Math.Max(ClientSize.Width - labelWidth - 90, 10), Math.Max(ClientSize.Height - 8, 10));

                // grid and Y labels
                using (var gridPen = new Pen(Color.LightGray))
                {
                    for (int i = 0; i <= 2; i++)
                    {
                        float y = plot.Bottom - plot.Height * i / 2f;
                        g.DrawLine(gridPen, plot.Left, y, plot.Right, y);
                        var text = $"{_maximum * i / 2:0.##} {_unit}";
                        var size = g.MeasureString(text, font);
                        g.DrawString(text, font, Brushes.Gray, plot.Left - size.Width - 2, y - size.Height / 2);
                    }
                    for (int i = 0; i < Capacity; i += 5)
                    {
                        float x = plot.Left + plot.Width * i / (float)(Capacity - 1);
                        g.DrawLine(gridPen, x, plot.Top, x, plot.Bottom);
                    }
                }

                DrawSeries(g, plot, _inbound, InboundColor, _inboundText, font);
                DrawSeries(g, plot, _outbound, OutboundColor, _outboundText, font);

                // legend
                int ly = plot.Top;
                foreach (var (name, color) in new[] { (InboundName, InboundColor), (OutboundName, OutboundColor) })
                {
                    using (var b = new SolidBrush(color)) g.FillRectangle(b, plot.Right + 8, ly + 4, 10, 4);
                    g.DrawString(name, font, Brushes.Black, plot.Right + 22, ly);
                    ly += font.Height + 2;
                }
            }
        }

        private void DrawSeries(Graphics g, Rectangle plot, float[] values, Color color, string lastText, Font font)
        {
            if (values.Length == 0) return;
            // Right-align the data so the newest point is at the right edge.
            int offset = Capacity - values.Length;
            var points = new PointF[values.Length];
            for (int i = 0; i < values.Length; i++)
            {
                float x = plot.Left + plot.Width * (i + offset) / (float)(Capacity - 1);
                float y = plot.Bottom - plot.Height * Math.Min(values[i] / _maximum, 1f);
                points[i] = new PointF(x, y);
            }
            using (var pen = new Pen(color, 2))
            {
                if (points.Length > 1) g.DrawLines(pen, points);
            }
            var last = points[points.Length - 1];
            using (var b = new SolidBrush(color))
                g.DrawString(lastText, font, b, Math.Max(plot.Left, last.X - g.MeasureString(lastText, font).Width), Math.Max(plot.Top, last.Y - font.Height));
        }
    }
}
