using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace Shadowsocks.Net.Tests
{
    /// <summary>Loopback TCP and UDP echo servers used as relay targets.</summary>
    internal sealed class EchoServers : IDisposable
    {
        private readonly TcpListener _tcp;
        private readonly UdpClient _udp;
        private readonly CancellationTokenSource _cts = new CancellationTokenSource();

        public int TcpPort { get; }
        public int UdpPort { get; }

        public EchoServers()
        {
            _tcp = new TcpListener(IPAddress.Loopback, 0);
            _tcp.Start();
            TcpPort = ((IPEndPoint)_tcp.LocalEndpoint).Port;
            _udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            UdpPort = ((IPEndPoint)_udp.Client.LocalEndPoint!).Port;
            _ = AcceptLoop();
            _ = UdpLoop();
        }

        private async Task AcceptLoop()
        {
            while (!_cts.IsCancellationRequested)
            {
                Socket s;
                try { s = await _tcp.AcceptSocketAsync(_cts.Token); }
                catch { return; }
                _ = Task.Run(async () =>
                {
                    using (s)
                    {
                        var buf = new byte[65536];
                        try
                        {
                            while (true)
                            {
                                int n = await s.ReceiveAsync(buf, SocketFlags.None, _cts.Token);
                                if (n == 0) { s.Shutdown(SocketShutdown.Send); return; }
                                int sent = 0;
                                while (sent < n) sent += await s.SendAsync(buf.AsMemory(sent, n - sent), SocketFlags.None, _cts.Token);
                            }
                        }
                        catch { }
                    }
                });
            }
        }

        private async Task UdpLoop()
        {
            while (!_cts.IsCancellationRequested)
            {
                try
                {
                    var r = await _udp.ReceiveAsync(_cts.Token);
                    await _udp.SendAsync(r.Buffer, r.RemoteEndPoint, _cts.Token);
                }
                catch { return; }
            }
        }

        public void Dispose()
        {
            _cts.Cancel();
            _tcp.Stop();
            _udp.Dispose();
        }
    }
}
