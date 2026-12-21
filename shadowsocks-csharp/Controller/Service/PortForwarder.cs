using System;
using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using NLog;

namespace Shadowsocks.Controller
{
    /// <summary>Forwards connections that no other service claimed (HTTP proxy traffic) to Privoxy on loopback.</summary>
    class PortForwarder : Listener.Service
    {
        private static readonly Logger logger = LogManager.GetCurrentClassLogger();
        private readonly int _targetPort;
        private readonly CancellationTokenSource _stopping = new CancellationTokenSource();

        public PortForwarder(int targetPort)
        {
            _targetPort = targetPort;
        }

        public override bool Handle(byte[] firstPacket, int length, Socket socket, object state)
        {
            if (socket.ProtocolType != ProtocolType.Tcp)
            {
                return false;
            }
            byte[] first = new byte[length];
            Buffer.BlockCopy(firstPacket, 0, first, 0, length);
            _ = ForwardAsync(socket, first);
            return true;
        }

        private async Task ForwardAsync(Socket local, byte[] first)
        {
            var loopback = local.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
            using var remote = new Socket(loopback.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(_stopping.Token);
            try
            {
                await remote.ConnectAsync(new IPEndPoint(loopback, _targetPort), cts.Token).ConfigureAwait(false);
                await SendAllAsync(remote, first, cts.Token).ConfigureAwait(false);
                var up = PipeAsync(local, remote, cts.Token);
                var down = PipeAsync(remote, local, cts.Token);
                var done = await Task.WhenAny(up, down).ConfigureAwait(false);
                if (done.IsFaulted) cts.Cancel();
                await Task.WhenAll(up, down).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { }
            catch (Exception e)
            {
                logger.LogUsefulException(e);
            }
            finally
            {
                local.Dispose();
            }
        }

        private static async Task PipeAsync(Socket from, Socket to, CancellationToken ct)
        {
            byte[] buf = ArrayPool<byte>.Shared.Rent(16 * 1024);
            try
            {
                while (true)
                {
                    int n = await from.ReceiveAsync(buf, SocketFlags.None, ct).ConfigureAwait(false);
                    if (n == 0)
                    {
                        try { to.Shutdown(SocketShutdown.Send); } catch (SocketException) { }
                        return;
                    }
                    await SendAllAsync(to, buf.AsMemory(0, n), ct).ConfigureAwait(false);
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buf);
            }
        }

        private static async Task SendAllAsync(Socket s, ReadOnlyMemory<byte> data, CancellationToken ct)
        {
            while (!data.IsEmpty)
            {
                int n = await s.SendAsync(data, SocketFlags.None, ct).ConfigureAwait(false);
                data = data.Slice(n);
            }
        }

        public override void Stop() => _stopping.Cancel();
    }
}
