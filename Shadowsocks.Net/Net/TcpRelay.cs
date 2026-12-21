using System;
using System.Buffers;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace Shadowsocks.Net
{
    /// <summary>Copies data both ways between a local client socket and a Shadowsocks server stream.</summary>
    public static class TcpRelay
    {
        private const int BufferSize = 16 * 1024;

        /// <summary>
        /// Relays until both directions reach EOF (half-close is passed through), an error occurs,
        /// or <paramref name="ct"/> is cancelled. Disposes the server stream and closes the client
        /// socket on return.
        /// </summary>
        /// <param name="initialData">Client bytes already received; sent together with the request header.</param>
        public static async Task RunAsync(Socket client, ReadOnlyMemory<byte> initialData, ShadowsocksStream server,
            Socket serverSocket, Action? onActivity, CancellationToken ct)
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            try
            {
                var up = UpAsync(client, initialData, server, serverSocket, onActivity, cts.Token);
                var down = DownAsync(client, server, onActivity, cts.Token);
                var first = await Task.WhenAny(up, down).ConfigureAwait(false);
                if (first.IsFaulted || first.IsCanceled) cts.Cancel();
                // Close sockets so the other direction unblocks if we are tearing down.
                try
                {
                    await Task.WhenAll(up, down).ConfigureAwait(false);
                }
                finally
                {
                    cts.Cancel();
                }
            }
            finally
            {
                server.Dispose();
                try { client.Shutdown(SocketShutdown.Both); } catch (SocketException) { } catch (ObjectDisposedException) { }
                client.Dispose();
            }
        }

        private static async Task UpAsync(Socket client, ReadOnlyMemory<byte> initial, ShadowsocksStream server,
            Socket serverSocket, Action? onActivity, CancellationToken ct)
        {
            byte[] buf = ArrayPool<byte>.Shared.Rent(BufferSize);
            try
            {
                await server.WriteAsync(initial, ct).ConfigureAwait(false);
                while (true)
                {
                    int n = await client.ReceiveAsync(buf, SocketFlags.None, ct).ConfigureAwait(false);
                    if (n == 0)
                    {
                        try { serverSocket.Shutdown(SocketShutdown.Send); } catch (SocketException) { }
                        return;
                    }
                    onActivity?.Invoke();
                    await server.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buf);
            }
        }

        private static async Task DownAsync(Socket client, ShadowsocksStream server, Action? onActivity, CancellationToken ct)
        {
            byte[] buf = ArrayPool<byte>.Shared.Rent(BufferSize);
            try
            {
                while (true)
                {
                    int n = await server.ReadAsync(buf, ct).ConfigureAwait(false);
                    if (n == 0)
                    {
                        try { client.Shutdown(SocketShutdown.Send); } catch (SocketException) { }
                        return;
                    }
                    onActivity?.Invoke();
                    await Socks5Server.SendAllAsync(client, buf.AsMemory(0, n), ct).ConfigureAwait(false);
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buf);
            }
        }
    }
}
