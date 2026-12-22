using System;
using System.Buffers;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using NLog;
using Shadowsocks.Controller.Strategy;
using Shadowsocks.Model;
using Shadowsocks.Net.Crypto;
using Shadowsocks.Net.Protocol;

namespace Shadowsocks.Controller
{
    /// <summary>
    /// SOCKS5 UDP relay: datagrams from local clients (RSV | FRAG | ATYP | ADDR | PORT | DATA)
    /// are encrypted and sent to the Shadowsocks server; replies are decrypted and sent back.
    /// One association (server socket + codec) per local client endpoint, closed when idle.
    /// </summary>
    internal class UDPRelay : Listener.Service
    {
        private static readonly Logger logger = LogManager.GetCurrentClassLogger();
        private static readonly TimeSpan IdleTimeout = TimeSpan.FromMinutes(5);
        private const int MaxAssociations = 512;

        private readonly ShadowsocksController _controller;
        private readonly Dictionary<IPEndPoint, UDPHandler> _handlers = new Dictionary<IPEndPoint, UDPHandler>();
        private readonly Timer _sweep;

        public UDPRelay(ShadowsocksController controller)
        {
            _controller = controller;
            _sweep = new Timer(_ => Sweep(), null, TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(30));
        }

        public override bool Handle(byte[] firstPacket, int length, Socket socket, object state)
        {
            if (socket.ProtocolType != ProtocolType.Udp || length < 4)
            {
                return false;
            }
            if (firstPacket[2] != 0)
            {
                logger.Debug("Dropping fragmented SOCKS5 UDP datagram (FRAG != 0).");
                return true;
            }
            var udpState = (Listener.UDPState)state;
            var clientEndPoint = (IPEndPoint)udpState.remoteEndPoint;

            UDPHandler handler;
            lock (_handlers)
            {
                if (!_handlers.TryGetValue(clientEndPoint, out handler))
                {
                    Server server = _controller.GetAServer(IStrategyCallerType.UDP, clientEndPoint, null);
                    if (server == null || string.IsNullOrEmpty(server.server)) return true;
                    if (_handlers.Count >= MaxAssociations) EvictOldest();
                    handler = new UDPHandler(socket, server, clientEndPoint);
                    _handlers[clientEndPoint] = handler;
                }
            }
            // Skip RSV(2) + FRAG(1): the rest is "SOCKS address + payload".
            handler.Send(firstPacket.AsSpan(3, length - 3));
            return true;
        }

        private void EvictOldest()
        {
            IPEndPoint oldest = null;
            long when = long.MaxValue;
            foreach (var kv in _handlers)
            {
                if (kv.Value.LastActivity < when) { when = kv.Value.LastActivity; oldest = kv.Key; }
            }
            if (oldest != null)
            {
                _handlers[oldest].Close();
                _handlers.Remove(oldest);
            }
        }

        private void Sweep()
        {
            long limit = Environment.TickCount64 - (long)IdleTimeout.TotalMilliseconds;
            lock (_handlers)
            {
                var idle = new List<IPEndPoint>();
                foreach (var kv in _handlers)
                {
                    if (kv.Value.LastActivity < limit || kv.Value.Closed) idle.Add(kv.Key);
                }
                foreach (var ep in idle)
                {
                    _handlers[ep].Close();
                    _handlers.Remove(ep);
                }
            }
        }

        public override void Stop()
        {
            _sweep.Dispose();
            lock (_handlers)
            {
                foreach (var h in _handlers.Values) h.Close();
                _handlers.Clear();
            }
        }

        private sealed class UDPHandler
        {
            private readonly Socket _local;
            private readonly IPEndPoint _clientEndPoint;
            private readonly Server _server;
            private readonly UdpClientCodec _codec;
            private readonly CancellationTokenSource _cts = new CancellationTokenSource();
            private readonly Task<(Socket socket, IPEndPoint server)> _remote;
            private long _lastActivity = Environment.TickCount64;

            public long LastActivity => Interlocked.Read(ref _lastActivity);
            public bool Closed => _cts.IsCancellationRequested;

            public UDPHandler(Socket local, Server server, IPEndPoint clientEndPoint)
            {
                _local = local;
                _server = server;
                _clientEndPoint = clientEndPoint;
                _codec = new UdpClientCodec(ServerKeyCache.Get(server.method, server.password));
                _remote = OpenAsync();
                _ = ReceiveLoopAsync();
            }

            private async Task<(Socket, IPEndPoint)> OpenAsync()
            {
                IPAddress address;
                if (!IPAddress.TryParse(_server.server, out address))
                {
                    var addresses = await Dns.GetHostAddressesAsync(_server.server, _cts.Token).ConfigureAwait(false);
                    if (addresses.Length == 0) throw new SocketException((int)SocketError.HostNotFound);
                    address = addresses[0];
                }
                var endPoint = new IPEndPoint(address, _server.server_port);
                var socket = new Socket(endPoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                socket.Bind(new IPEndPoint(endPoint.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0));
                return (socket, endPoint);
            }

            public void Send(ReadOnlySpan<byte> socksAddressAndPayload)
            {
                Interlocked.Exchange(ref _lastActivity, Environment.TickCount64);
                byte[] packet = ArrayPool<byte>.Shared.Rent(socksAddressAndPayload.Length + _codec.Overhead);
                int n;
                try
                {
                    n = _codec.Encrypt(socksAddressAndPayload, packet);
                }
                catch (Exception e)
                {
                    ArrayPool<byte>.Shared.Return(packet);
                    logger.Warn($"UDP encrypt failed for {_server}: {e.Message}");
                    return;
                }
                _ = SendAsync(packet, n);
            }

            private async Task SendAsync(byte[] packet, int length)
            {
                try
                {
                    var (socket, server) = await _remote.ConfigureAwait(false);
                    await socket.SendToAsync(packet.AsMemory(0, length), SocketFlags.None, server, _cts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { }
                catch (ObjectDisposedException) { }
                catch (Exception e)
                {
                    logger.Debug($"UDP send to {_server} failed: {e.Message}");
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(packet);
                }
            }

            private async Task ReceiveLoopAsync()
            {
                byte[] buffer = ArrayPool<byte>.Shared.Rent(65536);
                byte[] reply = ArrayPool<byte>.Shared.Rent(65536 + 3);
                try
                {
                    var (socket, serverEndPoint) = await _remote.ConfigureAwait(false);
                    EndPoint any = new IPEndPoint(socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
                    while (!_cts.IsCancellationRequested)
                    {
                        var r = await socket.ReceiveFromAsync(buffer, SocketFlags.None, any, _cts.Token).ConfigureAwait(false);
                        // Only the server may answer. AEAD would reject strangers anyway, but with
                        // "none"/"plain" anyone who can reach this port could inject replies.
                        if (!serverEndPoint.Equals(r.RemoteEndPoint))
                        {
                            logger.Debug($"Dropped UDP packet from unexpected sender {r.RemoteEndPoint}.");
                            continue;
                        }
                        Interlocked.Exchange(ref _lastActivity, Environment.TickCount64);
                        int n;
                        try
                        {
                            n = _codec.Decrypt(buffer.AsSpan(0, r.ReceivedBytes), reply.AsSpan(3));
                        }
                        catch (Exception e) when (e is AuthenticationFailedException || e is ProtocolException)
                        {
                            // Bad or replayed packets are dropped; the association stays up.
                            logger.Debug($"Dropped UDP packet from {r.RemoteEndPoint}: {e.Message}");
                            continue;
                        }
                        reply[0] = reply[1] = reply[2] = 0; // RSV, FRAG
                        await _local.SendToAsync(reply.AsMemory(0, n + 3), SocketFlags.None, _clientEndPoint, _cts.Token).ConfigureAwait(false);
                    }
                }
                catch (OperationCanceledException) { }
                catch (ObjectDisposedException) { }
                catch (Exception e)
                {
                    logger.Warn($"UDP association with {_server} ended: {e.Message}");
                    _cts.Cancel();
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(buffer);
                    ArrayPool<byte>.Shared.Return(reply);
                }
            }

            public void Close()
            {
                _cts.Cancel();
                _remote.ContinueWith(t =>
                {
                    if (t.Status == TaskStatus.RanToCompletion) t.Result.socket.Dispose();
                    _codec.Dispose();
                }, TaskScheduler.Default);
            }
        }
    }
}
