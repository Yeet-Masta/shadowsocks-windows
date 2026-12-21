using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

using NLog;

using Shadowsocks.Controller.Strategy;
using Shadowsocks.Model;
using Shadowsocks.Net;
using Shadowsocks.Net.Crypto;
using Shadowsocks.Util.Sockets;

namespace Shadowsocks.Controller
{
    /// <summary>
    /// Local SOCKS5 front end: accepts CONNECT (and the TCP side of UDP ASSOCIATE) and relays
    /// CONNECT streams to a Shadowsocks server, directly, through a SIP003 plugin or through
    /// the configured forward proxy.
    /// </summary>
    internal class TCPRelay : Listener.Service
    {
        public event EventHandler<SSTCPConnectedEventArgs> OnConnected;
        public event EventHandler<SSTransmitEventArgs> OnInbound;
        public event EventHandler<SSTransmitEventArgs> OnOutbound;
        public event EventHandler<SSRelayEventArgs> OnFailed;

        private static readonly Logger logger = LogManager.GetCurrentClassLogger();
        private static readonly TimeSpan IdleTimeout = TimeSpan.FromSeconds(900);
        private static readonly TimeSpan HandshakeTimeout = TimeSpan.FromSeconds(30);

        private readonly ShadowsocksController _controller;
        private readonly Configuration _config;
        private readonly ConnectionTracker _tracker = new ConnectionTracker(IdleTimeout);
        private readonly CancellationTokenSource _stopping = new CancellationTokenSource();

        public TCPRelay(ShadowsocksController controller, Configuration conf)
        {
            _controller = controller;
            _config = conf;
        }

        public int ActiveConnections => _tracker.Count;

        public override bool Handle(byte[] firstPacket, int length, Socket socket, object state)
        {
            if (socket.ProtocolType != ProtocolType.Tcp || length < 2 || firstPacket[0] != 5)
            {
                return false;
            }
            // The listener reuses its buffer, so take a copy before going async.
            byte[] prefix = new byte[length];
            Buffer.BlockCopy(firstPacket, 0, prefix, 0, length);
            _ = HandleAsync(socket, prefix);
            return true;
        }

        private async Task HandleAsync(Socket client, byte[] prefix)
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(_stopping.Token);
            using var entry = _tracker.Register(() => cts.Cancel());
            Server server = null;
            try
            {
                client.NoDelay = true;
                Socks5Request request;
                using (var handshakeTimeout = CancellationTokenSource.CreateLinkedTokenSource(cts.Token))
                {
                    handshakeTimeout.CancelAfter(HandshakeTimeout);
                    request = await Socks5Server.HandshakeAsync(client, prefix, handshakeTimeout.Token).ConfigureAwait(false);
                }

                switch (request.Command)
                {
                    case Socks5Server.CmdConnect:
                        break;
                    case Socks5Server.CmdUdpAssociate:
                        await HoldUdpAssociationAsync(client, cts.Token).ConfigureAwait(false);
                        return;
                    default:
                        logger.Debug($"Unsupported SOCKS5 command {request.Command}");
                        await Socks5Server.SendReplyAsync(client, Socks5Server.RepCommandNotSupported, null, cts.Token).ConfigureAwait(false);
                        return;
                }

                logger.Debug($"connect to {request.Host}:{request.Port}");
                server = _controller.GetAServer(IStrategyCallerType.TCP, (IPEndPoint)client.RemoteEndPoint,
                    SocketUtil.GetEndPoint(request.Host, request.Port));
                if (server == null || string.IsNullOrEmpty(server.server))
                {
                    await Socks5Server.SendReplyAsync(client, Socks5Server.RepGeneralFailure, null, cts.Token).ConfigureAwait(false);
                    throw new ArgumentException("No server configured");
                }
                ServerKey key = ServerKeyCache.Get(server.method, server.password);

                // Reply first (as before): clients start sending immediately, and that data can
                // ride along with the Shadowsocks request header.
                await Socks5Server.SendReplyAsync(client, Socks5Server.RepSucceeded, null, cts.Token).ConfigureAwait(false);

                Socket serverSocket = await ConnectToServerAsync(server, cts.Token).ConfigureAwait(false);
                var stream = new ShadowsocksStream(new NetworkStream(serverSocket, ownsSocket: true), key, request.Address);
                var s = server;
                stream.BytesSent += n => { entry.Touch(); OnOutbound?.Invoke(this, new SSTransmitEventArgs(s, n)); };
                stream.BytesReceived += n => { entry.Touch(); OnInbound?.Invoke(this, new SSTransmitEventArgs(s, n)); };

                byte[] initial;
                try
                {
                    initial = await ReadAvailableAsync(client, request.Leftover).ConfigureAwait(false);
                }
                catch
                {
                    stream.Dispose();
                    throw;
                }
                // RunAsync owns (and disposes) the stream and the client socket from here on.
                await TcpRelay.RunAsync(client, initial, stream, serverSocket, entry.Touch, cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cts.IsCancellationRequested)
            {
                logger.Debug(_stopping.IsCancellationRequested ? "Connection closed: stopping." : "Closing timed out TCP connection.");
            }
            catch (AuthenticationFailedException)
            {
                // Usually a wrong password or method for this server.
                logger.Error($"Decryption failed for data from {server?.ToString()}: check the password and encryption method.");
            }
            catch (Exception e)
            {
                logger.LogUsefulException(e);
            }
            finally
            {
                try { client.Dispose(); } catch (ObjectDisposedException) { }
            }
        }

        private async Task<Socket> ConnectToServerAsync(Server server, CancellationToken ct)
        {
            IUpstreamConnector connector;
            string host = server.server;
            int port = server.server_port;
            TimeSpan timeout = TimeSpan.FromSeconds(server.timeout > 0 ? server.timeout : 5);

            if (_controller.GetPluginLocalEndPointIfConfigured(server) is IPEndPoint pluginEP)
            {
                connector = DirectConnector.Instance;
                host = pluginEP.Address.ToString();
                port = pluginEP.Port;
            }
            else if (_config.proxy.useProxy)
            {
                var p = _config.proxy;
                NetworkCredential auth = p.useAuth ? new NetworkCredential(p.authUser, p.authPwd) : null;
                connector = p.proxyType switch
                {
                    ForwardProxyConfig.PROXY_SOCKS5 => new Socks5Connector(p.proxyServer, p.proxyPort, auth),
                    ForwardProxyConfig.PROXY_HTTP => new HttpConnectConnector(p.proxyServer, p.proxyPort, auth),
                    _ => throw new NotSupportedException("Unknown forward proxy."),
                };
                timeout += TimeSpan.FromSeconds(p.proxyTimeout > 0 ? p.proxyTimeout : 3);
            }
            else
            {
                connector = DirectConnector.Instance;
            }

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(timeout);
            var sw = Stopwatch.StartNew();
            try
            {
                Socket socket = await connector.ConnectAsync(host, port, timeoutCts.Token).ConfigureAwait(false);
                logger.Debug($"Socket connected to ss server: {server}");
                OnConnected?.Invoke(this, new SSTCPConnectedEventArgs(server, sw.Elapsed));
                return socket;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                OnFailed?.Invoke(this, new SSRelayEventArgs(server));
                throw new TimeoutException($"{server} timed out");
            }
            catch (Exception e) when (!(e is OperationCanceledException))
            {
                OnFailed?.Invoke(this, new SSRelayEventArgs(server));
                throw;
            }
        }

        /// <summary>Takes any client data already waiting, so it can be sent with the request header.</summary>
        private static async Task<byte[]> ReadAvailableAsync(Socket client, byte[] leftover)
        {
            int available = Math.Min(client.Available, 16 * 1024);
            if (available <= 0) return leftover;
            byte[] buf = new byte[leftover.Length + available];
            leftover.CopyTo(buf, 0);
            int n = await client.ReceiveAsync(buf.AsMemory(leftover.Length), SocketFlags.None).ConfigureAwait(false);
            return n == available ? buf : buf.AsSpan(0, leftover.Length + n).ToArray();
        }

        /// <summary>
        /// UDP ASSOCIATE: reply with our UDP endpoint (the listener shares the port), then keep the
        /// TCP connection open until the client closes it, as RFC 1928 requires.
        /// </summary>
        private static async Task HoldUdpAssociationAsync(Socket client, CancellationToken ct)
        {
            await Socks5Server.SendReplyAsync(client, Socks5Server.RepSucceeded, (IPEndPoint)client.LocalEndPoint, ct).ConfigureAwait(false);
            byte[] buf = new byte[512];
            while (await client.ReceiveAsync(buf, SocketFlags.None, ct).ConfigureAwait(false) > 0) { }
        }

        public override void Stop()
        {
            _stopping.Cancel();
            _tracker.Dispose();
        }
    }

    /// <summary>Caches derived keys so EVP_BytesToKey/base64 decoding is not repeated per connection.</summary>
    internal static class ServerKeyCache
    {
        private static readonly ConcurrentDictionary<(string, string), ServerKey> Cache = new ConcurrentDictionary<(string, string), ServerKey>();

        public static ServerKey Get(string method, string password)
        {
            if (string.IsNullOrEmpty(method)) method = Server.DefaultMethod;
            if (Cache.Count > 256) Cache.Clear();
            return Cache.GetOrAdd((method.ToLowerInvariant(), password ?? ""), k => ServerKey.Create(k.Item1, k.Item2));
        }
    }

    public class SSRelayEventArgs : EventArgs
    {
        public readonly Server server;

        public SSRelayEventArgs(Server server)
        {
            this.server = server;
        }
    }

    public class SSTransmitEventArgs : SSRelayEventArgs
    {
        public readonly long length;
        public SSTransmitEventArgs(Server server, long length) : base(server)
        {
            this.length = length;
        }
    }

    public class SSTCPConnectedEventArgs : SSRelayEventArgs
    {
        public readonly TimeSpan latency;

        public SSTCPConnectedEventArgs(Server server, TimeSpan latency) : base(server)
        {
            this.latency = latency;
        }
    }
}
