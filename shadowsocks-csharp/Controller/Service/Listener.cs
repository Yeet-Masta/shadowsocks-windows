using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using NLog;
using Shadowsocks.Model;

namespace Shadowsocks.Controller
{
    public class Listener
    {
        private static Logger logger = LogManager.GetCurrentClassLogger();

        public interface IService
        {
            bool Handle(byte[] firstPacket, int length, Socket socket, object state);

            void Stop();
        }

        public abstract class Service : IService
        {
            public abstract bool Handle(byte[] firstPacket, int length, Socket socket, object state);

            public virtual void Stop() { }
        }

        public class UDPState
        {
            public UDPState(Socket s)
            {
                socket = s;
                remoteEndPoint = new IPEndPoint(s.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
            }
            public Socket socket;
            // Large enough for any UDP datagram; services must copy what they keep.
            public byte[] buffer = new byte[65536];
            public EndPoint remoteEndPoint;
        }

        private static readonly TimeSpan FirstPacketTimeout = TimeSpan.FromSeconds(30);

        Configuration _config;
        bool _shareOverLAN;
        Socket _tcpSocket;
        Socket _udpSocket;
        List<IService> _services;

        public Listener(List<IService> services)
        {
            this._services = services;
        }

        private bool CheckIfPortInUse(int port)
        {
            IPGlobalProperties ipProperties = IPGlobalProperties.GetIPGlobalProperties();
            return ipProperties.GetActiveTcpListeners().Any(endPoint => endPoint.Port == port);
        }

        public void Start(Configuration config)
        {
            this._config = config;
            this._shareOverLAN = config.shareOverLan;

            if (CheckIfPortInUse(_config.localPort))
                throw new Exception(I18N.GetString("Port {0} already in use", _config.localPort));

            try
            {
                // Create a TCP/IP socket.
                _tcpSocket = new Socket(config.isIPv6Enabled ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                _udpSocket = new Socket(config.isIPv6Enabled ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                _tcpSocket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                _udpSocket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                IPEndPoint localEndPoint = null;
                localEndPoint = _shareOverLAN
                    ? new IPEndPoint(config.isIPv6Enabled ? IPAddress.IPv6Any : IPAddress.Any, _config.localPort)
                    : new IPEndPoint(config.isIPv6Enabled ? IPAddress.IPv6Loopback : IPAddress.Loopback, _config.localPort);

                // Bind the socket to the local endpoint and listen for incoming connections.
                _tcpSocket.Bind(localEndPoint);
                _udpSocket.Bind(localEndPoint);
                _tcpSocket.Listen(1024);

                // Start an asynchronous socket to listen for connections.
                logger.Info($"Shadowsocks started ({UpdateChecker.Version})");
                logger.Debug("Encryption methods: " + string.Join(", ", Shadowsocks.Net.Crypto.CipherInfo.Names));
                _ = AcceptLoopAsync(_tcpSocket);
                _ = ReceiveFromLoopAsync(_udpSocket);
            }
            catch (SocketException)
            {
                _tcpSocket.Close();
                throw;
            }
        }

        public void Stop()
        {
            if (_tcpSocket != null)
            {
                _tcpSocket.Close();
                _tcpSocket = null;
            }
            if (_udpSocket != null)
            {
                _udpSocket.Close();
                _udpSocket = null;
            }

            _services.ForEach(s => s.Stop());
        }

        private async Task ReceiveFromLoopAsync(Socket socket)
        {
            var state = new UDPState(socket);
            while (true)
            {
                try
                {
                    var r = await socket.ReceiveFromAsync(state.buffer, SocketFlags.None, state.remoteEndPoint).ConfigureAwait(false);
                    state.remoteEndPoint = r.RemoteEndPoint;
                    foreach (IService service in _services)
                    {
                        if (service.Handle(state.buffer, r.ReceivedBytes, socket, state))
                        {
                            break;
                        }
                    }
                }
                catch (ObjectDisposedException)
                {
                    return; // listener stopped
                }
                catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionReset || e.SocketErrorCode == SocketError.MessageSize)
                {
                    // ICMP port unreachable from an earlier send, or an oversized datagram: keep listening.
                    logger.Debug(e);
                }
                catch (Exception e)
                {
                    if (socket.SafeHandle.IsClosed) return;
                    logger.LogUsefulException(e);
                }
            }
        }

        private async Task AcceptLoopAsync(Socket listener)
        {
            while (true)
            {
                Socket conn;
                try
                {
                    conn = await listener.AcceptAsync().ConfigureAwait(false);
                }
                catch (ObjectDisposedException)
                {
                    return; // listener stopped
                }
                catch (SocketException e)
                {
                    if (listener.SafeHandle.IsClosed) return;
                    logger.LogUsefulException(e);
                    continue;
                }
                _ = DispatchAsync(conn);
            }
        }

        /// <summary>Reads the first bytes of a connection and hands it to the first service that accepts it.</summary>
        private async Task DispatchAsync(Socket conn)
        {
            byte[] buf = new byte[4096];
            try
            {
                using (var timeout = new CancellationTokenSource(FirstPacketTimeout))
                {
                    int bytesRead = await conn.ReceiveAsync(buf, SocketFlags.None, timeout.Token).ConfigureAwait(false);
                    if (bytesRead > 0)
                    {
                        foreach (IService service in _services)
                        {
                            if (service.Handle(buf, bytesRead, conn, null))
                            {
                                return;
                            }
                        }
                    }
                }
                // No service wants it (or the client sent nothing).
                conn.Close();
            }
            catch (OperationCanceledException)
            {
                logger.Debug("Closing connection that sent nothing.");
                conn.Close();
            }
            catch (Exception e)
            {
                logger.LogUsefulException(e);
                conn.Close();
            }
        }
    }
}
