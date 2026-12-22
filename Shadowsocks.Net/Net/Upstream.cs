using System;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Shadowsocks.Net.Protocol;

namespace Shadowsocks.Net
{
    /// <summary>Opens a TCP connection to host:port, directly or through a forward proxy.</summary>
    public interface IUpstreamConnector
    {
        Task<Socket> ConnectAsync(string host, int port, CancellationToken ct);
    }

    public sealed class DirectConnector : IUpstreamConnector
    {
        public static readonly DirectConnector Instance = new DirectConnector();

        public async Task<Socket> ConnectAsync(string host, int port, CancellationToken ct)
        {
            // A dual-mode socket connecting to a DnsEndPoint tries every resolved address.
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                if (IPAddress.TryParse(host.Trim('[', ']'), out var ip))
                    await socket.ConnectAsync(new IPEndPoint(ip, port), ct).ConfigureAwait(false);
                else
                    await socket.ConnectAsync(new DnsEndPoint(host, port), ct).ConfigureAwait(false);
                return socket;
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }
    }

    /// <summary>Connects through a SOCKS5 proxy, with optional username/password (RFC 1929).</summary>
    public sealed class Socks5Connector : IUpstreamConnector
    {
        private readonly string _proxyHost;
        private readonly int _proxyPort;
        private readonly NetworkCredential? _credential;

        public Socks5Connector(string proxyHost, int proxyPort, NetworkCredential? credential = null)
        {
            _proxyHost = proxyHost;
            _proxyPort = proxyPort;
            _credential = credential;
        }

        public async Task<Socket> ConnectAsync(string host, int port, CancellationToken ct)
        {
            var socket = await DirectConnector.Instance.ConnectAsync(_proxyHost, _proxyPort, ct).ConfigureAwait(false);
            try
            {
                var reader = new PrefixedReader(socket, ReadOnlyMemory<byte>.Empty, exact: true);
                bool auth = _credential != null && !string.IsNullOrEmpty(_credential.UserName);
                await Socks5Server.SendAllAsync(socket, auth ? new byte[] { 5, 2, 0, 2 } : new byte[] { 5, 1, 0 }, ct).ConfigureAwait(false);
                byte[] choice = await reader.ReadExactlyAsync(2, ct).ConfigureAwait(false);
                if (choice[0] != 5) throw new ProtocolException("Forward proxy is not a SOCKS5 server.");
                if (choice[1] == 2 && auth)
                {
                    byte[] user = Encoding.UTF8.GetBytes(_credential!.UserName);
                    byte[] pass = Encoding.UTF8.GetBytes(_credential.Password ?? "");
                    if (user.Length > 255 || pass.Length > 255) throw new ArgumentException("SOCKS5 username/password too long.");
                    byte[] msg = new byte[3 + user.Length + pass.Length];
                    msg[0] = 1;
                    msg[1] = (byte)user.Length;
                    user.CopyTo(msg, 2);
                    msg[2 + user.Length] = (byte)pass.Length;
                    pass.CopyTo(msg, 3 + user.Length);
                    await Socks5Server.SendAllAsync(socket, msg, ct).ConfigureAwait(false);
                    byte[] status = await reader.ReadExactlyAsync(2, ct).ConfigureAwait(false);
                    if (status[1] != 0) throw new ProtocolException("Forward proxy rejected the username or password.");
                }
                else if (choice[1] != 0)
                {
                    throw new ProtocolException("Forward proxy requires an authentication method we do not support.");
                }

                byte[] addr = SocksAddress.Encode(host, port);
                byte[] req = new byte[3 + addr.Length];
                req[0] = 5; req[1] = Socks5Server.CmdConnect; req[2] = 0;
                addr.CopyTo(req, 3);
                await Socks5Server.SendAllAsync(socket, req, ct).ConfigureAwait(false);

                byte[] head = await reader.ReadExactlyAsync(5, ct).ConfigureAwait(false);
                if (head[1] != 0) throw new ProtocolException($"Forward proxy could not connect (SOCKS5 reply {head[1]}).");
                int rest = head[3] switch
                {
                    SocksAddress.AtypIPv4 => 4 + 2 - 1,
                    SocksAddress.AtypIPv6 => 16 + 2 - 1,
                    SocksAddress.AtypDomain => head[4] + 2,
                    _ => throw new ProtocolException("Bad SOCKS5 reply from forward proxy."),
                };
                await reader.ReadExactlyAsync(rest, ct).ConfigureAwait(false);
                return socket;
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }
    }

    /// <summary>Connects through an HTTP proxy with CONNECT, with optional Basic authentication.</summary>
    public sealed class HttpConnectConnector : IUpstreamConnector
    {
        private readonly string _proxyHost;
        private readonly int _proxyPort;
        private readonly NetworkCredential? _credential;

        public HttpConnectConnector(string proxyHost, int proxyPort, NetworkCredential? credential = null)
        {
            _proxyHost = proxyHost;
            _proxyPort = proxyPort;
            _credential = credential;
        }

        public async Task<Socket> ConnectAsync(string host, int port, CancellationToken ct)
        {
            // The host goes into the request line and Host header: refuse anything that could end
            // the line early and add headers (server names can come from subscriptions or links).
            if (string.IsNullOrEmpty(host) || host.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
                throw new ArgumentException("Invalid host name for HTTP CONNECT.", nameof(host));
            if (port < 1 || port > 65535) throw new ArgumentOutOfRangeException(nameof(port));

            var socket = await DirectConnector.Instance.ConnectAsync(_proxyHost, _proxyPort, ct).ConfigureAwait(false);
            try
            {
                string authority = host.Contains(':') && !host.StartsWith("[") ? $"[{host}]:{port}" : $"{host}:{port}";
                var sb = new StringBuilder();
                sb.Append("CONNECT ").Append(authority).Append(" HTTP/1.1\r\n");
                sb.Append("Host: ").Append(authority).Append("\r\n");
                if (_credential != null && !string.IsNullOrEmpty(_credential.UserName))
                {
                    string token = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{_credential.UserName}:{_credential.Password}"));
                    sb.Append("Proxy-Authorization: Basic ").Append(token).Append("\r\n");
                }
                sb.Append("\r\n");
                await Socks5Server.SendAllAsync(socket, Encoding.ASCII.GetBytes(sb.ToString()), ct).ConfigureAwait(false);

                // Read the response head byte by byte so nothing past it is consumed.
                var head = new StringBuilder();
                byte[] one = new byte[1];
                int len;
                while ((len = head.Length) < 4 || head[len - 4] != '\r' || head[len - 3] != '\n' || head[len - 2] != '\r' || head[len - 1] != '\n')
                {
                    if (head.Length > 16 * 1024) throw new ProtocolException("HTTP proxy response header too long.");
                    int n = await socket.ReceiveAsync(one, SocketFlags.None, ct).ConfigureAwait(false);
                    if (n == 0) throw new ProtocolException("HTTP proxy closed the connection.");
                    head.Append((char)one[0]);
                }
                string statusLine = head.ToString().Split("\r\n")[0];
                string[] parts = statusLine.Split(' ');
                if (parts.Length < 2 || !parts[0].StartsWith("HTTP/") || parts[1].Length != 3 || parts[1][0] != '2')
                    throw new ProtocolException($"HTTP proxy refused CONNECT: {statusLine}");
                return socket;
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }
    }
}
