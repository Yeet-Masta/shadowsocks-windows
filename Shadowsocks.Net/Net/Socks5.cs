using System;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Shadowsocks.Net.Protocol;

namespace Shadowsocks.Net
{
    public sealed class Socks5Request
    {
        public byte Command { get; init; }
        /// <summary>Target in SOCKS address encoding (ATYP | ADDR | PORT).</summary>
        public byte[] Address { get; init; } = Array.Empty<byte>();
        public string Host { get; init; } = "";
        public int Port { get; init; }
        /// <summary>Bytes the client sent after the request (pipelined data), to forward as-is.</summary>
        public byte[] Leftover { get; init; } = Array.Empty<byte>();
    }

    /// <summary>Server side of the SOCKS5 handshake (RFC 1928), "no authentication" only.</summary>
    public static class Socks5Server
    {
        public const byte CmdConnect = 0x01;
        public const byte CmdBind = 0x02;
        public const byte CmdUdpAssociate = 0x03;

        public const byte RepSucceeded = 0x00;
        public const byte RepGeneralFailure = 0x01;
        public const byte RepCommandNotSupported = 0x07;
        public const byte RepAddressTypeNotSupported = 0x08;

        /// <param name="prefix">Bytes already read from the socket (e.g. by a protocol-sniffing listener).</param>
        public static async Task<Socks5Request> HandshakeAsync(Socket socket, ReadOnlyMemory<byte> prefix, CancellationToken ct)
        {
            var reader = new PrefixedReader(socket, prefix);

            byte[] greeting = await reader.ReadExactlyAsync(2, ct).ConfigureAwait(false);
            if (greeting[0] != 5) throw new ProtocolException($"Not a SOCKS5 client (version {greeting[0]}).");
            byte[] methods = await reader.ReadExactlyAsync(greeting[1], ct).ConfigureAwait(false);
            if (Array.IndexOf(methods, (byte)0) < 0)
            {
                await SendAllAsync(socket, new byte[] { 5, 0xFF }, ct).ConfigureAwait(false);
                throw new ProtocolException("SOCKS5 client does not offer 'no authentication'.");
            }
            await SendAllAsync(socket, new byte[] { 5, 0 }, ct).ConfigureAwait(false);

            byte[] head = await reader.ReadExactlyAsync(5, ct).ConfigureAwait(false); // VER CMD RSV ATYP + 1
            if (head[0] != 5) throw new ProtocolException("Bad SOCKS5 request version.");
            int addrLen = head[3] switch
            {
                SocksAddress.AtypIPv4 => 1 + 4 + 2,
                SocksAddress.AtypIPv6 => 1 + 16 + 2,
                SocksAddress.AtypDomain => 1 + 1 + head[4] + 2,
                _ => -1,
            };
            if (addrLen < 0)
            {
                await SendReplyAsync(socket, RepAddressTypeNotSupported, null, ct).ConfigureAwait(false);
                throw new ProtocolException($"Unsupported SOCKS5 address type {head[3]}.");
            }
            byte[] address = new byte[addrLen];
            address[0] = head[3];
            address[1] = head[4];
            byte[] rest = await reader.ReadExactlyAsync(addrLen - 2, ct).ConfigureAwait(false);
            rest.CopyTo(address, 2);
            var (host, port) = SocksAddress.Parse(address, out _);
            return new Socks5Request
            {
                Command = head[1],
                Address = address,
                Host = host,
                Port = port,
                Leftover = reader.TakeLeftover(),
            };
        }

        public static Task SendReplyAsync(Socket socket, byte reply, IPEndPoint? bound, CancellationToken ct)
        {
            Span<byte> buf = stackalloc byte[3 + SocksAddress.MaxLength];
            buf[0] = 5; buf[1] = reply; buf[2] = 0;
            int n = SocksAddress.Encode(bound ?? new IPEndPoint(IPAddress.Any, 0), buf.Slice(3));
            return SendAllAsync(socket, buf.Slice(0, 3 + n).ToArray(), ct);
        }

        internal static async Task SendAllAsync(Socket socket, ReadOnlyMemory<byte> data, CancellationToken ct)
        {
            while (!data.IsEmpty)
            {
                int n = await socket.SendAsync(data, SocketFlags.None, ct).ConfigureAwait(false);
                data = data.Slice(n);
            }
        }
    }

    /// <summary>Reads exact byte counts from a socket, starting with bytes that were already received.</summary>
    internal sealed class PrefixedReader
    {
        private readonly Socket _socket;
        private byte[] _buffer;
        private int _offset;
        private int _count;
        private readonly bool _exact;

        /// <param name="exact">Never read past the bytes asked for. Use this when the socket is
        /// handed on afterwards and anything read beyond the handshake would be lost.</param>
        public PrefixedReader(Socket socket, ReadOnlyMemory<byte> prefix, bool exact = false)
        {
            _socket = socket;
            _exact = exact;
            _buffer = new byte[Math.Max(512, prefix.Length)];
            prefix.CopyTo(_buffer);
            _count = prefix.Length;
        }

        public async Task<byte[]> ReadExactlyAsync(int n, CancellationToken ct)
        {
            while (_count < n)
            {
                if (_offset + n > _buffer.Length)
                {
                    var next = new byte[Math.Max(_buffer.Length * 2, n)];
                    Buffer.BlockCopy(_buffer, _offset, next, 0, _count);
                    _buffer = next;
                    _offset = 0;
                }
                var space = _exact ? _buffer.AsMemory(_offset + _count, n - _count) : _buffer.AsMemory(_offset + _count);
                int read = await _socket.ReceiveAsync(space, SocketFlags.None, ct).ConfigureAwait(false);
                if (read == 0) throw new ProtocolException("Connection closed during handshake.");
                _count += read;
            }
            byte[] result = _buffer.AsSpan(_offset, n).ToArray();
            _offset += n;
            _count -= n;
            return result;
        }

        public byte[] TakeLeftover()
        {
            byte[] r = _buffer.AsSpan(_offset, _count).ToArray();
            _count = 0;
            return r;
        }
    }
}
