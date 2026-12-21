using System;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Shadowsocks.Net.Protocol
{
    /// <summary>SOCKS5-style address (ATYP | ADDR | PORT), also used inside Shadowsocks headers.</summary>
    public static class SocksAddress
    {
        public const byte AtypIPv4 = 0x01;
        public const byte AtypDomain = 0x03;
        public const byte AtypIPv6 = 0x04;
        public const int MaxLength = 1 + 1 + 255 + 2;

        public static byte[] Encode(string host, int port)
        {
            Span<byte> tmp = stackalloc byte[MaxLength];
            int n = Encode(host, port, tmp);
            return tmp.Slice(0, n).ToArray();
        }

        public static int Encode(string host, int port, Span<byte> dest)
        {
            if (port < 0 || port > 65535) throw new ArgumentOutOfRangeException(nameof(port));
            string h = host.Trim();
            if (h.StartsWith("[") && h.EndsWith("]")) h = h.Substring(1, h.Length - 2);
            int offset;
            if (IPAddress.TryParse(h, out var ip) && (ip.AddressFamily == AddressFamily.InterNetwork || ip.AddressFamily == AddressFamily.InterNetworkV6))
            {
                return Encode(new IPEndPoint(ip, port), dest);
            }
            int len = Encoding.UTF8.GetByteCount(h);
            if (len == 0 || len > 255) throw new ArgumentException("Domain name must be 1-255 bytes.", nameof(host));
            dest[0] = AtypDomain;
            dest[1] = (byte)len;
            Encoding.UTF8.GetBytes(h, dest.Slice(2));
            offset = 2 + len;
            BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(offset), (ushort)port);
            return offset + 2;
        }

        public static int Encode(IPEndPoint ep, Span<byte> dest)
        {
            var ip = ep.Address.IsIPv4MappedToIPv6 ? ep.Address.MapToIPv4() : ep.Address;
            int offset;
            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                dest[0] = AtypIPv4;
                ip.TryWriteBytes(dest.Slice(1), out _);
                offset = 5;
            }
            else
            {
                dest[0] = AtypIPv6;
                ip.TryWriteBytes(dest.Slice(1), out _);
                offset = 17;
            }
            BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(offset), (ushort)ep.Port);
            return offset + 2;
        }

        /// <summary>
        /// Returns the encoded length of the address at the start of <paramref name="src"/>, 0 if more
        /// bytes are needed. Throws <see cref="ProtocolException"/> for an unknown ATYP.
        /// </summary>
        public static int GetLength(ReadOnlySpan<byte> src)
        {
            if (src.Length < 2) return 0;
            int len = src[0] switch
            {
                AtypIPv4 => 1 + 4 + 2,
                AtypIPv6 => 1 + 16 + 2,
                AtypDomain => 1 + 1 + src[1] + 2,
                _ => throw new ProtocolException($"Unknown address type 0x{src[0]:x2}."),
            };
            if (src[0] == AtypDomain && src[1] == 0) throw new ProtocolException("Empty domain name.");
            return src.Length >= len ? len : 0;
        }

        /// <summary>Parses a complete address. Host is an IP literal (IPv6 without brackets) or a domain name.</summary>
        public static (string Host, int Port) Parse(ReadOnlySpan<byte> src, out int length)
        {
            length = GetLength(src);
            if (length == 0) throw new ProtocolException("Truncated address.");
            int port = BinaryPrimitives.ReadUInt16BigEndian(src.Slice(length - 2));
            string host = src[0] switch
            {
                AtypIPv4 => new IPAddress(src.Slice(1, 4)).ToString(),
                AtypIPv6 => new IPAddress(src.Slice(1, 16)).ToString(),
                _ => Encoding.UTF8.GetString(src.Slice(2, src[1])),
            };
            return (host, port);
        }
    }

    /// <summary>Malformed or unexpected data from a peer.</summary>
    public class ProtocolException : Exception
    {
        public ProtocolException(string message) : base(message) { }
        public ProtocolException(string message, Exception inner) : base(message, inner) { }
    }
}
