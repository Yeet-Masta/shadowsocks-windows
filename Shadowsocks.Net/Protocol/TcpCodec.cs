using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using Shadowsocks.Net.Crypto;

namespace Shadowsocks.Net.Protocol
{
    internal static class Ss2022
    {
        public const byte TypeClientStream = 0;
        public const byte TypeServerStream = 1;
        public const byte TypeClientPacket = 0;
        public const byte TypeServerPacket = 1;
        public const int MaxPadding = 900;
        public const int MaxTimeDifferenceSeconds = 30;

        /// <summary>Unix time source; replaceable in tests.</summary>
        internal static Func<long> Clock = () => DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        public static void CheckTimestamp(ulong ts)
        {
            long diff = Clock() - (long)ts;
            if (diff > MaxTimeDifferenceSeconds || diff < -MaxTimeDifferenceSeconds)
                throw new ProtocolException($"Shadowsocks 2022 timestamp is off by {diff} s (check the clocks on both machines).");
        }

        /// <summary>Writes the identity headers for multi-user servers (SIP022 EIH). Returns bytes written.</summary>
        public static int WriteTcpIdentityHeaders(ServerKey key, ReadOnlySpan<byte> salt, Span<byte> dest)
        {
            int n = key.IdentityKeys.Count;
            Span<byte> material = stackalloc byte[64];
            Span<byte> subkey = stackalloc byte[32];
            Span<byte> plain = stackalloc byte[16];
            for (int i = 0; i < n; i++)
            {
                byte[] ipsk = key.IdentityKeys[i];
                byte[] next = i + 1 < n ? key.IdentityKeys[i + 1] : key.Key;
                ipsk.CopyTo(material);
                salt.CopyTo(material.Slice(ipsk.Length));
                Kdf.Blake3DeriveKey(Kdf.Ss2022IdentitySubkeyContext, material.Slice(0, ipsk.Length + salt.Length), subkey.Slice(0, ipsk.Length));
                Kdf.Blake3Hash(next, plain);
                using var aes = Aes.Create();
                aes.Key = subkey.Slice(0, ipsk.Length).ToArray();
                aes.EncryptEcb(plain, dest.Slice(i * 16, 16), PaddingMode.None);
            }
            CryptographicOperations.ZeroMemory(subkey);
            return n * 16;
        }
    }

    /// <summary>Encrypts a stream of length-prefixed AEAD chunks (SIP004 / SIP022 framing).</summary>
    internal sealed class ChunkEncryptor : IDisposable
    {
        private readonly AeadCipher _cipher;
        private readonly byte[] _nonce;
        public int MaxPayload { get; }

        public ChunkEncryptor(AeadCipher cipher, int maxPayload)
        {
            _cipher = cipher;
            _nonce = new byte[cipher.NonceSize];
            MaxPayload = maxPayload;
        }

        /// <summary>One AEAD operation (used for SIP022 headers): writes data+tag and bumps the nonce.</summary>
        public void Seal(ReadOnlySpan<byte> data, PooledBufferWriter output)
        {
            var dest = output.GetSpan(data.Length + AeadCipher.TagSize);
            _cipher.Encrypt(_nonce, data, dest);
            Nonce.Increment(_nonce);
            output.Advance(data.Length + AeadCipher.TagSize);
        }

        public void WriteChunks(ReadOnlySpan<byte> data, PooledBufferWriter output)
        {
            Span<byte> len = stackalloc byte[2];
            while (!data.IsEmpty)
            {
                int n = Math.Min(data.Length, MaxPayload);
                BinaryPrimitives.WriteUInt16BigEndian(len, (ushort)n);
                Seal(len, output);
                Seal(data.Slice(0, n), output);
                data = data.Slice(n);
            }
        }

        public void Dispose() => _cipher.Dispose();
    }

    /// <summary>Decrypts length-prefixed AEAD chunks, tolerating arbitrary fragmentation of the input.</summary>
    internal sealed class ChunkDecryptor : IDisposable
    {
        private readonly AeadCipher _cipher;
        private readonly byte[] _nonce;
        private readonly int _maxPayload;
        private int _pendingLength = -1;

        public ChunkDecryptor(AeadCipher cipher, int maxPayload)
        {
            _cipher = cipher;
            _nonce = new byte[cipher.NonceSize];
            _maxPayload = maxPayload;
        }

        /// <summary>The next chunk's payload length is already known (SIP022 response header carries it).</summary>
        public void ExpectPayload(int length) => _pendingLength = length;

        /// <summary>One AEAD open of exactly <paramref name="input"/> (ciphertext + tag).</summary>
        public void Open(ReadOnlySpan<byte> input, Span<byte> plaintext)
        {
            _cipher.Decrypt(_nonce, input, plaintext);
            Nonce.Increment(_nonce);
        }

        public bool InsideChunk => _pendingLength >= 0;

        /// <summary>Size of the next frame on the wire: an encrypted length, or a payload and its tag.</summary>
        public int NextFrameSize => _pendingLength < 0 ? 2 + AeadCipher.TagSize : _pendingLength + AeadCipher.TagSize;

        public void Process(ByteQueue queue, PooledBufferWriter output) => queue.Consume(Process(queue.Data, output));

        /// <summary>
        /// Decrypts every complete frame at the start of <paramref name="input"/> straight from it
        /// (no copy into a queue first). Returns the number of bytes used; the rest is a partial frame.
        /// </summary>
        public int Process(ReadOnlySpan<byte> input, PooledBufferWriter output)
        {
            Span<byte> len = stackalloc byte[2];
            int used = 0;
            while (true)
            {
                if (_pendingLength < 0)
                {
                    if (input.Length - used < 2 + AeadCipher.TagSize) return used;
                    Open(input.Slice(used, 2 + AeadCipher.TagSize), len);
                    used += 2 + AeadCipher.TagSize;
                    int l = BinaryPrimitives.ReadUInt16BigEndian(len);
                    if (l > _maxPayload) throw new ProtocolException($"Invalid chunk length {l}.");
                    _pendingLength = l;
                }
                int need = _pendingLength + AeadCipher.TagSize;
                if (input.Length - used < need) return used;
                var dest = output.GetSpan(_pendingLength);
                Open(input.Slice(used, need), dest.Slice(0, _pendingLength));
                output.Advance(_pendingLength);
                used += need;
                _pendingLength = -1;
            }
        }

        public void Dispose() => _cipher.Dispose();
    }

    /// <summary>Client side of one Shadowsocks TCP connection: encrypts the request stream, decrypts the response stream.</summary>
    public sealed class TcpClientCodec : IDisposable
    {
        public const int AeadMaxPayload = 0x3FFF;
        public const int Aead2022MaxPayload = 0xFFFF;

        private readonly ServerKey _key;
        private readonly CipherInfo _info;
        private readonly ByteQueue _in = new ByteQueue();
        private ChunkEncryptor? _enc;
        private ChunkDecryptor? _dec;
        private byte[]? _requestSalt;
        private bool _requestSent;
        private bool _responseHeaderDone;

        public TcpClientCodec(ServerKey key)
        {
            _key = key;
            _info = key.Cipher;
        }

        public bool RequestSent => _requestSent;

        /// <summary>True if received bytes are waiting for the rest of a frame.</summary>
        public bool HasPartialInput => _in.Count > 0 || (_dec?.InsideChunk ?? false);

        /// <summary>
        /// Writes the request: salt, header with the target address, and the initial payload
        /// (which may be empty; SIP022 then adds random padding as the spec requires).
        /// </summary>
        public void EncodeRequest(ReadOnlySpan<byte> socksAddress, ReadOnlySpan<byte> initialPayload, PooledBufferWriter output)
        {
            if (_requestSent) throw new InvalidOperationException("Request already sent.");
            _requestSent = true;
            switch (_info.Family)
            {
                case CipherFamily.Plain:
                    output.Write(socksAddress);
                    output.Write(initialPayload);
                    return;

                case CipherFamily.Aead:
                {
                    _requestSalt = RandomNumberGenerator.GetBytes(_info.SaltSize);
                    output.Write(_requestSalt);
                    _enc = new ChunkEncryptor(CreateSessionCipher(_requestSalt), AeadMaxPayload);
                    // The first chunk carries the address and as much payload as fits.
                    int first = Math.Min(initialPayload.Length, AeadMaxPayload - socksAddress.Length);
                    byte[] chunk = new byte[socksAddress.Length + first];
                    socksAddress.CopyTo(chunk);
                    initialPayload.Slice(0, first).CopyTo(chunk.AsSpan(socksAddress.Length));
                    _enc.WriteChunks(chunk, output);
                    _enc.WriteChunks(initialPayload.Slice(first), output);
                    return;
                }

                default:
                {
                    _requestSalt = RandomNumberGenerator.GetBytes(_info.SaltSize);
                    output.Write(_requestSalt);
                    if (_key.IdentityKeys.Count > 0)
                    {
                        var eih = output.GetSpan(_key.IdentityKeys.Count * 16);
                        output.Advance(Ss2022.WriteTcpIdentityHeaders(_key, _requestSalt, eih));
                    }
                    _enc = new ChunkEncryptor(CreateSessionCipher(_requestSalt), Aead2022MaxPayload);

                    int padding = initialPayload.IsEmpty ? RandomNumberGenerator.GetInt32(1, Ss2022.MaxPadding + 1) : 0;
                    int payloadInHeader = Math.Min(initialPayload.Length, Aead2022MaxPayload - socksAddress.Length - 2 - padding);
                    int varLen = socksAddress.Length + 2 + padding + payloadInHeader;

                    Span<byte> fixedHeader = stackalloc byte[11];
                    fixedHeader[0] = Ss2022.TypeClientStream;
                    BinaryPrimitives.WriteUInt64BigEndian(fixedHeader.Slice(1), (ulong)Ss2022.Clock());
                    BinaryPrimitives.WriteUInt16BigEndian(fixedHeader.Slice(9), (ushort)varLen);
                    _enc.Seal(fixedHeader, output);

                    byte[] variable = new byte[varLen];
                    socksAddress.CopyTo(variable);
                    BinaryPrimitives.WriteUInt16BigEndian(variable.AsSpan(socksAddress.Length), (ushort)padding);
                    RandomNumberGenerator.Fill(variable.AsSpan(socksAddress.Length + 2, padding));
                    initialPayload.Slice(0, payloadInHeader).CopyTo(variable.AsSpan(socksAddress.Length + 2 + padding));
                    _enc.Seal(variable, output);
                    _enc.WriteChunks(initialPayload.Slice(payloadInHeader), output);
                    return;
                }
            }
        }

        public void EncodePayload(ReadOnlySpan<byte> data, PooledBufferWriter output)
        {
            if (!_requestSent) throw new InvalidOperationException("EncodeRequest must be called first.");
            if (_enc == null) output.Write(data);
            else _enc.WriteChunks(data, output);
        }

        /// <summary>Feeds bytes received from the server; writes any complete plaintext to <paramref name="output"/>.</summary>
        public void DecodeResponse(ReadOnlySpan<byte> data, PooledBufferWriter output)
        {
            if (_info.Family == CipherFamily.Plain)
            {
                output.Write(data);
                return;
            }
            if (_dec != null && _responseHeaderDone)
            {
                // Steady state. Only a frame split across socket reads goes through the queue (and
                // only up to its end); every whole frame is decrypted straight from the read buffer.
                while (_in.Count > 0 && !data.IsEmpty)
                {
                    int take = Math.Min(Math.Max(1, _dec.NextFrameSize - _in.Count), data.Length);
                    _in.Append(data.Slice(0, take));
                    data = data.Slice(take);
                    _dec.Process(_in, output);
                }
                if (data.IsEmpty) return;
                int used = _dec.Process(data, output);
                _in.Append(data.Slice(used));
                return;
            }
            _in.Append(data);
            if (_dec == null)
            {
                if (_in.Count < _info.SaltSize) return;
                byte[] salt = _in.Data.Slice(0, _info.SaltSize).ToArray();
                _in.Consume(_info.SaltSize);
                _dec = new ChunkDecryptor(CreateSessionCipher(salt),
                    _info.Family == CipherFamily.Aead2022 ? Aead2022MaxPayload : AeadMaxPayload);
                _responseHeaderDone = _info.Family == CipherFamily.Aead;
            }
            if (!_responseHeaderDone)
            {
                // SIP022 response fixed header: type | timestamp | request salt | first chunk length.
                int headerLen = 1 + 8 + _info.SaltSize + 2;
                if (_in.Count < headerLen + AeadCipher.TagSize) return;
                Span<byte> header = stackalloc byte[headerLen];
                _dec.Open(_in.Data.Slice(0, headerLen + AeadCipher.TagSize), header);
                _in.Consume(headerLen + AeadCipher.TagSize);
                if (header[0] != Ss2022.TypeServerStream) throw new ProtocolException("Unexpected Shadowsocks 2022 response type.");
                Ss2022.CheckTimestamp(BinaryPrimitives.ReadUInt64BigEndian(header.Slice(1)));
                if (_requestSalt == null || !header.Slice(9, _info.SaltSize).SequenceEqual(_requestSalt))
                    throw new ProtocolException("Shadowsocks 2022 response does not match our request salt.");
                _dec.ExpectPayload(BinaryPrimitives.ReadUInt16BigEndian(header.Slice(9 + _info.SaltSize)));
                _responseHeaderDone = true;
            }
            _dec.Process(_in, output);
        }

        private AeadCipher CreateSessionCipher(byte[] salt)
        {
            byte[] subkey = new byte[_info.KeySize];
            if (_info.Family == CipherFamily.Aead2022) Kdf.Ss2022SessionSubkey(_key.Key, salt, subkey);
            else Kdf.SessionSubkey(_key.Key, salt, subkey);
            try { return _info.CreateCipher(subkey); }
            finally { CryptographicOperations.ZeroMemory(subkey); }
        }

        public void Dispose()
        {
            _enc?.Dispose();
            _dec?.Dispose();
            _in.Dispose();
        }
    }

    /// <summary>
    /// Server side of one Shadowsocks TCP connection (single-user). Used by the in-process test
    /// server; the Windows client itself never acts as a server.
    /// </summary>
    public sealed class TcpServerCodec : IDisposable
    {
        private readonly ServerKey _key;
        private readonly CipherInfo _info;
        private readonly ByteQueue _in = new ByteQueue();
        private ChunkDecryptor? _dec;
        private ChunkEncryptor? _enc;
        private byte[]? _requestSalt;
        private int _variableHeaderLength = -1;

        public TcpServerCodec(ServerKey key)
        {
            if (key.IdentityKeys.Count > 0) throw new NotSupportedException("Test server does not support identity headers.");
            _key = key;
            _info = key.Cipher;
        }

        public string? TargetHost { get; private set; }
        public int TargetPort { get; private set; }
        public bool HeaderReceived => TargetHost != null;

        public void DecodeRequest(ReadOnlySpan<byte> data, PooledBufferWriter output)
        {
            _in.Append(data);
            if (_info.Family == CipherFamily.Plain)
            {
                if (!HeaderReceived)
                {
                    int n = SocksAddress.GetLength(_in.Data);
                    if (n == 0) return;
                    (TargetHost, TargetPort) = SocksAddress.Parse(_in.Data, out _);
                    _in.Consume(n);
                }
                output.Write(_in.Data);
                _in.Consume(_in.Count);
                return;
            }
            if (_dec == null)
            {
                if (_in.Count < _info.SaltSize) return;
                _requestSalt = _in.Data.Slice(0, _info.SaltSize).ToArray();
                _in.Consume(_info.SaltSize);
                _dec = new ChunkDecryptor(CreateSessionCipher(_requestSalt),
                    _info.Family == CipherFamily.Aead2022 ? TcpClientCodec.Aead2022MaxPayload : TcpClientCodec.AeadMaxPayload);
            }
            if (_info.Family == CipherFamily.Aead)
            {
                if (!HeaderReceived)
                {
                    using var first = new PooledBufferWriter();
                    _dec.Process(_in, first);
                    if (first.WrittenCount == 0) return;
                    (TargetHost, TargetPort) = SocksAddress.Parse(first.WrittenSpan, out int alen);
                    output.Write(first.WrittenSpan.Slice(alen));
                    return;
                }
                _dec.Process(_in, output);
                return;
            }
            if (!HeaderReceived)
            {
                if (_variableHeaderLength < 0)
                {
                    if (_in.Count < 11 + AeadCipher.TagSize) return;
                    Span<byte> fixedHeader = stackalloc byte[11];
                    _dec.Open(_in.Data.Slice(0, 11 + AeadCipher.TagSize), fixedHeader);
                    _in.Consume(11 + AeadCipher.TagSize);
                    if (fixedHeader[0] != Ss2022.TypeClientStream) throw new ProtocolException("Unexpected request type.");
                    Ss2022.CheckTimestamp(BinaryPrimitives.ReadUInt64BigEndian(fixedHeader.Slice(1)));
                    _variableHeaderLength = BinaryPrimitives.ReadUInt16BigEndian(fixedHeader.Slice(9));
                }
                if (_in.Count < _variableHeaderLength + AeadCipher.TagSize) return;
                byte[] v = new byte[_variableHeaderLength];
                _dec.Open(_in.Data.Slice(0, _variableHeaderLength + AeadCipher.TagSize), v);
                _in.Consume(_variableHeaderLength + AeadCipher.TagSize);
                (TargetHost, TargetPort) = SocksAddress.Parse(v, out int alen);
                int padding = BinaryPrimitives.ReadUInt16BigEndian(v.AsSpan(alen));
                int payloadStart = alen + 2 + padding;
                if (payloadStart > v.Length) throw new ProtocolException("Padding exceeds header.");
                if (padding == 0 && payloadStart == v.Length) throw new ProtocolException("Header has neither padding nor payload.");
                output.Write(v.AsSpan(payloadStart));
            }
            _dec.Process(_in, output);
        }

        public void EncodeResponse(ReadOnlySpan<byte> data, PooledBufferWriter output)
        {
            if (_info.Family == CipherFamily.Plain)
            {
                output.Write(data);
                return;
            }
            if (_enc == null)
            {
                byte[] salt = RandomNumberGenerator.GetBytes(_info.SaltSize);
                output.Write(salt);
                if (_info.Family == CipherFamily.Aead)
                {
                    _enc = new ChunkEncryptor(CreateSessionCipher(salt), TcpClientCodec.AeadMaxPayload);
                }
                else
                {
                    _enc = new ChunkEncryptor(CreateSessionCipher(salt), TcpClientCodec.Aead2022MaxPayload);
                    int first = Math.Min(data.Length, TcpClientCodec.Aead2022MaxPayload);
                    byte[] header = new byte[1 + 8 + _info.SaltSize + 2];
                    header[0] = Ss2022.TypeServerStream;
                    BinaryPrimitives.WriteUInt64BigEndian(header.AsSpan(1), (ulong)Ss2022.Clock());
                    _requestSalt!.CopyTo(header, 9);
                    BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(9 + _info.SaltSize), (ushort)first);
                    _enc.Seal(header, output);
                    _enc.Seal(data.Slice(0, first), output);
                    data = data.Slice(first);
                }
            }
            _enc.WriteChunks(data, output);
        }

        private AeadCipher CreateSessionCipher(byte[] salt)
        {
            byte[] subkey = new byte[_info.KeySize];
            if (_info.Family == CipherFamily.Aead2022) Kdf.Ss2022SessionSubkey(_key.Key, salt, subkey);
            else Kdf.SessionSubkey(_key.Key, salt, subkey);
            try { return _info.CreateCipher(subkey); }
            finally { CryptographicOperations.ZeroMemory(subkey); }
        }

        public void Dispose()
        {
            _enc?.Dispose();
            _dec?.Dispose();
            _in.Dispose();
        }
    }
}
