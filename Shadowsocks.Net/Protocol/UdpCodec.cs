using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Security.Cryptography;
using Shadowsocks.Net.Crypto;

namespace Shadowsocks.Net.Protocol
{
    /// <summary>
    /// Client side of a Shadowsocks UDP association. Input to <see cref="Encrypt"/> and output of
    /// <see cref="Decrypt"/> are "SOCKS address + payload", the same shape as a SOCKS5 UDP
    /// datagram without its 3-byte RSV/FRAG prefix. One instance per local UDP association: for
    /// Shadowsocks 2022 it holds the client session id, packet counter and replay filter.
    /// </summary>
    public sealed class UdpClientCodec : IDisposable
    {
        /// <summary>Upper bound on bytes added by encryption (salt/headers/tag), with up to four identity headers.</summary>
        public const int MaxOverhead = 32 + 16 + 24 + 11 + 8 + 16 * 4 + 8;

        /// <summary>Upper bound on bytes this codec adds to a datagram, counting every identity header.</summary>
        public int Overhead => MaxOverhead + 16 * Math.Max(0, _key.IdentityKeys.Count - 4);

        private readonly ServerKey _key;
        private readonly CipherInfo _info;
        private readonly byte[] _clientSessionId = RandomNumberGenerator.GetBytes(8);
        private ulong _packetId;
        private AeadCipher? _clientSessionCipher;              // 2022 AES: subkey(PSK, our session id)
        private readonly Dictionary<ulong, ServerSession> _serverSessions = new();
        private Aes? _headerAes;                               // 2022 AES: separate header, keyed with the first PSK
        private Aes? _responseHeaderAes;                       // 2022 AES: server replies use the user PSK
        private AeadCipher? _xchacha;                          // 2022 ChaCha
        private Aes[]? _identityAes;                           // 2022 AES: one per identity PSK (iPSK_i)
        private byte[][]? _identityHashes;                     // 2022 AES: BLAKE3(next PSK)[0..16], fixed per key list
        private readonly object _lock = new object();

        private sealed class ServerSession
        {
            public readonly ReplayWindow Window = new ReplayWindow();
            public AeadCipher? Cipher;
            public DateTime LastSeen;
        }

        public UdpClientCodec(ServerKey key)
        {
            _key = key;
            _info = key.Cipher;
            if (_info.Family == CipherFamily.Aead2022)
            {
                if (_info.Is2022Aes)
                {
                    _headerAes = Aes.Create();
                    _headerAes.Key = key.IdentityKeys.Count > 0 ? key.IdentityKeys[0] : key.Key;
                    _responseHeaderAes = Aes.Create();
                    _responseHeaderAes.Key = key.Key;
                    _clientSessionCipher = _info.CreateCipher(Derive(key.Key, _clientSessionId));
                    int n = key.IdentityKeys.Count;
                    if (n > 0)
                    {
                        // The identity headers only depend on the key list and the packet header,
                        // so the AES keys and hashes are set up once, not for every datagram.
                        _identityAes = new Aes[n];
                        _identityHashes = new byte[n][];
                        for (int i = 0; i < n; i++)
                        {
                            _identityAes[i] = Aes.Create();
                            _identityAes[i].Key = key.IdentityKeys[i];
                            _identityHashes[i] = new byte[16];
                            Kdf.Blake3Hash(i + 1 < n ? key.IdentityKeys[i + 1] : key.Key, _identityHashes[i]);
                        }
                    }
                }
                else
                {
                    _xchacha = _info.CreateUdp2022Cipher(key.Key);
                }
            }
        }

        private byte[] Derive(byte[] psk, ReadOnlySpan<byte> sessionId)
        {
            byte[] subkey = new byte[_info.KeySize];
            Kdf.Ss2022SessionSubkey(psk, sessionId, subkey);
            return subkey;
        }

        /// <summary>Encrypts one datagram. Returns the number of bytes written to <paramref name="output"/>.</summary>
        public int Encrypt(ReadOnlySpan<byte> socksAddressAndPayload, Span<byte> output)
        {
            switch (_info.Family)
            {
                case CipherFamily.Plain:
                    socksAddressAndPayload.CopyTo(output);
                    return socksAddressAndPayload.Length;

                case CipherFamily.Aead:
                {
                    var salt = output.Slice(0, _info.SaltSize);
                    RandomNumberGenerator.Fill(salt);
                    Span<byte> subkey = stackalloc byte[_info.KeySize];
                    Kdf.SessionSubkey(_key.Key, salt, subkey);
                    using var c = _info.CreateCipher(subkey.ToArray());
                    CryptographicOperations.ZeroMemory(subkey);
                    Span<byte> nonce = stackalloc byte[c.NonceSize];
                    c.Encrypt(nonce, socksAddressAndPayload, output.Slice(_info.SaltSize));
                    return _info.SaltSize + socksAddressAndPayload.Length + AeadCipher.TagSize;
                }
            }

            ulong packetId;
            lock (_lock) packetId = _packetId++;

            // Main header: type | timestamp | padding length (0) | SOCKS address | payload
            int bodyLen = 1 + 8 + 2 + socksAddressAndPayload.Length;
            if (_info.Is2022Aes)
            {
                Span<byte> header = stackalloc byte[16];
                _clientSessionId.CopyTo(header);
                BinaryPrimitives.WriteUInt64BigEndian(header.Slice(8), packetId);

                int offset = 16;
                int nIdentity = _key.IdentityKeys.Count;
                Span<byte> hash = stackalloc byte[16];
                byte[] body = ArrayPool<byte>.Shared.Rent(bodyLen);
                try
                {
                    WriteClientBody(body.AsSpan(0, bodyLen), socksAddressAndPayload);
                    lock (_lock)
                    {
                        for (int i = 0; i < nIdentity; i++)
                        {
                            _identityHashes![i].CopyTo(hash);
                            for (int j = 0; j < 16; j++) hash[j] ^= header[j];
                            _identityAes![i].EncryptEcb(hash, output.Slice(offset, 16), PaddingMode.None);
                            offset += 16;
                        }
                        _clientSessionCipher!.Encrypt(header.Slice(4, 12), body.AsSpan(0, bodyLen), output.Slice(offset));
                        _headerAes!.EncryptEcb(header, output.Slice(0, 16), PaddingMode.None);
                    }
                }
                finally
                {
                    body.AsSpan(0, bodyLen).Clear();
                    ArrayPool<byte>.Shared.Return(body);
                }
                return offset + bodyLen + AeadCipher.TagSize;
            }
            else
            {
                var nonce = output.Slice(0, 24);
                RandomNumberGenerator.Fill(nonce);
                int plainLen = 16 + bodyLen;
                byte[] body = ArrayPool<byte>.Shared.Rent(plainLen);
                try
                {
                    _clientSessionId.CopyTo(body, 0);
                    BinaryPrimitives.WriteUInt64BigEndian(body.AsSpan(8), packetId);
                    WriteClientBody(body.AsSpan(16, bodyLen), socksAddressAndPayload);
                    _xchacha!.Encrypt(nonce, body.AsSpan(0, plainLen), output.Slice(24));
                }
                finally
                {
                    body.AsSpan(0, plainLen).Clear();
                    ArrayPool<byte>.Shared.Return(body);
                }
                return 24 + plainLen + AeadCipher.TagSize;
            }
        }

        private static void WriteClientBody(Span<byte> body, ReadOnlySpan<byte> socksAddressAndPayload)
        {
            body[0] = Ss2022.TypeClientPacket;
            BinaryPrimitives.WriteUInt64BigEndian(body.Slice(1), (ulong)Ss2022.Clock());
            BinaryPrimitives.WriteUInt16BigEndian(body.Slice(9), 0);
            socksAddressAndPayload.CopyTo(body.Slice(11));
        }

        /// <summary>
        /// Decrypts one datagram from the server into "SOCKS address + payload". Throws
        /// <see cref="AuthenticationFailedException"/> or <see cref="ProtocolException"/> for bad packets.
        /// </summary>
        public int Decrypt(ReadOnlySpan<byte> packet, Span<byte> output)
        {
            switch (_info.Family)
            {
                case CipherFamily.Plain:
                    packet.CopyTo(output);
                    return packet.Length;

                case CipherFamily.Aead:
                {
                    if (packet.Length < _info.SaltSize + AeadCipher.TagSize) throw new ProtocolException("UDP packet too short.");
                    Span<byte> subkey = stackalloc byte[_info.KeySize];
                    Kdf.SessionSubkey(_key.Key, packet.Slice(0, _info.SaltSize), subkey);
                    using var c = _info.CreateCipher(subkey.ToArray());
                    CryptographicOperations.ZeroMemory(subkey);
                    Span<byte> nonce = stackalloc byte[c.NonceSize];
                    int len = packet.Length - _info.SaltSize - AeadCipher.TagSize;
                    c.Decrypt(nonce, packet.Slice(_info.SaltSize), output.Slice(0, len));
                    return len;
                }
            }

            ulong serverSessionId, packetId;
            ServerSession? session = null;
            bool isNew = false;
            byte[] rented;
            int bodyStart, bodyLen;
            if (_info.Is2022Aes)
            {
                if (packet.Length < 16 + AeadCipher.TagSize) throw new ProtocolException("UDP packet too short.");
                Span<byte> header = stackalloc byte[16];
                _responseHeaderAes!.DecryptEcb(packet.Slice(0, 16), header, PaddingMode.None);
                serverSessionId = BinaryPrimitives.ReadUInt64BigEndian(header);
                packetId = BinaryPrimitives.ReadUInt64BigEndian(header.Slice(8));
                bodyStart = 0;
                bodyLen = packet.Length - 16 - AeadCipher.TagSize;
                rented = ArrayPool<byte>.Shared.Rent(bodyLen);
                lock (_lock)
                {
                    isNew = !_serverSessions.TryGetValue(serverSessionId, out session);
                    if (isNew) session = new ServerSession { Cipher = _info.CreateCipher(Derive(_key.Key, header.Slice(0, 8))) };
                    try
                    {
                        session!.Cipher!.Decrypt(header.Slice(4, 12), packet.Slice(16), rented.AsSpan(0, bodyLen));
                    }
                    catch
                    {
                        if (isNew) session!.Cipher!.Dispose();
                        ArrayPool<byte>.Shared.Return(rented);
                        throw;
                    }
                }
            }
            else
            {
                if (packet.Length < 24 + 16 + AeadCipher.TagSize) throw new ProtocolException("UDP packet too short.");
                int plainLen = packet.Length - 24 - AeadCipher.TagSize;
                rented = ArrayPool<byte>.Shared.Rent(plainLen);
                try
                {
                    _xchacha!.Decrypt(packet.Slice(0, 24), packet.Slice(24), rented.AsSpan(0, plainLen));
                }
                catch
                {
                    ArrayPool<byte>.Shared.Return(rented);
                    throw;
                }
                serverSessionId = BinaryPrimitives.ReadUInt64BigEndian(rented);
                packetId = BinaryPrimitives.ReadUInt64BigEndian(rented.AsSpan(8));
                bodyStart = 16;
                bodyLen = plainLen - 16;
            }

            try
            {
                var body = rented.AsSpan(bodyStart, bodyLen);
                // Server main header: type | timestamp | client session id | padding length | padding | address | payload
                int start;
                try
                {
                    if (body.Length < 1 + 8 + 8 + 2) throw new ProtocolException("UDP packet too short.");
                    if (body[0] != Ss2022.TypeServerPacket) throw new ProtocolException("Unexpected UDP packet type.");
                    Ss2022.CheckTimestamp(BinaryPrimitives.ReadUInt64BigEndian(body.Slice(1)));
                    if (!body.Slice(9, 8).SequenceEqual(_clientSessionId)) throw new ProtocolException("UDP reply is for another session.");
                    int padding = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(17));
                    start = 19 + padding;
                    if (start > body.Length) throw new ProtocolException("UDP padding exceeds packet.");
                }
                catch when (isNew)
                {
                    session!.Cipher?.Dispose();
                    throw;
                }

                lock (_lock)
                {
                    // Only authenticated packets reach here, so forged ones cannot evict real sessions.
                    if (session == null)
                    {
                        isNew = !_serverSessions.TryGetValue(serverSessionId, out session);
                        if (isNew) session = new ServerSession();
                    }
                    if (isNew) AddServerSession(serverSessionId, session!);
                    session!.LastSeen = DateTime.UtcNow;
                    if (!session.Window.Check(packetId))
                        throw new ProtocolException("Replayed UDP packet.");
                }

                body.Slice(start).CopyTo(output);
                return body.Length - start;
            }
            finally
            {
                // Decrypted datagrams can be private: clear them before the buffer goes back.
                rented.AsSpan(0, bodyStart + bodyLen).Clear();
                ArrayPool<byte>.Shared.Return(rented);
            }
        }

        private void AddServerSession(ulong id, ServerSession s)
        {
            // Servers may restart and pick a new session id; keep only a few recent ones.
            if (_serverSessions.Count >= 4)
            {
                ulong oldest = 0; DateTime when = DateTime.MaxValue;
                foreach (var kv in _serverSessions)
                    if (kv.Value.LastSeen < when) { when = kv.Value.LastSeen; oldest = kv.Key; }
                _serverSessions[oldest].Cipher?.Dispose();
                _serverSessions.Remove(oldest);
            }
            _serverSessions[id] = s;
        }

        public void Dispose()
        {
            _clientSessionCipher?.Dispose();
            _xchacha?.Dispose();
            _headerAes?.Dispose();
            _responseHeaderAes?.Dispose();
            if (_identityAes != null) foreach (var a in _identityAes) a.Dispose();
            foreach (var s in _serverSessions.Values) s.Cipher?.Dispose();
        }
    }

    /// <summary>Sliding-window replay filter for packet ids (window of 1024 ids).</summary>
    internal sealed class ReplayWindow
    {
        private const int Size = 1024;
        private readonly ulong[] _bits = new ulong[Size / 64];
        private ulong _highest;
        private bool _any;

        /// <summary>Returns true (and records the id) if it is new; false if replayed or too old.</summary>
        public bool Check(ulong id)
        {
            if (!_any)
            {
                _any = true;
                _highest = id;
                Set(id);
                return true;
            }
            if (id > _highest)
            {
                ulong shift = id - _highest;
                if (shift >= Size) Array.Clear(_bits);
                else for (ulong i = _highest + 1; i <= id; i++) Clear(i);
                _highest = id;
                Set(id);
                return true;
            }
            if (_highest - id >= Size) return false;
            if (IsSet(id)) return false;
            Set(id);
            return true;
        }

        private void Set(ulong id) => _bits[(id / 64) % (Size / 64)] |= 1UL << (int)(id % 64);
        private void Clear(ulong id) => _bits[(id / 64) % (Size / 64)] &= ~(1UL << (int)(id % 64));
        private bool IsSet(ulong id) => (_bits[(id / 64) % (Size / 64)] & (1UL << (int)(id % 64))) != 0;
    }
}

namespace Shadowsocks.Net.Protocol
{
    /// <summary>Server side of a UDP association (single-user, single client). Used by the in-process test server.</summary>
    public sealed class UdpServerCodec : IDisposable
    {
        private readonly ServerKey _key;
        private readonly CipherInfo _info;
        private readonly byte[] _serverSessionId = RandomNumberGenerator.GetBytes(8);
        private byte[]? _clientSessionId;
        private ulong _packetId;
        private readonly ReplayWindow _window = new ReplayWindow();

        public UdpServerCodec(ServerKey key)
        {
            if (key.IdentityKeys.Count > 0) throw new NotSupportedException("Test server does not support identity headers.");
            _key = key;
            _info = key.Cipher;
        }

        private byte[] Derive(ReadOnlySpan<byte> sessionId)
        {
            byte[] subkey = new byte[_info.KeySize];
            Kdf.Ss2022SessionSubkey(_key.Key, sessionId, subkey);
            return subkey;
        }

        public int DecryptRequest(ReadOnlySpan<byte> packet, Span<byte> output)
        {
            if (_info.Family != CipherFamily.Aead2022)
            {
                // Classic and plain packets are symmetric.
                using var c = new UdpClientCodec(_key);
                return c.Decrypt(packet, output);
            }
            byte[] body;
            ulong packetId;
            if (_info.Is2022Aes)
            {
                Span<byte> header = stackalloc byte[16];
                using (var aes = Aes.Create())
                {
                    aes.Key = _key.Key;
                    aes.DecryptEcb(packet.Slice(0, 16), header, PaddingMode.None);
                }
                body = new byte[packet.Length - 16 - AeadCipher.TagSize];
                using (var c = _info.CreateCipher(Derive(header.Slice(0, 8))))
                    c.Decrypt(header.Slice(4, 12), packet.Slice(16), body);
                _clientSessionId = header.Slice(0, 8).ToArray();
                packetId = BinaryPrimitives.ReadUInt64BigEndian(header.Slice(8));
            }
            else
            {
                byte[] plain = new byte[packet.Length - 24 - AeadCipher.TagSize];
                using (var c = _info.CreateUdp2022Cipher(_key.Key))
                    c.Decrypt(packet.Slice(0, 24), packet.Slice(24), plain);
                _clientSessionId = plain.AsSpan(0, 8).ToArray();
                packetId = BinaryPrimitives.ReadUInt64BigEndian(plain.AsSpan(8));
                body = plain.AsSpan(16).ToArray();
            }
            if (body[0] != Ss2022.TypeClientPacket) throw new ProtocolException("Unexpected UDP packet type.");
            Ss2022.CheckTimestamp(BinaryPrimitives.ReadUInt64BigEndian(body.AsSpan(1)));
            if (!_window.Check(packetId)) throw new ProtocolException("Replayed UDP packet.");
            int start = 11 + BinaryPrimitives.ReadUInt16BigEndian(body.AsSpan(9));
            body.AsSpan(start).CopyTo(output);
            return body.Length - start;
        }

        public int EncryptResponse(ReadOnlySpan<byte> socksAddressAndPayload, Span<byte> output)
        {
            if (_info.Family != CipherFamily.Aead2022)
            {
                using var c = new UdpClientCodec(_key);
                return c.Encrypt(socksAddressAndPayload, output);
            }
            if (_clientSessionId == null) throw new InvalidOperationException("No client session yet.");
            ulong packetId = _packetId++;
            byte[] body = new byte[1 + 8 + 8 + 2 + socksAddressAndPayload.Length];
            body[0] = Ss2022.TypeServerPacket;
            BinaryPrimitives.WriteUInt64BigEndian(body.AsSpan(1), (ulong)Ss2022.Clock());
            _clientSessionId.CopyTo(body, 9);
            socksAddressAndPayload.CopyTo(body.AsSpan(19));
            if (_info.Is2022Aes)
            {
                Span<byte> header = stackalloc byte[16];
                _serverSessionId.CopyTo(header);
                BinaryPrimitives.WriteUInt64BigEndian(header.Slice(8), packetId);
                using (var c = _info.CreateCipher(Derive(_serverSessionId)))
                    c.Encrypt(header.Slice(4, 12), body, output.Slice(16));
                using (var aes = Aes.Create())
                {
                    aes.Key = _key.Key;
                    aes.EncryptEcb(header, output.Slice(0, 16), PaddingMode.None);
                }
                return 16 + body.Length + AeadCipher.TagSize;
            }
            var nonce = output.Slice(0, 24);
            RandomNumberGenerator.Fill(nonce);
            byte[] plain = new byte[16 + body.Length];
            _serverSessionId.CopyTo(plain, 0);
            BinaryPrimitives.WriteUInt64BigEndian(plain.AsSpan(8), packetId);
            body.CopyTo(plain, 16);
            using (var c = _info.CreateUdp2022Cipher(_key.Key))
                c.Encrypt(nonce, plain, output.Slice(24));
            return 24 + plain.Length + AeadCipher.TagSize;
        }

        public void Dispose() { }
    }
}
