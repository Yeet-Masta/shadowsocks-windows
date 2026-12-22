using System;
using System.Buffers;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Shadowsocks.Net.Crypto;
using Shadowsocks.Net.Protocol;

namespace Shadowsocks.Net
{
    /// <summary>
    /// A duplex stream to a Shadowsocks server for one target. The first write sends the
    /// request header (salt, target address) together with that data. One concurrent reader
    /// and one concurrent writer are supported.
    /// </summary>
    public sealed class ShadowsocksStream : Stream
    {
        private const int ReadBufferSize = 64 * 1024;

        private readonly Stream _inner;
        private readonly bool _ownsInner;
        private readonly TcpClientCodec _codec;
        private readonly byte[] _target;
        private readonly int _preferredWriteSize;
        private readonly PooledBufferWriter _out = new PooledBufferWriter(ReadBufferSize + 1024);
        private readonly PooledBufferWriter _plain = new PooledBufferWriter(ReadBufferSize);
        private byte[] _readBuffer = ArrayPool<byte>.Shared.Rent(ReadBufferSize);
        private int _plainOffset;
        private bool _disposed;

        /// <summary>Raised with the number of ciphertext bytes written to / read from the server.</summary>
        public event Action<int>? BytesSent;
        public event Action<int>? BytesReceived;

        public ShadowsocksStream(Stream inner, ServerKey key, string targetHost, int targetPort, bool ownsInner = true)
        {
            _inner = inner;
            _ownsInner = ownsInner;
            _codec = new TcpClientCodec(key);
            _target = SocksAddress.Encode(targetHost, targetPort);
            _preferredWriteSize = PreferredWriteSizeFor(key.Cipher);
        }

        public ShadowsocksStream(Stream inner, ServerKey key, byte[] socksAddress, bool ownsInner = true)
        {
            _inner = inner;
            _ownsInner = ownsInner;
            _codec = new TcpClientCodec(key);
            _target = socksAddress;
            _preferredWriteSize = PreferredWriteSizeFor(key.Cipher);
        }

        /// <summary>
        /// The largest write that fills whole chunks: 4 classic AEAD chunks (4 × 16383 bytes) or one
        /// Shadowsocks 2022 chunk (65535 bytes). A 16 KiB write, for example, becomes a 16383-byte
        /// chunk plus a 1-byte chunk, which costs two extra AEAD operations and 34 bytes on the wire.
        /// </summary>
        public int PreferredWriteSize => _preferredWriteSize;

        private static int PreferredWriteSizeFor(CipherInfo cipher) => cipher.Family switch
        {
            CipherFamily.Aead => 4 * TcpClientCodec.AeadMaxPayload,
            CipherFamily.Aead2022 => TcpClientCodec.Aead2022MaxPayload,
            _ => 64 * 1024,
        };

        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_disposed) throw new ObjectDisposedException(nameof(ShadowsocksStream));
            _out.Clear();
            if (!_codec.RequestSent) _codec.EncodeRequest(_target, buffer.Span, _out);
            else if (buffer.IsEmpty) return;
            else _codec.EncodePayload(buffer.Span, _out);
            await _inner.WriteAsync(_out.WrittenMemory, cancellationToken).ConfigureAwait(false);
            BytesSent?.Invoke(_out.WrittenCount);
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override void Write(byte[] buffer, int offset, int count) =>
            WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        /// <summary>Sends the request header now, with no payload (Shadowsocks 2022 pads it).</summary>
        public ValueTask SendRequestAsync(CancellationToken cancellationToken = default) =>
            _codec.RequestSent ? default : WriteAsync(ReadOnlyMemory<byte>.Empty, cancellationToken);

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (buffer.IsEmpty)
            {
                if (_disposed) throw new ObjectDisposedException(nameof(ShadowsocksStream));
                return 0;
            }
            var plain = await ReadDecryptedAsync(buffer.Length, cancellationToken).ConfigureAwait(false);
            plain.Span.CopyTo(buffer.Span);
            return plain.Length;
        }

        /// <summary>
        /// Returns up to <paramref name="maxBytes"/> decrypted bytes without copying them out
        /// (empty at end of stream). The memory is only valid until the next read.
        /// </summary>
        internal async ValueTask<ReadOnlyMemory<byte>> ReadDecryptedAsync(int maxBytes, CancellationToken cancellationToken)
        {
            if (_disposed) throw new ObjectDisposedException(nameof(ShadowsocksStream));
            while (true)
            {
                int available = _plain.WrittenCount - _plainOffset;
                if (available > 0)
                {
                    int n = Math.Min(available, maxBytes);
                    var result = _plain.WrittenMemory.Slice(_plainOffset, n);
                    _plainOffset += n;
                    return result;
                }
                _plain.Clear();
                _plainOffset = 0;
                int read = await _inner.ReadAsync(_readBuffer, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    if (_codec.HasPartialInput) throw new ProtocolException("Server closed the connection in the middle of a frame.");
                    return ReadOnlyMemory<byte>.Empty;
                }
                BytesReceived?.Invoke(read);
                _codec.DecodeResponse(_readBuffer.AsSpan(0, read), _plain);
            }
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count) =>
            ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override void Flush() => _inner.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (!_disposed && disposing)
            {
                _disposed = true;
                if (_ownsInner) _inner.Dispose();
                _codec.Dispose();
                _out.Dispose();
                _plain.Dispose();
                var b = _readBuffer;
                _readBuffer = Array.Empty<byte>();
                ArrayPool<byte>.Shared.Return(b);
            }
            base.Dispose(disposing);
        }
    }
}
