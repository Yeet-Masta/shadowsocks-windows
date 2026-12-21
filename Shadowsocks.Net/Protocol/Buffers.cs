using System;
using System.Buffers;

namespace Shadowsocks.Net.Protocol
{
    /// <summary>A growable output buffer backed by <see cref="ArrayPool{T}"/>. Not thread-safe.</summary>
    public sealed class PooledBufferWriter : IBufferWriter<byte>, IDisposable
    {
        private byte[] _buffer;
        private int _written;

        public PooledBufferWriter(int initialCapacity = 4096)
        {
            _buffer = ArrayPool<byte>.Shared.Rent(initialCapacity);
        }

        public int WrittenCount => _written;
        public ReadOnlySpan<byte> WrittenSpan => _buffer.AsSpan(0, _written);
        public ReadOnlyMemory<byte> WrittenMemory => _buffer.AsMemory(0, _written);

        public void Clear() => _written = 0;

        public void Advance(int count)
        {
            if (count < 0 || _written + count > _buffer.Length) throw new ArgumentOutOfRangeException(nameof(count));
            _written += count;
        }

        public Memory<byte> GetMemory(int sizeHint = 0)
        {
            Ensure(sizeHint);
            return _buffer.AsMemory(_written);
        }

        public Span<byte> GetSpan(int sizeHint = 0)
        {
            Ensure(sizeHint);
            return _buffer.AsSpan(_written);
        }

        public void Write(ReadOnlySpan<byte> data)
        {
            data.CopyTo(GetSpan(data.Length));
            _written += data.Length;
        }

        private void Ensure(int sizeHint)
        {
            if (sizeHint < 1) sizeHint = 1;
            if (_buffer.Length - _written >= sizeHint) return;
            int newSize = Math.Max(_buffer.Length * 2, _written + sizeHint);
            byte[] next = ArrayPool<byte>.Shared.Rent(newSize);
            _buffer.AsSpan(0, _written).CopyTo(next);
            ArrayPool<byte>.Shared.Return(_buffer);
            _buffer = next;
        }

        public void Dispose()
        {
            var b = _buffer;
            _buffer = Array.Empty<byte>();
            _written = 0;
            if (b.Length > 0) ArrayPool<byte>.Shared.Return(b);
        }
    }

    /// <summary>A FIFO byte queue backed by <see cref="ArrayPool{T}"/>, used to collect partial frames.</summary>
    internal sealed class ByteQueue : IDisposable
    {
        private byte[] _buffer;
        private int _start;
        private int _count;

        public ByteQueue(int initialCapacity = 4096)
        {
            _buffer = ArrayPool<byte>.Shared.Rent(initialCapacity);
        }

        public int Count => _count;
        public ReadOnlySpan<byte> Data => _buffer.AsSpan(_start, _count);

        public void Append(ReadOnlySpan<byte> data)
        {
            if (data.IsEmpty) return;
            if (_start + _count + data.Length > _buffer.Length)
            {
                if (_count + data.Length <= _buffer.Length)
                {
                    Buffer.BlockCopy(_buffer, _start, _buffer, 0, _count);
                }
                else
                {
                    byte[] next = ArrayPool<byte>.Shared.Rent(Math.Max(_buffer.Length * 2, _count + data.Length));
                    Buffer.BlockCopy(_buffer, _start, next, 0, _count);
                    ArrayPool<byte>.Shared.Return(_buffer);
                    _buffer = next;
                }
                _start = 0;
            }
            data.CopyTo(_buffer.AsSpan(_start + _count));
            _count += data.Length;
        }

        public void Consume(int n)
        {
            if (n < 0 || n > _count) throw new ArgumentOutOfRangeException(nameof(n));
            _start += n;
            _count -= n;
            if (_count == 0) _start = 0;
        }

        public void Dispose()
        {
            var b = _buffer;
            _buffer = Array.Empty<byte>();
            _count = _start = 0;
            if (b.Length > 0) ArrayPool<byte>.Shared.Return(b);
        }
    }
}
