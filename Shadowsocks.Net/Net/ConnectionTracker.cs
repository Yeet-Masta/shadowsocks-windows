using System;
using System.Collections.Concurrent;
using System.Threading;

namespace Shadowsocks.Net
{
    /// <summary>
    /// Tracks open connections and closes those idle for longer than <see cref="IdleTimeout"/>.
    /// A timer does the sweep, so idle connections are closed even when no new connection arrives.
    /// </summary>
    public sealed class ConnectionTracker : IDisposable
    {
        private readonly ConcurrentDictionary<Entry, byte> _entries = new ConcurrentDictionary<Entry, byte>();
        private readonly Timer _timer;

        public TimeSpan IdleTimeout { get; }

        public ConnectionTracker(TimeSpan idleTimeout, TimeSpan? sweepInterval = null)
        {
            IdleTimeout = idleTimeout;
            var interval = sweepInterval ?? TimeSpan.FromTicks(Math.Max(TimeSpan.FromSeconds(1).Ticks,
                Math.Min(TimeSpan.FromSeconds(30).Ticks, idleTimeout.Ticks / 4)));
            _timer = new Timer(_ => Sweep(), null, interval, interval);
        }

        public int Count => _entries.Count;

        /// <param name="close">Called (once) when the connection is idle too long or <see cref="CloseAll"/> runs.</param>
        public Entry Register(Action close)
        {
            var e = new Entry(this, close);
            _entries[e] = 0;
            return e;
        }

        internal void Sweep()
        {
            long now = Environment.TickCount64;
            long limit = (long)IdleTimeout.TotalMilliseconds;
            foreach (var e in _entries.Keys)
            {
                if (now - Volatile.Read(ref e.LastActivity) > limit) e.Close();
            }
        }

        public void CloseAll()
        {
            foreach (var e in _entries.Keys) e.Close();
        }

        public void Dispose()
        {
            _timer.Dispose();
            CloseAll();
        }

        public sealed class Entry : IDisposable
        {
            private readonly ConnectionTracker _owner;
            private Action? _close;
            internal long LastActivity = Environment.TickCount64;

            internal Entry(ConnectionTracker owner, Action close)
            {
                _owner = owner;
                _close = close;
            }

            public void Touch() => Volatile.Write(ref LastActivity, Environment.TickCount64);

            internal void Close()
            {
                var c = Interlocked.Exchange(ref _close, null);
                _owner._entries.TryRemove(this, out _);
                try { c?.Invoke(); } catch { /* closing must not throw into the sweep */ }
            }

            /// <summary>Unregisters without invoking the close callback.</summary>
            public void Dispose()
            {
                Interlocked.Exchange(ref _close, null);
                _owner._entries.TryRemove(this, out _);
            }
        }
    }
}
