using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Shadowsocks.Net.Crypto;
using Shadowsocks.Net.Protocol;

namespace Shadowsocks.Net.Benchmarks
{
    /// <summary>
    /// End-to-end loopback throughput through the real relay: a local client socket, TcpRelay,
    /// ShadowsocksStream over a TCP socket, and an in-process Shadowsocks server (TcpServerCodec)
    /// that sinks uploads or sources downloads. The server runs on the same machine, so the
    /// numbers include its crypto too; compare them only against each other.
    ///
    ///   dotnet run -c Release -- throughput [MiB per run] [runs] [method ...]
    /// </summary>
    internal static class RelayThroughput
    {
        private static readonly string[] DefaultMethods =
        {
            "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-chacha20-poly1305",
        };

        public static async Task<int> RunAsync(string[] args)
        {
            int mib = args.Length > 0 ? int.Parse(args[0]) : 256;
            int runs = args.Length > 1 ? int.Parse(args[1]) : 5;
            string[] methods = args.Length > 2 ? args[2..] : DefaultMethods;
            long bytes = (long)mib << 20;

            Console.WriteLine($"{Environment.Version}, {Environment.ProcessorCount} cores, {mib} MiB per run, median of {runs} runs");
            Console.WriteLine($"{"Method",-32} {"Upload MB/s",12} {"Download MB/s",14}");
            foreach (var m in methods)
            {
                var key = Keys.For(m);
                await MeasureAsync(key, true, 32L << 20).ConfigureAwait(false);   // warm-up / JIT
                await MeasureAsync(key, false, 32L << 20).ConfigureAwait(false);
                var up = new List<double>();
                var down = new List<double>();
                for (int i = 0; i < runs; i++)
                {
                    up.Add(await MeasureAsync(key, true, bytes).ConfigureAwait(false));
                    down.Add(await MeasureAsync(key, false, bytes).ConfigureAwait(false));
                }
                Console.WriteLine($"{m,-32} {Median(up),12:F0} {Median(down),14:F0}");
            }
            return 0;
        }

        private static double Median(List<double> v)
        {
            var s = v.OrderBy(x => x).ToArray();
            return s.Length % 2 == 1 ? s[s.Length / 2] : (s[s.Length / 2 - 1] + s[s.Length / 2]) / 2;
        }

        private static async Task<(Socket a, Socket b)> PairAsync()
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            var a = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            var accept = l.AcceptSocketAsync();
            await a.ConnectAsync((IPEndPoint)l.LocalEndpoint).ConfigureAwait(false);
            var b = await accept.ConfigureAwait(false);
            b.NoDelay = true;
            l.Stop();
            return (a, b);
        }

        private static async Task SendAllAsync(Socket s, ReadOnlyMemory<byte> data)
        {
            while (!data.IsEmpty) data = data.Slice(await s.SendAsync(data, SocketFlags.None).ConfigureAwait(false));
        }

        /// <returns>MB/s (10^6 bytes per second) of plaintext moved.</returns>
        private static async Task<double> MeasureAsync(ServerKey key, bool upload, long bytes)
        {
            var (ssClientSide, ssServerSide) = await PairAsync().ConfigureAwait(false);
            var (appClient, relaySide) = await PairAsync().ConfigureAwait(false);

            var server = Task.Run(() => upload ? SinkAsync(ssServerSide, key, bytes) : SourceAsync(ssServerSide, key, bytes));
            var stream = new ShadowsocksStream(new NetworkStream(ssClientSide, ownsSocket: true), key, SocksAddress.Encode("example.com", 443));
            var relay = TcpRelay.RunAsync(relaySide, ReadOnlyMemory<byte>.Empty, stream, ssClientSide, null, CancellationToken.None);

            var sw = Stopwatch.StartNew();
            byte[] buf = new byte[64 * 1024];
            if (upload)
            {
                new Random(5).NextBytes(buf);
                var send = Task.Run(async () =>
                {
                    try
                    {
                        for (long sent = 0; sent < bytes; sent += buf.Length) await SendAllAsync(appClient, buf).ConfigureAwait(false);
                    }
                    catch (SocketException) { }
                });
                long got = await server.ConfigureAwait(false);
                sw.Stop();
                if (got < bytes) throw new InvalidOperationException($"Server received {got} of {bytes} bytes.");
                appClient.Dispose();
                await send.ConfigureAwait(false);
            }
            else
            {
                long got = 0;
                while (got < bytes)
                {
                    int n = await appClient.ReceiveAsync(buf, SocketFlags.None).ConfigureAwait(false);
                    if (n == 0) throw new InvalidOperationException($"Client received {got} of {bytes} bytes.");
                    got += n;
                }
                sw.Stop();
                appClient.Dispose();
                await server.ConfigureAwait(false);
            }
            try { await relay.ConfigureAwait(false); } catch (Exception) { }
            return bytes / sw.Elapsed.TotalSeconds / 1e6;
        }

        private static async Task<long> SinkAsync(Socket s, ServerKey key, long bytes)
        {
            using (s)
            using (var codec = new TcpServerCodec(key))
            using (var plain = new PooledBufferWriter(128 * 1024))
            {
                byte[] buf = new byte[64 * 1024];
                long got = 0;
                while (got < bytes)
                {
                    int n = await s.ReceiveAsync(buf, SocketFlags.None).ConfigureAwait(false);
                    if (n == 0) break;
                    plain.Clear();
                    codec.DecodeRequest(buf.AsSpan(0, n), plain);
                    got += plain.WrittenCount;
                }
                return got;
            }
        }

        private static async Task<long> SourceAsync(Socket s, ServerKey key, long bytes)
        {
            using (s)
            using (var codec = new TcpServerCodec(key))
            using (var plain = new PooledBufferWriter(128 * 1024))
            using (var output = new PooledBufferWriter(128 * 1024))
            {
                byte[] buf = new byte[64 * 1024];
                while (!codec.HeaderReceived)
                {
                    int n = await s.ReceiveAsync(buf, SocketFlags.None).ConfigureAwait(false);
                    if (n == 0) return 0;
                    codec.DecodeRequest(buf.AsSpan(0, n), plain);
                }
                new Random(6).NextBytes(buf);
                long sent = 0;
                try
                {
                    for (; sent < bytes; sent += buf.Length)
                    {
                        output.Clear();
                        codec.EncodeResponse(buf, output);
                        await SendAllAsync(s, output.WrittenMemory).ConfigureAwait(false);
                    }
                    s.Shutdown(SocketShutdown.Send);
                }
                catch (SocketException) { }
                return sent;
            }
        }
    }
}
