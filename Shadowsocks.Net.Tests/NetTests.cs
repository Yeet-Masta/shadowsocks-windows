using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Shadowsocks.Net.Crypto;
using Shadowsocks.Net.Protocol;

namespace Shadowsocks.Net.Tests
{
    [TestClass]
    public class NetTests
    {
        private static async Task<(Socket client, Socket server)> SocketPair()
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            var c = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            var accept = l.AcceptSocketAsync();
            await c.ConnectAsync((IPEndPoint)l.LocalEndpoint);
            var s = await accept;
            l.Stop();
            return (c, s);
        }

        private static async Task<byte[]> ReadExactly(Socket s, int n)
        {
            var buf = new byte[n];
            int off = 0;
            while (off < n)
            {
                int r = await s.ReceiveAsync(buf.AsMemory(off), SocketFlags.None);
                if (r == 0) throw new EndOfStreamException();
                off += r;
            }
            return buf;
        }

        [TestMethod]
        public async Task Socks5HandshakeWithPrefixAndPipelinedData()
        {
            var (c, s) = await SocketPair();
            using (c) using (s)
            {
                // The listener has already read the greeting; the client then pipelines request + data.
                byte[] greeting = { 5, 1, 0 };
                var hs = Socks5Server.HandshakeAsync(s, greeting, CancellationToken.None);
                CollectionAssert.AreEqual(new byte[] { 5, 0 }, await ReadExactly(c, 2));
                var addr = SocksAddress.Encode("example.org", 8443);
                var req = new byte[] { 5, 1, 0 }.Concat(addr).Concat(Encoding.ASCII.GetBytes("GET")).ToArray();
                await c.SendAsync(req, SocketFlags.None);
                var r = await hs;
                Assert.AreEqual(Socks5Server.CmdConnect, r.Command);
                Assert.AreEqual("example.org", r.Host);
                Assert.AreEqual(8443, r.Port);
                CollectionAssert.AreEqual(addr, r.Address);
                Assert.AreEqual("GET", Encoding.ASCII.GetString(r.Leftover));
            }
        }

        [TestMethod]
        public async Task Socks5RejectsClientsWithoutNoAuth()
        {
            var (c, s) = await SocketPair();
            using (c) using (s)
            {
                var hs = Socks5Server.HandshakeAsync(s, new byte[] { 5, 1, 2 }, CancellationToken.None);
                await Assert.ThrowsExactlyAsync<ProtocolException>(() => hs);
                CollectionAssert.AreEqual(new byte[] { 5, 0xFF }, await ReadExactly(c, 2));
            }
        }

        /// <summary>A minimal SOCKS5 proxy with username/password, for testing <see cref="Socks5Connector"/>.</summary>
        private static async Task<int> StartFakeSocks5Proxy(string user, string pass, CancellationToken ct)
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            _ = Task.Run(async () =>
            {
                using var s = await l.AcceptSocketAsync(ct);
                l.Stop();
                var g = await ReadExactly(s, 2);
                var methods = await ReadExactly(s, g[1]);
                Assert.IsTrue(methods.Contains((byte)2));
                await s.SendAsync(new byte[] { 5, 2 }, SocketFlags.None);
                var v = await ReadExactly(s, 2);
                var u = Encoding.UTF8.GetString(await ReadExactly(s, v[1]));
                var pl = await ReadExactly(s, 1);
                var p = Encoding.UTF8.GetString(await ReadExactly(s, pl[0]));
                bool ok = u == user && p == pass;
                await s.SendAsync(new byte[] { 1, (byte)(ok ? 0 : 1) }, SocketFlags.None);
                if (!ok) return;
                var head = await ReadExactly(s, 5);
                var rest = await ReadExactly(s, head[4] + 2);
                var target = Encoding.ASCII.GetString(rest, 0, head[4]);
                // Reply and first payload bytes in one write: the connector must not swallow "hi".
                await s.SendAsync(new byte[] { 5, (byte)(target == "ok.example" ? 0 : 5), 0, 1, 0, 0, 0, 0, 0, 0, (byte)'h', (byte)'i' }, SocketFlags.None);
                await Task.Delay(200);
            }, ct);
            return ((IPEndPoint)l.LocalEndpoint).Port;
        }

        [TestMethod]
        public async Task Socks5ConnectorAuthenticates()
        {
            using var cts = new CancellationTokenSource(10000);
            int port = await StartFakeSocks5Proxy("me", "secret", cts.Token);
            using var s = await new Socks5Connector("127.0.0.1", port, new NetworkCredential("me", "secret")).ConnectAsync("ok.example", 80, cts.Token);
            Assert.AreEqual("hi", Encoding.ASCII.GetString(await ReadExactly(s, 2)));

            port = await StartFakeSocks5Proxy("me", "secret", cts.Token);
            await Assert.ThrowsExactlyAsync<ProtocolException>(() =>
                new Socks5Connector("127.0.0.1", port, new NetworkCredential("me", "wrong")).ConnectAsync("ok.example", 80, cts.Token));

            port = await StartFakeSocks5Proxy("me", "secret", cts.Token);
            await Assert.ThrowsExactlyAsync<ProtocolException>(() =>
                new Socks5Connector("127.0.0.1", port, new NetworkCredential("me", "secret")).ConnectAsync("refused.example", 80, cts.Token));
        }

        [TestMethod]
        public async Task HttpConnectConnectorRejectsHeaderInjection()
        {
            // Nothing listens on port 1: the host must be refused before any connection is made.
            var connector = new HttpConnectConnector("127.0.0.1", 1);
            foreach (var host in new[] { "evil.example\r\nX-Injected: 1", "a b.example", "", "tab\t.example" })
                await Assert.ThrowsExactlyAsync<ArgumentException>(() => connector.ConnectAsync(host, 443, CancellationToken.None));
            await Assert.ThrowsExactlyAsync<ArgumentOutOfRangeException>(() => connector.ConnectAsync("ok.example", 0, CancellationToken.None));
        }

        [TestMethod]
        public async Task HttpConnectConnector()
        {
            using var cts = new CancellationTokenSource(10000);
            foreach (var status in new[] { "200 Connection established", "407 Proxy Authentication Required" })
            {
                var l = new TcpListener(IPAddress.Loopback, 0);
                l.Start();
                string seen = null;
                var server = Task.Run(async () =>
                {
                    using var s = await l.AcceptSocketAsync(cts.Token);
                    var sb = new StringBuilder();
                    var one = new byte[1];
                    while (!sb.ToString().EndsWith("\r\n\r\n")) { await s.ReceiveAsync(one, SocketFlags.None); sb.Append((char)one[0]); }
                    seen = sb.ToString();
                    await s.SendAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {status}\r\nX: y\r\n\r\nDATA"), SocketFlags.None);
                    await Task.Delay(200);
                });
                var connector = new HttpConnectConnector("127.0.0.1", ((IPEndPoint)l.LocalEndpoint).Port, new NetworkCredential("u", "p"));
                if (status.StartsWith("200"))
                {
                    using var s = await connector.ConnectAsync("2001:db8::1", 443, cts.Token);
                    Assert.AreEqual("DATA", Encoding.ASCII.GetString(await ReadExactly(s, 4)), "bytes after the header must not be swallowed");
                }
                else
                {
                    await Assert.ThrowsExactlyAsync<ProtocolException>(() => connector.ConnectAsync("example.com", 443, cts.Token));
                }
                await server;
                l.Stop();
                StringAssert.StartsWith(seen, "CONNECT ");
                if (status.StartsWith("200")) StringAssert.StartsWith(seen, "CONNECT [2001:db8::1]:443 HTTP/1.1\r\n");
                StringAssert.Contains(seen, "Proxy-Authorization: Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("u:p")));
            }
        }

        [TestMethod]
        public async Task ConnectionTrackerClosesIdleConnectionsWithoutNewTraffic()
        {
            using var tracker = new ConnectionTracker(TimeSpan.FromMilliseconds(300), TimeSpan.FromMilliseconds(50));
            int closedIdle = 0, closedActive = 0;
            var idle = tracker.Register(() => Interlocked.Increment(ref closedIdle));
            var active = tracker.Register(() => Interlocked.Increment(ref closedActive));
            for (int i = 0; i < 12; i++)
            {
                active.Touch();
                await Task.Delay(50);
            }
            Assert.AreEqual(1, closedIdle);
            Assert.AreEqual(0, closedActive);
            Assert.AreEqual(1, tracker.Count);
            active.Dispose();
            await Task.Delay(500);
            Assert.AreEqual(0, closedActive, "disposed entries are never closed");
            Assert.AreEqual(0, tracker.Count);
        }

        /// <summary>
        /// Full path: SOCKS5 client -> local SOCKS5 front end -> ShadowsocksStream -> in-process
        /// Shadowsocks server (TcpServerCodec) -> echo server, for every method.
        /// </summary>
        [TestMethod]
        [DynamicData(nameof(Methods.AllRows), typeof(Methods))]
        public async Task SocksToShadowsocksRelay(string method)
        {
            using var cts = new CancellationTokenSource(20000);
            using var echo = new EchoServers();
            var key = ServerKey.Create(method, Methods.Password(method));

            // In-process Shadowsocks server.
            var ssListener = new TcpListener(IPAddress.Loopback, 0);
            ssListener.Start();
            int ssPort = ((IPEndPoint)ssListener.LocalEndpoint).Port;
            _ = Task.Run(async () =>
            {
                using var inbound = await ssListener.AcceptSocketAsync(cts.Token);
                ssListener.Stop();
                using var codec = new TcpServerCodec(key);
                using var plain = new PooledBufferWriter();
                var buf = new byte[65536];
                Socket target = null;
                var pump = Task.CompletedTask;
                while (true)
                {
                    int n = await inbound.ReceiveAsync(buf, SocketFlags.None, cts.Token);
                    if (n == 0) { target?.Shutdown(SocketShutdown.Send); break; }
                    plain.Clear();
                    codec.DecodeRequest(buf.AsSpan(0, n), plain);
                    if (target == null && codec.HeaderReceived)
                    {
                        target = await DirectConnector.Instance.ConnectAsync(codec.TargetHost, codec.TargetPort, cts.Token);
                        var t = target;
                        pump = Task.Run(async () =>
                        {
                            var b2 = new byte[65536];
                            using var outw = new PooledBufferWriter();
                            while (true)
                            {
                                int m = await t.ReceiveAsync(b2, SocketFlags.None, cts.Token);
                                if (m == 0) { inbound.Shutdown(SocketShutdown.Send); return; }
                                outw.Clear();
                                codec.EncodeResponse(b2.AsSpan(0, m), outw);
                                await Socks5Server.SendAllAsync(inbound, outw.WrittenMemory, cts.Token);
                            }
                        });
                    }
                    if (plain.WrittenCount > 0) await Socks5Server.SendAllAsync(target, plain.WrittenMemory, cts.Token);
                }
                await pump;
                target?.Dispose();
            });

            // Local SOCKS5 front end using the library pieces the Windows app uses.
            var front = new TcpListener(IPAddress.Loopback, 0);
            front.Start();
            int frontPort = ((IPEndPoint)front.LocalEndpoint).Port;
            using var tracker = new ConnectionTracker(TimeSpan.FromMinutes(1));
            var frontTask = Task.Run(async () =>
            {
                var client = await front.AcceptSocketAsync(cts.Token);
                front.Stop();
                var req = await Socks5Server.HandshakeAsync(client, ReadOnlyMemory<byte>.Empty, cts.Token);
                await Socks5Server.SendReplyAsync(client, Socks5Server.RepSucceeded, null, cts.Token);
                var serverSocket = await DirectConnector.Instance.ConnectAsync("127.0.0.1", ssPort, cts.Token);
                var ss = new ShadowsocksStream(new NetworkStream(serverSocket, true), key, req.Address);
                using var entry = tracker.Register(() => { });
                await TcpRelay.RunAsync(client, req.Leftover, ss, serverSocket, entry.Touch, cts.Token);
            });

            // SOCKS5 client.
            using var c = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            await c.ConnectAsync(IPAddress.Loopback, frontPort);
            await c.SendAsync(new byte[] { 5, 1, 0 }, SocketFlags.None);
            CollectionAssert.AreEqual(new byte[] { 5, 0 }, await ReadExactly(c, 2));
            await c.SendAsync(new byte[] { 5, 1, 0 }.Concat(SocksAddress.Encode("127.0.0.1", echo.TcpPort)).ToArray(), SocketFlags.None);
            var reply = await ReadExactly(c, 10);
            Assert.AreEqual(0, reply[1]);

            var data = new byte[200_000];
            new Random(7).NextBytes(data);
            var reader = ReadExactly(c, data.Length);
            await Socks5Server.SendAllAsync(c, data, cts.Token);
            CollectionAssert.AreEqual(data, await reader);

            // Half-close propagates end to end and the relay finishes cleanly.
            c.Shutdown(SocketShutdown.Send);
            Assert.AreEqual(0, await c.ReceiveAsync(new byte[1], SocketFlags.None));
            await frontTask.WaitAsync(TimeSpan.FromSeconds(10));
        }
    }
}
