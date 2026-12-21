using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Shadowsocks.Net.Crypto;
using Shadowsocks.Net.Protocol;

namespace Shadowsocks.Net.Tests
{
    /// <summary>
    /// Interoperability with the reference shadowsocks-rust server. Set SSSERVER to the path of
    /// an ssserver binary (or put it on PATH); the tests are reported inconclusive otherwise.
    /// </summary>
    [TestClass]
    public class SsRustInteropTests
    {
        private static string FindServer()
        {
            var env = Environment.GetEnvironmentVariable("SSSERVER");
            if (!string.IsNullOrEmpty(env) && File.Exists(env)) return env;
            string exe = OperatingSystem.IsWindows() ? "ssserver.exe" : "ssserver";
            foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator))
            {
                if (dir.Length == 0) continue;
                var p = Path.Combine(dir, exe);
                if (File.Exists(p)) return p;
            }
            return null;
        }

        private static int FreePort()
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            int p = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            return p;
        }

        private sealed class SsServer : IDisposable
        {
            private readonly Process _p;
            public int Port { get; }

            public SsServer(string exe, string method, string password, string configJson = null)
            {
                Port = FreePort();
                var psi = new ProcessStartInfo(exe) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
                if (configJson != null)
                {
                    string path = Path.Combine(Path.GetTempPath(), $"ss-test-{Guid.NewGuid():N}.json");
                    File.WriteAllText(path, configJson.Replace("%PORT%", Port.ToString()));
                    psi.ArgumentList.Add("-c"); psi.ArgumentList.Add(path);
                }
                else
                {
                    foreach (var a in new[] { "-s", $"127.0.0.1:{Port}", "-m", method, "-k", password, "-U" }) psi.ArgumentList.Add(a);
                }
                _p = Process.Start(psi)!;
                _p.OutputDataReceived += (_, e) => { if (e.Data != null) Console.WriteLine("[ssserver] " + e.Data); };
                _p.ErrorDataReceived += (_, e) => { if (e.Data != null) Console.WriteLine("[ssserver] " + e.Data); };
                _p.BeginOutputReadLine();
                _p.BeginErrorReadLine();
                var deadline = DateTime.UtcNow.AddSeconds(10);
                while (true)
                {
                    try
                    {
                        using var c = new TcpClient();
                        c.Connect(IPAddress.Loopback, Port);
                        break;
                    }
                    catch (SocketException) when (DateTime.UtcNow < deadline)
                    {
                        if (_p.HasExited) break;
                        Thread.Sleep(50);
                    }
                }
                if (_p.HasExited)
                    Assert.Inconclusive($"ssserver exited at startup (method {method} not compiled in?).");
                Thread.Sleep(100); // UDP socket is bound alongside TCP
            }

            public void Dispose()
            {
                try { _p.Kill(); } catch { }
                _p.Dispose();
            }
        }

        private static async Task TcpEcho(int serverPort, string method, string password, int echoPort)
        {
            var key = ServerKey.Create(method, password);
            var rnd = new Random(42);
            foreach (bool emptyFirst in new[] { false, true })
            {
                var socket = await DirectConnector.Instance.ConnectAsync("127.0.0.1", serverPort, CancellationToken.None);
                using var ss = new ShadowsocksStream(new NetworkStream(socket, ownsSocket: true), key, "127.0.0.1", echoPort);
                if (emptyFirst) await ss.SendRequestAsync();
                foreach (int size in new[] { 1, 1000, 16383, 16384, 70000, 300000 })
                {
                    var data = new byte[size];
                    rnd.NextBytes(data);
                    var reader = Task.Run(async () =>
                    {
                        var got = new byte[size];
                        int off = 0;
                        while (off < size)
                        {
                            int n = await ss.ReadAsync(got.AsMemory(off));
                            if (n == 0) throw new EndOfStreamException();
                            off += n;
                        }
                        return got;
                    });
                    await ss.WriteAsync(data);
                    var echoed = await reader.WaitAsync(TimeSpan.FromSeconds(10));
                    CollectionAssert.AreEqual(data, echoed, $"{method} size {size} emptyFirst={emptyFirst}");
                }
            }
        }

        private static async Task UdpEcho(int serverPort, string method, string password, int echoPort)
        {
            var key = ServerKey.Create(method, password);
            using var codec = new UdpClientCodec(key);
            using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            var server = new IPEndPoint(IPAddress.Loopback, serverPort);
            var addr = SocksAddress.Encode("127.0.0.1", echoPort);
            // ssserver drops datagrams with an empty payload, so start at 1 byte.
            foreach (int size in new[] { 1, 500, 1400, 8000 })
            {
                var dgram = new byte[addr.Length + size];
                addr.CopyTo(dgram, 0);
                new Random(size).NextBytes(dgram.AsSpan(addr.Length));
                var wire = new byte[dgram.Length + UdpClientCodec.MaxOverhead];
                int n = codec.Encrypt(dgram, wire);
                await udp.SendAsync(wire.AsMemory(0, n), server);
                var r = await udp.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(5));
                var plain = new byte[r.Buffer.Length];
                int m = codec.Decrypt(r.Buffer, plain);
                CollectionAssert.AreEqual(dgram, plain.AsSpan(0, m).ToArray(), $"{method} UDP size {size}");
            }
        }

        [DataTestMethod]
        [DynamicData(nameof(Methods.AllRows), typeof(Methods), DynamicDataSourceType.Method)]
        public async Task TcpAndUdpAgainstSsserver(string method)
        {
            var exe = FindServer();
            if (exe == null) Assert.Inconclusive("ssserver not found (set SSSERVER).");
            if (method == "aes-192-gcm") Assert.Inconclusive("shadowsocks-rust does not implement aes-192-gcm.");
            using var echo = new EchoServers();
            string password = Methods.Password(method);
            using var server = new SsServer(exe, method, password);
            await TcpEcho(server.Port, method, password, echo.TcpPort);
            await UdpEcho(server.Port, method, password, echo.UdpPort);
        }

        [DataTestMethod]
        [DataRow("2022-blake3-aes-128-gcm")]
        [DataRow("2022-blake3-aes-256-gcm")]
        public async Task MultiUserIdentityHeaders(string method)
        {
            var exe = FindServer();
            if (exe == null) Assert.Inconclusive("ssserver not found (set SSSERVER).");
            int size = CipherInfo.Get(method).KeySize;
            string ipsk = Convert.ToBase64String(Hex.Range(30, size));
            string upsk1 = Convert.ToBase64String(Hex.Range(60, size));
            string upsk2 = Convert.ToBase64String(Hex.Range(90, size));
            // Multi-user servers are configured under "servers"; "users" at the top level is ignored.
            string config = "{\"servers\":[{\"server\":\"127.0.0.1\",\"server_port\":%PORT%,\"method\":\"" + method + "\",\"password\":\"" + ipsk +
                "\",\"mode\":\"tcp_and_udp\",\"users\":[{\"name\":\"a\",\"password\":\"" + upsk1 + "\"},{\"name\":\"b\",\"password\":\"" + upsk2 + "\"}]}]}";
            using var echo = new EchoServers();
            using var server = new SsServer(exe, null, null, config);
            await TcpEcho(server.Port, method, ipsk + ":" + upsk2, echo.TcpPort);
            await UdpEcho(server.Port, method, ipsk + ":" + upsk2, echo.UdpPort);
        }

        [TestMethod]
        public async Task WrongKeyGetsNoData()
        {
            var exe = FindServer();
            if (exe == null) Assert.Inconclusive("ssserver not found (set SSSERVER).");
            string method = "2022-blake3-aes-256-gcm";
            using var echo = new EchoServers();
            using var server = new SsServer(exe, method, Methods.Password(method));
            var socket = await DirectConnector.Instance.ConnectAsync("127.0.0.1", server.Port, CancellationToken.None);
            var wrong = ServerKey.Create(method, Convert.ToBase64String(Hex.Range(200, 32)));
            using var ss = new ShadowsocksStream(new NetworkStream(socket, true), wrong, "127.0.0.1", echo.TcpPort);
            await ss.WriteAsync(new byte[100]);
            var buf = new byte[100];
            // The server must not answer; it either closes or stays silent.
            var read = ss.ReadAsync(buf).AsTask();
            var done = await Task.WhenAny(read, Task.Delay(1500));
            if (done == read)
            {
                try { Assert.AreEqual(0, await read); }
                catch (IOException) { }
                catch (SocketException) { }
            }
        }
    }
}
