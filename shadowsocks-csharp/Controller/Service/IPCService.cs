using System;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Text;
using System.Threading.Tasks;
using NLog;

namespace Shadowsocks.Controller
{
    class RequestAddUrlEventArgs : EventArgs
    {
        public readonly string Url;

        public RequestAddUrlEventArgs(string url)
        {
            this.Url = url;
        }
    }

    internal class IPCService
    {
        private static readonly Logger logger = LogManager.GetCurrentClassLogger();
        private const int INT32_LEN = 4;
        private const int OP_OPEN_URL = 1;
        private const int MaxUrlBytes = 4096;
        private static readonly string PIPE_PATH = $"Shadowsocks\\{Util.LegacyStringHash.Compute(Program.ExecutablePath)}";

        public event EventHandler<RequestAddUrlEventArgs> OpenUrlRequested;

        public async void RunServer()
        {
            byte[] buf = new byte[MaxUrlBytes];
            while (true)
            {
                try
                {
                    // CurrentUserOnly: only processes of the same Windows user may connect.
                    using (var stream = new NamedPipeServerStream(PIPE_PATH, PipeDirection.InOut, 1,
                               PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly))
                    {
                        await stream.WaitForConnectionAsync();
                        try
                        {
                            string url = await ReadRequestAsync(stream, buf);
                            if (url != null) OpenUrlRequested?.Invoke(this, new RequestAddUrlEventArgs(url));
                        }
                        catch (Exception e) when (e is IOException || e is InvalidDataException)
                        {
                            // A bad or truncated request must not take the app down: drop it and keep listening.
                            logger.Warn($"Ignored a malformed request on the IPC pipe: {e.Message}");
                        }
                    }
                }
                catch (Exception e)
                {
                    // RunServer is async void: anything escaping here would crash the process.
                    logger.LogUsefulException(e);
                    await Task.Delay(1000);
                }
            }
        }

        /// <summary>Reads one request; returns the URL for OP_OPEN_URL, null for unknown opcodes.</summary>
        internal static async Task<string> ReadRequestAsync(Stream stream, byte[] buf)
        {
            await stream.ReadExactlyAsync(buf, 0, INT32_LEN);
            int opcode = IPAddress.NetworkToHostOrder(BitConverter.ToInt32(buf, 0));
            if (opcode != OP_OPEN_URL) return null;

            await stream.ReadExactlyAsync(buf, 0, INT32_LEN);
            int strlen = IPAddress.NetworkToHostOrder(BitConverter.ToInt32(buf, 0));
            if (strlen < 0 || strlen > MaxUrlBytes || strlen > buf.Length)
                throw new InvalidDataException($"URL length {strlen} is out of range.");

            await stream.ReadExactlyAsync(buf, 0, strlen);
            return Encoding.UTF8.GetString(buf, 0, strlen);
        }

        private static (NamedPipeClientStream, bool) TryConnect()
        {
            NamedPipeClientStream pipe = new NamedPipeClientStream(".", PIPE_PATH, PipeDirection.Out, PipeOptions.CurrentUserOnly);
            bool exist;
            try
            {
                pipe.Connect(10);
                exist = true;
            }
            catch (TimeoutException)
            {
                exist = false;
            }
            return (pipe, exist);
        }

        public static bool AnotherInstanceRunning()
        {
            (NamedPipeClientStream pipe, bool exist) = TryConnect();
            pipe.Dispose();
            return exist;
        }

        public static void RequestOpenUrl(string url)
        {
            (NamedPipeClientStream pipe, bool exist) = TryConnect();
            if (!exist)
            {
                pipe.Dispose();
                return;
            }
            byte[] b = Encoding.UTF8.GetBytes(url);
            if (b.Length > MaxUrlBytes)
            {
                logger.Warn($"URL too long to pass to the running instance ({b.Length} bytes).");
                pipe.Dispose();
                return;
            }
            byte[] opAddUrl = BitConverter.GetBytes(IPAddress.HostToNetworkOrder(OP_OPEN_URL));
            pipe.Write(opAddUrl, 0, INT32_LEN); // opcode addurl
            byte[] blen = BitConverter.GetBytes(IPAddress.HostToNetworkOrder(b.Length));
            pipe.Write(blen, 0, INT32_LEN);
            pipe.Write(b, 0, b.Length);
            pipe.Close();
            pipe.Dispose();
        }
    }
}
