using System;
using System.Threading.Tasks;
using BenchmarkDotNet.Running;

namespace Shadowsocks.Net.Benchmarks
{
    public static class Program
    {
        public static async Task<int> Main(string[] args)
        {
            if (args.Length > 0 && args[0] == "throughput")
                return await RelayThroughput.RunAsync(args[1..]).ConfigureAwait(false);
            BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(args);
            return 0;
        }
    }
}
