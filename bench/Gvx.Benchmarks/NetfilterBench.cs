// C# twin of oracle/bench_netfilter_test.go: a UDP packet through a filter
// table that Netfilter.SetEntries builds from the first IPv4 filter table of
// tests/golden/netfilter/netfilter.txt.
using BenchmarkDotNet.Attributes;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket.Netfilter;
using Gvx.Tests;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class NetfilterBench
{
    private IptTest.BenchSetup _chain = null!;

    [GlobalSetup]
    public void Setup()
    {
        byte[] blob = IptTest.NetfilterFilterBlob(File.ReadLines(Data.Golden("netfilter", "netfilter.txt")));
        _chain = IptTest.BenchSetup.Udp7050(s =>
        {
            if (Netfilter.SetEntries(new UserNamespaceMapper(UserNamespace.NewRootUserNamespace()), s, blob, false) is { } err)
            {
                throw new InvalidOperationException(err.ToString());
            }
        });
    }

    [Benchmark]
    public bool NetfilterChain() => _chain.RunIn();
}
