// Tests of runsc/sandbox/xdp.go (src/Gvx.Runsc/Sandbox/SandboxXdp.cs). Go
// compiles it only with the xdp build tag, so no Go golden exists; the
// loader it uses is pinned against github.com/cilium/ebpf by
// EbpfElfGoldenTests and EbpfHostGoldenTests. Here createSocketXDP runs on
// the loopback device of a fresh network namespace, which only the test
// thread enters.

using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Runsc.Sandbox;
using SandboxT = Gvx.Runsc.Sandbox.Sandbox;

namespace Gvx.Tests;

public sealed class SandboxXdpTests
{
    [Fact]
    public void DefaultBuildHasNoXdp()
    {
        Assert.False(SandboxT.XdpBuild);
        var e = Assert.Throws<RunscException>(() => SandboxT.CreateSocketXDP(new HostInterface { Name = "lo", Index = 1 }));
        Assert.Equal("XDP support was not built into this release -- rebuild with --define=gotags=xdp", e.Message);
    }

    [Fact]
    public void CreateSocketXDPLinksLoopback()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "AF_XDP and eBPF are Linux only");
        List<string>? kinds = null;
        string? skip = null;
        Exception? failure = null;
        var t = new Thread(() =>
        {
            try
            {
                long r = Posix.Syscall6(Gvx.Host.Sysno.Unshare, 0x40000000 /* CLONE_NEWNET */, 0, 0, 0, 0, 0);
                if (r < 0)
                {
                    skip = $"cannot make a network namespace: errno {-r}";
                    return;
                }
                HostInterface lo = HostNet.InterfaceByName("lo");
                List<GoFile> files;
                try
                {
                    files = SandboxT.CreateSocketXDPImpl(lo);
                }
                catch (RunscException e) when (e.Message.Contains("operation not permitted", StringComparison.Ordinal) ||
                    e.Message.Contains("address family not supported", StringComparison.Ordinal))
                {
                    skip = e.Message;
                    return;
                }
                kinds = [];
                foreach (GoFile f in files)
                {
                    string info = File.ReadAllText($"/proc/self/fdinfo/{f.Fd}");
                    string kind = info.Split('\n').FirstOrDefault(l => l.StartsWith("link_type:", StringComparison.Ordinal) ||
                        l.StartsWith("prog_type:", StringComparison.Ordinal) || l.StartsWith("map_type:", StringComparison.Ordinal)) ?? "socket";
                    kinds.Add($"{f.Name} {kind.Replace('\t', ' ')}");
                    f.Dispose();
                }
            }
            catch (Exception e)
            {
                failure = e;
            }
        });
        t.Start();
        t.Join();
        Assert.Null(failure);
        Assert.SkipWhen(skip is not null, skip ?? "");
        // The socket, the XDP program, the XSK map, and the XDP link.
        Assert.Equal(["xdp-fd socket", "program-fd prog_type: 6", "sockmap-fd map_type: 17", "link-fd link_type: xdp"], kinds);
    }
}
