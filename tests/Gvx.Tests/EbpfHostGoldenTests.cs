// Replays the ebpf step of oracle/hostgolden (oracle/hostgolden/ebpfhost.go):
// what the kernel reports for the objects github.com/cilium/ebpf loads,
// against the port's loader subset (src/Gvx.Host/Xdp/Ebpf): map and program
// information with the program tag, map updates, and XDP links on the
// loopback device of a fresh network namespace.

using Gvx.Interop;
using Gvx.Xdp.Ebpf;

namespace Gvx.Tests;

[Trait("Category", HostGolden.Category)]
public sealed class EbpfHostGoldenTests
{
    private static readonly string[] s_objects =
    [
        "runsc/sandbox/bpf/af_xdp_ebpf.o",
        "runsc/sandbox/bpf/tunnel_veth_ebpf.o",
        "tools/xdp/cmd/bpf/drop_ebpf.o",
        "tools/xdp/cmd/bpf/pass_ebpf.o",
        "tools/xdp/cmd/bpf/redirect_host_ebpf.o",
        "tools/xdp/cmd/bpf/tcpdump_ebpf.o",
        "tools/xdp/cmd/bpf/tunnel_host_ebpf.o",
    ];

    private static byte[] Object(string path) => path switch
    {
        "runsc/sandbox/bpf/af_xdp_ebpf.o" => Gvx.Runsc.Sandbox.Bpf.Bpf.AFXDPProgram.ToArray(),
        "runsc/sandbox/bpf/tunnel_veth_ebpf.o" => Gvx.Runsc.Sandbox.Bpf.Bpf.TunnelVethProgram.ToArray(),
        _ => Gvx.Tools.Xdp.Cmd.Objects.Get(Path.GetFileName(path)).ToArray(),
    };

    // The errno of a loader error, 0 for none.
    private static int Errno(Action a)
    {
        try
        {
            a();
            return 0;
        }
        catch (EbpfException e)
        {
            return e.Errno == Gvx.Errors.Errno.NOERRNO ? -1 : (int)e.Errno;
        }
    }

    [Fact]
    public void LoaderMatchesCiliumOnThisHost()
    {
        string[] want = HostGolden.Lines("ebpf");
        if (want.Length > 0 && want[0].StartsWith("skip ", StringComparison.Ordinal))
        {
            Assert.Skip(want[0]);
        }
        var got = new List<string>();
        foreach (string obj in s_objects)
        {
            CollectionSpec spec = CollectionSpec.Load(Object(obj));
            Collection? coll = null;
            int err = Errno(() => coll = Collection.New(spec));
            got.Add($"object {obj} load {err}");
            if (coll is null)
            {
                continue;
            }
            using (coll)
            {
                foreach ((string n, EbpfMap m) in coll.Maps.OrderBy(kv => kv.Key, StringComparer.Ordinal))
                {
                    MapInfo i = m.Info();
                    got.Add($"map {n} type={(uint)i.Type} key={i.KeySize} value={i.ValueSize} max={i.MaxEntries} flags={i.Flags} name={i.Name}");
                }
                foreach ((string n, EbpfProgram p) in coll.Programs.OrderBy(kv => kv.Key, StringComparer.Ordinal))
                {
                    ProgramInfo i = p.Info();
                    got.Add($"prog {n} type={(uint)i.Type} tag={i.Tag} name={i.Name}");
                }
                foreach (string n in (ReadOnlySpan<string>)["dev_map", "sock_map"])
                {
                    if (!coll.Maps.TryGetValue(n, out EbpfMap? m))
                    {
                        continue;
                    }
                    if (n == "dev_map")
                    {
                        got.Add($"update {n} lo {Errno(() => m.Update(0, 1, 0))}");
                        got.Add($"update {n} noif {Errno(() => m.Update(0, 1u << 30, 0))}");
                    }
                    else
                    {
                        Assert.Equal(0, Posix.Pipe2(0x80000 /* O_CLOEXEC */, out int r, out int w));
                        got.Add($"update {n} pipe {Errno(() => m.Update(0, (uint)r, 0))}");
                        Posix.Close(r);
                        Posix.Close(w);
                        int xsk = Posix.Socket(44 /* AF_XDP */, 3 | 0x80000 /* SOCK_RAW | SOCK_CLOEXEC */, 0);
                        got.Add($"update {n} xsk {Errno(() => m.Update(0, xsk < 0 ? uint.MaxValue : (uint)xsk, 0))}");
                        if (xsk >= 0)
                        {
                            Posix.Close(xsk);
                        }
                    }
                    got.Add($"update {n} key1 {Errno(() => m.Update(1, 1, 0))}");
                }
            }
        }
        // XDP links on loopback, from a thread in a fresh network namespace.
        Exception? failure = null;
        var t = new Thread(() =>
        {
            try
            {
                Attach(got);
            }
            catch (Exception e)
            {
                failure = e;
            }
        });
        t.Start();
        t.Join();
        Assert.Null(failure);
        Assert.Equal(want, got);
    }

    private static void Attach(List<string> got)
    {
        long r = Posix.Syscall6(Gvx.Host.Sysno.Unshare, 0x40000000 /* CLONE_NEWNET */, 0, 0, 0, 0, 0);
        if (r < 0)
        {
            got.Add($"attach skip unshare errno {-r}");
            return;
        }
        using Collection coll = Collection.New(CollectionSpec.Load(Object("tools/xdp/cmd/bpf/drop_ebpf.o")));
        EbpfProgram prog = coll.Programs["xdp_prog"];
        foreach ((string name, uint flag) in (ReadOnlySpan<(string, uint)>)[("offload", EbpfLink.XDPOffloadMode), ("driver", EbpfLink.XDPDriverMode), ("generic", EbpfLink.XDPGenericMode), ("default", 0)])
        {
            EbpfLink? l = null;
            got.Add($"attach {name} {Errno(() => l = EbpfLink.AttachXDP(prog, 1, flag))}");
            l?.Dispose();
        }
        EbpfLink? raw = null;
        got.Add($"attach raw {Errno(() => raw = EbpfLink.AttachRaw(prog, 1, Gvx.Xdp.Ebpf.Bpf.AttachXDP, 0))}");
        if (raw is not null)
        {
            EbpfLink? second = null;
            got.Add($"attach second {Errno(() => second = EbpfLink.AttachRaw(prog, 1, Gvx.Xdp.Ebpf.Bpf.AttachXDP, 0))}");
            second?.Dispose();
            raw.Dispose();
        }
        got.Add($"attach noif {Errno(() => EbpfLink.AttachXDP(prog, 1 << 20, 0).Dispose())}");
    }
}
