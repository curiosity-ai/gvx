// Replays tests/golden/goferclient/scripts.txt, written by
// oracle/goferclient_golden_test.go from the real pkg/sentry/fsimpl/gofer
// client over a lisafs connection to the memfs server fixture, and checks
// that the cached read and write paths do not allocate.

using Gvx.Usermem;

namespace Gvx.Tests;

public sealed class GoferClientGoldenTests
{
    [Fact]
    public void ScriptsMatchGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && Environment.SystemPageSize == 4096, "memfd-backed MemoryFile with 4 KiB pages");
        Assert.SkipUnless(Gvx.Interop.Posix.Geteuid() == 0, "the golden data was recorded as root: the served files belong to root");
        using var gc = new GoferClientState();
        var mismatches = new List<string>();
        int n = 0;
        foreach (string line in Golden.Lines("goferclient", "scripts.txt"))
        {
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            string cmd = line[..arrow];
            string want = line[(arrow + 4)..];
            string got = gc.Run(cmd);
            if (got != want)
            {
                mismatches.Add($"{n + 1}: {cmd}\n  want: {want}\n  got:  {got}");
            }
            n++;
        }
        Assert.True(mismatches.Count == 0, string.Join('\n', mismatches.Take(40)) + $"\n({mismatches.Count} mismatches)");
        Assert.True(n > 400);
    }

    [Fact]
    public void CachedReadWriteDoNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && Environment.SystemPageSize == 4096, "memfd-backed MemoryFile with 4 KiB pages");
        using var bench = new GoferClientBenchState();
        byte[] buf = new byte[4096];
        IOSequence seq = IOSequence.OfBytes(buf);
        // Warm up the per-thread reader and the dirty set.
        for (int i = 0; i < 4; i++)
        {
            bench.Read4K(seq);
            bench.Write4K(seq);
            bench.Stat();
        }
        (long read, long write) = Alloc.MinWindows(() =>
        (
            Alloc.Bytes(() =>
            {
                for (int i = 0; i < 1000; i++)
                {
                    bench.Read4K(seq);
                }
            }),
            Alloc.Bytes(() =>
            {
                for (int i = 0; i < 1000; i++)
                {
                    bench.Write4K(seq);
                }
            })));
        long stat = Alloc.Min(() =>
        {
            for (int i = 0; i < 1000; i++)
            {
                bench.Stat();
            }
        });
        Assert.True(read == 0, $"read allocated {read} bytes");
        Assert.True(write == 0, $"write allocated {write} bytes");
        Assert.True(stat == 0, $"stat allocated {stat} bytes");
    }

    [Fact]
    public void DirectfsStatRevalidateDoesNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && Environment.SystemPageSize == 4096, "memfd-backed MemoryFile with 4 KiB pages");
        using var bench = new GoferClientBenchState(GoferClientBenchState.DirectfsSetup, "/h/hfile", "/h");
        for (int i = 0; i < 4; i++)
        {
            bench.Stat();
        }
        long stat = Alloc.Min(() =>
        {
            for (int i = 0; i < 1000; i++)
            {
                bench.Stat();
            }
        });
        Assert.True(stat == 0, $"directfs stat allocated {stat} bytes");
    }
}
