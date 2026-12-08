// Replays tests/golden/overlay/scripts.txt, written by oracle/golden_overlay.go
// from the real pkg/sentry/fsimpl/overlay code over tmpfs layers, and checks
// that the hot paths do not allocate.

using Gvx.Usermem;

namespace Gvx.Tests;

public sealed class OverlayGoldenTests
{
    [Fact]
    public void ScriptsMatchGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && Environment.SystemPageSize == 4096, "memfd-backed MemoryFile with 4 KiB pages");
        using var ov = new OverlayState();
        var mismatches = new List<string>();
        int n = 0;
        foreach (string line in Golden.Lines("overlay", "scripts.txt"))
        {
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            string cmd = line[..arrow];
            string want = line[(arrow + 4)..];
            string got = ov.Run(cmd);
            if (got != want)
            {
                mismatches.Add($"{n + 1}: {cmd}\n  want: {want}\n  got:  {got}");
            }
            n++;
        }
        Assert.True(mismatches.Count == 0, string.Join('\n', mismatches.Take(30)) + $"\n({mismatches.Count} mismatches)");
        Assert.True(n > 800);
    }

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && Environment.SystemPageSize == 4096, "memfd-backed MemoryFile with 4 KiB pages");
        using var bench = new OverlayBenchState();
        byte[] buf = new byte[4096];
        IOSequence seq = IOSequence.OfBytes(buf);
        // Warm up the dentry cache and the per-thread reader.
        for (int i = 0; i < 4; i++)
        {
            bench.Lookup();
            bench.Read4K(seq);
        }
        (long lookup, long read) = Alloc.MinWindows(() =>
        (
            Alloc.Bytes(() =>
            {
                for (int i = 0; i < 1000; i++)
                {
                    bench.Lookup();
                }
            }),
            Alloc.Bytes(() =>
            {
                for (int i = 0; i < 1000; i++)
                {
                    bench.Read4K(seq);
                }
            })));
        Assert.True(lookup == 0, $"lookup allocated {lookup} bytes");
        Assert.True(read == 0, $"read allocated {read} bytes");
    }
}
