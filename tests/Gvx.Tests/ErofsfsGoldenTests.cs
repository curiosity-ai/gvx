// Replays tests/golden/erofsfs/scripts.txt, written by oracle/golden_erofsfs.go
// from the real pkg/sentry/fsimpl/erofs code over images that the Go
// compiler built, and checks that the hot paths do not allocate.

using Gvx.Usermem;

namespace Gvx.Tests;

public sealed class ErofsfsGoldenTests
{
    [Fact]
    public void ScriptsMatchGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && Environment.SystemPageSize == 4096, "memfd-backed MemoryFile with 4 KiB pages");
        using var es = new ErofsfsState();
        var mismatches = new List<string>();
        int n = 0;
        foreach (string line in Golden.Lines("erofsfs", "scripts.txt"))
        {
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            string cmd = line[..arrow];
            string want = line[(arrow + 4)..];
            string got = es.Run(cmd);
            if (got != want)
            {
                mismatches.Add($"{n + 1}: {cmd}\n  want: {want}\n  got:  {got}");
            }
            n++;
        }
        Assert.True(mismatches.Count == 0, string.Join('\n', mismatches.Take(30)) + $"\n({mismatches.Count} mismatches)");
        Assert.True(n > 700);
    }

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && Environment.SystemPageSize == 4096, "memfd-backed MemoryFile with 4 KiB pages");
        using var bench = new ErofsfsBenchState();
        byte[] buf = new byte[4096];
        IOSequence seq = IOSequence.OfBytes(buf);
        long lookup = Alloc.Min(() =>
        {
            for (int i = 0; i < 1000; i++)
            {
                bench.Lookup();
            }
        });
        long read = Alloc.Min(() =>
        {
            for (int i = 0; i < 1000; i++)
            {
                bench.Read4K(seq);
            }
        });
        long readdir = Alloc.Min(() =>
        {
            for (int i = 0; i < 1000; i++)
            {
                bench.Readdir();
            }
        });
        Assert.True(lookup == 0, $"lookup allocated {lookup} bytes");
        Assert.True(read == 0, $"read allocated {read} bytes");
        Assert.True(readdir == 0, $"readdir allocated {readdir} bytes");
    }
}
