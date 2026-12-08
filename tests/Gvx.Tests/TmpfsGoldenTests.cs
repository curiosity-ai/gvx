// Replays tests/golden/tmpfs/scripts.txt, written by oracle/golden_tmpfs.go
// from the real pkg/sentry/fsimpl/tmpfs code, and checks that the hot paths
// do not allocate.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Xunit;

namespace Gvx.Tests;

public sealed class TmpfsGoldenTests
{
    [Fact]
    public void ScriptsMatchGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && Environment.SystemPageSize == 4096, "memfd-backed MemoryFile with 4 KiB pages");
        using var tf = new TmpfsState();
        var mismatches = new List<string>();
        int n = 0;
        foreach (string line in Golden.Lines("tmpfs", "scripts.txt"))
        {
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            string cmd = line[..arrow];
            string want = line[(arrow + 4)..];
            string got = tf.Run(cmd);
            if (got != want)
            {
                mismatches.Add($"{cmd}\n  want: {want}\n  got:  {got}");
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
        using var bench = new TmpfsBenchState();
        byte[] buf = new byte[4096];
        IOSequence seq = IOSequence.OfBytes(buf);
        // Warm up: allocate the file's pages and the per-thread reader.
        for (int i = 0; i < 4; i++)
        {
            bench.Write4K(seq);
            bench.Read4K(seq);
            bench.Lookup();
        }
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 1000; i++)
        {
            bench.Write4K(seq);
        }
        long mid = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 1000; i++)
        {
            bench.Read4K(seq);
        }
        long after = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 1000; i++)
        {
            bench.Lookup();
        }
        long end = GC.GetAllocatedBytesForCurrentThread();
        Assert.True(mid - before == 0, $"write allocated {mid - before} bytes");
        Assert.True(after - mid == 0, $"read allocated {after - mid} bytes");
        Assert.True(end - after == 0, $"lookup allocated {end - after} bytes");
    }
}
