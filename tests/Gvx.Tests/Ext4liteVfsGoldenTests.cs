// Replays tests/golden/ext4litevfs/scripts.txt, written by
// oracle/golden_ext4litevfs.go from the real pkg/sentry/fsimpl/ext4lite VFS
// code: E4VfsState adds the ext4lite commands to the tmpfs interpreter
// (TmpfsTestState.cs), which runs the vfs interpreter (VfsTestState.cs).

using Gvx.Usermem;

namespace Gvx.Tests;

[Collection(Ext4liteCollection.Name)]
public sealed class Ext4liteVfsGoldenTests
{
    [Fact]
    public void ScriptsMatchGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && Environment.SystemPageSize == 4096, "memfd-backed MemoryFile with 4 KiB pages");
        using var st = new E4VfsState();
        var mismatches = new List<string>();
        int n = 0;
        foreach (string line in Golden.Lines("ext4litevfs", "scripts.txt"))
        {
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            string cmd = line[..arrow];
            string want = line[(arrow + 4)..];
            string got = st.Run(cmd);
            if (got != want)
            {
                mismatches.Add($"{cmd}\n  want: {want}\n  got:  {got}");
            }
            n++;
        }
        Assert.True(mismatches.Count == 0, string.Join('\n', mismatches.Take(30)) + $"\n({mismatches.Count} mismatches)");
        Assert.True(n > 400);
    }

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && Environment.SystemPageSize == 4096, "memfd-backed MemoryFile with 4 KiB pages");
        using var bench = new Ext4liteBenchState();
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
        Assert.True(lookup == 0, $"lookup allocated {lookup} bytes");
        Assert.True(read == 0, $"read allocated {read} bytes");
    }
}
