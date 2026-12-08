// Differential tests for the core of pkg/sentry/vfs (oracle/golden_vfs.go).
// VtState (VfsTestState.cs) mirrors vtState.run in the oracle.

using Gvx.Sentry.Vfs;

namespace Gvx.Tests;

/// <summary>Replays oracle/golden_vfs.go scripts.</summary>
public class VfsGoldenTests
{
    [Fact]
    public void ScriptsMatchGo()
    {
        VtState? st = null;
        var mismatches = new List<string>();
        foreach (string line in Golden.Lines("vfs", "scripts.txt"))
        {
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            string cmd = line[..arrow];
            string want = line[(arrow + 4)..];
            if (cmd == "newvfs")
            {
                st = new VtState();
            }
            string got = st!.Run(cmd);
            if (got != want)
            {
                mismatches.Add($"{cmd}\n  want: {want}\n  got:  {got}");
            }
        }
        Assert.True(mismatches.Count == 0, string.Join('\n', mismatches.Take(30)) + $"\n({mismatches.Count} mismatches)");
    }

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        var st = new VtState();
        foreach (string cmd in new[] { "newvfs", "mkdir /a 0755", "mkdir /a/b 0755", "mknod /a/b/f 0100644", "symlink b /a/l", "epoll e", "evfd x", "ectl e add x 1 0x1 0", "ready x 0x1" })
        {
            Assert.StartsWith("ok", st.Run(cmd), StringComparison.Ordinal);
        }
        byte[] path = "/a/l/../b/./f"u8.ToArray();
        VirtualDentry root = st.Roots[0];
        var ep = (EpollInstance)st.FdOf("e").Impl();
        var events = new EpollEvent[4];
        bool ok = true;
        for (int round = 0; round < 2; round++)
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < 100; i++)
            {
                var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(path), FollowFinalSymlink = true };
                ok &= st.VfsObj.GetDentryAt(st.Ctx, st.Creds, ref pop, default, out VirtualDentry vd) == Errors.Errno.NOERRNO;
                vd.DecRef(st.Ctx);
                ok &= ep.ReadEvents(events, 4) == 1;
            }
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            if (round == 1)
            {
                Assert.True(ok);
                Assert.Equal(0, allocated);
            }
        }
    }
}
