// Differential tests for pkg/sentry/fsimpl/kernfs (oracle/golden_kernfs.go).
// KtState (KernfsTestFs.cs) mirrors ktState.run in the oracle.

using Gvx.Errors;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;

namespace Gvx.Tests;

/// <summary>Replays oracle/golden_kernfs.go scripts.</summary>
public class KernfsGoldenTests
{
    [Fact]
    public void ScriptsMatchGo()
    {
        var kt = new KtState();
        var mismatches = new List<string>();
        foreach (string line in Golden.Lines("kernfs", "scripts.txt"))
        {
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            string cmd = line[..arrow];
            string want = line[(arrow + 4)..];
            string got = kt.Run(cmd);
            if (got != want)
            {
                mismatches.Add($"{cmd}\n  want: {want}\n  got:  {got}");
            }
        }
        Assert.True(mismatches.Count == 0, string.Join('\n', mismatches.Take(30)) + $"\n({mismatches.Count} mismatches)");
    }

    private sealed class NopCallback : IIterDirentsCallback
    {
        public int N;

        public Errno Handle(Dirent dirent)
        {
            N++;
            return Errno.NOERRNO;
        }
    }

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        var kt = new KtState();
        foreach (string cmd in new[] { "newkt", "mkdir /k 0755", "mount kt0 /k type=ktfs data=cache=16", "stat /k/static/sub/deep", "open d /k rdonly|directory 0" })
        {
            Assert.StartsWith("ok", kt.Run(cmd), StringComparison.Ordinal);
        }
        byte[] path = "/k/static/sub/deep"u8.ToArray();
        VtState st = kt.Vt;
        VirtualDentry root = st.Roots[0];
        FileDescription dir = st.FdOf("d");
        var cb = new NopCallback();
        bool ok = true;
        for (int round = 0; round < 2; round++)
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < 100; i++)
            {
                var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(path), FollowFinalSymlink = true };
                ok &= st.VfsObj.GetDentryAt(st.Ctx, st.Creds, ref pop, default, out VirtualDentry vd) == Errno.NOERRNO;
                vd.DecRef(st.Ctx);
                ok &= dir.Seek(st.Ctx, 0, 0, out _) == Errno.NOERRNO;
                ok &= dir.IterDirents(st.Ctx, cb) == Errno.NOERRNO;
            }
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            if (round == 1)
            {
                Assert.True(ok);
                Assert.Equal(0, allocated);
            }
        }
        Assert.Equal(2 * 100 * 12, cb.N);
    }
}
