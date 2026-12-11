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
        long allocated = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(path), FollowFinalSymlink = true };
                ok &= st.VfsObj.GetDentryAt(st.Ctx, st.Creds, ref pop, default, out VirtualDentry vd) == Errors.Errno.NOERRNO;
                vd.DecRef(st.Ctx);
                ok &= ep.ReadEvents(events, 4) == 1;
            }
        });
        Assert.True(ok);
        Assert.Equal(0, allocated);
    }
    // epoll_wait with a large maxevents reads into a 16-event stack buffer
    // and grows it from the array pool; neither path allocates once warm.
    [Fact]
    public void EpollLargeMaxEventsDoesNotAllocate()
    {
        var st = new VtState();
        Assert.StartsWith("ok", st.Run("newvfs"), StringComparison.Ordinal);
        Assert.StartsWith("ok", st.Run("epoll e"), StringComparison.Ordinal);
        for (int i = 0; i < 40; i++)
        {
            string n = "f" + i.ToString(System.Globalization.CultureInfo.InvariantCulture);
            Assert.StartsWith("ok", st.Run("evfd " + n), StringComparison.Ordinal);
            Assert.StartsWith("ok", st.Run($"ectl e add {n} 1 0x1 {i}"), StringComparison.Ordinal);
            Assert.StartsWith("ok", st.Run("ready " + n + " 0x1"), StringComparison.Ordinal);
        }
        var ep = (EpollInstance)st.FdOf("e").Impl();
        int total = 0;
        long dataSum = 0;
        long allocated = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                total += Read(ep, out long sum);
                dataSum += sum;
            }
        });
        Assert.Equal(0, allocated);
        Assert.Equal(0, total % 40);
        Assert.True(total > 0 && dataSum == (long)total / 40 * (40 * 41 / 2));
        // A smaller maxevents still stops at maxevents.
        Span<EpollEvent> small = stackalloc EpollEvent[16];
        var b = new EpollEventBuffer(small);
        Assert.Equal(20, ep.ReadEvents(ref b, 20));
        b.Dispose();

        static int Read(EpollInstance ep, out long sum)
        {
            Span<EpollEvent> arr = stackalloc EpollEvent[16];
            var buf = new EpollEventBuffer(arr);
            int n = ep.ReadEvents(ref buf, 10128);
            sum = 0;
            for (int j = 0; j < n; j++)
            {
                sum += buf.Span[j].Data1;
            }
            buf.Dispose();
            return n;
        }
    }
}
