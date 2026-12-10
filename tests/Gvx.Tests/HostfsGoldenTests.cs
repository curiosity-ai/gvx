// Differential tests for pkg/sentry/fsimpl/hostfs (oracle/golden_hostfs.go).
// HostfsTestState (HostfsTestState.cs) replays the commands.

using System.Runtime.Versioning;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;

namespace Gvx.Tests;

/// <summary>Replays the hostfs golden scripts.</summary>
[SupportedOSPlatform("linux")]
public class HostfsGoldenTests
{
    [Fact]
    public void ScriptsMatchGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the hostfs port is Linux only (docs/port/divergences.md)");
        Assert.SkipUnless(Gvx.Interop.Posix.Geteuid() == 0, "the golden data was recorded as root: the scripts open files of mode 000 and chown");
        var mismatches = new List<string>();
        HostfsTestState? st = null;
        foreach (string line in Golden.Lines("hostfs", "scripts.txt"))
        {
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            string cmd = line[..arrow];
            string want = line[(arrow + 4)..];
            if (cmd == "newvfs")
            {
                st?.Close();
                st = new HostfsTestState();
            }
            string got = st!.Run(cmd);
            if (got != want)
            {
                mismatches.Add($"{cmd}\n  want: {want}\n  got:  {got}");
            }
        }
        st?.Close();
        Assert.True(mismatches.Count == 0, string.Join('\n', mismatches.Take(40)) + $"\n({mismatches.Count} mismatches)");
    }
}

/// <summary>Allocation checks for the hostfs hot paths that HostfsBench measures.</summary>
[SupportedOSPlatform("linux")]
public class HostfsAllocTests
{
    private static HostfsTestState Mount()
    {
        var hs = new HostfsTestState();
        foreach (string cmd in new[] { "newvfs", "tree", "mkdir /h 755", "hostmount /h", "hstat /h/sub/b.txt", "open f /h/big.bin rdonly 0" })
        {
            string r = hs.Run(cmd);
            Assert.True(r.StartsWith("ok", StringComparison.Ordinal), cmd + " " + r);
        }
        return hs;
    }

    [Fact]
    public void CachedLookupDoesNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the hostfs port is Linux only (docs/port/divergences.md)");
        HostfsTestState hs = Mount();
        try
        {
            VtState st = hs.Vt;
            byte[] path = "/h/sub/b.txt"u8.ToArray();
            VirtualDentry root = st.Roots[0];
            Errno last = Errno.NOERRNO;
            long bytes = Alloc.Min(() =>
            {
                for (int i = 0; i < 100; i++)
                {
                    var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(path), FollowFinalSymlink = true };
                    Errno err = st.VfsObj.GetDentryAt(st.Ctx, st.Creds, ref pop, default, out VirtualDentry vd);
                    if (err != Errno.NOERRNO)
                    {
                        last = err;
                        return;
                    }
                    vd.DecRef(st.Ctx);
                }
            });
            Assert.True(last == Errno.NOERRNO, last.ToString());
            Assert.True(bytes == 0, $"{bytes} bytes");
        }
        finally
        {
            hs.Close();
        }
    }

    [Fact]
    public void CachedMissDoesNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the hostfs port is Linux only (docs/port/divergences.md)");
        HostfsTestState hs = Mount();
        try
        {
            VtState st = hs.Vt;
            byte[] path = "/h/sub/missing.txt"u8.ToArray();
            VirtualDentry root = st.Roots[0];
            Errno last = Errno.ENOENT;
            long bytes = Alloc.Min(() =>
            {
                for (int i = 0; i < 100; i++)
                {
                    var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(path), FollowFinalSymlink = true };
                    Errno err = st.VfsObj.GetDentryAt(st.Ctx, st.Creds, ref pop, default, out _);
                    if (err != Errno.ENOENT)
                    {
                        last = err;
                        return;
                    }
                }
            });
            Assert.True(last == Errno.ENOENT, last.ToString());
            Assert.True(bytes == 0, $"{bytes} bytes");
        }
        finally
        {
            hs.Close();
        }
    }

    [Fact]
    public void CachedRead4KDoesNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the hostfs port is Linux only (docs/port/divergences.md)");
        HostfsTestState hs = Mount();
        try
        {
            VtState st = hs.Vt;
            FileDescription file = st.FdOf("f");
            byte[] buf = new byte[4096];
            IOSequence dst = IOSequence.OfBytes(buf);
            long total = 0;
            long bytes = Alloc.Min(() =>
            {
                for (int i = 0; i < 100; i++)
                {
                    file.PRead(st.Ctx, dst, 4096, default, out long n);
                    total += n;
                }
            });
            Assert.True(total > 0);
            Assert.True(bytes == 0, $"{bytes} bytes");
        }
        finally
        {
            hs.Close();
        }
    }
}
