// Tests of the open-handle registry of pkg/sentry/fsimpl/hostfs
// handle_registry.go beyond the volume golden (tests/golden/hostfsshadow/
// volume.txt): a reopen that finds another file breaks the handle, and a
// registered handle reads without allocating.

using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Hostfs;

namespace Gvx.Tests;

public class HostfsRegistryTests
{
    // A fake handleOps: descriptors are ints, identities come from a table.
    private sealed class FakeOps : IHandleOps
    {
        public readonly Dictionary<int, HostID> Ids = [];
        public readonly Dictionary<string, HostID> PathIds = [];
        public readonly List<string> Log = [];
        private int _next = 100;

        public void Flush(HostHandle h) => Log.Add("flush");

        public Errno Identify(int fd, out HostID id) => Ids.TryGetValue(fd, out id) ? Errno.NOERRNO : Errno.EBADF;

        public Errno CloseFile(int fd)
        {
            Log.Add($"close {fd}");
            return Errno.NOERRNO;
        }

        public Errno Reopen(string rel, int flags, out int fd)
        {
            Log.Add($"reopen {rel}");
            fd = -1;
            if (!PathIds.TryGetValue(rel, out HostID id))
            {
                return Errno.ENOENT;
            }
            fd = _next++;
            Ids[fd] = id;
            return Errno.NOERRNO;
        }
    }

    [Fact]
    public void QuiesceBreaksChangedAndMissingFiles()
    {
        var ops = new FakeOps();
        var r = new HandleRegistry(ops);
        var a = new HostHandle(1, HostRoot.O_RDWR);
        var b = new HostHandle(2, HostRoot.O_RDONLY);
        var c = new HostHandle(3, HostRoot.O_RDONLY);
        ops.Ids[1] = new HostID(1, 1);
        ops.Ids[2] = new HostID(1, 2);
        ops.Ids[3] = new HostID(1, 3);
        r.Add(a, "d/a");
        r.Add(b, "d/sub/b");
        r.Add(c, "e/c");
        ops.PathIds["n/a"] = new HostID(1, 1);
        ops.PathIds["n/sub/b"] = new HostID(1, 99);
        QuiescedTree q = r.Quiesce("d");
        Assert.Equal(2, q.Held.Count);
        Assert.Equal(HandleRegistry.ErrHandleBroken, q.Finish(true, "n"));
        Assert.Equal("n/a", r.PathOf(a));
        Assert.Equal(100, a.FD);
        Assert.Equal(Errno.NOERRNO, a.Acquire(out int fd));
        a.Release();
        Assert.Equal(100, fd);
        Assert.Equal(HandleRegistry.ErrHandleBroken, b.Acquire(out _));
        Assert.False(r.Contains(b));
        Assert.True(r.Contains(c));
        Assert.Equal(["close 1", "close 2", "reopen n/a", "reopen n/sub/b", "close 101"], ops.Log);
        Assert.Equal(Errno.NOERRNO, b.DecRef());
    }

    [Fact]
    public void FailedRenameReopensAtTheOldPath()
    {
        var ops = new FakeOps();
        var r = new HandleRegistry(ops);
        var a = new HostHandle(1, HostRoot.O_RDWR);
        ops.Ids[1] = new HostID(1, 1);
        ops.PathIds["d/a"] = new HostID(1, 1);
        r.Add(a, "d/a");
        QuiescedTree q = r.Quiesce("d");
        Assert.Equal(Errno.NOERRNO, q.Finish(false, ""));
        Assert.Equal("d/a", r.PathOf(a));
        Assert.NotEqual(1, a.FD);
    }

    [Fact]
    public void RegisteredReadDoesNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "reads a Linux descriptor");
        string path = Path.Combine(Path.GetTempPath(), $"mw2-reg-{Environment.ProcessId}-{Guid.NewGuid():N}");
        File.WriteAllBytes(path, new byte[8192]);
        try
        {
            using FileStream fs = File.OpenRead(path);
            int dup = (int)Gvx.Interop.Posix.Dup((int)fs.SafeFileHandle.DangerousGetHandle());
            var h = new HostHandle(dup, HostRoot.O_RDONLY);
            new HandleRegistry(new FakeOps()).Add(h, "x");
            byte[] buf = new byte[4096];
            Errno last = Errno.NOERRNO;
            long bytes = Alloc.Min(() =>
            {
                for (int i = 0; i < 100; i++)
                {
                    last = h.ReadAt(buf, 0, out _);
                }
            });
            Assert.True(last == Errno.NOERRNO, last.ToString());
            Assert.True(bytes == 0, $"{bytes} bytes");
            Assert.Equal(Errno.NOERRNO, h.DecRef());
        }
        finally
        {
            File.Delete(path);
        }
    }
}
