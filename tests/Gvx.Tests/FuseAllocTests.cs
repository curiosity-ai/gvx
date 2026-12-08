// Allocation tests for the FUSE paths that do not talk to the server: stat
// of a file with valid cached attributes, polling the device, and reading
// the device with no request queued, which a server's event loop repeats.
// The fixture is the kernel of KernelGoldenTests.cs with a FUSE mount
// answered by FuseServer.cs.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using FusePkg = Gvx.Sentry.Fsimpl.Fuse.Fuse;

namespace Gvx.Tests;

[Collection(KernelFixtureCollection.Name)]
public sealed class FuseAllocTests
{
    private static bool Supported() =>
        OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
        System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096;

    [Fact]
    public void CachedPathsDoNotAllocate()
    {
        if (!Supported())
        {
            return;
        }
        var f = new KernelTestFixture();
        f.Init(new KernelTestOptions { Setup = FuseGoldenDriver.Setup });
        try
        {
            var sctx = f.K.SupervisorContext();
            var creds = f._creds;
            var vfsObj = f.K.VFS();
            var srv = new FuseServer();
            // Attributes and entries stay valid for the whole test.
            srv.Cfg["entry_valid"] = 1_000_000_000;
            srv.Cfg["attr_valid"] = 1_000_000_000;

            FileDescription? dev = null;
            FileDescription? file = null;
            Errno err = Errno.NOERRNO;
            f.Run(1, t =>
            {
                var root = t.FSContext().RootDirectory();
                try
                {
                    var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("/fuse"u8) };
                    var opts = new OpenOptions { Flags = (uint)Linux.O_RDWR };
                    err = vfsObj.OpenAt(t, creds, ref pop, ref opts, out dev);
                    if (err != Errno.NOERRNO)
                    {
                        return;
                    }
                    err = t.NewFDFrom(0, dev!, default, out _);
                    if (err != Errno.NOERRNO)
                    {
                        return;
                    }
                    pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("/mnt"u8) };
                    err = vfsObj.MountAt(t, creds, "fuse", ref pop, FusePkg.Name,
                        new MountOptions { GetFilesystemOptions = new GetFilesystemOptions { Data = "fd=0,user_id=0,group_id=0,rootmode=40000" } }, out _);
                }
                finally
                {
                    root.DecRef(t);
                }
            });
            Assert.Equal(Errno.NOERRNO, err);
            var devBuf = new byte[srv.Cfg["rbuf"]];
            var devSeq = IOSequence.OfBytes(devBuf);

            // Create the file on the task while this thread serves the requests.
            var opener = new Thread(() => f.Run(1, t =>
            {
                var root = t.FSContext().RootDirectory();
                try
                {
                    var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("/mnt/f"u8) };
                    var opts = new OpenOptions { Flags = (uint)(Linux.O_RDWR | Linux.O_CREAT), Mode = new Abi.FileMode(0x1A4) };
                    err = vfsObj.OpenAt(t, creds, ref pop, ref opts, out file);
                }
                finally
                {
                    root.DecRef(t);
                }
            }));
            opener.Start();
            while (opener.IsAlive)
            {
                if (dev!.Read(sctx, devSeq, default, out long n) == Errno.EAGAIN)
                {
                    Thread.Sleep(1);
                    continue;
                }
                foreach (byte[] r in srv.Handle(devBuf.AsSpan(0, (int)n).ToArray()))
                {
                    Assert.Equal(Errno.NOERRNO, dev.Write(sctx, IOSequence.OfBytes(r), default, out _));
                }
            }
            opener.Join();
            Assert.Equal(Errno.NOERRNO, err);

            var statOpts = new StatOptions { Mask = Linux.STATX_BASIC_STATS };
            Assert.Equal(Errno.NOERRNO, file!.Stat(sctx, statOpts, out Statx st));
            Assert.Equal(0x81A4, (int)st.Mode);
            bool ok = true;
            // The supervisor context builds root credentials on each lookup,
            // as in Go; a task context does not.
            var task = f.Task(1);
            long statBytes = Alloc.Min(() =>
            {
                for (int i = 0; i < 64; i++)
                {
                    ok &= file.Stat(task, statOpts, out _) == Errno.NOERRNO;
                }
            });
            long pollBytes = Alloc.Min(() =>
            {
                for (int i = 0; i < 64; i++)
                {
                    ok &= dev!.Readiness(EventMask.AllEvents) == EventMask.WritableEvents;
                }
            });
            long emptyBytes = Alloc.Min(() =>
            {
                for (int i = 0; i < 64; i++)
                {
                    ok &= dev!.Read(sctx, devSeq, default, out _) == Errno.EAGAIN;
                }
            });
            Assert.True(ok);
            Assert.Equal(0, statBytes);
            Assert.Equal(0, pollBytes);
            Assert.Equal(0, emptyBytes);
            file.DecRef(sctx);
        }
        finally
        {
            f.K.Kill(Linux.WaitStatusExit(0));
            f.K.WaitExited();
        }
    }
}
