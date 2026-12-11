using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Chunkcache;
using Gvx.Sentry.Kernel.Pipe;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using PipeT = Gvx.Sentry.Kernel.Pipe.Pipe;

namespace Gvx.Tests;

/// <summary>
/// Opens FIFOs through chunkcache.OpenSpecial with a kernel/pipe VFSPipe, as
/// hostfs special nodes do. The pipe semantics themselves replay Go in
/// PipeGoldenTests; these tests check the wiring.
/// </summary>
public class ChunkcacheFifoTests
{
    private static (IpcTestContext Ctx, VirtualDentry Vd) Setup()
    {
        var ctx = new IpcTestContext { Creds = IpcTestContext.MakeCreds()[0] };
        var vfs = new VirtualFilesystem();
        Assert.Equal(Errno.NOERRNO, vfs.Init(ctx));
        return (ctx, vfs.NewAnonVirtualDentry("fifo"));
    }

    private static Errno Open(IpcTestContext ctx, VirtualDentry vd, uint mode, IFifoOpener? p, uint flags, out FileDescription? fd)
    {
        ResolvingPath rp = vd.Mount.Vfs.GetResolvingPathAt(Auth.CredentialsFromContext(ctx), vd);
        try
        {
            return Chunkcache.OpenSpecial(ctx, rp, vd.Dentry, new OpenOptions { Flags = flags }, mode, p, new FileLocks(), 0, 0, out fd);
        }
        finally
        {
            rp.Release(ctx);
        }
    }

    [Fact]
    public void FifoOpensThroughVFSPipe()
    {
        (IpcTestContext ctx, VirtualDentry vd) = Setup();
        var vp = new VFSPipe(isNamed: true, PipeT.DefaultPipeSize);

        // A writer without readers fails with ENXIO when it must not block (fifo(7)).
        Assert.Equal(Errno.ENXIO, Open(ctx, vd, Linux.S_IFIFO | 0x1a4, vp, Linux.O_WRONLY | Linux.O_NONBLOCK, out _));

        Assert.Equal(Errno.NOERRNO, Open(ctx, vd, Linux.S_IFIFO | 0x1a4, vp, Linux.O_RDONLY | Linux.O_NONBLOCK, out FileDescription? r));
        Assert.IsType<VFSPipeFD>(r!.Impl());
        Assert.Equal(Errno.NOERRNO, Open(ctx, vd, Linux.S_IFIFO | 0x1a4, vp, Linux.O_WRONLY | Linux.O_NONBLOCK, out FileDescription? w));
        Assert.Equal(Errno.NOERRNO, Open(ctx, vd, Linux.S_IFIFO | 0x1a4, vp, Linux.O_RDWR, out FileDescription? rw));

        byte[] msg = "fifo"u8.ToArray();
        Assert.Equal(Errno.NOERRNO, w!.Write(ctx, IOSequence.OfBytes(msg), default, out long n));
        Assert.Equal(4, n);
        byte[] buf = new byte[8];
        Assert.Equal(Errno.NOERRNO, r.Read(ctx, IOSequence.OfBytes(buf), default, out n));
        Assert.Equal(4, n);
        Assert.Equal(msg, buf[..4]);

        // The O_RDWR end shares the same pipe.
        Assert.Equal(Errno.NOERRNO, rw!.Write(ctx, IOSequence.OfBytes(msg), default, out _));
        Assert.Equal(Errno.NOERRNO, r.Read(ctx, IOSequence.OfBytes(buf), default, out n));
        Assert.Equal(4, n);

        rw.DecRef(ctx);
        w.DecRef(ctx);
        r.DecRef(ctx);
    }

    [Fact]
    public void SocketsAndOtherNodesFailWithENXIO()
    {
        (IpcTestContext ctx, VirtualDentry vd) = Setup();
        Assert.Equal(Errno.ENXIO, Open(ctx, vd, Linux.S_IFSOCK | 0x1ed, null, Linux.O_RDONLY, out FileDescription? fd));
        Assert.Null(fd);
        Assert.Equal(Errno.ENXIO, Open(ctx, vd, Linux.S_IFREG | 0x1a4, null, Linux.O_RDONLY, out _));
    }
}
