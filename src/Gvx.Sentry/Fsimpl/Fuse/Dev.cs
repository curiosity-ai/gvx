// Port of pkg/sentry/fsimpl/fuse/dev.go and register.go: /dev/fuse.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using SyncLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Fuse;

/// <summary>Constants of dev.go.</summary>
internal static class Dev
{
    /// <summary>The minor number of /dev/fuse.</summary>
    internal const uint FuseDevMinor = 229;

    /// <summary>The size of the FUSE out header (Go fuseHeaderOutSize).</summary>
    internal const int FuseHeaderOutSize = 16;
}

/// <summary>The /dev/fuse device (Go fuseDevice).</summary>
internal sealed class FuseDevice : IDevice
{
    public Errno Open(IContext ctx, Mount mnt, Dentry vfsd, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        var dfd = new DeviceFD();
        Errno err = dfd.Vfsfd.Init(dfd, opts.Flags, AuthPkg.CredentialsFromContext(ctx), mnt, vfsd, new FileDescriptionOptions
        {
            UseDentryMetadata = true,
            SpecialFile = true,
        });
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = dfd.Vfsfd;
        return Errno.NOERRNO;
    }
}

/// <summary>A /dev/fuse file description (Go DeviceFD). It has no locks (Go NoLockFD).</summary>
public sealed class DeviceFD : FileDescriptionImpl
{
    internal readonly FileDescription Vfsfd = new();

    /// <summary>Protects Conn.</summary>
    internal readonly SyncLock Mu = new();

    /// <summary>Set by mount or clone; stays attached until Release, even after an abort. Mu protects it.</summary>
    internal Connection? Conn;

    /// <summary>The vfs file description.</summary>
    public FileDescription VFSFileDescription() => Vfsfd;

    public override Errno RegisterFileAsyncHandler(FileDescription fd) => Errno.EPERM;

    public override void UnregisterFileAsyncHandler(FileDescription fd)
    {
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    public override void Release(IContext ctx)
    {
        lock (Mu)
        {
            if (Conn is not null)
            {
                Conn.DecRef(ctx);
                Conn = null;
            }
        }
    }

    // ConnectedLocked reports whether Conn is set and not aborted. Mu must be held.
    private bool ConnectedLocked()
    {
        if (Conn is not null)
        {
            lock (Conn.Mu)
            {
                return Conn.Connected;
            }
        }
        return false;
    }

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        // /dev/fuse operations make sense only while a filesystem is mounted;
        // an active connection means one is.
        lock (Mu)
        {
            return ConnectedLocked() ? Errno.ENOSYS : Errno.EPERM;
        }
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        lock (Mu)
        {
            if (!ConnectedLocked())
            {
                return Errno.EPERM;
            }
            return Conn!.Read(ctx, dst, out n);
        }
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        lock (Mu)
        {
            return ConnectedLocked() ? Errno.ENOSYS : Errno.EPERM;
        }
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        lock (Mu)
        {
            if (!ConnectedLocked())
            {
                return Errno.EPERM;
            }
            return Conn!.Write(ctx, src, out n);
        }
    }

    public override EventMask Readiness(EventMask mask)
    {
        lock (Mu)
        {
            EventMask ready = 0;
            if (!ConnectedLocked())
            {
                ready |= EventMask.EventErr;
                return ready & mask;
            }
            return Conn!.Readiness(ready) & mask;
        }
    }

    public override Errno EventRegister(Entry e)
    {
        lock (Mu)
        {
            if (Conn is null)
            {
                return Errno.EPERM;
            }
            Conn.WaitQueue.EventRegister(e);
            return Errno.NOERRNO;
        }
    }

    public override void EventUnregister(Entry e)
    {
        lock (Mu)
        {
            Conn?.WaitQueue.EventUnregister(e);
        }
    }

    public override bool Epollable() => true;

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        lock (Mu)
        {
            return ConnectedLocked() ? Errno.ENOSYS : Errno.EPERM;
        }
    }

    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result)
    {
        result = 0;
        uint cmd = args[1].Uint();
        if (cmd != Linux.FUSE_DEV_IOC_CLONE)
        {
            return Errno.ENOSYS;
        }
        var t = KernelT.TaskFromContext(ctx);
        if (t is null)
        {
            return Errno.ESRCH;
        }
        Span<byte> b = stackalloc byte[4];
        Errno err = t.CopyInBytes(args[2].Pointer(), b, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        int userFuseFD = BinaryPrimitives.ReadInt32LittleEndian(b);
        FileDescription? userFuseFile = t.FDTable()!.Get(userFuseFD, out _);
        if (userFuseFile is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (userFuseFile.Impl() is not DeviceFD fuseFD)
            {
                return Errno.EINVAL;
            }
            Connection conn;
            lock (fuseFD.Mu)
            {
                if (fuseFD.Conn is null)
                {
                    return Errno.EINVAL;
                }
                conn = fuseFD.Conn;
                conn.IncRef();
            }
            lock (Mu)
            {
                if (Conn is not null)
                {
                    conn.DecRef(ctx);
                    return Errno.EINVAL;
                }
                Conn = conn;
                return Errno.NOERRNO;
            }
        }
        finally
        {
            userFuseFile.DecRef(ctx);
        }
    }
}
