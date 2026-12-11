// Port of the fileDescription half of pkg/sentry/fsimpl/host/host.go: reads,
// writes, seeks, and mmap of imported host fds.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FdnotifierPkg = Gvx.Fdnotifier.Fdnotifier;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFns = Gvx.Sentry.Vfs.Vfs;
using VfsFileDescription = Gvx.Sentry.Vfs.FileDescription;

namespace Gvx.Sentry.Fsimpl.Host;

/// <summary>A file description of an imported host fd (Go fileDescription).</summary>
public partial class HostFileDescription : FileDescriptionImpl
{
    /// <summary>The file description in the VFS.</summary>
    public readonly VfsFileDescription Vfsfd = new();

    /// <summary>The inode; the dentry holds the reference. Immutable.</summary>
    internal readonly HostInode Inode;

    internal HostFileDescription(HostInode inode) => Inode = inode;

    private readonly System.Threading.Lock _offsetMu = new();

    // The file offset; meaningful only when the inode is seekable.
    private long _offset;

    internal Errno Init(uint flags, Credentials creds, Mount mnt, VfsDentry d, in FileDescriptionOptions opts)
    {
        InitLocks(Inode.Locks);
        return Vfsfd.Init(this, flags, creds, mnt, d, opts);
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) =>
        Inode.SetStat(ctx, Vfsfd.Mount().Filesystem(), AuthPkg.CredentialsFromContext(ctx), opts);

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat) =>
        Inode.Stat(ctx, Vfsfd.Mount().Filesystem(), opts, out stat);

    public override void Release(IContext ctx)
    {
    }

    /// <summary>The host fd number (Go HostFD).</summary>
    public int HostFD() => Inode.HostFD;

    public override Errno Allocate(IContext ctx, ulong mode, ulong offset, ulong length)
    {
        if (Inode.Readonly)
        {
            return Errno.EPERM;
        }
        return HostSys.Fallocate(Inode.HostFD, (uint)mode, (long)offset, (long)length);
    }

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        // preadv2 flags other than RWF_HIPRI are not supported.
        if ((opts.Flags & ~(uint)Linux.RWF_HIPRI) != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        if (!Inode.Seekable)
        {
            return Errno.ESPIPE;
        }
        return ReadFromHostFD(ctx, Inode.HostFD, dst, offset, opts.Flags, out n);
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        if ((opts.Flags & ~(uint)Linux.RWF_HIPRI) != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        HostInode i = Inode;
        if (!i.Seekable)
        {
            Errno err = i.ReadFromBuf(ctx, ref dst, out long bufN);
            if (err != Errno.NOERRNO)
            {
                n = bufN;
                return err;
            }
            err = ReadFromHostFD(ctx, i.HostFD, dst, -1, opts.Flags, out long rn);
            long total = bufN + rn;
            if (HostSys.IsBlockError(err))
            {
                // Any data at all completes a partial read.
                err = total != 0 ? Errno.NOERRNO : Errno.EAGAIN;
            }
            n = total;
            return err;
        }
        lock (_offsetMu)
        {
            Errno err = ReadFromHostFD(ctx, i.HostFD, dst, _offset, opts.Flags, out n);
            _offset += n;
            return err;
        }
    }

    // Go readFromHostFD.
    private static Errno ReadFromHostFD(IContext ctx, int hostFD, IOSequence dst, long offset, uint flags, out long n)
    {
        var reader = HostReadWriter.Get(hostFD, offset, flags);
        Errno err = dst.CopyOutFrom(ctx, reader, out n);
        HostReadWriter.Put(reader);
        return err;
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        if (!Inode.Seekable)
        {
            n = 0;
            return Errno.ESPIPE;
        }
        return WriteToHostFD(ctx, src, offset, opts.Flags, out n);
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        HostInode i = Inode;
        if (!i.Seekable)
        {
            Errno werr = WriteToHostFD(ctx, src, -1, opts.Flags, out n);
            if (HostSys.IsBlockError(werr))
            {
                werr = Errno.EAGAIN;
            }
            return werr;
        }
        lock (_offsetMu)
        {
            // O_APPEND can race with another host process changing the file
            // between the size check and the write; that is unavoidable.
            if ((Vfsfd.StatusFlags() & Linux.O_APPEND) != 0)
            {
                Errno serr = HostSys.Fstat(i.HostFD, out HostStat s);
                if (serr != Errno.NOERRNO)
                {
                    n = 0;
                    return serr;
                }
                _offset = s.Size;
            }
            Errno err = WriteToHostFD(ctx, src, _offset, opts.Flags, out n);
            _offset += n;
            return err;
        }
    }

    // Go writeToHostFD.
    private Errno WriteToHostFD(IContext ctx, IOSequence src, long offset, uint flags, out long n)
    {
        n = 0;
        if (Inode.Readonly)
        {
            return Errno.EPERM;
        }
        int hostFD = Inode.HostFD;
        // pwritev2 flags are not supported.
        if (flags != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        var writer = HostReadWriter.Get(hostFD, offset, flags);
        Errno err = src.CopyInTo(ctx, writer, out n);
        HostReadWriter.Put(writer);
        if (n > 0)
        {
            uint statusFlags = Vfsfd.StatusFlags();
            if ((statusFlags & Linux.O_SYNC) != 0)
            {
                Errno serr = HostSys.Fsync(hostFD);
                if (serr != Errno.NOERRNO)
                {
                    return serr;
                }
            }
            else if ((statusFlags & Linux.O_DSYNC) != 0)
            {
                Errno serr = HostSys.Fdatasync(hostFD);
                if (serr != Errno.NOERRNO)
                {
                    return serr;
                }
            }
        }
        return err;
    }

    /// <summary>Seeks the internal offset; directories are never imported (Go Seek).</summary>
    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        HostInode i = Inode;
        if (!i.Seekable)
        {
            result = 0;
            return Errno.ESPIPE;
        }
        lock (_offsetMu)
        {
            result = _offset;
            switch (whence)
            {
                case Linux.SEEK_SET:
                    if (offset < 0)
                    {
                        return Errno.EINVAL;
                    }
                    _offset = offset;
                    break;
                case Linux.SEEK_CUR:
                    // _offset >= 0, so only overflow is possible.
                    if (offset > long.MaxValue - _offset)
                    {
                        return Errno.EOVERFLOW;
                    }
                    if (_offset + offset < 0)
                    {
                        return Errno.EINVAL;
                    }
                    _offset += offset;
                    break;
                case Linux.SEEK_END:
                    {
                        Errno err = HostSys.Fstat(i.HostFD, out HostStat s);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        long size = s.Size;
                        if (offset > long.MaxValue - size)
                        {
                            return Errno.EOVERFLOW;
                        }
                        if (size + offset < 0)
                        {
                            return Errno.EINVAL;
                        }
                        _offset = size + offset;
                        break;
                    }
                case Linux.SEEK_DATA:
                case Linux.SEEK_HOLE:
                    {
                        // The host offset is unused elsewhere; reads and writes
                        // use the internal offset.
                        Errno err = HostSys.Seek(i.HostFD, offset, whence, out long n);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        _offset = n;
                        break;
                    }
                default:
                    return Errno.EINVAL;
            }
            result = _offset;
            return Errno.NOERRNO;
        }
    }

    public override Errno Sync(IContext ctx, SyncOptions opts)
    {
        if (Inode.Readonly)
        {
            return Errno.EPERM;
        }
        return opts.DataOnly ? HostSys.Fdatasync(Inode.HostFD) : HostSys.Fsync(Inode.HostFD);
    }

    /// <summary>Only regular files can be mapped, though some char devices could be.</summary>
    public override Errno ConfigureMMap(IContext ctx, MMapOpts opts)
    {
        if (Inode.Ftype != Linux.S_IFREG)
        {
            return Errno.ENODEV;
        }
        return VfsFns.GenericConfigureMMap(Vfsfd, Inode, opts);
    }

    public override Errno EventRegister(Entry e)
    {
        Inode.Queue.EventRegister(e);
        if (Inode.Epollable)
        {
            Errno err = FdnotifierPkg.UpdateFD(Inode.HostFD);
            if (err != Errno.NOERRNO)
            {
                Inode.Queue.EventUnregister(e);
                return err;
            }
        }
        return Errno.NOERRNO;
    }

    public override void EventUnregister(Entry e)
    {
        Inode.Queue.EventUnregister(e);
        if (Inode.Epollable)
        {
            Errno err = FdnotifierPkg.UpdateFD(Inode.HostFD);
            if (err != Errno.NOERRNO)
            {
                throw new InvalidOperationException("UpdateFD:" + err);
            }
        }
    }

    /// <summary>Polls the host fd (Go Readiness).</summary>
    public override EventMask Readiness(EventMask mask) => FdnotifierPkg.NonBlockingPoll(Inode.HostFD, mask);

    public override bool Epollable() => Inode.Epollable;

    /// <summary>Passes FIONREAD to the host fd.</summary>
    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result)
    {
        if (args[1].Int() == Linux.FIONREAD)
        {
            result = 0;
            Errno err = HostSys.IoctlFionread(Inode.HostFD, out uint v);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Span<byte> buf = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(buf, v);
            return uio.CopyOut(ctx, args[2].Pointer(), buf, default, out _);
        }
        return base.Ioctl(ctx, uio, sysno, args, out result);
    }
}
