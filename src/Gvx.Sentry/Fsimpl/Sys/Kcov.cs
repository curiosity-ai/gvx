// Port of pkg/sentry/fsimpl/sys/kcov.go: /sys/kernel/debug/kcov. sysfs
// creates it only when Coverage.KcovSupported is true, which needs Go
// compiler coverage counters; this build has none, as Go's default build.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Fsimpl.Kernfs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using KcovT = Gvx.Sentry.Kernel.Kcov;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Sys;

internal partial class SysFilesystem
{
    /// <summary>Returns the kcov file (Go filesystem.newKcovFile).</summary>
    public KInode NewKcovFile(IContext ctx, Credentials creds)
    {
        var k = new KcovInode();
        k.InitAttrs(ctx, creds, 0, 0, NextIno(), new FileMode((ushort)(Linux.ModeRegular | 0x180 /* 0600 */)));
        return k;
    }
}

/// <summary>The kcov file (Go kcovInode).</summary>
internal sealed class KcovInode : KInode
{
    /// <inheritdoc/>
    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs)
    {
        statfs = VfsFns.GenericStatFS(Linux.SYSFS_MAGIC);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        KernelT k = KernelT.KernelFromContext(ctx) ?? throw new InvalidOperationException("KernelFromContext returned nil");
        var kfd = new KcovFD(this, k.NewKcov());
        Errno err = kfd.VFSFileDescription().Init(kfd, opts.Flags, rp.Credentials(), rp.Mount(), d.VFSDentry(), new FileDescriptionOptions
        {
            DenyPRead = true,
            DenyPWrite = true,
        });
        if (err != Errno.NOERRNO)
        {
            fd = null;
            return err;
        }
        fd = kfd.VFSFileDescription();
        return Errno.NOERRNO;
    }
}

/// <summary>The file description of the kcov file (Go kcovFD).</summary>
internal sealed class KcovFD(KcovInode inode, KcovT kcov) : FileDescriptionImpl
{
    private readonly FileDescription _vfsfd = new();

    public FileDescription VFSFileDescription() => _vfsfd;

    /// <inheritdoc/>
    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result)
    {
        result = 0;
        uint cmd = (uint)args[1].Int();
        ulong arg = args[2].Uint64();
        if (cmd == Linux.KCOV_INIT_TRACE)
        {
            return kcov.InitTrace(arg);
        }
        if (cmd == Linux.KCOV_ENABLE)
        {
            return kcov.EnableTrace(ctx, (byte)arg);
        }
        if (cmd == Linux.KCOV_DISABLE)
        {
            if (arg != 0)
            {
                // This arg is unused; it should be 0.
                return Errno.EINVAL;
            }
            return kcov.DisableTrace(ctx);
        }
        return Errno.ENOTTY;
    }

    /// <inheritdoc/>
    public override Errno ConfigureMMap(IContext ctx, MMapOpts opts) => kcov.ConfigureMMap(ctx, opts);

    /// <inheritdoc/>
    public override void Release(IContext ctx)
    {
        // kcov instances have reference counts in Linux, but this seems sufficient
        // for our purposes.
        kcov.Clear(ctx);
    }

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, SetStatOptions opts)
    {
        Credentials creds = Gvx.Sentry.Kernel.Auth.Auth.CredentialsFromContext(ctx);
        VfsFilesystem fs = _vfsfd.VirtualDentry().Mount.Filesystem();
        return inode.SetStat(ctx, fs, creds, opts);
    }

    /// <inheritdoc/>
    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat) =>
        inode.Stat(ctx, _vfsfd.Mount().Filesystem(), opts, out stat);
}
