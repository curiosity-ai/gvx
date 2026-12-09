// Port of pkg/sentry/fsimpl/proc/checkpoint.go: the /proc/gvisor directory.
//
// The kernel does not port checkpointing yet (Kernel.CheckpointGen,
// CheckpointWait, and Saver). Reads of /proc/gvisor/checkpoint therefore
// wait forever (EAGAIN), as they do in Go before any save, and writes fail
// with ENXIO, the error Go returns when no saver is installed.

using System.Buffers;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Kernfs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using FileMode = Gvx.Abi.FileMode;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Sentry.Fsimpl.Proc;

/// <summary>The /proc/gvisor directory (Go filesystem.newGvisorInode).</summary>
internal static class GvisorDir
{
    public static KInode? New(IContext ctx, ProcFilesystem fs, Credentials root, InternalData internalData, KernelT k)
    {
        var gvisorFiles = new Dictionary<string, KInode>();
        if (internalData.GVisorMarkerFile)
        {
            gvisorFiles["kernel_is_gvisor"] = fs.NewInode(ctx, root, 0x124, StaticFile.New("gvisor\n"));
        }
        Log.Infof($"Setting up checkpoint files under [procfs]/gvisor");
        gvisorFiles["checkpoint"] = CheckpointInode.New(ctx, k, root, Linux.UNNAMED_MAJOR, fs.DevMinor, fs.NextIno(), internalData.SaveTriggerEnabled,
            SharedDynamicCharDevMajorKey.CheckpointDeviceMajorKey, "checkpoint");
        // Like /proc/[pid]/environ, only the owner of the environment may read it.
        Credentials envOwner = Credentials.NewUserCredentials(internalData.ContainerUID, internalData.ContainerGID, [], null, root.UserNamespace);
        gvisorFiles["spec_environ"] = fs.NewInode(ctx, envOwner, 0x100 /* 0400 */, new SpecEnvironData(k, internalData.ContainerName));
        if (internalData.FSCheckpointEnabled)
        {
            Log.Infof($"Setting up fscheckpoint files under [procfs]/gvisor");
            gvisorFiles["fscheckpoint"] = CheckpointInode.New(ctx, k, root, Linux.UNNAMED_MAJOR, fs.DevMinor, fs.NextIno(), true,
                SharedDynamicCharDevMajorKey.FSCheckpointDeviceMajorKey, "fscheckpoint");
        }
        if (gvisorFiles.Count == 0)
        {
            return null;
        }
        return fs.NewStaticDir(ctx, root, gvisorFiles);
    }
}

/// <summary>
/// /proc/gvisor/checkpoint and /proc/gvisor/fscheckpoint (Go
/// checkpointInode and fsCheckpointInode): character devices whose reads
/// report the outcome of a checkpoint.
/// </summary>
internal sealed partial class CheckpointInode : KInode
{
    private uint _rdevMajor;
    private bool _saveTriggerEnabled;
    internal readonly FileLocks Locks = new();

    public static CheckpointInode New(IContext ctx, KernelT k, Credentials creds, uint devMajor, uint devMinor, ulong ino, bool saveTriggerEnabled, SharedDynamicCharDevMajorKey key, string name)
    {
        Errno err = k.VFS().GetSharedDynamicCharDevMajor(key, out uint rdevMajor);
        if (err != Errno.NOERRNO)
        {
            throw new VfsException($"failed to allocate device number for /proc/gvisor/{name}: {err}", err);
        }
        uint perm = saveTriggerEnabled ? 0x1B6u /* 0666 */ : 0x124u /* 0444 */;
        var f = new CheckpointInode { _rdevMajor = rdevMajor, _saveTriggerEnabled = saveTriggerEnabled };
        f.InitAttrs(ctx, creds, devMajor, devMinor, ino, new FileMode((ushort)(Linux.ModeCharacterDevice | perm)));
        return f;
    }

    /// <inheritdoc/>
    public override Errno Stat(IContext ctx, VfsFilesystem vfsfs, StatOptions opts, out Statx stat)
    {
        Errno err = base.Stat(ctx, vfsfs, opts, out stat);
        stat.RdevMajor = _rdevMajor;
        stat.RdevMinor = 0;
        return err;
    }

    /// <inheritdoc/>
    public override Errno CheckPermissions(IContext ctx, Credentials creds, AccessTypes ats)
    {
        if ((ats & AccessTypes.MayWrite) != 0 && !_saveTriggerEnabled)
        {
            return Errno.EPERM;
        }
        return base.CheckPermissions(ctx, creds, ats);
    }

    /// <inheritdoc/>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        var cfd = new CheckpointFD(this);
        cfd.VFSFileDescription().Init(cfd, opts.Flags, rp.Credentials(), rp.Mount(), d.VFSDentry(), default);
        fd = cfd.VFSFileDescription();
        return Errno.NOERRNO;
    }
}

/// <summary>The file description of the checkpoint devices (Go checkpointFD).</summary>
internal sealed class CheckpointFD(CheckpointInode inode) : FileDescriptionImpl
{
    private readonly FileDescription _vfsfd = new();
    private readonly Queue _waiters = new();

    public FileDescription VFSFileDescription() => _vfsfd;

    /// <inheritdoc/>
    public override void Release(IContext ctx)
    {
    }

    /// <summary>No checkpoint completes yet, so reads would block.</summary>
    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.EWOULDBLOCK;
    }

    /// <inheritdoc/>
    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n) => PRead(ctx, dst, 0, opts, out n);

    /// <inheritdoc/>
    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n) => WriteImpl(ctx, src, offset, out n);

    /// <inheritdoc/>
    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n) => WriteImpl(ctx, src, 0, out n);

    private static Errno WriteImpl(IContext ctx, IOSequence src, long offset, out long n)
    {
        n = 0;
        if (offset != 0 || src.NumBytes > 2)
        {
            return Errno.EINVAL;
        }
        if (src.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }
        Span<byte> buf = stackalloc byte[2];
        Errno err = src.CopyIn(ctx, buf, out int c);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ReadOnlySpan<byte> input = buf[..c];
        if (!input.SequenceEqual("1"u8) && !input.SequenceEqual("1\n"u8))
        {
            return Errno.EINVAL;
        }
        // No saver is installed.
        return Errno.ENXIO;
    }

    /// <inheritdoc/>
    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat) =>
        inode.Stat(ctx, _vfsfd.VirtualDentry().Mount.Filesystem(), opts, out stat);

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, SetStatOptions opts) => Errno.EPERM;

    /// <inheritdoc/>
    public override EventMask Readiness(EventMask mask) => 0;

    /// <inheritdoc/>
    public override Errno EventRegister(Entry e)
    {
        _waiters.EventRegister(e);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override void EventUnregister(Entry e) => _waiters.EventUnregister(e);
}

/// <summary>/proc/gvisor/spec_environ (Go specEnvironData).</summary>
internal sealed partial class SpecEnvironData(KernelT k, string containerName) : DynamicInodeSetAttr
{
    internal string SavedContainerName => containerName;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        foreach (string e in k.SpecEnvironByName(containerName) ?? [])
        {
            ProcText.WriteString(buf, e);
            ProcText.WriteByte(buf, 0);
        }
        return Errno.NOERRNO;
    }
}
