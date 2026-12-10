// Port of pkg/sentry/fsimpl/proc/checkpoint.go: the /proc/gvisor directory.
//
// /proc/gvisor/checkpoint waits for the kernel's next checkpoint generation
// and its writes start a save through the kernel's Saver. Writes to
// /proc/gvisor/fscheckpoint start a filesystem checkpoint through the
// Saver, and its reads wait for the outcome. The port saves no open
// checkpoint file descriptions.

using System.Buffers;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Kernfs;
using Gvx.Sentry.Kernel;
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

    // The kernel, and whether this is /proc/gvisor/checkpoint rather than
    // /proc/gvisor/fscheckpoint.
    internal KernelT? K;
    internal bool IsCheckpoint;
    internal readonly FileLocks Locks = new();

    public static CheckpointInode New(IContext ctx, KernelT k, Credentials creds, uint devMajor, uint devMinor, ulong ino, bool saveTriggerEnabled, SharedDynamicCharDevMajorKey key, string name)
    {
        Errno err = k.VFS().GetSharedDynamicCharDevMajor(key, out uint rdevMajor);
        if (err != Errno.NOERRNO)
        {
            throw new VfsException($"failed to allocate device number for /proc/gvisor/{name}: {err}", err);
        }
        uint perm = saveTriggerEnabled ? 0x1B6u /* 0666 */ : 0x124u /* 0444 */;
        var f = new CheckpointInode { _rdevMajor = rdevMajor, _saveTriggerEnabled = saveTriggerEnabled, K = k, IsCheckpoint = name == "checkpoint" };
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
        if (!IsCheckpoint)
        {
            var ffd = new FSCheckpointFD(this, K!);
            ffd.VFSFileDescription().Init(ffd, opts.Flags, rp.Credentials(), rp.Mount(), d.VFSDentry(), new FileDescriptionOptions { DenyPWrite = true, UseDentryMetadata = true });
            fd = ffd.VFSFileDescription();
            return Errno.NOERRNO;
        }
        var cfd = new CheckpointFD(this);
        if (IsCheckpoint && K is not null)
        {
            cfd.InitKey(K, K.CheckpointGen().Count + 1);
        }
        cfd.VFSFileDescription().Init(cfd, opts.Flags, rp.Credentials(), rp.Mount(), d.VFSDentry(), default);
        fd = cfd.VFSFileDescription();
        return Errno.NOERRNO;
    }
}

/// <summary>The file description of the checkpoint devices (Go checkpointFD).</summary>
internal sealed partial class CheckpointFD(CheckpointInode inode) : FileDescriptionImpl
{
    private readonly FileDescription _vfsfd = new();
    private readonly Queue _waiters = new();
    private readonly System.Threading.Lock _mu = new();
    private KernelT? _k;
    private object? _key;
    private uint _countToWaitFor;
    private string _result = "";
    private long _off;

    public FileDescription VFSFileDescription() => _vfsfd;

    internal CheckpointInode Inode => inode;

    // Go: initKey. Waits for the checkpoint generation count.
    internal void InitKey(KernelT k, uint count)
    {
        _k = k;
        _countToWaitFor = count;
        _key = k.CheckpointWait.Register(OnRestoreOrResume, count);
    }

    /// <summary>Stops waiting for the checkpoint (Go: Release).</summary>
    public override void Release(IContext ctx)
    {
        if (_key is not null)
        {
            _k!.CheckpointWait.Unregister(_key);
        }
    }

    // Go: onRestoreOrResume.
    private void OnRestoreOrResume(CheckpointGeneration gen, Exception? err)
    {
        lock (_mu)
        {
            if (_result.Length > 0)
            {
                return;
            }
            _result = err is not null ? "error\n" : gen.Restore ? "restore\n" : "resume\n";
        }
        _waiters.Notify(EventMask.ReadableEvents);
    }

    /// <summary>Blocks (EWOULDBLOCK) until the awaited checkpoint completes, then reads its result.</summary>
    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        lock (_mu)
        {
            return PReadLocked(ctx, dst, offset, out n);
        }
    }

    /// <inheritdoc/>
    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        lock (_mu)
        {
            Errno err = PReadLocked(ctx, dst, _off, out n);
            _off += n;
            return err;
        }
    }

    // Go: preadLocked.
    private Errno PReadLocked(IContext ctx, IOSequence dst, long offset, out long n)
    {
        n = 0;
        if (_result.Length == 0)
        {
            return Errno.EWOULDBLOCK;
        }
        if (offset >= _result.Length)
        {
            return GoErr.EOF;
        }
        byte[] b = System.Text.Encoding.ASCII.GetBytes(_result[(int)offset..]);
        Errno err = dst.CopyOut(ctx, b, out int c);
        n = c;
        return err;
    }

    /// <inheritdoc/>
    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n) => WriteImpl(ctx, src, offset, out n);

    /// <inheritdoc/>
    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n) => WriteImpl(ctx, src, 0, out n);

    // Go: write. Starts a checkpoint when "1" is written.
    private Errno WriteImpl(IContext ctx, IOSequence src, long offset, out long n)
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
        if (_k?.Saver() is not { } saver)
        {
            // No saver is installed.
            return Errno.ENXIO;
        }
        Log.Infof($"Checkpoint triggered by user");
        if (saver.SaveAsync() is { } serr)
        {
            return serr is LinuxErrorException le ? le.Errno : Errno.EIO;
        }
        n = src.NumBytes;
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        lock (_mu)
        {
            result = 0;
            switch (whence)
            {
                case Linux.SEEK_SET:
                    break;
                case Linux.SEEK_CUR:
                    offset += _off;
                    break;
                case Linux.SEEK_END:
                    offset += _result.Length;
                    break;
                default:
                    return Errno.EINVAL;
            }
            if (offset < 0)
            {
                return Errno.EINVAL;
            }
            _off = offset;
            result = offset;
            return Errno.NOERRNO;
        }
    }

    /// <inheritdoc/>
    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat) =>
        inode.Stat(ctx, _vfsfd.VirtualDentry().Mount.Filesystem(), opts, out stat);

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, SetStatOptions opts) => Errno.EPERM;

    /// <inheritdoc/>
    public override EventMask Readiness(EventMask mask)
    {
        if ((mask & EventMask.ReadableEvents) == 0)
        {
            return 0;
        }
        lock (_mu)
        {
            return _result.Length > 0 ? EventMask.ReadableEvents : 0;
        }
    }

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

/// <summary>The file description of /proc/gvisor/fscheckpoint (Go fsCheckpointFile).</summary>
internal sealed partial class FSCheckpointFD(CheckpointInode inode, KernelT k) : FileDescriptionImpl
{
    // Go: fsSaveUnstarted, fsSaveStarted, and fsSaveFinished.
    private const int FsSaveUnstarted = 0;
    private const int FsSaveStarted = 1;
    private const int FsSaveFinished = 2;

    private readonly FileDescription _vfsfd = new();
    private readonly Queue _q = new();
    private readonly System.Threading.Lock _mu = new();
    private int _state;

    // Immutable once _state is FsSaveFinished.
    private string _result = "";
    private long _off;

    public FileDescription VFSFileDescription() => _vfsfd;

    internal CheckpointInode Inode => inode;

    /// <inheritdoc/>
    public override void Release(IContext ctx)
    {
    }

    /// <inheritdoc/>
    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        if (Volatile.Read(ref _state) != FsSaveFinished)
        {
            return Errno.EWOULDBLOCK;
        }
        if (offset >= _result.Length)
        {
            return GoErr.EOF;
        }
        byte[] b = System.Text.Encoding.ASCII.GetBytes(_result[(int)offset..]);
        Errno err = dst.CopyOut(ctx, b, out int c);
        n = c;
        return err;
    }

    /// <inheritdoc/>
    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        lock (_mu)
        {
            Errno err = PRead(ctx, dst, _off, opts, out n);
            _off += n;
            return err;
        }
    }

    /// <summary>Starts a filesystem checkpoint when "1" is written (Go Write).</summary>
    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        if (src.NumBytes > 2)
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
        // Accept a new line at the end to allow `echo 1`.
        ReadOnlySpan<byte> input = buf[..c];
        if (!input.SequenceEqual("1"u8) && !input.SequenceEqual("1\n"u8))
        {
            return Errno.EINVAL;
        }
        if (Volatile.Read(ref _state) != FsSaveUnstarted || Interlocked.CompareExchange(ref _state, FsSaveStarted, FsSaveUnstarted) != FsSaveUnstarted)
        {
            return Errno.EBUSY;
        }
        if (k.Saver() is not { } saver)
        {
            _result = "error\n";
            Volatile.Write(ref _state, FsSaveFinished);
            // Consistent with runsc/boot.Loader.SaveAsync.
            return Errno.ENXIO;
        }
        Log.Infof($"Filesystem checkpoint saving triggered by user");
        var t = new Thread(() =>
        {
            if (saver.FSSave() is { } serr)
            {
                Log.Warningf($"Filesystem checkpoint saving failed: {serr.Message}");
                _result = "error\n";
            }
            else
            {
                Log.Infof($"Filesystem checkpoint saving succeeded");
                _result = "resume\n";
            }
            Volatile.Write(ref _state, FsSaveFinished);
            _q.Notify(EventMask.ReadableEvents);
        })
        { IsBackground = true, Name = "fscheckpoint-save" };
        t.Start();
        n = c;
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        if (Volatile.Read(ref _state) != FsSaveFinished)
        {
            return Errno.EWOULDBLOCK;
        }
        lock (_mu)
        {
            switch (whence)
            {
                case Linux.SEEK_SET:
                    break;
                case Linux.SEEK_CUR:
                    offset += _off;
                    break;
                case Linux.SEEK_END:
                    offset += _result.Length;
                    break;
                default:
                    return Errno.EINVAL;
            }
            if (offset < 0)
            {
                return Errno.EINVAL;
            }
            _off = offset;
            result = offset;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Unused: the description uses the dentry's metadata (Go DentryMetadataFileDescriptionImpl).</summary>
    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    /// <summary>Unused: the description uses the dentry's metadata (Go DentryMetadataFileDescriptionImpl).</summary>
    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    /// <inheritdoc/>
    public override EventMask Readiness(EventMask mask) => Volatile.Read(ref _state) switch
    {
        FsSaveUnstarted => EventMask.WritableEvents,
        FsSaveFinished => EventMask.ReadableEvents,
        _ => 0,
    };

    /// <inheritdoc/>
    public override Errno EventRegister(Entry e)
    {
        _q.EventRegister(e);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override void EventUnregister(Entry e) => _q.EventUnregister(e);
}
