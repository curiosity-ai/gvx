// Port of pkg/sentry/fsimpl/proc/task_fds.go, fd_dir_inode_refs.go, and
// fd_info_dir_inode_refs.go.

using System.Buffers;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Fsimpl.Kernfs;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using FileMode = Gvx.Abi.FileMode;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using KTask = Gvx.Sentry.Kernel.Task;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Sentry.Fsimpl.Proc;

/// <summary>Shared parts of the fd and fdinfo directories (Go fdDir).</summary>
internal abstract partial class FdDirBase : OrderedChildrenInode, ICheckedObject
{
    private AtomicRefCount _refs;
    protected readonly FileLocks Locks = new();
    protected readonly ProcFilesystem Fs;
    protected readonly KTask Task;

    // When set, dirents for the FDs are reported as symlinks. Otherwise, they
    // are reported as regular files.
    private readonly bool _produceSymlink;

    protected FdDirBase(ProcFilesystem fs, KTask task, bool produceSymlink)
    {
        Fs = fs;
        Task = task;
        _produceSymlink = produceSymlink;
    }

    protected void InitDir(IContext ctx, uint perm)
    {
        InitAttrs(ctx, TaskHelpers.TaskOwnerCreds(Task), Linux.UNNAMED_MAJOR, Fs.DevMinor, Fs.NextIno(), new FileMode((ushort)(Linux.ModeDirectory | perm)));
        _refs.InitRefs(this);
        Children.Init(default);
    }

    /// <summary>Whether fd is open in t (Go taskFDExists).</summary>
    internal static bool TaskFDExists(KTask t, int fd)
    {
        lock (t.Mu)
        {
            return t.FDTable() is { } fdt && fdt.Exists(fd);
        }
    }

    /// <inheritdoc/>
    public override Errno IterDirents(IContext ctx, Mount mnt, IIterDirentsCallback cb, long offset, long relOffset, out long newOffset)
    {
        int[] fds = [];
        lock (Task.Mu)
        {
            if (Task.FDTable() is { } fdTable)
            {
                fds = fdTable.GetFDs(ctx);
            }
        }

        byte typ = (byte)(_produceSymlink ? Linux.DT_LNK : Linux.DT_REG);

        // Find the appropriate starting point.
        int idx = 0;
        while (idx < fds.Length && fds[idx] < relOffset)
        {
            idx++;
        }
        if (idx >= fds.Length)
        {
            newOffset = offset;
            return Errno.NOERRNO;
        }
        for (int i = idx; i < fds.Length; i++)
        {
            int fd = fds[i];
            var dirent = new Dirent
            {
                Name = ByteString.FromString(((ulong)(uint)fd).ToString(System.Globalization.CultureInfo.InvariantCulture)),
                Type = typ,
                Ino = Fs.NextIno(),
                NextOff = (long)fd + 3,
            };
            Errno err = cb.Handle(dirent);
            if (err != Errno.NOERRNO)
            {
                // Getdents should iterate correctly despite mutation of fds,
                // so we return the next fd to serialize plus 2 (which
                // accounts for the "." and ".." tracked by kernfs) as the
                // offset.
                newOffset = (long)fd + 2;
                return err;
            }
        }
        // We serialized them all. Next offset should be higher than last
        // serialized fd.
        newOffset = (long)fds[^1] + 3;
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        Errno err = GenericDirectoryFD.NewGenericDirectoryFD(rp.Mount(), d, rp.Credentials(), Children, Locks, opts,
            new GenericDirectoryFDOptions { SeekEnd = SeekEndConfig.SeekEndZero }, out GenericDirectoryFD? gfd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = gfd!.VFSFileDescription();
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs) => ProcStatFS.StatFS(out statfs);

    /// <inheritdoc/>
    public override void IncRef() => _refs.IncRef(this);

    /// <inheritdoc/>
    public override bool TryIncRef() => _refs.TryIncRef(this);

    /// <inheritdoc/>
    public override void DecRef(IContext ctx)
    {
        if (_refs.DecRef(this))
        {
            Children.Destroy(ctx);
        }
    }

    public abstract string RefType();

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    public bool LogRefs() => false;
}

/// <summary>The inode of a /proc/[pid]/fd directory (Go fdDirInode).</summary>
internal sealed partial class FdDirInode : FdDirBase
{
    private FdDirInode(ProcFilesystem fs, KTask task)
        : base(fs, task, true)
    {
    }

    public static KInode New(IContext ctx, ProcFilesystem fs, KTask task)
    {
        var inode = new FdDirInode(fs, task);
        inode.InitDir(ctx, 0x140 /* 0500 */);
        return inode;
    }

    /// <inheritdoc/>
    public override Errno Lookup(IContext ctx, ReadOnlySpan<byte> name, out KInode? inode)
    {
        inode = null;
        if (!Proc.ParseIDName(name, out int fd) || !TaskFDExists(Task, fd))
        {
            return Errno.ENOENT;
        }
        inode = FdSymlink.New(ctx, Fs, Task, fd, Fs.NextIno());
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Matches Linux, which uses a special permission handler to guarantee
    /// that a process can still access /proc/self/fd after it has executed
    /// setuid. See fs/proc/fd.c:proc_fd_permission.
    /// </summary>
    public override Errno CheckPermissions(IContext ctx, Credentials creds, AccessTypes ats)
    {
        Errno err = base.CheckPermissions(ctx, creds, ats);
        if (err == Errno.NOERRNO)
        {
            // Access granted, no extra check needed.
            return Errno.NOERRNO;
        }
        if (KernelT.TaskFromContext(ctx) is { } t)
        {
            // Allow access if the task trying to access it is in the thread
            // group corresponding to this directory.
            if (Task.ThreadGroup() == t.ThreadGroup())
            {
                // Access granted (overridden).
                return Errno.NOERRNO;
            }
        }
        return err;
    }

    public override string RefType() => "proc.fdDirInode";
}

/// <summary>A /proc/[pid]/fd/[fd] symlink (Go fdSymlink).</summary>
internal sealed partial class FdSymlink : ProcSymlinkInode
{
    private readonly ProcFilesystem _fs;
    private readonly KTask _task;
    private readonly int _fd;

    private FdSymlink(ProcFilesystem fs, KTask task, int fd)
    {
        _fs = fs;
        _task = task;
        _fd = fd;
    }

    public static KInode New(IContext ctx, ProcFilesystem fs, KTask task, int fd, ulong ino)
    {
        var inode = new FdSymlink(fs, task, fd);
        inode.InitSymlink(ctx, TaskHelpers.TaskOwnerCreds(task), fs.DevMinor, ino);
        return inode;
    }

    /// <inheritdoc/>
    public override Errno Readlink(IContext ctx, Mount mnt, out ByteString target)
    {
        target = default;
        if (!ProcfsContext.ContextCanTrace(ctx, _task, false))
        {
            return Errno.EACCES;
        }
        FileDescription? file = _task.GetFileAndFlags(_fd, out _);
        if (file is null)
        {
            return Errno.ENOENT;
        }
        try
        {
            VirtualDentry root = Gvx.Sentry.Vfs.Vfs.RootFromContext(ctx);
            try
            {
                // Note: it's safe to reenter kernfs from Readlink if needed to
                // resolve path.
                return _task.Kernel().VFS().PathnameWithDeleted(ctx, root, file.VirtualDentry(), out target);
            }
            finally
            {
                _fs.SafeDecRef(ctx, root);
            }
        }
        finally
        {
            _fs.SafeDecRefFD(ctx, file);
        }
    }

    /// <inheritdoc/>
    public override Errno Getlink(IContext ctx, Mount mnt, out VirtualDentry vd, out ByteString target)
    {
        vd = default;
        target = default;
        if (!ProcfsContext.ContextCanTrace(ctx, _task, false))
        {
            return Errno.EACCES;
        }
        FileDescription? file = _task.GetFileAndFlags(_fd, out _);
        if (file is null)
        {
            return Errno.ENOENT;
        }
        // kernfs calls Getlink with Filesystem.mu locked.
        _fs.DeferDecRefFD(file);
        vd = file.VirtualDentry();
        vd.IncRef();
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override bool Valid(IContext ctx, KDentry parent, ReadOnlySpan<byte> name) => FdDirBase.TaskFDExists(_task, _fd);
}

/// <summary>The inode of a /proc/[pid]/fdinfo directory (Go fdInfoDirInode).</summary>
internal sealed partial class FdInfoDirInode : FdDirBase
{
    private FdInfoDirInode(ProcFilesystem fs, KTask task)
        : base(fs, task, false)
    {
    }

    public static KInode New(IContext ctx, ProcFilesystem fs, KTask task)
    {
        var inode = new FdInfoDirInode(fs, task);
        inode.InitDir(ctx, 0x16D /* 0555 */);
        return inode;
    }

    /// <inheritdoc/>
    public override Errno Lookup(IContext ctx, ReadOnlySpan<byte> name, out KInode? inode)
    {
        inode = null;
        if (!Proc.ParseIDName(name, out int fd) || !TaskFDExists(Task, fd))
        {
            return Errno.ENOENT;
        }
        var data = new FdInfoData(Fs, Task, fd);
        inode = FdInfoInode.New(ctx, Fs, Task, data);
        return Errno.NOERRNO;
    }

    /// <summary>
    /// ptrace read access is required, then the mode check applies. See
    /// fs/proc/fd.c:proc_fdinfo_permission.
    /// </summary>
    public override Errno CheckPermissions(IContext ctx, Credentials creds, AccessTypes ats)
    {
        if (!ProcfsContext.ContextCanTrace(ctx, Task, false))
        {
            return Errno.EACCES;
        }
        return base.CheckPermissions(ctx, creds, ats);
    }

    public override string RefType() => "proc.fdInfoDirInode";
}

/// <summary>The inode of a file in /proc/[pid]/fdinfo (Go fdInfoInode).</summary>
internal sealed partial class FdInfoInode : TaskOwnedInode
{
    private FdInfoInode(KInode inner, KTask owner)
        : base(inner, owner)
    {
    }

    public static KInode New(IContext ctx, ProcFilesystem fs, KTask task, FdInfoData data)
    {
        data.InitDynamic(ctx, TaskHelpers.TaskOwnerCreds(task), Linux.UNNAMED_MAJOR, fs.DevMinor, fs.NextIno(), new FileMode(0x124 /* 0444 */));
        return new FdInfoInode(data, task);
    }

    /// <summary>
    /// ptrace read access is required, then the mode check applies. See
    /// fs/proc/fd.c:proc_fdinfo_permission.
    /// </summary>
    public override Errno CheckPermissions(IContext ctx, Credentials creds, AccessTypes ats)
    {
        if (!ProcfsContext.ContextCanTrace(ctx, Owner, false))
        {
            return Errno.EACCES;
        }
        return base.CheckPermissions(ctx, creds, ats);
    }
}

/// <summary>/proc/[pid]/fdinfo/[fd] (Go fdInfoData).</summary>
internal sealed class FdInfoData(ProcFilesystem fs, KTask task, int fd) : DynamicInode
{
    internal ProcFilesystem SavedFs => fs;

    internal KTask SavedTask => task;

    internal int SavedFd => fd;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        FileDescription? file = task.GetFileAndFlags(fd, out FDFlags descriptorFlags);
        if (file is null)
        {
            return Errno.ENOENT;
        }
        try
        {
            // Currently we output the typical base fields: pos, flags,
            // mnt_id. TODO(b/121266871): Add ino, lock, and type-specific
            // fields.
            long pos = 0;
            if (file.Impl() is DynamicBytesFD dfd && dfd.GetType() == typeof(DynamicBytesFD))
            {
                pos = dfd.Offset();
            }
            else if (file.Seek(ctx, 0, Linux.SEEK_CUR, out long p) == Errno.NOERRNO)
            {
                pos = p;
            }
            ulong flags = file.StatusFlags() | descriptorFlags.ToLinuxFileFlags();
            ulong mntID = file.Mount().ID;
            buf.Write("pos:\t"u8);
            ProcText.WriteInt(buf, pos);
            buf.Write("\nflags:\t0"u8);
            ProcText.WriteString(buf, Convert.ToString((long)flags, 8));
            buf.Write("\nmnt_id:\t"u8);
            ProcText.WriteUint(buf, mntID);
            ProcText.WriteByte(buf, (byte)'\n');

            if (KTask.ObservedTIDsForPIDFD(file, task, out int[]? nspids) == Errno.NOERRNO)
            {
                buf.Write("Pid:\t"u8);
                ProcText.WriteInt(buf, nspids![^1]);
                buf.Write("\nNSpid:"u8);
                for (int i = nspids.Length - 1; i >= 0; i--)
                {
                    ProcText.WriteByte(buf, (byte)'\t');
                    ProcText.WriteInt(buf, nspids[i]);
                }
                ProcText.WriteByte(buf, (byte)'\n');
            }
            return Errno.NOERRNO;
        }
        finally
        {
            fs.SafeDecRefFD(ctx, file);
        }
    }

    /// <inheritdoc/>
    public override bool Valid(IContext ctx, KDentry parent, ReadOnlySpan<byte> name) => FdDirBase.TaskFDExists(task, fd);
}
