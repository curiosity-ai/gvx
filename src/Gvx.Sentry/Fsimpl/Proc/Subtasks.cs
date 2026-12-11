// Port of pkg/sentry/fsimpl/proc/subtasks.go and subtasks_inode_refs.go.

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
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Sentry.Fsimpl.Proc;

/// <summary>The inode of a /proc/[pid]/task directory (Go subtasksInode).</summary>
internal sealed partial class SubtasksInode : OrderedChildrenInode, ICheckedObject
{
    private AtomicRefCount _refs;
    private readonly FileLocks _locks = new();
    private readonly ProcFilesystem _fs;
    private readonly KTask _task;
    private readonly PIDNamespace _pidns;
    private readonly Dictionary<string, string>? _cgroupControllers;

    private SubtasksInode(ProcFilesystem fs, KTask task, PIDNamespace pidns, Dictionary<string, string>? cgroupControllers)
    {
        _fs = fs;
        _task = task;
        _pidns = pidns;
        _cgroupControllers = cgroupControllers;
    }

    /// <summary>Returns the task directory of task (Go filesystem.newSubtasks).</summary>
    public static KInode New(IContext ctx, ProcFilesystem fs, KTask task, PIDNamespace pidns, Dictionary<string, string>? cgroupControllers)
    {
        var subInode = new SubtasksInode(fs, task, pidns, cgroupControllers);
        // Note: credentials are overridden by taskOwnedInode.
        subInode.InitAttrs(ctx, TaskHelpers.TaskOwnerCreds(task), Linux.UNNAMED_MAJOR, fs.DevMinor, fs.NextIno(), new FileMode((ushort)(Linux.ModeDirectory | 0x16D /* 0555 */)));
        subInode.Children.Init(default);
        subInode._refs.InitRefs(subInode);
        return new TaskOwnedInode(subInode, task);
    }

    /// <inheritdoc/>
    public override Errno Lookup(IContext ctx, ReadOnlySpan<byte> name, out KInode? inode)
    {
        inode = null;
        if (!Proc.ParseIDName(name, out int tid))
        {
            return Errno.ENOENT;
        }
        KTask? subTask = _pidns.TaskWithID(new ThreadID(tid));
        if (subTask is null)
        {
            return Errno.ENOENT;
        }
        if (subTask.ThreadGroup() != _task.ThreadGroup())
        {
            return Errno.ENOENT;
        }
        return TaskInode.New(ctx, _fs, subTask, _pidns, false, _cgroupControllers, out inode);
    }

    /// <inheritdoc/>
    public override Errno IterDirents(IContext ctx, Mount mnt, IIterDirentsCallback cb, long offset, long relOffset, out long newOffset)
    {
        newOffset = offset;
        List<ThreadID> tasks = _task.ThreadGroup().MemberIDs(_pidns);
        if (tasks.Count == 0)
        {
            return Errno.ENOENT;
        }
        if (relOffset >= tasks.Count)
        {
            return Errno.NOERRNO;
        }

        var tids = new List<int>(tasks.Count);
        foreach (ThreadID tid in tasks)
        {
            tids.Add(tid.Value);
        }
        tids.Sort();
        for (int i = (int)relOffset; i < tids.Count; i++)
        {
            var dirent = new Dirent
            {
                Name = ByteString.FromString(((ulong)tids[i]).ToString(System.Globalization.CultureInfo.InvariantCulture)),
                Type = Linux.DT_DIR,
                Ino = _fs.NextIno(),
                NextOff = offset + 1,
            };
            Errno err = cb.Handle(dirent);
            if (err != Errno.NOERRNO)
            {
                newOffset = offset;
                return err;
            }
            offset++;
        }
        newOffset = offset;
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        var sfd = new SubtasksFD(_task);
        Errno err = sfd.Init(Children, _locks, opts, new GenericDirectoryFDOptions { SeekEnd = SeekEndConfig.SeekEndZero });
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = sfd.VFSFileDescription().Init(sfd, opts.Flags, rp.Credentials(), rp.Mount(), d.VFSDentry(), default);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = sfd.VFSFileDescription();
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Stat(IContext ctx, VfsFilesystem vfsfs, StatOptions opts, out Statx stat)
    {
        Errno err = base.Stat(ctx, vfsfs, opts, out stat);
        if (err != Errno.NOERRNO)
        {
            stat = default;
            return err;
        }
        if ((opts.Mask & Linux.STATX_NLINK) != 0)
        {
            stat.Nlink += (uint)_task.ThreadGroup().Count();
        }
        return Errno.NOERRNO;
    }

    /// <summary>Task directory attributes cannot be changed.</summary>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => Errno.EPERM;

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

    public string RefType() => "proc.subtasksInode";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    public bool LogRefs() => false;
}

/// <summary>The directory file of /proc/[pid]/task, which fails once the task exits (Go subtasksFD).</summary>
internal sealed class SubtasksFD(KTask task) : GenericDirectoryFD
{
    /// <inheritdoc/>
    public override Errno IterDirents(IContext ctx, IIterDirentsCallback cb) =>
        task.ExitState() >= TaskExitState.TaskExitZombie ? Errno.ENOENT : base.IterDirents(ctx, cb);

    /// <inheritdoc/>
    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        if (task.ExitState() >= TaskExitState.TaskExitZombie)
        {
            result = 0;
            return Errno.ENOENT;
        }
        return base.Seek(ctx, offset, whence, out result);
    }

    /// <inheritdoc/>
    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        if (task.ExitState() >= TaskExitState.TaskExitZombie)
        {
            stat = default;
            return Errno.ENOENT;
        }
        return base.Stat(ctx, opts, out stat);
    }

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, SetStatOptions opts) =>
        task.ExitState() >= TaskExitState.TaskExitZombie ? Errno.ENOENT : base.SetStat(ctx, opts);
}
