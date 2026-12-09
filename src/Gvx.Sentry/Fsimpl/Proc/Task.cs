// Port of pkg/sentry/fsimpl/proc/task.go, task_inode_refs.go, and
// dentries_mutex.go.

using System.Buffers;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Fsimpl.Kernfs;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Mm;
using Gvx.Sentry.Vfs;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using DumpabilityKind = Gvx.Sentry.Mm.Dumpability;
using FileMode = Gvx.Abi.FileMode;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using KTask = Gvx.Sentry.Kernel.Task;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Proc;

/// <summary>Task helpers shared by the per-task files (Go task_files.go helpers).</summary>
internal static class TaskHelpers
{
    /// <summary>
    /// The task's MemoryManager, without a reference (Go getMM). This is safe
    /// because MemoryManager.destroy leaves the MemoryManager usable as a data
    /// source.
    /// </summary>
    public static MemoryManager? GetMM(KTask task)
    {
        lock (task.Mu)
        {
            return task.MemoryManager();
        }
    }

    /// <summary>
    /// The task's MemoryManager with its users count incremented, or null
    /// (Go getMMIncRef, which returns io.EOF on failure).
    /// </summary>
    public static MemoryManager? GetMMIncRef(KTask task)
    {
        MemoryManager? m = GetMM(task);
        return m is not null && m.IncUsers() ? m : null;
    }

    /// <summary>EACCES for a zombie, ESRCH for a dead task (Go checkTaskState).</summary>
    public static Errno CheckTaskState(KTask t) => t.ExitState() switch
    {
        TaskExitState.TaskExitZombie => Errno.EACCES,
        TaskExitState.TaskExitDead => Errno.ESRCH,
        _ => Errno.NOERRNO,
    };

    /// <summary>
    /// The credentials for inodes owned by task (Go taskOwnerCreds). kernfs
    /// takes the owner of a new inode from the filesystem IDs, but like Linux's
    /// fs/proc/base.c:task_dump_owner(), /proc/[pid] entries are owned by the
    /// task's effective IDs.
    /// </summary>
    public static Credentials TaskOwnerCreds(KTask task)
    {
        Credentials creds = task.Credentials();
        if (creds.FilesystemKUID == creds.EffectiveKUID && creds.FilesystemKGID == creds.EffectiveKGID)
        {
            return creds;
        }
        creds = creds.Fork();
        creds.FilesystemKUID = creds.EffectiveKUID;
        creds.FilesystemKGID = creds.EffectiveKGID;
        return creds;
    }
}

/// <summary>The inode of a /proc/[pid] directory (Go taskInode).</summary>
internal sealed partial class TaskInode : OrderedChildrenInode, ICheckedObject, ITaskDestroyAction
{
    private AtomicRefCount _refs;
    private readonly FileLocks _locks = new();

    internal readonly KTask Task;

    private readonly System.Threading.Lock _dentriesMu = new();

    // The dentries to invalidate when the task is destroyed. Null once the
    // task was destroyed and the callback ran. Protected by _dentriesMu.
    private Dictionary<KDentry, byte>? _dentries = new(ReferenceEqualityComparer.Instance);

    private TaskInode(KTask task) => Task = task;

    /// <summary>Returns the inode of a task directory (Go filesystem.newTaskInode).</summary>
    public static Errno New(IContext ctx, ProcFilesystem fs, KTask task, PIDNamespace pidns, bool isThreadGroup, Dictionary<string, string>? fakeCgroupControllers, out KInode? result)
    {
        result = null;
        if (task.ExitState() == TaskExitState.TaskExitDead)
        {
            return Errno.ESRCH;
        }

        var nsEntries = new Dictionary<string, KInode>
        {
            ["net"] = NamespaceSymlink.New(ctx, fs, task, fs.NextIno(), Linux.CLONE_NEWNET),
            ["mnt"] = NamespaceSymlink.New(ctx, fs, task, fs.NextIno(), Linux.CLONE_NEWNS),
            ["pid"] = NamespaceSymlink.New(ctx, fs, task, fs.NextIno(), Linux.CLONE_NEWPID),
            ["user"] = NamespaceSymlink.New(ctx, fs, task, fs.NextIno(), Linux.CLONE_NEWUSER),
            ["ipc"] = NamespaceSymlink.New(ctx, fs, task, fs.NextIno(), Linux.CLONE_NEWIPC),
            ["uts"] = NamespaceSymlink.New(ctx, fs, task, fs.NextIno(), Linux.CLONE_NEWUTS),
        };
        if (task.Kernel().Cgroup2EverMounted())
        {
            nsEntries["cgroup"] = NamespaceSymlink.New(ctx, fs, task, fs.NextIno(), Linux.CLONE_NEWCGROUP);
        }

        var contents = new Dictionary<string, KInode>
        {
            ["auxv"] = TaskOwnedInode.NewOwned(ctx, fs, task, fs.NextIno(), 0x100 /* 0400 */, new MmFile(task, MmFileType.Auxv)),
            ["cmdline"] = TaskOwnedInode.NewOwned(ctx, fs, task, fs.NextIno(), 0x124 /* 0444 */, new CmdlineData(task)),
            ["coredump_filter"] = TaskOwnedInode.NewOwned(ctx, fs, task, fs.NextIno(), 0x1A4 /* 0644 */, new CoredumpFilterData(task)),
            ["comm"] = CommInode.New(ctx, fs, task, fs.NextIno(), 0x1A4),
            ["cwd"] = CwdSymlink.New(ctx, fs, task, fs.NextIno()),
            ["environ"] = TaskOwnedInode.NewOwned(ctx, fs, task, fs.NextIno(), 0x100, new MmFile(task, MmFileType.Environ)),
            ["exe"] = ExeSymlink.New(ctx, fs, task, fs.NextIno()),
            ["fd"] = FdDirInode.New(ctx, fs, task),
            ["fdinfo"] = FdInfoDirInode.New(ctx, fs, task),
            ["gid_map"] = TaskOwnedInode.NewOwned(ctx, fs, task, fs.NextIno(), 0x1A4, new IdMapData(task, true)),
            ["io"] = TaskOwnedInode.NewOwned(ctx, fs, task, fs.NextIno(), 0x100, new IoData(task, isThreadGroup)),
            ["limits"] = TaskOwnedInode.NewOwned(ctx, fs, task, fs.NextIno(), 0x124, new LimitsData(task)),
            ["maps"] = TaskOwnedInode.NewOwned(ctx, fs, task, fs.NextIno(), 0x124, new MmFile(task, MmFileType.Maps)),
            ["mem"] = MemInode.New(ctx, fs, task, fs.NextIno(), 0x180 /* 0600 */),
            ["mountinfo"] = TaskOwnedInode.NewOwned(ctx, fs, task, fs.NextIno(), 0x124, new MountInfoData(fs, task)),
            ["mounts"] = TaskOwnedInode.NewOwned(ctx, fs, task, fs.NextIno(), 0x124, new MountsData(fs, task)),
            ["net"] = TaskNet.NewTaskNetDir(ctx, fs, task),
            ["ns"] = TaskOwnedInode.NewOwnedDir(ctx, fs, task, fs.NextIno(), 0x149 /* 0511 */, nsEntries),
            ["oom_score"] = TaskOwnedInode.NewOwned(ctx, fs, task, fs.NextIno(), 0x124, StaticFile.New("0\n")),
            ["oom_score_adj"] = TaskOwnedInode.NewOwned(ctx, fs, task, fs.NextIno(), 0x1A4, new OomScoreAdj(task)),
            ["root"] = RootSymlink.New(ctx, fs, task, fs.NextIno()),
            ["setgroups"] = TaskOwnedInode.NewOwned(ctx, fs, task, fs.NextIno(), 0x1A4, new SetgroupsData(task)),
            ["smaps"] = TaskOwnedInode.NewOwned(ctx, fs, task, fs.NextIno(), 0x124, new MmFile(task, MmFileType.Smaps)),
            ["stat"] = TaskOwnedInode.NewOwned(ctx, fs, task, fs.NextIno(), 0x124, new TaskStatData(task, pidns, isThreadGroup)),
            ["statm"] = TaskOwnedInode.NewOwned(ctx, fs, task, fs.NextIno(), 0x124, new StatmData(task)),
            ["status"] = StatusInode.New(ctx, fs, task, pidns, fs.NextIno(), 0x124),
            ["uid_map"] = TaskOwnedInode.NewOwned(ctx, fs, task, fs.NextIno(), 0x1A4, new IdMapData(task, false)),
        };
        if (isThreadGroup)
        {
            contents["task"] = SubtasksInode.New(ctx, fs, task, pidns, fakeCgroupControllers);
        }
        else
        {
            contents["children"] = TaskOwnedInode.NewOwned(ctx, fs, task, fs.NextIno(), 0x1A4, new ChildrenData(task, pidns));
        }
        if (fakeCgroupControllers is not null && fakeCgroupControllers.Count > 0)
        {
            contents["cgroup"] = TaskOwnedInode.NewOwned(ctx, fs, task, fs.NextIno(), 0x124, NewFakeCgroupData(fakeCgroupControllers));
        }
        else
        {
            contents["cgroup"] = TaskOwnedInode.NewOwned(ctx, fs, task, fs.NextIno(), 0x124, new TaskCgroupData(task));
        }

        var taskInode = new TaskInode(task);
        // Note: credentials are overridden by taskOwnedInode.
        taskInode.InitAttrs(ctx, TaskHelpers.TaskOwnerCreds(task), Linux.UNNAMED_MAJOR, fs.DevMinor, fs.NextIno(), new FileMode((ushort)(Linux.ModeDirectory | 0x16D /* 0555 */)));
        taskInode._refs.InitRefs(taskInode);

        var inode = new TaskOwnedInode(taskInode, task);

        taskInode.Children.Init(default);
        taskInode.IncLinks(taskInode.Children.Populate(contents));

        result = inode;
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public void TaskDestroyAction(IContext ctx)
    {
        Dictionary<KDentry, byte>? dentries;
        lock (_dentriesMu)
        {
            dentries = _dentries;
            // Detach the map before invalidation callbacks run. RegisterDentry
            // cannot repopulate a null map, so this loop exclusively owns the
            // old entries.
            _dentries = null;
        }
        if (dentries is null)
        {
            return;
        }
        foreach (KDentry d in dentries.Keys)
        {
            d.Invalidate(ctx);
        }
    }

    /// <inheritdoc/>
    public override void RegisterDentry(KDentry d)
    {
        lock (_dentriesMu)
        {
            if (_dentries is null)
            {
                return;
            }
            if (_dentries.Count == 0 && !Task.RegisterOnDestroyAction(this))
            {
                // The task has been destroyed.
                _dentries = null;
                return;
            }
            _dentries[d] = 0;
        }
    }

    /// <inheritdoc/>
    public override void UnregisterDentry(KDentry d)
    {
        lock (_dentriesMu)
        {
            if (_dentries is null)
            {
                // Go deletes from a nil map (a no-op), then sees zero entries.
                Task.UnregisterOnDestroyAction(this);
                return;
            }
            _dentries.Remove(d);
            if (_dentries.Count == 0)
            {
                Task.UnregisterOnDestroyAction(this);
            }
        }
    }

    /// <summary>
    /// Valid while the task is not dead. When it is dead, another task with
    /// the same PID could replace it.
    /// </summary>
    public override bool Valid(IContext ctx, KDentry parent, ReadOnlySpan<byte> name) => Task.ExitState() != TaskExitState.TaskExitDead;

    /// <inheritdoc/>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        Errno err = GenericDirectoryFD.NewGenericDirectoryFD(rp.Mount(), d, rp.Credentials(), Children, _locks, opts,
            new GenericDirectoryFDOptions { SeekEnd = SeekEndConfig.SeekEndZero }, out GenericDirectoryFD? gfd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = gfd!.VFSFileDescription();
        return Errno.NOERRNO;
    }

    /// <summary>Task directory attributes cannot be changed.</summary>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => Errno.EPERM;

    /// <inheritdoc/>
    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs) => ProcStatFS.StatFS(out statfs);

    /// <inheritdoc/>
    public override Errno Lookup(IContext ctx, ReadOnlySpan<byte> name, out KInode? inode)
    {
        lock (_dentriesMu)
        {
            if (_dentries is null)
            {
                // The task has been destroyed and the inode invalidate
                // callback has been executed.
                inode = null;
                return Errno.ESRCH;
            }
        }
        return Children.Lookup(ctx, name, out inode);
    }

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

    public string RefType() => "proc.taskInode";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    public bool LogRefs() => false;

    /// <summary>
    /// Returns the /proc/[pid]/cgroup file for fake controllers (Go
    /// newFakeCgroupData). From man 7 cgroups: "For each cgroup hierarchy of
    /// which the process is a member, there is one entry containing three
    /// colon-separated fields: hierarchy-ID:controller-list:cgroup-path".
    /// </summary>
    private static DynamicInode NewFakeCgroupData(Dictionary<string, string> controllers)
    {
        var buf = new StringBuilder();
        // The hierarchy ids must be positive integers (for cgroup v1), but
        // the exact number does not matter, so long as they are unique. Linux
        // sorts this file in descending order, so count down. Go visits the
        // map in random order; the port uses the dictionary order.
        int i = controllers.Count;
        foreach ((string name, string dir) in controllers)
        {
            buf.Append(System.Globalization.CultureInfo.InvariantCulture, $"{i}:{name}:{dir}\n");
            i--;
        }
        return StaticFile.New(buf.ToString());
    }
}

/// <summary>
/// Wraps an inode and makes the task's effective user and group its owner
/// (Go taskOwnedInode). Go embeds the wrapped kernfs.Inode interface; the
/// port forwards every member to it.
/// </summary>
internal partial class TaskOwnedInode : KInode
{
    /// <summary>The wrapped inode.</summary>
    internal readonly KInode Inner;

    /// <summary>The task that owns this inode.</summary>
    internal readonly KTask Owner;

    public TaskOwnedInode(KInode inner, KTask owner)
    {
        Inner = inner;
        Owner = owner;
    }

    /// <summary>Initializes data and wraps it (Go filesystem.newTaskOwnedInode).</summary>
    public static KInode NewOwned(IContext ctx, ProcFilesystem fs, KTask task, ulong ino, uint perm, DynamicInode inode)
    {
        // Note: credentials are overridden by taskOwnedInode.
        inode.InitDynamic(ctx, TaskHelpers.TaskOwnerCreds(task), Linux.UNNAMED_MAJOR, fs.DevMinor, ino, new FileMode((ushort)perm));
        return new TaskOwnedInode(inode, task);
    }

    /// <summary>Returns a static directory owned by task (Go filesystem.newTaskOwnedDir).</summary>
    public static KInode NewOwnedDir(IContext ctx, ProcFilesystem fs, KTask task, ulong ino, uint perm, IReadOnlyCollection<KeyValuePair<string, KInode>>? children)
    {
        // Note: credentials are overridden by taskOwnedInode.
        var fdOpts = new GenericDirectoryFDOptions { SeekEnd = SeekEndConfig.SeekEndZero };
        StaticDirectory dir = StaticDirectory.NewStaticDir(ctx, TaskHelpers.TaskOwnerCreds(task), Linux.UNNAMED_MAJOR, fs.DevMinor, ino, new FileMode((ushort)perm), children, fdOpts);
        return new TaskOwnedInode(dir, task);
    }

    /// <summary>The task of a /proc/[pid] inode, or null (Go TaskFromProcPIDInode).</summary>
    public KTask? TaskFromProcPIDInode() => Inner is TaskInode ti ? ti.Task : null;

    /// <inheritdoc/>
    public override bool Valid(IContext ctx, KDentry parent, ReadOnlySpan<byte> name) =>
        Owner.ExitState() != TaskExitState.TaskExitDead && Inner.Valid(ctx, parent, name);

    /// <inheritdoc/>
    public override Errno Stat(IContext ctx, VfsFilesystem fs, StatOptions opts, out Statx stat)
    {
        Errno err = Inner.Stat(ctx, fs, opts, out stat);
        if (err != Errno.NOERRNO)
        {
            stat = default;
            return err;
        }
        if ((opts.Mask & (Linux.STATX_UID | Linux.STATX_GID)) != 0)
        {
            (KUID uid, KGID gid) = GetOwner(new FileMode(stat.Mode));
            if ((opts.Mask & Linux.STATX_UID) != 0)
            {
                stat.UID = uid.Value;
            }
            if ((opts.Mask & Linux.STATX_GID) != 0)
            {
                stat.GID = gid.Value;
            }
        }
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno CheckPermissions(IContext ctx, Credentials creds, AccessTypes ats)
    {
        if ((ats & AccessTypes.MayWrite) != 0 && TaskFromProcPIDInode() is not null)
        {
            // Linux's proc_pid_instantiate() and proc_task_instantiate() set
            // S_IMMUTABLE, which inode_permission() checks before mode bits.
            return Errno.EPERM;
        }
        return CheckModePermissions(creds, ats);
    }

    /// <summary>
    /// Checks directory permissions without applying inode immutability to the
    /// runtime's in-memory mountpoint (Go CheckSyntheticMountpointWrite).
    /// </summary>
    public Errno CheckSyntheticMountpointWrite(IContext ctx, Credentials creds) => CheckModePermissions(creds, AccessTypes.MayWrite);

    protected Errno CheckModePermissions(Credentials creds, AccessTypes ats)
    {
        FileMode mode = Mode();
        (KUID uid, KGID gid) = GetOwner(mode);
        return VfsFns.GenericCheckPermissions(creds, ats, mode, null, uid, gid);
    }

    private (KUID, KGID) GetOwner(FileMode mode)
    {
        // By default, set the task owner as the file owner.
        Credentials creds = Owner.Credentials();
        KUID uid = creds.EffectiveKUID;
        KGID gid = creds.EffectiveKGID;

        // Linux doesn't apply dumpability adjustments to world
        // readable/executable directories so that applications can stat
        // /proc/PID to determine the effective UID of a process. See
        // fs/proc/base.c:task_dump_owner.
        if (mode.FileType().Value == Linux.ModeDirectory && (mode.Value & Linux.PermissionsMask) == 0x16D /* 0555 */)
        {
            return (uid, gid);
        }

        // If the task is not dumpable, then root (in the namespace
        // preferred) owns the file.
        MemoryManager? m = TaskHelpers.GetMM(Owner);
        if (m is null)
        {
            return (AuthPkg.RootKUID, AuthPkg.RootKGID);
        }
        if (m.Dumpability() != DumpabilityKind.UserDumpable)
        {
            // Linux's fs/proc/base.c:task_dump_owner() maps root in the mm's
            // user namespace, which fs/exec.c:would_dump() may have lowered to
            // an ancestor of the task's namespace.
            UserNamespace userNS = m.UserNamespace()!;
            uid = AuthPkg.RootKUID;
            KUID kuid = userNS.MapToKUID(AuthPkg.RootUID);
            if (kuid.Ok())
            {
                uid = kuid;
            }
            gid = AuthPkg.RootKGID;
            KGID kgid = userNS.MapToKGID(AuthPkg.RootGID);
            if (kgid.Ok())
            {
                gid = kgid;
            }
        }
        return (uid, gid);
    }

    // ---- Forwarders to the wrapped inode. ----

    /// <inheritdoc/>
    public override void IncRef() => Inner.IncRef();

    /// <inheritdoc/>
    public override void DecRef(IContext ctx) => Inner.DecRef(ctx);

    /// <inheritdoc/>
    public override bool TryIncRef() => Inner.TryIncRef();

    /// <inheritdoc/>
    public override KUID UID() => Inner.UID();

    /// <inheritdoc/>
    public override KGID GID() => Inner.GID();

    /// <inheritdoc/>
    public override FileMode Mode() => Inner.Mode();

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => Inner.SetStat(ctx, fs, creds, opts);

    /// <inheritdoc/>
    public override Errno Readlink(IContext ctx, Mount mnt, out ByteString target) => Inner.Readlink(ctx, mnt, out target);

    /// <inheritdoc/>
    public override Errno Getlink(IContext ctx, Mount mnt, out VirtualDentry vd, out ByteString target) => Inner.Getlink(ctx, mnt, out vd, out target);

    /// <inheritdoc/>
    public override bool HasChildren() => Inner.HasChildren();

    /// <inheritdoc/>
    public override Errno NewFile(IContext ctx, ByteString name, OpenOptions opts, out KInode? inode) => Inner.NewFile(ctx, name, opts, out inode);

    /// <inheritdoc/>
    public override Errno NewDir(IContext ctx, ByteString name, MkdirOptions opts, out KInode? inode) => Inner.NewDir(ctx, name, opts, out inode);

    /// <inheritdoc/>
    public override Errno NewLink(IContext ctx, ByteString name, KInode target, out KInode? inode) => Inner.NewLink(ctx, name, target, out inode);

    /// <inheritdoc/>
    public override Errno NewSymlink(IContext ctx, ByteString name, ByteString target, out KInode? inode) => Inner.NewSymlink(ctx, name, target, out inode);

    /// <inheritdoc/>
    public override Errno NewNode(IContext ctx, ByteString name, MknodOptions opts, out KInode? inode) => Inner.NewNode(ctx, name, opts, out inode);

    /// <inheritdoc/>
    public override Errno Unlink(IContext ctx, ByteString name, KInode child) => Inner.Unlink(ctx, name, child);

    /// <inheritdoc/>
    public override Errno RmDir(IContext ctx, ByteString name, KInode child) => Inner.RmDir(ctx, name, child);

    /// <inheritdoc/>
    public override Errno Rename(IContext ctx, ByteString oldname, ByteString newname, KInode child, KInode dstDir) => Inner.Rename(ctx, oldname, newname, child, dstDir);

    /// <inheritdoc/>
    public override Errno Lookup(IContext ctx, ReadOnlySpan<byte> name, out KInode? inode) => Inner.Lookup(ctx, name, out inode);

    /// <inheritdoc/>
    public override Errno IterDirents(IContext ctx, Mount mnt, IIterDirentsCallback cb, long offset, long relOffset, out long newOffset) =>
        Inner.IterDirents(ctx, mnt, cb, offset, relOffset, out newOffset);

    /// <inheritdoc/>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd) => Inner.Open(ctx, rp, d, opts, out fd);

    /// <inheritdoc/>
    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs) => Inner.StatFS(ctx, fs, out statfs);

    /// <inheritdoc/>
    public override bool Keep() => Inner.Keep();

    /// <inheritdoc/>
    public override Watches Watches() => Inner.Watches();

    /// <inheritdoc/>
    public override bool Anonymous() => Inner.Anonymous();

    /// <inheritdoc/>
    public override void RegisterDentry(KDentry d) => Inner.RegisterDentry(d);

    /// <inheritdoc/>
    public override void UnregisterDentry(KDentry d) => Inner.UnregisterDentry(d);
}
