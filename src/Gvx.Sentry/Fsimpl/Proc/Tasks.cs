// Port of pkg/sentry/fsimpl/proc/tasks.go, tasks_inode_refs.go, and the
// self and thread-self symlinks of tasks_files.go.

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
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Proc;

/// <summary>An inode whose StatFS reports procfs (Go implStatFS).</summary>
internal static class ProcStatFS
{
    public static Errno StatFS(out Statfs statfs)
    {
        statfs = VfsFns.GenericStatFS(Linux.PROC_SUPER_MAGIC);
        return Errno.NOERRNO;
    }
}

/// <summary>
/// A symlink inode without a stored target (Go types that embed
/// InodeAttrs, InodeNoopRefCount, InodeSymlink, and implStatFS).
/// </summary>
public abstract class ProcSymlinkInode : KInode
{
    /// <summary>Initializes the attributes with mode lrwxrwxrwx.</summary>
    protected void InitSymlink(IContext ctx, Credentials creds, uint devMinor, ulong ino) =>
        InitAttrs(ctx, creds, Linux.UNNAMED_MAJOR, devMinor, ino, new FileMode((ushort)(Linux.ModeSymlink | 0x1FF /* 0777 */)));

    /// <summary>Symlinks cannot be opened (Go InodeSymlink.Open).</summary>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        return Errno.ELOOP;
    }

    /// <inheritdoc/>
    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs) => ProcStatFS.StatFS(out statfs);
}

/// <summary>The inode of the /proc directory (Go tasksInode).</summary>
internal sealed partial class TasksInode : OrderedChildrenInode, ICheckedObject
{
    private const string SelfName = "self";
    private const string ThreadSelfName = "thread-self";
    private static readonly ByteString s_self = ByteString.FromString(SelfName);
    private static readonly ByteString s_threadSelf = ByteString.FromString(ThreadSelfName);

    // fs/proc/internal.h: #define FIRST_PROCESS_ENTRY 256
    private const long FirstProcessEntry = 256;

    private AtomicRefCount _refs;
    private readonly FileLocks _locks = new();
    internal readonly ProcFilesystem Fs;
    internal readonly PIDNamespace Pidns;

    // The fake cgroup controllers, by name, with their directories. When set,
    // /proc/[pid]/cgroup lists them.
    internal readonly Dictionary<string, string>? FakeCgroupControllers;

    private TasksInode(ProcFilesystem fs, PIDNamespace pidns, Dictionary<string, string>? fakeCgroupControllers)
    {
        Fs = fs;
        Pidns = pidns;
        FakeCgroupControllers = fakeCgroupControllers;
    }

    /// <summary>Returns the /proc inode (Go filesystem.newTasksInode).</summary>
    internal static TasksInode New(IContext ctx, ProcFilesystem fs, KernelT k, PIDNamespace pidns, InternalData internalData)
    {
        Credentials root = Credentials.NewRootCredentials(pidns.UserNamespace());

        // /proc is expected to have inode number
        // include/linux/proc_ns.h:PROC_ROOT_INO == 1; ensure that this is the
        // case by generating its inode number before any of its descendants.
        ulong rootIno = fs.NextIno();
        if (rootIno != 1)
        {
            Log.Warningf($"proc root inode has number {rootIno}");
        }

        var contents = new Dictionary<string, KInode>
        {
            ["cmdline"] = fs.NewInode(ctx, root, 0x124 /* 0444 */, new CmdLineData()),
            ["cpuinfo"] = fs.NewInode(ctx, root, 0x124, new CpuInfoData(k)),
            ["devices"] = fs.NewInode(ctx, root, 0x124, new DevicesData()),
            ["diskstats"] = fs.NewInode(ctx, root, 0x124, new DiskstatsData()),
            ["partitions"] = fs.NewInode(ctx, root, 0x124, new PartitionsData()),
            ["filesystems"] = fs.NewInode(ctx, root, 0x124, new FilesystemsData()),
            ["loadavg"] = fs.NewInode(ctx, root, 0x124, new LoadavgData()),
            ["sys"] = SysDirs.NewSysDir(ctx, fs, root, k),
            ["bus"] = fs.NewStaticDir(ctx, root, []),
            ["fs"] = fs.NewStaticDir(ctx, root, []),
            ["irq"] = fs.NewStaticDir(ctx, root, []),
            ["meminfo"] = fs.NewInode(ctx, root, 0x124, new MeminfoData()),
            ["modules"] = fs.NewInode(ctx, root, 0x124, StaticFile.New("")),
            ["mounts"] = StaticSymlink.NewStaticSymlink(ctx, root, Linux.UNNAMED_MAJOR, fs.DevMinor, fs.NextIno(), ByteString.FromString("self/mounts")),
            ["net"] = StaticSymlink.NewStaticSymlink(ctx, root, Linux.UNNAMED_MAJOR, fs.DevMinor, fs.NextIno(), ByteString.FromString("self/net")),
            ["sentry-meminfo"] = fs.NewInode(ctx, root, 0x124, new SentryMeminfoData()),
            ["stat"] = fs.NewInode(ctx, root, 0x124, new StatData()),
            ["sysrq-trigger"] = fs.NewInode(ctx, root, 0x80 /* 0200 */, StaticFile.New("")),
            ["uptime"] = fs.NewInode(ctx, root, 0x124, new UptimeData()),
            ["version"] = fs.NewInode(ctx, root, 0x124, new VersionData()),
        };
        // If fake cgroup controllers are provided, don't create a cgroupfs
        // backed /proc/cgroups as it will not match the fake controllers.
        if (internalData.Cgroups is null || internalData.Cgroups.Count == 0)
        {
            contents["cgroups"] = fs.NewInode(ctx, root, 0x124, new CgroupsData());
        }
        foreach (string name in internalData.OverrideProcs)
        {
            contents[name] = fs.NewInode(ctx, root, 0x124, StaticFile.New(""));
        }
        KInode? gvisorDir = GvisorDir.New(ctx, fs, root, internalData, k);
        if (gvisorDir is not null)
        {
            contents["gvisor"] = gvisorDir;
        }

        var inode = new TasksInode(fs, pidns, internalData.Cgroups);
        inode.InitAttrs(ctx, root, Linux.UNNAMED_MAJOR, fs.DevMinor, rootIno, new FileMode((ushort)(Linux.ModeDirectory | 0x16D /* 0555 */)));
        inode._refs.InitRefs(inode);
        inode.Children.Init(default);
        inode.IncLinks(inode.Children.Populate(contents));
        return inode;
    }

    /// <inheritdoc/>
    public override Errno Lookup(IContext ctx, ReadOnlySpan<byte> name, out KInode? inode)
    {
        // Check if a static entry was looked up.
        if (Children.Lookup(ctx, name, out inode) == Errno.NOERRNO)
        {
            return Errno.NOERRNO;
        }

        // Not a static entry. Try to lookup a corresponding task.
        if (!Proc.ParseIDName(name, out int tid))
        {
            Credentials root = Credentials.NewRootCredentials(Pidns.UserNamespace());
            // Check if it's one of the specially handled files.
            if (name.SequenceEqual(s_self.Span))
            {
                inode = new SelfSymlink(ctx, Fs, Pidns, root);
                return Errno.NOERRNO;
            }
            if (name.SequenceEqual(s_threadSelf.Span))
            {
                inode = new ThreadSelfSymlink(ctx, Fs, Pidns, root);
                return Errno.NOERRNO;
            }
            inode = null;
            return Errno.ENOENT;
        }

        KTask? task = Pidns.TaskWithID(new ThreadID(tid));
        if (task is null)
        {
            inode = null;
            return Errno.ENOENT;
        }
        return TaskInode.New(ctx, Fs, task, Pidns, true, FakeCgroupControllers, out inode);
    }

    /// <inheritdoc/>
    public override Errno IterDirents(IContext ctx, Mount mnt, IIterDirentsCallback cb, long offset, long relOffset, out long newOffset)
    {
        // FIRST_PROCESS_ENTRY + 2 + TasksLimit + 1 is the first position past all PIDs.
        const long endOff = FirstProcessEntry + 2 + KernelConsts.TasksLimit + 1;
        newOffset = offset;
        if (offset >= endOff)
        {
            return Errno.NOERRNO;
        }

        // According to Linux (fs/proc/base.c:proc_pid_readdir()), process
        // directories start at offset FIRST_PROCESS_ENTRY with '/proc/self',
        // followed by '/proc/thread-self' and then '/proc/[pid]'.
        if (offset < FirstProcessEntry)
        {
            offset = FirstProcessEntry;
        }

        if (offset == FirstProcessEntry)
        {
            var dirent = new Dirent { Name = s_self, Type = Linux.DT_LNK, Ino = Fs.NextIno(), NextOff = offset + 1 };
            Errno err = cb.Handle(dirent);
            if (err != Errno.NOERRNO)
            {
                newOffset = offset;
                return err;
            }
            offset++;
        }
        if (offset == FirstProcessEntry + 1)
        {
            var dirent = new Dirent { Name = s_threadSelf, Type = Linux.DT_LNK, Ino = Fs.NextIno(), NextOff = offset + 1 };
            Errno err = cb.Handle(dirent);
            if (err != Errno.NOERRNO)
            {
                newOffset = offset;
                return err;
            }
            offset++;
        }

        // Collect all tasks that TGIDs are greater than the offset specified.
        // Per Linux we only include in directory listings if it's the leader.
        // But for whatever crazy reason, you can still walk to the given node.
        var tids = new List<int>();
        long startTid = offset - FirstProcessEntry - 2;
        foreach (ThreadGroup tg in Pidns.ThreadGroups())
        {
            int tid = Pidns.IDOfThreadGroup(tg).Value;
            if (tid == 0 || tid < startTid)
            {
                // Linux has no /proc/0. Skip a thread group whose ID is gone.
                continue;
            }
            if (tg.Leader() is not null)
            {
                tids.Add(tid);
            }
        }

        if (tids.Count == 0)
        {
            newOffset = offset;
            return Errno.NOERRNO;
        }

        tids.Sort();
        foreach (int tid in tids)
        {
            // A process entry's directory offset is FIRST_PROCESS_ENTRY + 2 + tid.
            offset = FirstProcessEntry + 2 + tid;
            var dirent = new Dirent
            {
                Name = ByteString.FromString(((ulong)tid).ToString(System.Globalization.CultureInfo.InvariantCulture)),
                Type = Linux.DT_DIR,
                Ino = Fs.NextIno(),
                NextOff = offset + 1,
            };
            Errno err = cb.Handle(dirent);
            if (err != Errno.NOERRNO)
            {
                newOffset = offset;
                return err;
            }
        }
        newOffset = endOff;
        return Errno.NOERRNO;
    }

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
            // Add dynamic children to link count.
            foreach (ThreadGroup tg in Pidns.ThreadGroups())
            {
                if (tg.Leader() is not null)
                {
                    stat.Nlink++;
                }
            }
        }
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

    public string RefType() => "proc.tasksInode";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    public bool LogRefs() => false;
}

/// <summary>The /proc/self symlink (Go selfSymlink).</summary>
internal sealed partial class SelfSymlink : ProcSymlinkInode
{
    private readonly PIDNamespace _pidns;

    public SelfSymlink(IContext ctx, ProcFilesystem fs, PIDNamespace pidns, Credentials creds)
    {
        _pidns = pidns;
        InitSymlink(ctx, creds, fs.DevMinor, fs.NextIno());
    }

    /// <inheritdoc/>
    public override Errno Readlink(IContext ctx, Mount mnt, out ByteString target)
    {
        target = default;
        KTask? t = KernelT.TaskFromContext(ctx);
        if (t is null)
        {
            // Who is reading this link?
            return Errno.EINVAL;
        }
        int tgid = _pidns.IDOfThreadGroup(t.ThreadGroup()).Value;
        if (tgid == 0)
        {
            return Errno.ENOENT;
        }
        target = ByteString.FromString(((ulong)(uint)tgid).ToString(System.Globalization.CultureInfo.InvariantCulture));
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Getlink(IContext ctx, Mount mnt, out VirtualDentry vd, out ByteString target)
    {
        vd = default;
        return Readlink(ctx, mnt, out target);
    }

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => Errno.EPERM;
}

/// <summary>The /proc/thread-self symlink (Go threadSelfSymlink).</summary>
internal sealed partial class ThreadSelfSymlink : ProcSymlinkInode
{
    private readonly PIDNamespace _pidns;

    public ThreadSelfSymlink(IContext ctx, ProcFilesystem fs, PIDNamespace pidns, Credentials creds)
    {
        _pidns = pidns;
        InitSymlink(ctx, creds, fs.DevMinor, fs.NextIno());
    }

    /// <inheritdoc/>
    public override Errno Readlink(IContext ctx, Mount mnt, out ByteString target)
    {
        target = default;
        KTask? t = KernelT.TaskFromContext(ctx);
        if (t is null)
        {
            // Who is reading this link?
            return Errno.EINVAL;
        }
        int tgid = _pidns.IDOfThreadGroup(t.ThreadGroup()).Value;
        int tid = _pidns.IDOfTask(t).Value;
        if (tid == 0 || tgid == 0)
        {
            return Errno.ENOENT;
        }
        target = ByteString.FromString($"{tgid}/task/{tid}");
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Getlink(IContext ctx, Mount mnt, out VirtualDentry vd, out ByteString target)
    {
        vd = default;
        return Readlink(ctx, mnt, out target);
    }

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => Errno.EPERM;
}

/// <summary>/proc/cpuinfo (Go cpuInfoData).</summary>
internal sealed partial class CpuInfoData : DynamicInodeSetAttr
{
    // The CPU frequency, recorded at mount time so /proc/cpuinfo is consistent
    // for a restored sandbox.
    private readonly double _freqMHz;

    // Go k.FeatureSet() is the feature set of the host architecture.
    public CpuInfoData(KernelT k) => _freqMHz = Gvx.Sentry.Arch.Arch.Host == Gvx.Sentry.Arch.Arch.ARM64
        ? k.FeatureSetArm64.CPUFreqMHz()
        : k.FeatureSetAmd64.CPUFreqMHz();

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        KernelT k = KernelT.KernelFromContext(ctx)!;
        ulong max = k.ApplicationCores();
        if (Gvx.Sentry.Arch.Arch.Host == Gvx.Sentry.Arch.Arch.ARM64)
        {
            var features = k.FeatureSetArm64;
            for (ulong i = 0; i < max; i++)
            {
                features.WriteCPUInfoTo(i, max, _freqMHz, buf);
            }
        }
        else
        {
            var features = k.FeatureSetAmd64;
            for (ulong i = 0; i < max; i++)
            {
                features.WriteCPUInfoTo(i, max, _freqMHz, buf);
            }
        }
        return Errno.NOERRNO;
    }
}
