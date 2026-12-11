// Port of pkg/sentry/fsimpl/cgroupfs/cgroupfs.go and base.go: cgroup v1
// hierarchies on kernfs.
//
// Lock order:
//
//	kernfs.Filesystem.Mu
//	kernel.TaskSet.Mu
//	  kernel.Task.Mu
//	    CgroupfsFilesystem.TasksMu
//	      OrderedChildren.Mu
//	    kernel.CgroupRegistry.mu
//
// Go builds control file sets in maps and populates directories in map
// order; the port keeps statement order, which is one of Go's orders.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using Gvx.Usermem;
using AtomicInt64 = Gvx.AtomicBitops.Int64;
using AtomicUint64 = Gvx.AtomicBitops.Uint64;
using CgroupT = Gvx.Sentry.Kernel.Cgroup;
using FileMode = Gvx.Abi.FileMode;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KFilesystem = Gvx.Sentry.Fsimpl.Kernfs.Filesystem;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using KTask = Gvx.Sentry.Kernel.Task;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;
using static Gvx.Sentry.Fsimpl.Cgroup2fs.CgText;

namespace Gvx.Sentry.Fsimpl.Cgroupfs;

/// <summary>Package-level members of cgroupfs.</summary>
public static class Cgroupfs
{
    /// <summary>The default filesystem name.</summary>
    public const string Name = "cgroup";

    internal const ushort ReadonlyFileMode = 0x124; // 0444
    internal const ushort WritableFileMode = 0x1A4; // 0644
    internal const ushort DefaultDirMode = 0x16D | (ushort)Linux.ModeDirectory; // 0555
    internal const ulong DefaultMaxCachedDentries = 1000;

    internal static readonly string[] AllControllers =
    [
        CgroupControllerType.CPU,
        CgroupControllerType.CPUAcct,
        CgroupControllerType.CPUSet,
        CgroupControllerType.Devices,
        CgroupControllerType.Job,
        CgroupControllerType.Memory,
        CgroupControllerType.PIDs,
    ];

    /// <summary>The supported mount options (Go: SupportedMountOptions).</summary>
    public static readonly string[] SupportedMountOptions = ["all", "cpu", "cpuacct", "cpuset", "devices", "job", "memory", "pids"];

    // Go: parseInt64FromString. Reads up to a page, trims, and parses.
    internal static Errno ParseInt64FromString(IContext ctx, IOSequence src, out long val, out long len)
    {
        val = 0;
        Span<byte> buf = CopyScratchBuffer(ctx);
        Errno err = src.CopyIn(ctx, buf, out int n);
        len = n;
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        string str = Trim(buf[..n]);
        if (!ParseInt(str, 64, out val))
        {
            Log.Debugf($"cgroupfs.parseInt64FromString: failed to parse {GoText.Quote(str)}");
            val = 0;
            return Errno.EINVAL;
        }
        return Errno.NOERRNO;
    }

    // Go: copyScratchBufferFromContext, which always returns a page.
    internal static Span<byte> CopyScratchBuffer(IContext ctx) =>
        KernelT.TaskFromContext(ctx) is { } t ? t.CopyScratchBuffer((int)HostArch.PageSize) : new byte[HostArch.PageSize];
}

/// <summary>Properties of the cgroup of the init task (Go: InitialCgroup).</summary>
public sealed class InitialCgroup
{
    public string Path = "";
    public bool SetOwner;
    public KUID UID;
    public KGID GID;
    public bool SetMode;
    public FileMode Mode;
}

/// <summary>Internal mount data (Go: InternalData).</summary>
public sealed class InternalData
{
    public Dictionary<string, long>? DefaultControlValues;
    public InitialCgroup InitialCgroup = new();
}

/// <summary>The cgroup v1 filesystem type (Go: FilesystemType).</summary>
public sealed partial class FilesystemType : IFilesystemType
{
    /// <inheritdoc/>
    public string Name() => Cgroupfs.Name;

    /// <inheritdoc/>
    public void Release(IContext ctx)
    {
    }

    /// <inheritdoc/>
    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? vfsfs, out VfsDentry? root)
    {
        vfsfs = null;
        root = null;
        Errno err = vfsObj.GetAnonBlockDevMinor(out uint devMinor);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Dictionary<string, string> mopts = VfsFns.GenericParseMountOptions(opts.Data ?? "");
        ulong maxCachedDentries = Cgroupfs.DefaultMaxCachedDentries;
        if (mopts.Remove("dentry_cache_limit", out string? str))
        {
            if (!GoText.TryParseUint(str, 10, 64, out maxCachedDentries, out _))
            {
                Log.Warningf($"sys.FilesystemType.GetFilesystem: invalid dentry cache limit: dentry_cache_limit={str}");
                return Errno.EINVAL;
            }
        }
        var wantControllers = new List<string>();
        foreach (string ctl in Cgroupfs.AllControllers)
        {
            if (mopts.Remove(ctl))
            {
                wantControllers.Add(ctl);
            }
        }
        if (mopts.ContainsKey("all"))
        {
            if (wantControllers.Count > 0)
            {
                Log.Debugf($"cgroupfs.FilesystemType.GetFilesystem: other controllers specified with all: [{string.Join(" ", wantControllers)}]");
                return Errno.EINVAL;
            }
            mopts.Remove("all");
            wantControllers.AddRange(Cgroupfs.AllControllers);
        }
        mopts.Remove("name", out string? name);
        name ??= "";
        bool none = mopts.Remove("none");
        if (!none && wantControllers.Count == 0)
        {
            // No controllers implies all of them, unless "none" was given.
            wantControllers.AddRange(Cgroupfs.AllControllers);
        }
        // See Linux, kernel/cgroup.c:parse_cgroupfs_options().
        if (wantControllers.Count == 0 && name == "")
        {
            Log.Debugf($"cgroupfs.FilesystemType.GetFilesystem: empty hierarchy with no name");
            return Errno.EINVAL;
        }
        if (none && wantControllers.Count != 0)
        {
            Log.Debugf($"cgroupfs.FilesystemType.GetFilesystem: 'none' specified with controllers: [{string.Join(" ", wantControllers)}]");
            return Errno.EINVAL;
        }
        if (mopts.Count != 0)
        {
            Log.Debugf($"cgroupfs.FilesystemType.GetFilesystem: unknown options: {mopts.Count}");
            return Errno.EINVAL;
        }
        KernelT k = KernelT.KernelFromContext(ctx)!;
        CgroupRegistry r = k.CgroupRegistry()!;
        // A controller can be on only one hierarchy: reuse a hierarchy with
        // exactly these controllers, if there is one.
        err = r.FindHierarchy(ctx, name, [.. wantControllers], out VfsFilesystem? existing);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (existing is not null)
        {
            var efs = (CgroupfsFilesystem)existing.Impl();
            Log.Debugf($"cgroupfs.FilesystemType.GetFilesystem: mounting new view to hierarchy {efs.HierarchyIDField}");
            efs.Root!.IncRef();
            if (!ReferenceEquals(efs.EffectiveRoot, efs.Root))
            {
                efs.EffectiveRoot!.IncRef();
            }
            vfsfs = existing;
            root = efs.Root.VFSDentry();
            return Errno.NOERRNO;
        }
        // Make a new hierarchy. Registration below fails if a requested
        // controller is on another hierarchy.
        var fs = new CgroupfsFilesystem(devMinor, name) { MaxCachedDentries = maxCachedDentries };
        fs.VFSFilesystem().Init(vfsObj, new FilesystemType(), fs);
        var internalData = opts.InternalData as InternalData;
        Dictionary<string, long>? defaults = internalData?.DefaultControlValues;
        if (defaults is not null)
        {
            Log.Debugf($"cgroupfs.FilesystemType.GetFilesystem: default control values: {defaults.Count}");
        }
        var controllers = new List<V1Controller>();
        foreach (string ty in wantControllers)
        {
            controllers.Add(ty switch
            {
                CgroupControllerType.CPU => new CpuController(fs, defaults),
                CgroupControllerType.CPUAcct => new CpuacctController(fs),
                CgroupControllerType.CPUSet => new CpusetController(k, fs),
                CgroupControllerType.Devices => new DevicesController(fs),
                CgroupControllerType.Job => new JobController(fs),
                CgroupControllerType.Memory => new MemoryController(fs, defaults),
                CgroupControllerType.PIDs => PidsController.NewRoot(fs),
                _ => throw new InvalidOperationException($"Unreachable: unknown cgroup controller {GoText.Quote(ty)}"),
            });
        }
        if (defaults is not null && defaults.Count != 0)
        {
            // Unused internal values mean a bad sandbox config. Fail fast.
            throw new InvalidOperationException($"cgroupfs.FilesystemType.GetFilesystem: unknown internal mount data: map[{string.Join(" ", defaults.Select(kv => $"{kv.Key}:{kv.Value}"))}]");
        }
        // Controllers appear in alphabetical order.
        controllers.Sort((a, b) => string.CompareOrdinal(a.Type(), b.Type()));
        fs.Controllers = [.. controllers];
        fs.KControllers = [.. controllers];
        KInode rootInode = fs.NewCgroupInode(ctx, creds, null, new FileMode(Cgroupfs.DefaultDirMode));
        var rootD = new KDentry();
        rootD.InitRoot(fs, rootInode);
        fs.Root = rootD;
        fs.EffectiveRoot = rootD;
        err = fs.PrepareInitialCgroup(ctx, vfsObj, internalData);
        if (err != Errno.NOERRNO)
        {
            Log.Warningf($"cgroupfs.FilesystemType.GetFilesystem: failed to prepare initial cgroup: {err.Message()}");
            rootD.DecRef(ctx);
            fs.VFSFilesystem().DecRef(ctx);
            return err;
        }
        // Another mount may have registered the same controllers first.
        Exception? rerr = r.Register(ctx, name, fs.KControllers, fs);
        if (rerr is not null)
        {
            Log.Infof($"cgroupfs.FilesystemType.GetFilesystem: failed to register new hierarchy with controllers [{string.Join(" ", wantControllers)}]: {rerr.Message}");
            rootD.DecRef(ctx);
            fs.VFSFilesystem().DecRef(ctx);
            return Errno.EBUSY;
        }
        // Move every existing task to the root of the new hierarchy.
        k.PopulateNewCgroupHierarchy(fs.EffectiveRootCgroup());
        vfsfs = fs.VFSFilesystem();
        root = rootD.VFSDentry();
        return Errno.NOERRNO;
    }
}

/// <summary>A cgroup v1 hierarchy (Go: filesystem).</summary>
public sealed partial class CgroupfsFilesystem : KFilesystem, ICgroupFS
{
    internal readonly uint DevMinor;
    internal uint HierarchyIDField;
    internal readonly string HierarchyName;
    internal V1Controller[] Controllers = [];
    internal ICgroupController[] KControllers = [];
    internal AtomicUint64 NumCgroups;
    internal KDentry? Root;

    // The cgroup new tasks start in; an extra reference is held on it when
    // it differs from Root.
    internal KDentry? EffectiveRoot;

    // Serializes membership changes (Go: tasksMu).
    internal RWMutex TasksMu;

    internal CgroupfsFilesystem(uint devMinor, string name)
    {
        DevMinor = devMinor;
        HierarchyName = name;
    }

    /// <inheritdoc/>
    public void InitializeHierarchyID(uint hid) => HierarchyIDField = hid;

    /// <inheritdoc/>
    public CgroupT RootCgroup() => new(Root!, (ICgroupImpl)Root!.Inode());

    internal CgroupT EffectiveRootCgroup() => new(EffectiveRoot!, (ICgroupImpl)EffectiveRoot!.Inode());

    // Creates the initial cgroup tree from the internal mount data (Go:
    // prepareInitialCgroup).
    internal Errno PrepareInitialCgroup(IContext ctx, VirtualFilesystem vfsObj, InternalData? idata)
    {
        if (idata is null)
        {
            return Errno.NOERRNO;
        }
        string initPathStr = idata.InitialCgroup.Path;
        if (initPathStr == "")
        {
            return Errno.NOERRNO;
        }
        Log.Debugf($"cgroupfs.FilesystemType.GetFilesystem: initial cgroup path: {initPathStr}");
        Fspath.Path initPath = Fspath.Path.Parse(Encoding.UTF8.GetBytes(initPathStr));
        if (!initPath.Absolute)
        {
            Log.Warningf($"cgroupfs.FilesystemType.GetFilesystem: initial cgroup path invalid: {initPathStr}");
            return Errno.EINVAL;
        }
        if (!initPath.HasComponents())
        {
            return Errno.NOERRNO;
        }
        Credentials ownerCreds = (ctx.Value(Kernel.Auth.ContextID.CtxCredentials) as Credentials ?? Credentials.NewAnonymousCredentials()).Fork();
        if (idata.InitialCgroup.SetOwner)
        {
            ownerCreds.FilesystemKUID = idata.InitialCgroup.UID;
            ownerCreds.FilesystemKGID = idata.InitialCgroup.GID;
        }
        FileMode mode = idata.InitialCgroup.SetMode ? idata.InitialCgroup.Mode : new FileMode(Cgroupfs.DefaultDirMode);
        var cgDir = (CgroupInode)Root!.Inode();
        for (Fspath.Iterator pit = initPath.Begin; pit.Ok(); pit = pit.Next())
        {
            Errno err = cgDir.NewDirWithOwner(ctx, ownerCreds, new ByteString(pit.Component), new MkdirOptions { Mode = mode }, out KInode? cgDirI);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            cgDir = (CgroupInode)cgDirI!;
        }
        Errno werr = Root.WalkDentryTree(ctx, vfsObj, initPath, out KDentry? initDentry);
        if (werr != Errno.NOERRNO)
        {
            Log.Warningf($"cgroupfs.FilesystemType.GetFilesystem: initial cgroup dentry not found: {werr.Message()}");
            return Errno.ENOENT;
        }
        EffectiveRoot = initDentry;
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override void Release(IContext ctx)
    {
        KernelT k = KernelT.KernelFromContext(ctx)!;
        CgroupRegistry r = k.CgroupRegistry()!;
        RemoveCgroupsFromRegistry(r);
        if (HierarchyIDField != 0)
        {
            k.ReleaseCgroupHierarchy(HierarchyIDField);
            r.Unregister(ctx, HierarchyIDField);
        }
        if (!ReferenceEquals(Root, EffectiveRoot))
        {
            EffectiveRoot!.DecRef(ctx);
        }
        VFSFilesystem().VirtualFilesystem().PutAnonBlockDevMinor(DevMinor);
        base.Release(ctx);
    }

    private void RemoveCgroupsFromRegistry(CgroupRegistry r)
    {
        if (Root?.Inode() is not CgroupInode rootInode)
        {
            return;
        }
        void Walk(CgroupInode c)
        {
            r.RemoveCgroup(c.IdField);
            c.ForEachChildCgroup(Walk);
        }
        Walk(rootInode);
    }

    /// <inheritdoc/>
    public override string MountOptions() => string.Join(",", Controllers.Select(c => c.Type()));

    // Returns a new cgroup directory (Go: newCgroupInode).
    internal KInode NewCgroupInode(IContext ctx, Credentials creds, CgroupInode? parent, FileMode mode)
    {
        var c = new CgroupInode(this);
        KernelT k = KernelT.KernelFromContext(ctx)!;
        CgroupRegistry r = k.CgroupRegistry()!;
        Exception? err = r.NextCgroupID(out uint cid);
        if (err is not null)
        {
            Log.Warningf($"cgroupfs newCgroupInode: Failed to assign id to the cgroup: {err.Message}");
        }
        c.IdField = cid;
        r.AddCgroup(c);
        var contents = new List<KeyValuePair<string, KInode>>
        {
            new("cgroup.procs", NewControllerFile(ctx, creds, new CgroupProcsData(c), false, true)),
            new("tasks", NewControllerFile(ctx, creds, new TasksData(c), false, true)),
        };
        if (parent is not null)
        {
            foreach ((string ty, V1Controller ctl) in parent.ControllersMap)
            {
                V1Controller n = ctl.Clone();
                c.ControllersMap[ty] = n;
                n.AddControlFiles(ctx, creds, c, contents);
            }
        }
        else
        {
            foreach (V1Controller ctl in Controllers)
            {
                c.ControllersMap[ctl.Type()] = ctl;
                ctl.AddControlFiles(ctx, creds, c, contents);
            }
        }
        c.InitAttrs(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), mode);
        c.Children.Init(new Kernfs.OrderedChildrenOptions { Writable = true });
        c.IncLinks(c.Children.Populate(contents));
        NumCgroups.Add(1);
        return c;
    }

    internal KInode NewControllerFile(IContext ctx, Credentials creds, IDynamicBytesSource data, bool allowBackgroundAccess, bool writable = false)
    {
        var f = new ControllerFile(allowBackgroundAccess);
        f.Init(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), data, new FileMode(writable ? Cgroupfs.WritableFileMode : Cgroupfs.ReadonlyFileMode));
        return f;
    }

    // Static files are effectively read-only; writes fail with EIO whatever
    // the mode.
    internal KInode NewStaticControllerFile(IContext ctx, Credentials creds, ushort mode, string data)
    {
        var f = new StaticControllerFile(ByteString.FromString(data));
        f.Init(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), f, new FileMode(mode));
        return f;
    }

    internal KInode NewStubControllerFile(IContext ctx, Credentials creds, StrongBoxInt64 data, bool allowBackgroundAccess)
    {
        var f = new StubControllerFile(data, allowBackgroundAccess);
        f.Init(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), f, new FileMode(Cgroupfs.WritableFileMode));
        return f;
    }
}

/// <summary>A shared atomic control value of a stub control file.</summary>
internal sealed class StrongBoxInt64(V1Controller owner, long v)
{
    public AtomicInt64 Value = new(v);

    /// <summary>The controller whose field Go points to (a stub control file's data).</summary>
    public readonly V1Controller Owner = owner;
}

/// <summary>A cgroup directory (Go: cgroupInode and dir).</summary>
public sealed partial class CgroupInode : Kernfs.OrderedChildrenInode, ICgroupImpl
{
    private readonly FileLocks _locks = new();
    internal readonly CgroupfsFilesystem Fs;
    internal uint IdField;
    internal readonly Dictionary<string, V1Controller> ControllersMap = [];

    // The tasks in this cgroup, protected by Fs.TasksMu (Go: ts).
    internal readonly HashSet<KTask> Ts = new(ReferenceEqualityComparer.Instance);

    internal CgroupInode(CgroupfsFilesystem fs) => Fs = fs;

    /// <inheritdoc/>
    public override bool Keep() => true;

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => SetStatAttrs(ctx, fs, creds, opts);

    /// <inheritdoc/>
    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs)
    {
        statfs = VfsFns.GenericStatFS(Linux.CGROUP_SUPER_MAGIC);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry kd, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        opts.Flags &= (uint)(Linux.O_ACCMODE | Linux.O_CREAT | Linux.O_EXCL | Linux.O_TRUNC |
            Linux.O_DIRECTORY | Linux.O_NOFOLLOW | Linux.O_NONBLOCK | Linux.O_NOCTTY);
        Errno err = Kernfs.GenericDirectoryFD.NewGenericDirectoryFD(rp.Mount(), kd, rp.Credentials(), Children, _locks, opts,
            new Kernfs.GenericDirectoryFDOptions { SeekEnd = Kernfs.SeekEndConfig.SeekEndStaticEntries }, out Kernfs.GenericDirectoryFD? gfd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = gfd!.VFSFileDescription();
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno NewDir(IContext ctx, ByteString name, MkdirOptions opts, out KInode? inode) =>
        NewDirWithOwner(ctx, ctx.Value(Kernel.Auth.ContextID.CtxCredentials) as Credentials ?? Credentials.NewAnonymousCredentials(), name, opts, out inode);

    internal Errno NewDirWithOwner(IContext ctx, Credentials ownerCreds, ByteString name, MkdirOptions opts, out KInode? inode)
    {
        inode = null;
        // "Do not accept '\n' to prevent making /proc/<pid>/cgroup
        // unparsable." -- Linux, kernel/cgroup.c:cgroup_mkdir().
        if (name.Span.IndexOf((byte)'\n') >= 0)
        {
            return Errno.EINVAL;
        }
        var mode = new FileMode((ushort)(opts.Mode.Permissions() | Linux.ModeDirectory));
        return Children.Inserter(name, () =>
        {
            IncLinks(1);
            return Fs.NewCgroupInode(ctx, ownerCreds, this, mode);
        }, out inode);
    }

    /// <inheritdoc/>
    public override Errno Rename(IContext ctx, ByteString oldname, ByteString newname, KInode child, KInode dstDir)
    {
        if (child is not CgroupInode)
        {
            // Control files cannot be renamed.
            return Errno.ENOTDIR;
        }
        if (dstDir is not CgroupInode dst || !ReferenceEquals(dst, this))
        {
            // Cross directory renames are not allowed.
            return Errno.EIO;
        }
        return Children.Rename(ctx, oldname, newname, child, dstDir);
    }

    /// <inheritdoc/>
    public override Errno Unlink(IContext ctx, ByteString name, KInode child) => Errno.EPERM;

    // Whether sub-cgroups or tasks keep this cgroup from removal. The
    // directory's own link and "." do not count.
    private bool HasChildrenLocked() => Links() - 2 > 0 || Ts.Count > 0;

    /// <summary>A cgroup directory can go once it has no tasks and no sub-cgroups (Go: HasChildren).</summary>
    public override bool HasChildren()
    {
        Fs.TasksMu.RLock();
        try
        {
            return HasChildrenLocked();
        }
        finally
        {
            Fs.TasksMu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public override Errno RmDir(IContext ctx, ByteString name, KInode child)
    {
        // Recheck: tasks may have entered since vfs checked HasChildren.
        Fs.TasksMu.RLock();
        try
        {
            if (child is not CgroupInode cgi)
            {
                return Errno.ENOTDIR;
            }
            if (cgi.HasChildrenLocked())
            {
                return Errno.ENOTEMPTY;
            }
            if (ReferenceEquals(cgi, Fs.EffectiveRoot!.Inode()))
            {
                Log.Warningf($"Cannot delete initial cgroup for new tasks {GoText.Quote(Fs.EffectiveRoot.FSLocalPath().ToString())}");
                return Errno.EBUSY;
            }
            Errno err = Children.RmDir(ctx, name, child);
            if (err == Errno.NOERRNO)
            {
                DecLinks();
                KernelT.KernelFromContext(ctx)!.CgroupRegistry()!.RemoveCgroup(cgi.IdField);
                Fs.NumCgroups.Add(ulong.MaxValue);
            }
            return err;
        }
        finally
        {
            Fs.TasksMu.RUnlock();
        }
    }

    // Calls fn on each sub-cgroup (Go: forEachChildDir).
    internal void ForEachChildCgroup(Action<CgroupInode> fn) =>
        Children.ForEachChild((_, i) =>
        {
            if (i is CgroupInode child)
            {
                fn(child);
            }
        });

    /// <inheritdoc/>
    public uint HierarchyID() => Fs.HierarchyIDField;

    /// <inheritdoc/>
    public string Name() => Fs.HierarchyName;

    /// <inheritdoc/>
    public ICgroupController[] Controllers() => Fs.KControllers;

    internal KTask[] Tasks()
    {
        Fs.TasksMu.RLock();
        try
        {
            return [.. Ts];
        }
        finally
        {
            Fs.TasksMu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public void Enter(KTask t)
    {
        Fs.TasksMu.Lock();
        try
        {
            Ts.Add(t);
            foreach (V1Controller ctl in ControllersMap.Values)
            {
                ctl.Enter(t);
            }
        }
        finally
        {
            Fs.TasksMu.Unlock();
        }
    }

    /// <inheritdoc/>
    public void Leave(KTask t)
    {
        Fs.TasksMu.Lock();
        try
        {
            foreach (V1Controller ctl in ControllersMap.Values)
            {
                ctl.Leave(t);
            }
            Ts.Remove(t);
        }
        finally
        {
            Fs.TasksMu.Unlock();
        }
    }

    /// <inheritdoc/>
    public Errno PrepareMigrate(KTask t, in CgroupT src)
    {
        var prepared = new List<V1Controller>(ControllersMap.Count);
        foreach ((string srcType, V1Controller srcCtl) in ((CgroupInode)src.Impl).ControllersMap)
        {
            V1Controller ctl = ControllersMap[srcType];
            Errno err = ctl.PrepareMigrate(t, srcCtl);
            if (err != Errno.NOERRNO)
            {
                foreach (V1Controller p in prepared)
                {
                    ControllersMap[p.Type()].AbortMigrate(t, p);
                }
                return err;
            }
            prepared.Add(srcCtl);
        }
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public void CommitMigrate(KTask t, in CgroupT src)
    {
        Fs.TasksMu.Lock();
        try
        {
            var srcI = (CgroupInode)src.Impl;
            foreach ((string srcType, V1Controller srcCtl) in srcI.ControllersMap)
            {
                ControllersMap[srcType].CommitMigrate(t, srcCtl);
            }
            srcI.Ts.Remove(t);
            Ts.Add(t);
        }
        finally
        {
            Fs.TasksMu.Unlock();
        }
    }

    /// <inheritdoc/>
    public void AbortMigrate(KTask t, in CgroupT src)
    {
        foreach ((string srcType, V1Controller srcCtl) in ((CgroupInode)src.Impl).ControllersMap)
        {
            ControllersMap[srcType].AbortMigrate(t, srcCtl);
        }
    }

    // The cgroup of the directory holding the control file fd (Go: CgroupFromControlFileFD).
    internal CgroupT CgroupFromControlFileFD(FileDescription fd)
    {
        var controlFileDentry = (KDentry)fd.Dentry().Impl();
        return new CgroupT(controlFileDentry.Parent()!, this);
    }

    /// <inheritdoc/>
    public Errno Charge(KTask t, string ctlType, CgroupResourceType res, long value)
    {
        Fs.TasksMu.RLock();
        try
        {
            return ControllersMap.TryGetValue(ctlType, out V1Controller? ctl) ? ctl.Charge(t, res, value) : Errno.NOERRNO;
        }
        finally
        {
            Fs.TasksMu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public Exception? ReadControl(IContext ctx, string name, out string value)
    {
        value = "";
        if (Lookup(ctx, Encoding.UTF8.GetBytes(name), out KInode? cfi) != Errno.NOERRNO || cfi is not IControllerFileImpl cbf)
        {
            return new CgroupException("no such control file");
        }
        if (!cbf.AllowBackgroundAccess())
        {
            return new CgroupException("this control may not be accessed from a background context");
        }
        Errno err = ((Kernfs.DynamicBytesFile)cfi).Data(ctx, out IDynamicBytesSource? data);
        if (err != Errno.NOERRNO)
        {
            return new LinuxErrorException(err);
        }
        var buf = new System.Buffers.ArrayBufferWriter<byte>();
        err = data!.Generate(ctx, buf);
        value = Encoding.UTF8.GetString(buf.WrittenSpan);
        return err == Errno.NOERRNO ? null : new LinuxErrorException(err);
    }

    /// <inheritdoc/>
    public Exception? WriteControl(IContext ctx, string name, string value)
    {
        if (Lookup(ctx, Encoding.UTF8.GetBytes(name), out KInode? cfi) != Errno.NOERRNO || cfi is not IControllerFileImpl cbf)
        {
            return new CgroupException("no such control file");
        }
        if (!cbf.AllowBackgroundAccess())
        {
            return new CgroupException("this control may not be accessed from a background context");
        }
        if (cfi is not IWritableControllerFileImpl wcbf)
        {
            return new CgroupException("control file not writable");
        }
        byte[] bytes = Encoding.UTF8.GetBytes(value);
        Errno err = wcbf.WriteBackground(ctx, IOSequence.OfBytes(bytes), out long n);
        if (err != Errno.NOERRNO)
        {
            return new LinuxErrorException(err);
        }
        return n != bytes.Length ? new CgroupException("short write") : null;
    }

    /// <inheritdoc/>
    public uint ID() => IdField;
}

/// <summary>Common operations of control files (Go: controllerFileImpl).</summary>
internal interface IControllerFileImpl
{
    bool AllowBackgroundAccess();
}

/// <summary>Control files a background context may write (Go: writableControllerFileImpl).</summary>
internal interface IWritableControllerFileImpl : IControllerFileImpl
{
    Errno WriteBackground(IContext ctx, IOSequence src, out long n);
}

/// <summary>A control file (Go: controllerFile).</summary>
internal partial class ControllerFile(bool allowBackgroundAccess) : Kernfs.DynamicBytesFile, IControllerFileImpl
{
    internal readonly bool AllowBackground = allowBackgroundAccess;

    public bool AllowBackgroundAccess() => AllowBackground;

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => SetStatAttrs(ctx, fs, creds, opts);

    /// <inheritdoc/>
    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs)
    {
        statfs = VfsFns.GenericStatFS(Linux.CGROUP_SUPER_MAGIC);
        return Errno.NOERRNO;
    }
}

/// <summary>A control file with fixed contents, which is its own data source (Go: staticControllerFile).</summary>
internal sealed partial class StaticControllerFile(ByteString data) : Kernfs.DynamicBytesFile, IControllerFileImpl, IDynamicBytesSource
{
    internal readonly ByteString StaticDataField = data;

    public bool AllowBackgroundAccess() => true;

    /// <inheritdoc/>
    public Errno Generate(IContext ctx, System.Buffers.ArrayBufferWriter<byte> buf)
    {
        System.Buffers.BuffersExtensions.Write(buf, StaticDataField.Span);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => SetStatAttrs(ctx, fs, creds, opts);
}

/// <summary>A writable control file that remembers its value (Go: stubControllerFile).</summary>
internal sealed partial class StubControllerFile(StrongBoxInt64 data, bool allowBackgroundAccess) : ControllerFile(allowBackgroundAccess), IWritableDynamicBytesSource, IWritableControllerFileImpl
{
    // The controller value; a restore sets it once the controllers exist.
    internal StrongBoxInt64 DataBox = data;

    public Errno Generate(IContext ctx, System.Buffers.ArrayBufferWriter<byte> buf)
    {
        W(buf, $"{DataBox.Value.Load()}\n");
        return Errno.NOERRNO;
    }

    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n) => WriteBackground(ctx, src, out n);

    public Errno WriteBackground(IContext ctx, IOSequence src, out long n)
    {
        Errno err = Cgroupfs.ParseInt64FromString(ctx, src, out long val, out long len);
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        DataBox.Value.Store(val);
        n = len;
        return Errno.NOERRNO;
    }
}

/// <summary>cgroup.procs (Go: cgroupProcsData).</summary>
internal sealed class CgroupProcsData(CgroupInode c) : IWritableDynamicBytesSource
{
    internal CgroupInode Cg => c;

    public Errno Generate(IContext ctx, System.Buffers.ArrayBufferWriter<byte> buf)
    {
        PIDNamespace currPidns = KernelT.TaskFromContext(ctx)!.ThreadGroup().PIDNamespace();
        var pgids = new HashSet<int>();
        foreach (KTask task in c.Tasks())
        {
            int pgid = currPidns.IDOfThreadGroup(task.ThreadGroup()).Value;
            if (pgid != 0)
            {
                pgids.Add(pgid);
            }
        }
        var list = pgids.ToList();
        list.Sort();
        foreach (int pgid in list)
        {
            W(buf, $"{pgid}\n");
        }
        return Errno.NOERRNO;
    }

    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        Errno err = Cgroupfs.ParseInt64FromString(ctx, src, out long tgid, out n);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (tgid < 0 || tgid > int.MaxValue)
        {
            n = 0;
            return Errno.EINVAL;
        }
        KTask t = KernelT.TaskFromContext(ctx)!;
        PIDNamespace currPidns = t.ThreadGroup().PIDNamespace();
        ThreadGroup? targetTG = tgid != 0 ? currPidns.ThreadGroupWithID(new ThreadID((int)tgid)) : t.ThreadGroup();
        if (targetTG is null)
        {
            n = 0;
            return Errno.EINVAL;
        }
        return targetTG.MigrateCgroup(c.CgroupFromControlFileFD(fd));
    }
}

/// <summary>tasks (Go: tasksData).</summary>
internal sealed class TasksData(CgroupInode c) : IWritableDynamicBytesSource
{
    internal CgroupInode Cg => c;

    public Errno Generate(IContext ctx, System.Buffers.ArrayBufferWriter<byte> buf)
    {
        PIDNamespace currPidns = KernelT.TaskFromContext(ctx)!.ThreadGroup().PIDNamespace();
        var pids = new List<int>();
        foreach (KTask task in c.Tasks())
        {
            int pid = currPidns.IDOfTask(task).Value;
            if (pid != 0)
            {
                pids.Add(pid);
            }
        }
        pids.Sort();
        foreach (int pid in pids)
        {
            W(buf, $"{pid}\n");
        }
        return Errno.NOERRNO;
    }

    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        Errno err = Cgroupfs.ParseInt64FromString(ctx, src, out long tid, out n);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (tid < 0 || tid > int.MaxValue)
        {
            n = 0;
            return Errno.EINVAL;
        }
        KTask t = KernelT.TaskFromContext(ctx)!;
        PIDNamespace currPidns = t.ThreadGroup().PIDNamespace();
        KTask? targetTask = tid != 0 ? currPidns.TaskWithID(new ThreadID((int)tid)) : t;
        if (targetTask is null)
        {
            n = 0;
            return Errno.EINVAL;
        }
        return targetTask.MigrateCgroup(c.CgroupFromControlFileFD(fd));
    }
}
