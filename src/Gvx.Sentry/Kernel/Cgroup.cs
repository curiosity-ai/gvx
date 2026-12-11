// Port of pkg/sentry/kernel/cgroup.go: the cgroup registry, the controller
// and cgroup interfaces that cgroupfs implements, and cgroup migration.
//
// Cgroup paths are strings decoded as UTF-8 from the kernfs names.

using System.Text;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Sentry.Kernel;

/// <summary>The cgroup controller names (Go: CgroupControllerType values).</summary>
public static class CgroupControllerType
{
    public const string CPU = "cpu";
    public const string CPUAcct = "cpuacct";
    public const string CPUSet = "cpuset";
    public const string Devices = "devices";
    public const string Job = "job";
    public const string Memory = "memory";
    public const string PIDs = "pids";

    /// <summary>The list of cgroup controllers (Go: CgroupCtrls).</summary>
    public static readonly string[] All = [CPU, CPUAcct, CPUSet, Devices, Job, Memory, PIDs];

    /// <summary>Parses val as a controller name (Go: ParseCgroupController).</summary>
    public static bool TryParse(string val, out string ctl)
    {
        ctl = Array.IndexOf(All, val) >= 0 ? val : "";
        return ctl.Length != 0;
    }
}

/// <summary>A resource type tracked by a controller (Go: CgroupResourceType).</summary>
public enum CgroupResourceType
{
    /// <summary>A charge for pids.current.</summary>
    PID = 0,
}

/// <summary>A cgroup error with Go's fmt.Errorf text.</summary>
public sealed class CgroupException(string message) : Exception(message);

/// <summary>The common interface of cgroup controllers (Go: CgroupController).</summary>
public interface ICgroupController
{
    string Type();

    uint HierarchyID();

    Cgroup EffectiveRootCgroup();

    ulong NumCgroups();

    bool Enabled();
}

/// <summary>The common interface of cgroups (Go: CgroupImpl).</summary>
public interface ICgroupImpl
{
    ICgroupController[] Controllers();

    uint HierarchyID();

    string Name();

    void Enter(Task t);

    void Leave(Task t);

    Errno PrepareMigrate(Task t, in Cgroup src);

    void CommitMigrate(Task t, in Cgroup src);

    void AbortMigrate(Task t, in Cgroup src);

    Errno Charge(Task t, string ctl, CgroupResourceType res, long value);

    /// <summary>Reads a control file from a background context. Returns null or the error.</summary>
    Exception? ReadControl(IContext ctx, string name, out string value);

    /// <summary>Writes a control file from a background context. Returns null or the error.</summary>
    Exception? WriteControl(IContext ctx, string name, string value);

    uint ID();
}

/// <summary>The kernel's view of a cgroupfs filesystem (Go: cgroupFS).</summary>
public interface ICgroupFS
{
    VfsFilesystem VFSFilesystem();

    void InitializeHierarchyID(uint hid);

    Cgroup RootCgroup();
}

/// <summary>
/// A named pointer to a cgroup in cgroupfs (Go: Cgroup). A task in a
/// cgroup holds a reference on the dentry.
/// </summary>
public readonly record struct Cgroup(KDentry Dentry, ICgroupImpl Impl)
{
    /// <summary>Whether this is the zero Cgroup.</summary>
    public bool IsZero => Dentry is null;

    public void IncRef() => Dentry.IncRef();

    public void DecRef(IContext ctx) => Dentry.DecRef(ctx);

    // Go decRef: drops a reference outside a Task.mu critical section.
    internal void DecRefBackground() => Dentry.DecRef(Gvx.Context.Background());

    /// <summary>The absolute path of the cgroup in its hierarchy (Go: Path).</summary>
    public string Path() => Dentry.FSLocalPath().ToString();

    public ICgroupController[] Controllers() => Impl.Controllers();

    public uint HierarchyID() => Impl.HierarchyID();

    public string Name() => Impl.Name();

    public uint ID() => Impl.ID();

    public void Enter(Task t) => Impl.Enter(t);

    public void Leave(Task t) => Impl.Leave(t);

    public Errno Charge(Task t, string ctl, CgroupResourceType res, long value) => Impl.Charge(t, ctl, res, value);

    /// <summary>Returns the cgroup at p, starting from this one (Go: Walk).</summary>
    public Errno Walk(IContext ctx, VirtualFilesystem vfsObj, Fspath.Path p, out Cgroup result)
    {
        result = default;
        Errno err = Dentry.WalkDentryTree(ctx, vfsObj, p, out KDentry? d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        result = new Cgroup(d!, (ICgroupImpl)d!.Inode());
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public bool Equals(Cgroup other) => ReferenceEquals(Dentry, other.Dentry) && ReferenceEquals(Impl, other.Impl);

    /// <inheritdoc/>
    public override int GetHashCode() => System.Runtime.CompilerServices.RuntimeHelpers.GetHashCode(Dentry);
}

/// <summary>An in-flight cgroup migration of one task (Go: CgroupMigrationContext).</summary>
public sealed class CgroupMigrationContext(Cgroup src, Cgroup dst, Task t)
{
    /// <summary>Cancels the migration.</summary>
    public void Abort() => dst.Impl.AbortMigrate(t, src);

    /// <summary>Completes the migration.</summary>
    public void Commit()
    {
        dst.Impl.CommitMigrate(t, src);
        lock (t.Mu)
        {
            t.CgroupsField!.Remove(src);
            src.DecRef(t);
            dst.IncRef();
            t.CgroupsField[dst] = 0;
        }
    }
}

/// <summary>A cgroupfs hierarchy (Go: hierarchy).</summary>
internal sealed class CgroupHierarchy
{
    public uint Id;
    public string Name = "";
    public readonly Dictionary<string, ICgroupController> Controllers = [];
    public VfsFilesystem Fs = null!;

    public bool Match(string[] ctypes)
    {
        if (ctypes.Length != Controllers.Count)
        {
            return false;
        }
        foreach (string ty in ctypes)
        {
            if (!Controllers.ContainsKey(ty))
            {
                return false;
            }
        }
        return true;
    }
}

/// <summary>Tracks the active cgroup controllers (Go: CgroupRegistry).</summary>
public sealed partial class CgroupRegistry
{
    // The cgroup v2 filesystem singleton.
    internal VfsFilesystem? V2fs;

    private AtomicBitops.Uint32 _lastHierarchyID;
    private AtomicBitops.Uint32 _lastCgroupID;

    // A leaf lock: no other lock may be taken under it.
    private readonly Lock _mu = new();
    private readonly Dictionary<string, ICgroupController> _controllers = [];
    // Hierarchies in registration order; Go walks its map in random order,
    // and the controller uniqueness makes the result independent of it.
    private readonly Dictionary<uint, CgroupHierarchy> _hierarchies = [];
    private readonly Dictionary<string, CgroupHierarchy> _hierarchiesByName = [];
    private readonly Dictionary<uint, ICgroupImpl> _cgroups = [];

    private ICgroup2FS C2fs() => (ICgroup2FS)V2fs!.Impl();

    /// <summary>Whether ctype is bound to a v1 hierarchy (Go: IsControllerBound).</summary>
    public bool IsControllerBound(string ctype)
    {
        lock (_mu)
        {
            return _controllers.ContainsKey(ctype);
        }
    }

    /// <summary>Whether the v1 counterpart of a v2 controller is bound (Go: IsCgroup2CtrlBound).</summary>
    public bool IsCgroup2CtrlBound(Cgroup2Ctrl cType)
    {
        string v1Type;
        switch (cType)
        {
            case Cgroup2Ctrl.CPU:
                v1Type = CgroupControllerType.CPU;
                break;
            case Cgroup2Ctrl.Memory:
                v1Type = CgroupControllerType.Memory;
                break;
            case Cgroup2Ctrl.PIDs:
                v1Type = CgroupControllerType.PIDs;
                break;
            default:
                return false;
        }
        return IsControllerBound(v1Type);
    }

    private static bool ToCgroup2Ctrl(string cType, out Cgroup2Ctrl c2)
    {
        switch (cType)
        {
            case CgroupControllerType.CPU:
                c2 = Cgroup2Ctrl.CPU;
                return true;
            case CgroupControllerType.Memory:
                c2 = Cgroup2Ctrl.Memory;
                return true;
            case CgroupControllerType.PIDs:
                c2 = Cgroup2Ctrl.PIDs;
                return true;
            default:
                c2 = 0;
                return false;
        }
    }

    /// <summary>
    /// Returns the filesystem of the hierarchy with exactly ctypes, and name
    /// if it is not empty, with a reference; null if there is none (Go:
    /// FindHierarchy).
    /// </summary>
    public Errno FindHierarchy(IContext ctx, string name, string[] ctypes, out VfsFilesystem? fs)
    {
        fs = null;
        ICgroup2FS c2fs = C2fs();
        c2fs.LockTree();
        List<Cgroup2Ctrl>? pendingReturns = null;
        try
        {
            lock (_mu)
            {
                if (name != "")
                {
                    if (!_hierarchiesByName.TryGetValue(name, out CgroupHierarchy? h))
                    {
                        return Errno.NOERRNO;
                    }
                    if (h.Match(ctypes))
                    {
                        if (!h.Fs.TryIncRef())
                        {
                            pendingReturns = UnregisterLocked(h.Id);
                            return Errno.NOERRNO;
                        }
                        fs = h.Fs;
                        return Errno.NOERRNO;
                    }
                    // Name matched, but controllers didn't. Fail per linux
                    // kernel/cgroup.c:cgroup_mount().
                    return Errno.EBUSY;
                }
                foreach (CgroupHierarchy h in _hierarchies.Values)
                {
                    if (h.Match(ctypes))
                    {
                        if (!h.Fs.TryIncRef())
                        {
                            // Racing with the destruction of the filesystem.
                            pendingReturns = UnregisterLocked(h.Id);
                            return Errno.NOERRNO;
                        }
                        fs = h.Fs;
                        return Errno.NOERRNO;
                    }
                }
                return Errno.NOERRNO;
            }
        }
        finally
        {
            if (pendingReturns is not null)
            {
                foreach (Cgroup2Ctrl cType in pendingReturns)
                {
                    c2fs.ReturnControllerLocked(ctx, cType);
                }
            }
            c2fs.UnlockTree();
        }
    }

    /// <summary>Locates the cgroup at path in the hierarchy of ctype (Go: FindCgroup).</summary>
    public Exception? FindCgroup(IContext ctx, string ctype, string path, out Cgroup result)
    {
        result = default;
        Fspath.Path p = Fspath.Path.Parse(Encoding.UTF8.GetBytes(path));
        if (!p.Absolute)
        {
            return new CgroupException("path must be absolute");
        }
        Kernel k = Kernel.KernelFromContext(ctx)!;
        Errno err = FindHierarchy(ctx, "", [ctype], out VfsFilesystem? vfsfs);
        if (err != Errno.NOERRNO)
        {
            return new LinuxErrorException(err);
        }
        if (vfsfs is null)
        {
            return new CgroupException("controller not active");
        }
        try
        {
            Cgroup rootCG = ((ICgroupFS)vfsfs.Impl()).RootCgroup();
            if (!p.HasComponents())
            {
                result = rootCG;
                return null;
            }
            err = rootCG.Walk(ctx, k.VFS(), p, out result);
            return err == Errno.NOERRNO ? null : new LinuxErrorException(err);
        }
        finally
        {
            vfsfs.DecRef(ctx);
        }
    }

    /// <summary>Registers cs as a new hierarchy of fs (Go: Register).</summary>
    public Exception? Register(IContext ctx, string name, ICgroupController[] cs, ICgroupFS fs)
    {
        ICgroup2FS c2fs = C2fs();
        c2fs.LockTree();
        try
        {
            if (name == "" && cs.Length == 0)
            {
                return new CgroupException("can't register hierarchy with both no controllers and no name");
            }
            uint hid;
            lock (_mu)
            {
                foreach (ICgroupController c in cs)
                {
                    if (_controllers.ContainsKey(c.Type()))
                    {
                        return new CgroupException("controllers may only be mounted on a single hierarchy");
                    }
                }
                if (name != "" && _hierarchiesByName.ContainsKey(name))
                {
                    return new CgroupException($"hierarchy named {GoText.Quote(name)} already exists");
                }
                hid = _lastHierarchyID.Add(1);
                if (hid == 0)
                {
                    return new CgroupException("cgroup hierarchy ID overflow");
                }
            }
            for (int i = 0; i < cs.Length; i++)
            {
                if (ToCgroup2Ctrl(cs[i].Type(), out Cgroup2Ctrl c2Type))
                {
                    Errno err = c2fs.StealControllerLocked(ctx, c2Type);
                    if (err != Errno.NOERRNO)
                    {
                        for (int j = 0; j < i; j++)
                        {
                            if (ToCgroup2Ctrl(cs[j].Type(), out Cgroup2Ctrl rb))
                            {
                                c2fs.ReturnControllerLocked(ctx, rb);
                            }
                        }
                        return new LinuxErrorException(err);
                    }
                }
            }
            fs.InitializeHierarchyID(hid);
            var h = new CgroupHierarchy { Id = hid, Name = name, Fs = fs.VFSFilesystem() };
            lock (_mu)
            {
                foreach (ICgroupController c in cs)
                {
                    _controllers[c.Type()] = c;
                    h.Controllers[c.Type()] = c;
                }
                _hierarchies[hid] = h;
                if (name != "")
                {
                    _hierarchiesByName[name] = h;
                }
            }
            return null;
        }
        finally
        {
            c2fs.UnlockTree();
        }
    }

    /// <summary>Removes a registered hierarchy (Go: Unregister).</summary>
    public void Unregister(IContext ctx, uint hid)
    {
        ICgroup2FS c2fs = C2fs();
        c2fs.LockTree();
        try
        {
            List<Cgroup2Ctrl> returns;
            lock (_mu)
            {
                returns = UnregisterLocked(hid);
            }
            foreach (Cgroup2Ctrl cType in returns)
            {
                c2fs.ReturnControllerLocked(ctx, cType);
            }
        }
        finally
        {
            c2fs.UnlockTree();
        }
    }

    private List<Cgroup2Ctrl> UnregisterLocked(uint hid)
    {
        var returns = new List<Cgroup2Ctrl>();
        if (_hierarchies.TryGetValue(hid, out CgroupHierarchy? h))
        {
            foreach (string name in h.Controllers.Keys)
            {
                _controllers.Remove(name);
                if (ToCgroup2Ctrl(name, out Cgroup2Ctrl c2Type))
                {
                    returns.Add(c2Type);
                }
            }
            _hierarchies.Remove(hid);
            if (h.Name != "")
            {
                _hierarchiesByName.Remove(h.Name);
            }
        }
        return returns;
    }

    // Returns the initial cgroups of a new task, with a reference on each
    // (Go: computeInitialGroups).
    internal Dictionary<Cgroup, byte> ComputeInitialGroups(Dictionary<Cgroup, byte>? inherit)
    {
        lock (_mu)
        {
            var ctlSet = new HashSet<string>();
            var cgset = new Dictionary<Cgroup, byte>();
            if (inherit is not null)
            {
                foreach (Cgroup cg in inherit.Keys)
                {
                    cg.IncRef();
                    foreach (ICgroupController ctl in cg.Controllers())
                    {
                        ctlSet.Add(ctl.Type());
                        cgset[cg] = 0;
                    }
                }
            }
            foreach ((string name, ICgroupController ctl) in _controllers)
            {
                if (!ctlSet.Contains(name))
                {
                    Cgroup cg = ctl.EffectiveRootCgroup();
                    if (cgset.ContainsKey(cg))
                    {
                        continue;
                    }
                    cg.IncRef();
                    cgset[cg] = 0;
                }
            }
            return cgset;
        }
    }

    /// <summary>Writes the contents of /proc/cgroups (Go: GenerateProcCgroups).</summary>
    public void GenerateProcCgroups(StringBuilder buf)
    {
        var entries = new List<string>();
        lock (_mu)
        {
            foreach (ICgroupController c in _controllers.Values)
            {
                int en = c.Enabled() ? 1 : 0;
                entries.Add($"{c.Type()}\t{c.HierarchyID()}\t{c.NumCgroups()}\t{en}\n");
            }
        }
        entries.Sort(string.CompareOrdinal);
        buf.Append("#subsys_name\thierarchy\tnum_cgroups\tenabled\n");
        foreach (string e in entries)
        {
            buf.Append(e);
        }
    }

    /// <summary>Returns a new cgroup ID, or 0 on overflow (Go: NextCgroupID).</summary>
    public Exception? NextCgroupID(out uint cid)
    {
        cid = _lastCgroupID.Add(1);
        return cid != 0 ? null : new CgroupException("cgroup ID overflow");
    }

    /// <summary>Records cg by its ID (Go: AddCgroup).</summary>
    public void AddCgroup(ICgroupImpl cg)
    {
        lock (_mu)
        {
            _cgroups[cg.ID()] = cg;
        }
    }

    /// <summary>Drops the cgroup with ID cid (Go: RemoveCgroup).</summary>
    public void RemoveCgroup(uint cid)
    {
        lock (_mu)
        {
            _cgroups.Remove(cid);
        }
    }

    /// <summary>Returns the cgroup with ID cid (Go: GetCgroup).</summary>
    public Exception? GetCgroup(uint cid, out ICgroupImpl? cg)
    {
        lock (_mu)
        {
            return _cgroups.TryGetValue(cid, out cg) ? null : new CgroupException($"cgroup with ID {cid} does not exist");
        }
    }
}
