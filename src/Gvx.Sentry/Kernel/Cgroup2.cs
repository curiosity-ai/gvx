// Port of pkg/sentry/kernel/cgroup2.go: the cgroup v2 interfaces that
// cgroup2fs implements, eBPF attachment slots, and cgroup namespaces.

using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using NsfsInode = Gvx.Sentry.Fsimpl.Nsfs.Inode;
using NsfsPkg = Gvx.Sentry.Fsimpl.Nsfs.Nsfs;

namespace Gvx.Sentry.Kernel;

/// <summary>A supported cgroup v2 controller (Go: Cgroup2Ctrl).</summary>
public enum Cgroup2Ctrl
{
    CPU = 0,
    Memory = 1,
    PIDs = 2,
    CPUSet = 3,
    IO = 4,
}

/// <summary>Cgroup v2 constants.</summary>
public static class Cgroup2Consts
{
    /// <summary>The number of supported controllers (Go: Cgroup2NumControllers).</summary>
    public const int NumControllers = 5;
}

/// <summary>One cgroup2 eBPF program (Go: Cgroup2BPFProgram).</summary>
public sealed class Cgroup2BPFProgram
{
    public Gvx.Ebpf.Program? Prog;
    public uint Flags;
}

/// <summary>An attachment slot of a cgroup (Go: Cgroup2BPFAttachmentSlot).</summary>
public struct Cgroup2BPFAttachmentSlot
{
    public List<Cgroup2BPFProgram>? Progs;
    public byte Flags;
    public ulong Revision;
}

/// <summary>The eBPF programs of a cgroup2 node (Go: Cgroup2BPF).</summary>
public sealed class Cgroup2BPF
{
    public readonly Cgroup2BPFAttachmentSlot[] Slots = new Cgroup2BPFAttachmentSlot[Gvx.Ebpf.CgroupAttachType.MAX_CGROUP_BPF_ATTACH_TYPE];
}

/// <summary>How a freeze relay changed a task's credit (Go: FreezeCreditDelta).</summary>
public enum FreezeCreditDelta
{
    None = 0,
    Issue = 1,
    Retract = 2,
}

/// <summary>A cgroup v2 node (Go: Cgroup2).</summary>
public interface ICgroup2
{
    string Path();

    Exception? ReadControl(IContext ctx, string name, out string value);

    Exception? WriteControl(IContext ctx, string name, string val);

    string PathFrom(ICgroup2? nsRoot);

    /// <summary>Checks that t may enter; on success returns the rollback and commit actions.</summary>
    Errno CanEnter(IContext ctx, Task t, out Action? rollback, out Action? commit);

    void Exit(IContext ctx, Task t);

    Errno CanCloneInto(IContext ctx, Credentials creds, CgroupNamespace? ns);

    ulong KillSeq();

    void ApplyFreezeCreditDelta(IContext ctx, FreezeCreditDelta delta);

    bool Deleted();

    void IfBPF(Action<Cgroup2BPF> f);

    Errno WriteBPF(Func<Cgroup2BPF, Cgroup2BPF?[], Errno> f);
}

/// <summary>The public interface of cgroup2fs (Go: Cgroup2FS).</summary>
public interface ICgroup2FS
{
    bool EverMounted();

    ICgroup2 RootCgroup();

    Exception? FindCgroup(IContext ctx, string path, out ICgroup2? cg);

    void LockTree();

    void UnlockTree();

    void RLockTree();

    void RUnlockTree();

    Errno StealControllerLocked(IContext ctx, Cgroup2Ctrl cType);

    void ReturnControllerLocked(IContext ctx, Cgroup2Ctrl cType);
}

/// <summary>A line of /proc/[pid]/cgroup (Go: TaskCgroupEntry).</summary>
public sealed class TaskCgroupEntry
{
    public uint HierarchyID;
    public string Controllers = "";
    public string Path = "";
}

/// <summary>A cgroup namespace (Go: CgroupNamespace).</summary>
public sealed partial class CgroupNamespace : INamespace
{
    private readonly ICgroup2 _root;
    private readonly UserNamespace _userns;
    private readonly Lock _mu = new();
    private NsfsInode? _inode;

    internal CgroupNamespace(ICgroup2 root, UserNamespace userns)
    {
        _root = root;
        _userns = userns;
    }

    /// <summary>The cgroup2 node this namespace is rooted at.</summary>
    public ICgroup2 Root() => _root;

    /// <inheritdoc/>
    public UserNamespace UserNamespace() => _userns;

    /// <inheritdoc/>
    public string Type() => "cgroup";

    /// <inheritdoc/>
    public void Destroy(IContext ctx)
    {
    }

    /// <summary>Sets the nsfs inode.</summary>
    public void SetInode(NsfsInode inode)
    {
        lock (_mu)
        {
            _inode = inode;
        }
    }

    /// <summary>The nsfs inode.</summary>
    public NsfsInode? GetInode()
    {
        lock (_mu)
        {
            return _inode;
        }
    }

    public void IncRef()
    {
        lock (_mu)
        {
            _inode!.IncRef();
        }
    }

    public void DecRef(IContext ctx)
    {
        lock (_mu)
        {
            _inode!.DecRef(ctx);
        }
    }
}

public sealed partial class Kernel
{
    /// <summary>
    /// Returns the cgroup namespace ctx runs in, with a reference, or null
    /// (Go: GetCgroupNamespaceFromContext).
    /// </summary>
    public static CgroupNamespace? GetCgroupNamespaceFromContext(IContext ctx)
    {
        if (ctx.Value(ContextID.CtxCgroupNamespace) is CgroupNamespace cgns)
        {
            cgns.IncRef();
            return cgns;
        }
        return null;
    }

    /// <summary>The cgroup v2 filesystem singleton (Go: Cgroup2FS).</summary>
    public ICgroup2FS Cgroup2FS() => (ICgroup2FS)CgroupRegistryField!.V2fs!.Impl();

    /// <summary>
    /// Creates a cgroup namespace rooted at root, owned by userns, with one
    /// reference (Go: NewCgroupNamespace).
    /// </summary>
    public CgroupNamespace NewCgroupNamespace(IContext ctx, ICgroup2 root, UserNamespace userns)
    {
        var ns = new CgroupNamespace(root, userns);
        ns.SetInode(NsfsPkg.NewInode(ctx, NsfsMount, ns));
        return ns;
    }
}

public sealed partial class Task
{
    /// <summary>Sets t's cgroup v2 node (Go: SetCgroup2).</summary>
    public void SetCgroup2(ICgroup2 node)
    {
        lock (_cgroup2Mu)
        {
            _cgroup2 = node;
        }
    }

    /// <summary>Returns t's cgroup v2 node (Go: Cgroup2).</summary>
    public ICgroup2 Cgroup2()
    {
        lock (_cgroup2Mu)
        {
            return _cgroup2!;
        }
    }

    /// <summary>Returns the cgroup v2 node of the file cgroupFD (Go: GetCgroup2NodeFromFD).</summary>
    public Errno GetCgroup2NodeFromFD(ulong cgroupFD, out ICgroup2? c)
    {
        c = null;
        if (cgroupFD > int.MaxValue)
        {
            return Errno.EINVAL;
        }
        FileDescription? cgroupFile = GetFile((int)cgroupFD);
        if (cgroupFile is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (cgroupFile.VirtualDentry().Dentry.Impl() is not KDentry d)
            {
                return Errno.EBADF;
            }
            if (cgroupFile.VirtualDentry().Dentry.IsDead())
            {
                return Errno.ENOENT;
            }
            if (d.Inode() is not ICgroup2 cg)
            {
                return Errno.EBADF;
            }
            c = cg;
            return Errno.NOERRNO;
        }
        finally
        {
            cgroupFile.DecRef(this);
        }
    }

    /// <summary>
    /// Returns the cgroup v2 entry of t, relative to the root of readerNS
    /// if it is not null (Go: GetCgroup2Entry).
    /// </summary>
    public TaskCgroupEntry GetCgroup2Entry(CgroupNamespace? readerNS)
    {
        string path = "";
        ICgroup2? c = Cgroup2();
        if (c is not null)
        {
            path = readerNS is not null ? c.PathFrom(readerNS.Root()) : c.Path();
            if (c.Deleted())
            {
                path += " (deleted)";
            }
        }
        if (path == "")
        {
            path = "/";
        }
        return new TaskCgroupEntry { HierarchyID = 0, Path = path };
    }

    /// <summary>Returns t's cgroup namespace (Go: CgroupNamespace).</summary>
    public CgroupNamespace? CgroupNamespace()
    {
        lock (Mu)
        {
            return _cgroupns;
        }
    }

    /// <summary>Returns t's cgroup namespace with a reference, or null if t exited (Go: GetCgroupNamespace).</summary>
    public CgroupNamespace? GetCgroupNamespace()
    {
        lock (Mu)
        {
            _cgroupns?.IncRef();
            return _cgroupns;
        }
    }
}
