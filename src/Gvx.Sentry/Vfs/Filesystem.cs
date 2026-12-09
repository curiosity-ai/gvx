// Port of pkg/sentry/vfs/filesystem.go, filesystem_refs.go,
// filesystem_type.go, filesystem_impl_util.go, landlock_gate.go, and
// mount_source_xplat.go.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket.Unix.Transport;
using FileMode = Gvx.Abi.FileMode;

namespace Gvx.Sentry.Vfs;

/// <summary>A tree of nodes that represent files (Go vfs.Filesystem). Implementations embed one and call Init.</summary>
public sealed partial class Filesystem : ITryRefCounter, ICheckedObject
{
    private AtomicRefCount _refs;
    private VirtualFilesystem _vfs = null!;
    private IFilesystemType _fsType = null!;
    private IFilesystemImpl _impl = null!;

    /// <summary>Initializes fs with one reference and registers it with vfsObj.</summary>
    public void Init(VirtualFilesystem vfsObj, IFilesystemType fsType, IFilesystemImpl impl)
    {
        _refs.InitRefs(this);
        _vfs = vfsObj;
        _fsType = fsType;
        _impl = impl;
        lock (vfsObj.FilesystemsMu)
        {
            vfsObj.Filesystems[this] = 0;
        }
    }

    /// <summary>The FilesystemType of fs.</summary>
    public IFilesystemType FilesystemType() => _fsType;

    /// <summary>The owning VirtualFilesystem.</summary>
    public VirtualFilesystem VirtualFilesystem() => _vfs;

    /// <summary>The implementation passed to Init.</summary>
    public IFilesystemImpl Impl() => _impl;

    /// <summary>The current reference count.</summary>
    public long ReadRefs() => _refs.ReadRefs();

    public void IncRef() => _refs.IncRef(this);

    public bool TryIncRef() => _refs.TryIncRef(this);

    /// <summary>Drops a reference; the last one unregisters fs and releases the implementation.</summary>
    public void DecRef(IContext ctx)
    {
        if (_refs.DecRef(this))
        {
            lock (_vfs.FilesystemsMu)
            {
                _vfs.Filesystems.Remove(this);
            }
            DetachLandlockObjects(ctx);
            _impl.Release(ctx);
        }
    }

    public string RefType() => "vfs.Filesystem";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    public bool LogRefs() => false;
}

/// <summary>
/// Filesystem-specific behavior (Go vfs.FilesystemImpl). Path methods
/// resolve rp and may return errors that ask the VFS to restart resolution.
/// </summary>
public interface IFilesystemImpl
{
    void Release(IContext ctx);

    Errno Sync(IContext ctx);

    Errno DrainDentryCache(IContext ctx);

    Errno AccessAt(IContext ctx, ResolvingPath rp, Credentials creds, AccessTypes ats);

    Errno GetDentryAt(IContext ctx, ResolvingPath rp, GetDentryOptions opts, out Dentry? d);

    Errno GetParentDentryAt(IContext ctx, ResolvingPath rp, out Dentry? d);

    Errno LinkAt(IContext ctx, ResolvingPath rp, VirtualDentry vd);

    Errno MkdirAt(IContext ctx, ResolvingPath rp, MkdirOptions opts);

    Errno MknodAt(IContext ctx, ResolvingPath rp, MknodOptions opts);

    Errno OpenAt(IContext ctx, ResolvingPath rp, OpenOptions opts, out FileDescription? fd);

    Errno ReadlinkAt(IContext ctx, ResolvingPath rp, out ByteString target);

    Errno RenameAt(IContext ctx, ResolvingPath rp, VirtualDentry oldParentVD, ByteString oldName, RenameOptions opts);

    Errno RmdirAt(IContext ctx, ResolvingPath rp);

    Errno SetStatAt(IContext ctx, ResolvingPath rp, SetStatOptions opts);

    Errno StatAt(IContext ctx, ResolvingPath rp, StatOptions opts, out Statx stat);

    Errno StatFSAt(IContext ctx, ResolvingPath rp, out Statfs statfs);

    Errno SymlinkAt(IContext ctx, ResolvingPath rp, ByteString target);

    Errno UnlinkAt(IContext ctx, ResolvingPath rp);

    Errno ListXattrAt(IContext ctx, ResolvingPath rp, ulong size, out List<string>? names);

    Errno GetXattrAt(IContext ctx, ResolvingPath rp, GetXattrOptions opts, out ByteString value);

    Errno SetXattrAt(IContext ctx, ResolvingPath rp, SetXattrOptions opts);

    Errno RemoveXattrAt(IContext ctx, ResolvingPath rp, string name);

    Errno GetPosixACLAt(IContext ctx, ResolvingPath rp, ACLType t, out PosixACL? acl);

    Errno SetPosixACLAt(IContext ctx, ResolvingPath rp, ACLType t, PosixACL? acl, bool clearSGID, out PosixACL? result, out FileMode mode);

    Errno BoundEndpointAt(IContext ctx, ResolvingPath rp, BoundEndpointOptions opts, out IBoundEndpoint? bep);

    /// <summary>
    /// Prepends the path from vd to vfsroot (or the filesystem root) to b.
    /// Returns NOERRNO at the mount root, or one of the PrependPath* errors.
    /// </summary>
    Errno PrependPath(IContext ctx, VirtualDentry vfsroot, VirtualDentry vd, ref Fspath.Builder b);

    /// <summary>Reports whether vd is vfsroot or one of its descendants.</summary>
    bool IsDescendant(VirtualDentry vfsroot, VirtualDentry vd);

    /// <summary>Calls visit on d and its ancestors until visit returns false.</summary>
    void WalkAncestors(Dentry d, Func<Dentry, bool> visit);

    /// <summary>Mount options for /proc/[pid]/mounts.</summary>
    string MountOptions();
}

/// <summary>Filesystems that know their path in mountinfo (Go MountRootPathProvider).</summary>
public interface IMountRootPathProvider
{
    string MountRootPath(IContext ctx, VirtualDentry vd);
}

/// <summary>File descriptions that wrap a host dma-buf FD (Go DMABufProvider).</summary>
public interface IDMABufProvider
{
    int DMABufHostFD();
}

/// <summary>File descriptions backed by host files (Go HostFDProvider).</summary>
public interface IHostFDProvider
{
    int HostFD();
}

/// <summary>A kind of filesystem that can be mounted (Go vfs.FilesystemType).</summary>
public interface IFilesystemType
{
    /// <summary>Returns a Filesystem and its root Dentry, each with a reference.</summary>
    Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out Filesystem? fs, out Dentry? root);

    string Name();

    void Release(IContext ctx);
}

/// <summary>Options for IFilesystemType.GetFilesystem (Go GetFilesystemOptions).</summary>
public struct GetFilesystemOptions
{
    public bool InternalMount;
    public string Data;
    public object? InternalData;
}

/// <summary>Options for RegisterFilesystemType (Go RegisterFilesystemTypeOptions).</summary>
public struct RegisterFilesystemTypeOptions
{
    public bool AllowUserMount;
    public bool AllowUserList;
    public bool RequiresDevice;

    /// <summary>
    /// Whether Go registers the type by pointer (&amp;T{}) rather than by value,
    /// which the saved registry records; null takes the port's default for
    /// the type. Only the state model reads it.
    /// </summary>
    public bool? GoByPointer;
}

internal sealed partial class RegisteredFilesystemType(IFilesystemType fsType, RegisterFilesystemTypeOptions opts)
{
    public readonly IFilesystemType FsType = fsType;
    public readonly RegisterFilesystemTypeOptions Opts = opts;
}

/// <summary>A name and value of a mount option (Go KeyValuePair).</summary>
public readonly record struct KeyValuePair(string Key, string Value);

public sealed partial class VirtualFilesystem
{
    /// <summary>Registers fsType under name. Throws with Go's message if the name is taken.</summary>
    public void RegisterFilesystemType(string name, IFilesystemType fsType, in RegisterFilesystemTypeOptions opts)
    {
        _fsTypesMu.EnterWriteLock();
        try
        {
            if (_fsTypes.TryGetValue(name, out RegisteredFilesystemType? existing))
            {
                throw new InvalidOperationException($"name \"{name}\" is already registered to filesystem type {existing.FsType.GetType()}");
            }
            _fsTypes[name] = new RegisteredFilesystemType(fsType, opts);
        }
        finally
        {
            _fsTypesMu.ExitWriteLock();
        }
    }

    /// <summary>Registers fsType under name, as Go's MustRegisterFilesystemType.</summary>
    public void MustRegisterFilesystemType(string name, IFilesystemType fsType, in RegisterFilesystemTypeOptions opts) =>
        RegisterFilesystemType(name, fsType, opts);

    internal RegisteredFilesystemType? GetFilesystemType(string name)
    {
        _fsTypesMu.EnterReadLock();
        try
        {
            string fsname = name;
            int dot = name.IndexOf('.', StringComparison.Ordinal);
            if (dot >= 0)
            {
                fsname = name[..dot];
            }
            return _fsTypes.GetValueOrDefault(fsname);
        }
        finally
        {
            _fsTypesMu.ExitReadLock();
        }
    }

    /// <summary>
    /// Writes /proc/filesystems content. Go iterates a map; the port lists
    /// types in registration order.
    /// </summary>
    public void GenerateProcFilesystems(StringBuilder buf)
    {
        _fsTypesMu.EnterReadLock();
        try
        {
            foreach (var (name, rft) in _fsTypes)
            {
                if (!rft.Opts.AllowUserList)
                {
                    continue;
                }
                buf.Append(rft.Opts.RequiresDevice ? "" : "nodev").Append('\t').Append(name).Append('\n');
            }
        }
        finally
        {
            _fsTypesMu.ExitReadLock();
        }
    }
}

public static partial class Vfs
{
    /// <summary>Parses "a=b,c" mount options into a map (Go GenericParseMountOptions).</summary>
    public static Dictionary<string, string> GenericParseMountOptions(string str)
    {
        var m = new Dictionary<string, string>();
        foreach (string opt in str.Split(','))
        {
            if (opt.Length > 0)
            {
                int eq = opt.IndexOf('=', StringComparison.Ordinal);
                if (eq >= 0)
                {
                    m[opt[..eq]] = opt[(eq + 1)..];
                }
                else
                {
                    m[opt] = "";
                }
            }
        }
        return m;
    }

    /// <summary>Parses mount options in order (Go GenericParseMountOptionsOrdered).</summary>
    public static List<KeyValuePair> GenericParseMountOptionsOrdered(string str)
    {
        var options = new List<KeyValuePair>();
        foreach (string opt in str.Split(','))
        {
            if (opt.Length > 0)
            {
                int eq = opt.IndexOf('=', StringComparison.Ordinal);
                options.Add(eq >= 0 ? new KeyValuePair(opt[..eq], opt[(eq + 1)..]) : new KeyValuePair(opt, ""));
            }
        }
        return options;
    }

    /// <summary>Returns a Statfs for filesystems without real limits (Go GenericStatFS).</summary>
    public static Statfs GenericStatFS(ulong fsMagic) => new()
    {
        Type = fsMagic,
        BlockSize = (long)HostArch.PageSize,
        NameLength = Linux.NAME_MAX,
    };

    /// <summary>Checks mount restrictions on access (Go CheckMountAccess).</summary>
    public static Errno CheckMountAccess(ResolvingPath rp, AccessTypes ats, FileMode mode)
    {
        if (ats.MayExec() && mode.FileType().Value == Linux.ModeRegular && rp.Mount().Options().Flags.NoExec)
        {
            return Errno.EACCES;
        }
        if (ats.MayWrite() && rp.Mount().ReadOnly())
        {
            return Errno.EROFS;
        }
        return Errno.NOERRNO;
    }
}

/// <summary>VFS operations that a Landlock domain may gate (Go LandlockOps).</summary>
[Flags]
public enum LandlockOps : byte
{
    Open = 1 << 0,
    Mkdir = 1 << 1,
    Mknod = 1 << 2,
    Symlink = 1 << 3,
    Unlink = 1 << 4,
    Rmdir = 1 << 5,
    Link = 1 << 6,
    Rename = 1 << 7,
}

/// <summary>Filesystems that check Landlock rules themselves (Go LandlockCheckingFilesystemImpl).</summary>
public interface ILandlockCheckingFilesystemImpl
{
    LandlockOps LandlockCheckedOps();
}

internal static class Landlock
{
    public const ulong OpenAccessFS = Linux.LANDLOCK_ACCESS_FS_EXECUTE | Linux.LANDLOCK_ACCESS_FS_WRITE_FILE |
        Linux.LANDLOCK_ACCESS_FS_READ_FILE | Linux.LANDLOCK_ACCESS_FS_READ_DIR | Linux.LANDLOCK_ACCESS_FS_MAKE_REG;

    public const ulong MakeAccessFS = Linux.LANDLOCK_ACCESS_FS_MAKE_CHAR | Linux.LANDLOCK_ACCESS_FS_MAKE_DIR |
        Linux.LANDLOCK_ACCESS_FS_MAKE_REG | Linux.LANDLOCK_ACCESS_FS_MAKE_SOCK | Linux.LANDLOCK_ACCESS_FS_MAKE_FIFO |
        Linux.LANDLOCK_ACCESS_FS_MAKE_BLOCK | Linux.LANDLOCK_ACCESS_FS_MAKE_SYM;

    public const ulong RemoveAccessFS = Linux.LANDLOCK_ACCESS_FS_REMOVE_DIR | Linux.LANDLOCK_ACCESS_FS_REMOVE_FILE;

    public static ulong MknodAccessFS(FileMode mode) => mode.FileType().Value switch
    {
        Linux.ModeDirectory => Linux.LANDLOCK_ACCESS_FS_MAKE_DIR,
        Linux.ModeSymlink => Linux.LANDLOCK_ACCESS_FS_MAKE_SYM,
        Linux.ModeCharacterDevice => Linux.LANDLOCK_ACCESS_FS_MAKE_CHAR,
        Linux.ModeBlockDevice => Linux.LANDLOCK_ACCESS_FS_MAKE_BLOCK,
        Linux.ModeNamedPipe => Linux.LANDLOCK_ACCESS_FS_MAKE_FIFO,
        Linux.ModeSocket => Linux.LANDLOCK_ACCESS_FS_MAKE_SOCK,
        _ => Linux.LANDLOCK_ACCESS_FS_MAKE_REG,
    };
}
