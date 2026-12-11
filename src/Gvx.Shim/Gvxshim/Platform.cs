// Ports the filesystem pinning of internal/gvxshim: platform_common.go
// (pinned directories, instance paths, private files, locks, and owned
// entry removal), platform_unix.go (identities, validation, Unix sockets,
// peer checks), platform_linux.go (SO_PEERCRED and binding through
// /proc/self/fd), and platform_darwin.go (LOCAL_PEERCRED and binding through
// pthread_fchdir_np). On Windows the same functions dispatch to
// WinPlatform.cs (platform_windows.go) and WinRoot.cs (os.Root on Windows);
// PinnedDir keeps the handles in its int fields.

using System.Buffers.Binary;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Runsc;
using LinuxAbi = Gvx.Internal.Gvxshim.ShimAbi;

namespace Gvx.Internal.Gvxshim;

/// <summary>A directory pinned by a root descriptor and a handle (Go: pinnedDir).</summary>
public sealed class PinnedDir
{
    /// <summary>The descriptor of the os.Root.</summary>
    public int Root = -1;

    /// <summary>The validated handle.</summary>
    public int Handle = -1;

    /// <summary>The identity of the handle and the root.</summary>
    public FileIdentity ID = new();
}

/// <summary>The pinned directories of one instance (Go: instancePaths).</summary>
public sealed class HostPaths
{
    public InstanceIdentity Identity = new();
    public PinnedDir? BundleParent;
    public string BundleName = "";
    public PinnedDir? Bundle;
    public PinnedDir? State;
    public PinnedDir? UnixEndpointRoot;
    public PinnedDir? UnixEndpointDir;
    public PathSnapshot Snapshot = new();
    public string TaskAddress = "";
    public string StopAddress = "";

    /// <summary>The view that Gvxshim.ValidateRecord compares a record against.</summary>
    public InstancePaths View => new()
    {
        Identity = Identity,
        Snapshot = Snapshot,
        TaskAddress = TaskAddress,
        StopAddress = StopAddress,
        UnixEndpointRoot = UnixEndpointRoot?.ID,
        UnixEndpointDir = UnixEndpointDir?.ID,
    };

    /// <summary>Go: instancePaths.Close. Returns the joined close errors.</summary>
    public Exception? Close() => ShimErrors.Join(
        Platform.ClosePinned(UnixEndpointDir), Platform.ClosePinned(UnixEndpointRoot), Platform.ClosePinned(State),
        Platform.ClosePinned(Bundle), Platform.ClosePinned(BundleParent));

    /// <summary>Go: instancePaths.Revalidate.</summary>
    public void Revalidate(PathSnapshot expected) => Platform.Revalidate(this, expected);
}

/// <summary>A private file opened as a lock (Go: ownedLock).</summary>
public sealed class OwnedLock
{
    public GoFile File = null!;
    public OwnedEntry Ref = new();

    /// <summary>Go: ownedLock.Close.</summary>
    public Exception? Close() => Platform.CloseFile(File);
}

/// <summary>A listening endpoint with the socket it owns (Go: ownedEndpoint).</summary>
public sealed class OwnedEndpoint
{
    public Gvx.Shim.Ttrpc.IListener Listener = null!;
    public EndpointRef Ref = new();
}

/// <summary>The file status fields the shim checks (Go: syscall.Stat_t through os.FileInfo).</summary>
public readonly record struct HostStat(ulong Dev, ulong Ino, ulong Nlink, uint Mode, uint Uid)
{
    private const uint S_IFMT = 0xf000;

    public uint Type => Mode & S_IFMT;

    public bool IsDir => Type == 0x4000;

    public bool IsRegular => Type == 0x8000;

    public bool IsSymlink => Type == 0xa000;

    public bool IsSocket => Type == 0xc000;

    public bool IsFifo => Type == 0x1000;

    /// <summary>os.FileMode.Perm.</summary>
    public uint Perm => Mode & 0x1ff;

    /// <summary>Setuid, setgid, or sticky.</summary>
    public bool HasSpecialBits => (Mode & 0xe00) != 0;

    /// <summary>Parses a raw struct stat of the host (ShimAbi.ParseStat).</summary>
    public static HostStat Parse(ReadOnlySpan<byte> st) => ShimAbi.ParseStat(st);
}

/// <summary>Host functions of internal/gvxshim.</summary>
public static class Platform
{
    internal const int ORdonly = 0;
    internal const int OWronly = 1;
    internal const int ORdwr = 2;
    internal static readonly int OCreate = ShimAbi.O_CREAT;
    internal static readonly int OExcl = ShimAbi.O_EXCL;
    internal static readonly int OTrunc = ShimAbi.O_TRUNC;
    internal static readonly int OAppend = ShimAbi.O_APPEND;
    internal static readonly int ONonblock = ShimAbi.O_NONBLOCK;

    /// <summary>The Linux system temporary directory the endpoints live under.</summary>
    private static readonly Lazy<(PinnedDir? Dir, Exception? Err)> s_systemTemporary = new(() =>
    {
        try
        {
            return (PinInitial(EvalSymlinks("/tmp"), false), null);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return (null, e);
        }
    });

    /// <summary>The errno that e carries, through wraps and joins.</summary>
    public static bool HasErrno(Exception? e, Errno errno)
    {
        for (; e is not null; e = e.InnerException)
        {
            switch (e)
            {
                case GoPathError p when p.Err == errno:
                case GoSyscallError s when s.Err == errno:
                case GoLinkError l when l.Err == errno:
                    return true;
                case WinPathError w when (errno == Errno.ENOENT && w.IsNotExist) || (errno == Errno.EEXIST && w.IsExist):
                    return true;
                case JoinError j:
                    return j.Errors.Any(x => HasErrno(x, errno));
            }
        }
        return false;
    }

    /// <summary>errors.Is(e, os.ErrNotExist).</summary>
    public static bool IsNotExist(Exception? e) => HasErrno(e, Errno.ENOENT);

    /// <summary>errors.Is(e, os.ErrExist).</summary>
    public static bool IsExist(Exception? e) => HasErrno(e, Errno.EEXIST) || HasErrno(e, Errno.ENOTEMPTY);

    private static Errno Err(long r) => HostErrno.FromResult(r);

    /// <summary>The effective user id (Go: os.Geteuid).</summary>
    public static uint Euid => (uint)Posix.Geteuid();

    /// <summary>Go: currentOwner.</summary>
    public static string CurrentOwner() => OperatingSystem.IsWindows()
        ? WinShimPlatform.CurrentOwner()
        : Posix.Geteuid().ToString(System.Globalization.CultureInfo.InvariantCulture);

    internal static Exception? CloseFile(GoFile? f)
    {
        if (f is null)
        {
            return null;
        }
        f.Dispose();
        return null;
    }

    internal static Exception? CloseFd(int fd)
    {
        if (fd < 0)
        {
            return null;
        }
        if (OperatingSystem.IsWindows())
        {
            int err = Win32.Close(fd);
            return err != 0 ? new RunscException(Win32.ErrorText((uint)err)) : null;
        }
        int r = Posix.Close(fd);
        return r < 0 ? new GoSyscallError(Err(r)) : null;
    }

    // ---------------------------------------------------------------- stat

    internal static HostStat Fstat(int fd, string name)
    {
        Span<byte> st = stackalloc byte[256];
        int r = ShimAbi.Fstat(fd, st);
        if (r < 0)
        {
            throw new GoPathError("stat", name, Err(r));
        }
        return HostStat.Parse(st);
    }

    internal static int Fstatat(int dirfd, string name, int flags, out HostStat stat)
    {
        Span<byte> st = stackalloc byte[256];
        int r = ShimAbi.Fstatat(dirfd, GoOs.CString(name), st, flags);
        stat = r < 0 ? default : HostStat.Parse(st);
        return r;
    }

    /// <summary>Go: platformInfoIdentity.</summary>
    public static FileIdentity InfoIdentity(HostStat st)
    {
        var id = new FileIdentity { Volume = st.Dev };
        BinaryPrimitives.WriteUInt64LittleEndian(id.Object, st.Ino);
        return id;
    }

    /// <summary>Go: platformValidateInfo.</summary>
    public static void ValidateInfo(HostStat st, byte kind, bool priv)
    {
        if (st.IsSymlink)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        bool valid = kind == EntryKind.Regular && st.IsRegular || kind == EntryKind.Directory && st.IsDir || kind == EntryKind.Socket && st.IsSocket;
        if (!valid)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        if (kind != EntryKind.Directory && st.Nlink != 1)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        if (priv && (st.Uid != Euid || (st.Perm & 0x3f) != 0 || st.HasSpecialBits))
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
    }

    /// <summary>Go: validateFile.</summary>
    public static FileIdentity ValidateFile(int fd, string name, byte kind, bool priv)
    {
        if (OperatingSystem.IsWindows())
        {
            return WinShimPlatform.ValidateFile(fd, kind, priv);
        }
        HostStat st = Fstat(fd, name);
        ValidateInfo(st, kind, priv);
        return InfoIdentity(st);
    }

    /// <summary>Go: validateBundle.</summary>
    public static void ValidateBundle(int fd, string name)
    {
        if (OperatingSystem.IsWindows())
        {
            WinShimPlatform.ValidateBundle(fd);
            return;
        }
        HostStat st = Fstat(fd, name);
        if (st.Uid != Euid || (st.Perm & 0x12) != 0)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        ValidateInfo(st, EntryKind.Directory, false);
    }

    internal static bool Same(FileIdentity? a, FileIdentity? b) => a is null ? b is null : a.DeepEquals(b);

    internal static bool Same(OwnedEntry? a, OwnedEntry? b) => a is null ? b is null : a.DeepEquals(b);

    // ---------------------------------------------------------------- opens

    /// <summary>Go: platformOpenInitial. Errors are bare errnos.</summary>
    public static int OpenInitial(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return (int)WinShimPlatform.OpenInitial(path);
        }
        int fd = Posix.Open(GoOs.CString(path), ORdonly | LinuxAbi.O_CLOEXEC | LinuxAbi.O_NOFOLLOW | LinuxAbi.O_DIRECTORY, 0);
        if (fd < 0)
        {
            throw new GoSyscallError(Err(fd));
        }
        return fd;
    }

    /// <summary>Go: platformOpenRelative.</summary>
    public static int OpenRelative(PinnedDir dir, string name, int flags, uint perm, bool directory)
    {
        if (!Gvxshim.ValidComponent(name))
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        if (OperatingSystem.IsWindows())
        {
            return (int)WinShimPlatform.OpenRelative(dir.Handle, name, flags, directory);
        }
        flags |= LinuxAbi.O_CLOEXEC | LinuxAbi.O_NOFOLLOW | ONonblock;
        if (directory)
        {
            flags |= LinuxAbi.O_DIRECTORY;
        }
        while (true)
        {
            int fd = Posix.Openat(dir.Handle, GoOs.CString(name), flags, perm & 0x1ff);
            if (fd >= 0)
            {
                return fd;
            }
            if (Err(fd) != Errno.EINTR)
            {
                throw new GoPathError("openat", name, Err(fd));
            }
        }
    }

    /// <summary>Go: platformMkdir.</summary>
    public static void Mkdir(PinnedDir dir, string name)
    {
        if (OperatingSystem.IsWindows())
        {
            WinShimPlatform.Mkdir(dir.Handle, name);
            return;
        }
        int r = ShimAbi.Mkdirat(dir.Handle, GoOs.CString(name), 0x1c0 /* 0700 */);
        if (r < 0)
        {
            throw new GoPathError("mkdirat", name, Err(r));
        }
    }

    /// <summary>os.Root.Lstat of one component.</summary>
    internal static HostStat RootLstat(PinnedDir dir, string name)
    {
        int r = Fstatat(dir.Root, name, LinuxAbi.AT_SYMLINK_NOFOLLOW, out HostStat st);
        if (r < 0)
        {
            throw new GoPathError("statat", name, Err(r));
        }
        return st;
    }

    /// <summary>os.Root.Lstat that reports ENOENT as false.</summary>
    internal static bool RootExists(PinnedDir dir, string name)
    {
        if (OperatingSystem.IsWindows())
        {
            return WinRoot.Exists(dir.Root, name);
        }
        int r = Fstatat(dir.Root, name, LinuxAbi.AT_SYMLINK_NOFOLLOW, out _);
        if (r >= 0)
        {
            return true;
        }
        if (Err(r) == Errno.ENOENT)
        {
            return false;
        }
        throw new GoPathError("statat", name, Err(r));
    }

    // os.Root.OpenRoot of one component.
    private static int RootOpenRoot(PinnedDir parent, string name)
    {
        if (OperatingSystem.IsWindows())
        {
            return WinRoot.OpenChild(parent.Root, name);
        }
        while (true)
        {
            int fd = Posix.Openat(parent.Root, GoOs.CString(name), ORdonly | LinuxAbi.O_CLOEXEC | LinuxAbi.O_DIRECTORY | LinuxAbi.O_NOFOLLOW, 0);
            if (fd >= 0)
            {
                return fd;
            }
            if (Err(fd) != Errno.EINTR)
            {
                throw new GoPathError("openat", name, Err(fd));
            }
        }
    }

    /// <summary>filepath.EvalSymlinks for an absolute path.</summary>
    // os.Lstat(path).Mode()&ModeSymlink through the host stat layout.
    private static bool LstatIsSymlink(string path)
    {
        Span<byte> st = stackalloc byte[256];
        int r = ShimAbi.Fstatat(ShimAbi.AT_FDCWD, GoOs.CString(path), st, ShimAbi.AT_SYMLINK_NOFOLLOW);
        if (r < 0)
        {
            throw new GoPathError("lstat", path, Err(r));
        }
        return ShimAbi.ParseStat(st).IsSymlink;
    }

    internal static string EvalSymlinks(string path)
    {
        var rest = new LinkedList<string>(path.Split('/'));
        string resolved = Gvx.GoPath.IsAbs(path) ? "/" : ".";
        int links = 0;
        while (rest.First is { } node)
        {
            string c = node.Value;
            rest.RemoveFirst();
            if (c.Length == 0 || c == ".")
            {
                continue;
            }
            if (c == "..")
            {
                resolved = Gvx.GoPath.Dir(resolved);
                continue;
            }
            string next = Gvx.GoPath.Join(resolved, c);
            if (!LstatIsSymlink(next))
            {
                resolved = next;
                continue;
            }
            if (++links > 255)
            {
                throw new RunscException("EvalSymlinks: too many links");
            }
            string target = GoOs.Readlink(next);
            if (Gvx.GoPath.IsAbs(target))
            {
                resolved = "/";
            }
            string[] parts = target.Split('/');
            for (int i = parts.Length - 1; i >= 0; i--)
            {
                rest.AddFirst(parts[i]);
            }
        }
        return Gvx.GoPath.Clean(resolved);
    }

    /// <summary>Go: canonicalBundle.</summary>
    public static string CanonicalBundle(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return WinRoot.CanonicalBundle(path);
        }
        string absolute = Gvx.GoPath.IsAbs(path) ? Gvx.GoPath.Clean(path) : Gvx.GoPath.Join(Directory.GetCurrentDirectory(), path);
        // Resolve only the parent. The bundle itself must not be a link.
        string parent = EvalSymlinks(Gvx.GoPath.Dir(absolute));
        return Gvx.GoPath.Join(parent, Gvx.GoPath.Base(absolute));
    }

    // ---------------------------------------------------------------- pinning

    /// <summary>Go: pinInitial.</summary>
    public static PinnedDir PinInitial(string path, bool owned)
    {
        int h = OpenInitial(path);
        FileIdentity id;
        try
        {
            id = ValidateFile(h, path, EntryKind.Directory, owned);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw ShimErrors.Join(e, CloseFd(h))!;
        }
        int r;
        if (OperatingSystem.IsWindows())
        {
            try
            {
                r = WinRoot.OpenPath(path);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                throw ShimErrors.Join(e, CloseFd(h))!;
            }
        }
        else
        {
            r = Posix.Open(GoOs.CString(path), ORdonly | LinuxAbi.O_CLOEXEC | LinuxAbi.O_DIRECTORY, 0);
            if (r < 0)
            {
                throw ShimErrors.Join(new GoPathError("open", path, Err(r)), CloseFd(h))!;
            }
        }
        var p = new PinnedDir { Root = r, Handle = h, ID = id };
        try
        {
            ValidatePinned(p, owned);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw ShimErrors.Join(e, ClosePinned(p))!;
        }
        return p;
    }

    /// <summary>Go: pinChild.</summary>
    public static PinnedDir PinChild(PinnedDir parent, string name, bool priv, bool create)
    {
        if (!Gvxshim.ValidComponent(name))
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        if (create)
        {
            try
            {
                Mkdir(parent, name);
            }
            catch (Exception e) when (e is GoPathError { Err: Errno.EEXIST } or WinPathError { IsExist: true })
            {
            }
        }
        int h = OpenRelative(parent, name, ORdonly, 0, true);
        FileIdentity id;
        try
        {
            id = ValidateFile(h, name, EntryKind.Directory, priv);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw ShimErrors.Join(e, CloseFd(h))!;
        }
        int r;
        try
        {
            r = RootOpenRoot(parent, name);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw ShimErrors.Join(e, CloseFd(h))!;
        }
        var p = new PinnedDir { Root = r, Handle = h, ID = id };
        try
        {
            ValidatePinned(p, priv);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw ShimErrors.Join(e, ClosePinned(p))!;
        }
        return p;
    }

    /// <summary>Go: validatePinned.</summary>
    public static void ValidatePinned(PinnedDir? p, bool priv)
    {
        if (p is null)
        {
            throw ShimErrors.Wrap(ShimErrors.PathChanged);
        }
        FileIdentity id = ValidateFile(p.Handle, "", EntryKind.Directory, priv);
        FileIdentity rootID = OperatingSystem.IsWindows() ? WinShimPlatform.Identity(p.Root) : InfoIdentity(Fstat(p.Root, "."));
        if (!Same(id, p.ID) || !Same(rootID, p.ID))
        {
            throw ShimErrors.Wrap(ShimErrors.PathChanged);
        }
    }

    /// <summary>Go: verifyChild.</summary>
    public static void VerifyChild(PinnedDir? parent, string name, PinnedDir? child, bool priv)
    {
        if (parent is null)
        {
            throw ShimErrors.Wrap(ShimErrors.PathChanged);
        }
        if (child is null)
        {
            if (RootExists(parent, name))
            {
                throw ShimErrors.Wrap(ShimErrors.PathChanged);
            }
            return;
        }
        ValidatePinned(child, priv);
        int f = OpenRelative(parent, name, ORdonly, 0, true);
        FileIdentity id;
        try
        {
            id = ValidateFile(f, name, EntryKind.Directory, priv);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw ShimErrors.Join(e, CloseFd(f))!;
        }
        if (CloseFd(f) is { } ce)
        {
            throw ce;
        }
        if (!Same(id, child.ID))
        {
            throw ShimErrors.Wrap(ShimErrors.PathChanged);
        }
    }

    /// <summary>Go: openPaths.</summary>
    public static HostPaths OpenPaths(ShimContext ctx, InstanceIdentity id, bool create)
    {
        ctx.ThrowIfDone();
        string owner = CurrentOwner();
        bool absClean = OperatingSystem.IsWindows()
            ? WinRoot.IsAbs(id.Bundle) && GoPathWindows.Clean(id.Bundle) == id.Bundle
            : Gvx.GoPath.IsAbs(id.Bundle) && Gvx.GoPath.Clean(id.Bundle) == id.Bundle;
        if (id.Owner != owner || !absClean)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        var p = new HostPaths { Identity = id, BundleName = OperatingSystem.IsWindows() ? WinRoot.Base(id.Bundle) : Gvx.GoPath.Base(id.Bundle) };
        try
        {
            OpenPathsInto(ctx, p, create);
            return p;
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw ShimErrors.Join(e, p.Close())!;
        }
    }

    private static void OpenPathsInto(ShimContext ctx, HostPaths p, bool create)
    {
        InstanceIdentity id = p.Identity;
        p.BundleParent = PinInitial(OperatingSystem.IsWindows() ? GoPathWindows.Dir(id.Bundle) : Gvx.GoPath.Dir(id.Bundle), false);
        p.Snapshot.BundleParent = p.BundleParent.ID;
        (p.TaskAddress, p.StopAddress) = Gvxshim.PlatformAddresses(id, Gvxshim.EndpointKey(id), Gvxshim.HostIsWindows);
        try
        {
            p.Bundle = PinChild(p.BundleParent, p.BundleName, false, false);
        }
        catch (Exception e) when (!create && IsNotExist(e))
        {
            p.Bundle = null;
            OpenEndpoints(ctx, p, create);
            return;
        }
        ValidateBundle(p.Bundle.Handle, p.BundleName);
        p.Snapshot.Bundle = p.Bundle.ID;
        try
        {
            p.State = PinChild(p.Bundle, ".gvx-shim", true, create);
        }
        catch (Exception e) when (!create && IsNotExist(e))
        {
            p.State = null;
            OpenEndpoints(ctx, p, create);
            return;
        }
        p.Snapshot.State = p.State.ID;
        foreach (string name in (ReadOnlySpan<string>)["command.lock", "lease"])
        {
            int flags = ORdwr | (create ? OCreate : 0);
            GoFile f = OpenPrivateFile(p.State, name, flags, 0x180 /* 0600 */);
            FileIdentity identity;
            try
            {
                identity = ValidateFile(f.Fd, name, EntryKind.Regular, true);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                throw ShimErrors.Join(e, CloseFile(f))!;
            }
            CloseFile(f);
            if (name == "command.lock")
            {
                p.Snapshot.CommandLock = identity;
            }
            else
            {
                p.Snapshot.Lease = identity;
            }
        }
        OpenEndpoints(ctx, p, create);
    }

    /// <summary>Go: instancePaths.Revalidate.</summary>
    public static void Revalidate(HostPaths p, PathSnapshot expected)
    {
        if (!p.Snapshot.DeepEquals(expected))
        {
            throw ShimErrors.Wrap(ShimErrors.PathChanged);
        }
        ValidatePinned(p.BundleParent, false);
        if (!Same(p.BundleParent!.ID, expected.BundleParent))
        {
            throw ShimErrors.Wrap(ShimErrors.PathChanged);
        }
        VerifyChild(p.BundleParent, p.BundleName, p.Bundle, false);
        if (p.Bundle is null)
        {
            RevalidateEndpoints(p, expected);
            return;
        }
        if (!Same(p.Bundle.ID, expected.Bundle))
        {
            throw ShimErrors.Wrap(ShimErrors.PathChanged);
        }
        ValidateBundle(p.Bundle.Handle, p.BundleName);
        VerifyChild(p.Bundle, ".gvx-shim", p.State, true);
        if (p.State is null)
        {
            RevalidateEndpoints(p, expected);
            return;
        }
        if (!Same(p.State.ID, expected.State))
        {
            throw ShimErrors.Wrap(ShimErrors.PathChanged);
        }
        foreach ((string name, FileIdentity id) in new[] { ("command.lock", expected.CommandLock), ("lease", expected.Lease) })
        {
            OwnedEntry r = InspectEntry(p.State, name, EntryKind.Regular);
            if (!Same(r.Identity, id))
            {
                throw ShimErrors.Wrap(ShimErrors.PathChanged);
            }
        }
        RevalidateEndpoints(p, expected);
    }

    /// <summary>Go: closePinned.</summary>
    public static Exception? ClosePinned(PinnedDir? p)
    {
        if (p is null)
        {
            return null;
        }
        Exception? e = ShimErrors.Join(CloseFd(p.Root), CloseFd(p.Handle));
        p.Root = -1;
        p.Handle = -1;
        return e;
    }

    /// <summary>Go: inspectEntry.</summary>
    public static OwnedEntry InspectEntry(PinnedDir? dir, string name, byte kind)
    {
        if (dir is null || !Gvxshim.ValidComponent(name))
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        if (OperatingSystem.IsWindows())
        {
            WinRoot.ValidateInfo(WinRoot.Lstat(dir.Root, name), kind);
            return new OwnedEntry { Name = name, Kind = kind, Identity = WinShimPlatform.EntryIdentity(dir.Handle, name, kind) };
        }
        HostStat st = RootLstat(dir, name);
        ValidateInfo(st, kind, true);
        FileIdentity id = EntryIdentity(dir, name, st, kind);
        return new OwnedEntry { Name = name, Kind = kind, Identity = id };
    }

    /// <summary>Go: platformEntryIdentity.</summary>
    public static FileIdentity EntryIdentity(PinnedDir dir, string name, HostStat st, byte kind)
    {
        FileIdentity id = InfoIdentity(st);
        if (kind == EntryKind.Socket)
        {
            return id;
        }
        int f = OpenRelative(dir, name, ORdonly, 0, kind == EntryKind.Directory);
        FileIdentity actual;
        try
        {
            actual = ValidateFile(f, name, kind, true);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw ShimErrors.Join(e, CloseFd(f))!;
        }
        if (CloseFd(f) is { } ce)
        {
            throw ce;
        }
        if (!Same(id, actual))
        {
            throw ShimErrors.Wrap(ShimErrors.PathChanged);
        }
        return id;
    }

    /// <summary>Go: openPrivateFile.</summary>
    public static GoFile OpenPrivateFile(PinnedDir? dir, string name, int flags, uint perm)
    {
        if (dir is null || !Gvxshim.ValidComponent(name))
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        int fd = OpenRelative(dir, name, flags & ~OTrunc, perm, false);
        var access = (flags & 3) switch { OWronly => FileAccess.Write, ORdwr => FileAccess.ReadWrite, _ => FileAccess.Read };
        GoFile f;
        try
        {
            ValidateFile(fd, name, EntryKind.Regular, true);
            f = new GoFile(fd, name, access);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw ShimErrors.Join(e, CloseFd(fd))!;
        }
        // Truncate only the validated handle, never an unvalidated existing entry.
        if ((flags & OTrunc) != 0 && OperatingSystem.IsWindows())
        {
            try
            {
                WinRoot.Truncate(fd, name);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                f.Dispose();
                throw;
            }
        }
        else if ((flags & OTrunc) != 0)
        {
            int r = Posix.Ftruncate(fd, 0);
            if (r < 0)
            {
                f.Dispose();
                throw new GoPathError("truncate", name, Err(r));
            }
        }
        return f;
    }

    /// <summary>Go: createRecordTemp.</summary>
    public static (GoFile File, OwnedEntry Ref) CreateRecordTemp(PinnedDir dir)
    {
        string name = ".state-" + Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));
        GoFile f = OpenPrivateFile(dir, name, ORdwr | OCreate | OExcl, 0x180);
        try
        {
            FileIdentity id = ValidateFile(f.Fd, name, EntryKind.Regular, true);
            return (f, new OwnedEntry { Name = name, Kind = EntryKind.Regular, Identity = id });
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw ShimErrors.Join(e, CloseFile(f))!;
        }
    }

    /// <summary>Go: createDiagnostics.</summary>
    public static (GoFile File, OwnedEntry Ref) CreateDiagnostics(HostPaths paths)
    {
        GoFile f = OpenPrivateFile(paths.State, "diagnostics.log", OWronly | OCreate | OExcl | OAppend, 0x180);
        try
        {
            FileIdentity id = ValidateFile(f.Fd, "diagnostics.log", EntryKind.Regular, true);
            return (f, new OwnedEntry { Name = "diagnostics.log", Kind = EntryKind.Regular, Identity = id });
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw ShimErrors.Join(e, CloseFile(f))!;
        }
    }

    /// <summary>Go: openLock. lease selects the lifetime lease instead of the command lock.</summary>
    public static OwnedLock OpenLock(HostPaths paths, bool lease)
    {
        (string filename, FileIdentity expected) = lease ? ("lease", paths.Snapshot.Lease) : ("command.lock", paths.Snapshot.CommandLock);
        GoFile f = OpenPrivateFile(paths.State, filename, ORdwr, 0);
        FileIdentity? id = null;
        Exception? err = null;
        try
        {
            id = ValidateFile(f.Fd, filename, EntryKind.Regular, true);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            err = e;
        }
        if (err is not null || !Same(id, expected))
        {
            throw ShimErrors.Join(ShimErrors.PathChanged, err, CloseFile(f))!;
        }
        return new OwnedLock { File = f, Ref = new OwnedEntry { Name = filename, Kind = EntryKind.Regular, Identity = id! } };
    }

    /// <summary>Go: tryLock.</summary>
    public static void TryLock(OwnedLock l)
    {
        if (OperatingSystem.IsWindows())
        {
            WinShimPlatform.TryLock(l.File.Fd);
            return;
        }
        int r;
        do
        {
            r = ShimAbi.Flock(l.File.Fd, LinuxAbi.LOCK_EX | LinuxAbi.LOCK_NB);
        }
        while (r < 0 && Err(r) == Errno.EINTR);
        if (r < 0)
        {
            Errno e = Err(r);
            if (e == Errno.EWOULDBLOCK)
            {
                throw ShimErrors.Wrap(ShimErrors.LockBusy);
            }
            throw new GoSyscallError(e);
        }
    }

    /// <summary>Go: unlock.</summary>
    public static Exception? Unlock(OwnedLock l)
    {
        if (OperatingSystem.IsWindows())
        {
            return WinShimPlatform.Unlock(l.File.Fd);
        }
        int r = ShimAbi.Flock(l.File.Fd, ShimAbi.LOCK_UN);
        return r < 0 ? new GoSyscallError(Err(r)) : null;
    }

    /// <summary>Go: lock. Polls every 10 ms until ctx ends.</summary>
    public static void Lock(ShimContext ctx, OwnedLock l)
    {
        while (true)
        {
            ctx.ThrowIfDone();
            try
            {
                TryLock(l);
                return;
            }
            catch (RunscException e) when (JoinError.Is(e, ShimErrors.LockBusy))
            {
            }
            if (ctx.Wait(TimeSpan.FromMilliseconds(10)))
            {
                ctx.ThrowIfDone();
            }
        }
    }

    /// <summary>Go: removeOwned.</summary>
    public static void RemoveOwned(PinnedDir? dir, OwnedEntry entry)
    {
        ValidatePinned(dir, true);
        OwnedEntry actual;
        try
        {
            actual = InspectEntry(dir, entry.Name, entry.Kind);
        }
        catch (Exception e) when (IsNotExist(e))
        {
            return;
        }
        if (!Same(actual, entry))
        {
            throw ShimErrors.Wrapf($"remove {entry.Name}", ShimErrors.PathChanged);
        }
        PlatformRemove(dir!, entry);
    }

    /// <summary>removeOwned that returns its error.</summary>
    public static Exception? TryRemoveOwned(PinnedDir? dir, OwnedEntry entry) => Try(() => RemoveOwned(dir, entry));

    /// <summary>Runs a and returns the Go-style error it throws, or null.</summary>
    public static Exception? Try(Action a)
    {
        try
        {
            a();
            return null;
        }
        catch (Exception e) when (Defer.IsGoError(e))
        {
            return e;
        }
    }

    /// <summary>Go: platformRemove.</summary>
    public static void PlatformRemove(PinnedDir dir, OwnedEntry entry)
    {
        if (OperatingSystem.IsWindows())
        {
            WinShimPlatform.Remove(dir.Handle, entry);
            return;
        }
        int flags = entry.Kind == EntryKind.Directory ? LinuxAbi.AT_REMOVEDIR : 0;
        int r = ShimAbi.Unlinkat(dir.Handle, GoOs.CString(entry.Name), flags);
        if (r < 0)
        {
            throw new GoSyscallError(Err(r));
        }
    }

    // ---------------------------------------------------------------- endpoints

    /// <summary>Go: pinSystemTemporary.</summary>
    public static PinnedDir PinSystemTemporary()
    {
        (PinnedDir? dir, Exception? err) = s_systemTemporary.Value;
        return dir ?? throw err!;
    }

    /// <summary>Go: platformOpenEndpoints.</summary>
    public static void OpenEndpoints(ShimContext ctx, HostPaths p, bool create)
    {
        ctx.ThrowIfDone();
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        PinnedDir tmp = PinSystemTemporary();
        try
        {
            p.UnixEndpointRoot = PinChild(tmp, "gvx-shim-" + p.Identity.Owner, true, create);
        }
        catch (Exception e) when (!create && IsNotExist(e))
        {
            p.UnixEndpointRoot = null;
            return;
        }
        p.Snapshot.UnixEndpointRoot = p.UnixEndpointRoot.ID.DeepCopy<FileIdentity>();
        try
        {
            p.UnixEndpointDir = PinChild(p.UnixEndpointRoot, Gvxshim.EndpointKey(p.Identity), true, false);
        }
        catch (Exception e) when (IsNotExist(e))
        {
            p.UnixEndpointDir = null;
            return;
        }
        p.Snapshot.UnixEndpointDir = p.UnixEndpointDir.ID.DeepCopy<FileIdentity>();
    }

    /// <summary>Go: platformRevalidateEndpoints.</summary>
    public static void RevalidateEndpoints(HostPaths p, PathSnapshot expected)
    {
        if (OperatingSystem.IsWindows())
        {
            if (expected.UnixEndpointRoot is not null || expected.UnixEndpointDir is not null)
            {
                throw ShimErrors.Wrap(ShimErrors.PathChanged);
            }
            return;
        }
        PinnedDir tmp = PinSystemTemporary();
        VerifyChild(tmp, "gvx-shim-" + p.Identity.Owner, p.UnixEndpointRoot, true);
        if (p.UnixEndpointRoot is null)
        {
            return;
        }
        if (expected.UnixEndpointRoot is null || !Same(expected.UnixEndpointRoot, p.UnixEndpointRoot.ID))
        {
            throw ShimErrors.Wrap(ShimErrors.PathChanged);
        }
        try
        {
            VerifyChild(p.UnixEndpointRoot, Gvxshim.EndpointKey(p.Identity), p.UnixEndpointDir, true);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            if (!IsNotExist(e) || p.UnixEndpointDir is null || expected.UnixEndpointDir is null || !Same(expected.UnixEndpointDir, p.UnixEndpointDir.ID))
            {
                throw;
            }
        }
        if (p.UnixEndpointDir is not null && (expected.UnixEndpointDir is null || !Same(expected.UnixEndpointDir, p.UnixEndpointDir.ID)))
        {
            throw ShimErrors.Wrap(ShimErrors.PathChanged);
        }
    }

    /// <summary>Go: prepareEndpointDir.</summary>
    public static void PrepareEndpointDir(ShimContext ctx, HostPaths p)
    {
        ctx.ThrowIfDone();
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        if (p.UnixEndpointRoot is null || p.UnixEndpointDir is not null)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        string name = Gvxshim.EndpointKey(p.Identity);
        Mkdir(p.UnixEndpointRoot, name);
        PinnedDir dir = PinChild(p.UnixEndpointRoot, name, true, false);
        p.UnixEndpointDir = dir;
        p.Snapshot.UnixEndpointDir = dir.ID.DeepCopy<FileIdentity>();
    }

    /// <summary>Go: removeEndpointDir.</summary>
    public static void RemoveEndpointDir(HostPaths p, FileIdentity expected)
    {
        if (OperatingSystem.IsWindows())
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        if (p.UnixEndpointRoot is null)
        {
            throw ShimErrors.Wrap(ShimErrors.PathChanged);
        }
        if (p.UnixEndpointDir is not null && !Same(p.UnixEndpointDir.ID, expected))
        {
            throw ShimErrors.Wrap(ShimErrors.PathChanged);
        }
        RemoveOwned(p.UnixEndpointRoot, new OwnedEntry { Name = Gvxshim.EndpointKey(p.Identity), Kind = EntryKind.Directory, Identity = expected });
    }

    /// <summary>Go: absentEndpoints.</summary>
    public static void AbsentEndpoints(HostPaths paths)
    {
        if (OperatingSystem.IsWindows())
        {
            WinShimPlatform.AbsentEndpoints(paths.TaskAddress, paths.StopAddress);
            return;
        }
        RevalidateEndpoints(paths, paths.Snapshot);
        if (paths.UnixEndpointDir is not null)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
    }

    /// <summary>Go: authorizeUID.</summary>
    public static void AuthorizeUID(uint peerUID, uint effectiveUID)
    {
        if (peerUID != effectiveUID)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
    }

    /// <summary>Go: authorizePeer (SO_PEERCRED on Linux, LOCAL_PEERCRED on macOS).</summary>
    public static void AuthorizePeer(Socket conn)
    {
        if (ShimAbi.Darwin)
        {
            Span<byte> xucred = stackalloc byte[ShimAbi.XucredSize];
            int dr = UnixSocket.GetSockOpt((int)conn.Handle, ShimAbi.SOL_LOCAL, ShimAbi.LOCAL_PEERCRED, xucred, out _);
            if (dr != 0)
            {
                throw new GoSyscallError((Errno)dr);
            }
            AuthorizeUID(MemoryMarshal.Read<uint>(xucred[ShimAbi.XucredUid..]), Euid);
            return;
        }
        Span<byte> cred = stackalloc byte[12];
        int r = UnixSocket.GetSockOpt((int)conn.Handle, 1 /* SOL_SOCKET */, 17 /* SO_PEERCRED */, cred, out uint len);
        if (r != 0)
        {
            throw new GoSyscallError((Errno)r);
        }
        AuthorizeUID(MemoryMarshal.Read<uint>(cred[4..]), Euid);
    }

    /// <summary>Go: boundSocketReference.</summary>
    public static OwnedEntry BoundSocketReference(PinnedDir dir, string name)
    {
        if (!Gvxshim.ValidComponent(name))
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        int r = Fstatat(dir.Handle, name, LinuxAbi.AT_SYMLINK_NOFOLLOW, out HostStat st);
        if (r < 0)
        {
            throw new GoSyscallError(Err(r));
        }
        if (!st.IsSocket || st.Uid != Euid || st.Nlink != 1)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        return new OwnedEntry { Name = name, Kind = EntryKind.Socket, Identity = InfoIdentity(st) };
    }

    /// <summary>Go: removeBoundSocket.</summary>
    public static void RemoveBoundSocket(PinnedDir dir, OwnedEntry expected)
    {
        FileIdentity dirID = ValidateFile(dir.Handle, "", EntryKind.Directory, true);
        if (!Same(dirID, dir.ID))
        {
            throw ShimErrors.Wrap(ShimErrors.PathChanged);
        }
        OwnedEntry actual;
        try
        {
            actual = BoundSocketReference(dir, expected.Name);
        }
        catch (Exception e) when (IsNotExist(e))
        {
            return;
        }
        if (!Same(actual, expected))
        {
            throw ShimErrors.Wrap(ShimErrors.PathChanged);
        }
        PlatformRemove(dir, expected);
    }

    /// <summary>Go: bindPinnedSocket (Linux and macOS), with finishPinnedSocket.</summary>
    public static PollListener BindPinnedSocket(PinnedDir dir, string name)
    {
        int e = UnixSocket.Socket(false, out int fd);
        if (e != 0)
        {
            throw new GoSyscallError((Errno)e);
        }
        OwnedEntry r;
        if (ShimAbi.Darwin)
        {
            r = BindDarwin(dir, name, fd);
        }
        else
        {
            e = UnixSocket.Bind(fd, $"/proc/self/fd/{dir.Handle}/{name}");
            if (e != 0)
            {
                throw ShimErrors.Join(new GoSyscallError((Errno)e), CloseFd(fd))!;
            }
            try
            {
                r = BoundSocketReference(dir, name);
            }
            catch (Exception ex) when (ex is RunscException or IOException)
            {
                throw ShimErrors.Join(ex, CloseFd(fd))!;
            }
        }
        try
        {
            int c = ShimAbi.Fchmodat(dir.Handle, GoOs.CString(name), 0x180, ShimAbi.Darwin ? ShimAbi.AT_SYMLINK_NOFOLLOW : 0);
            if (c < 0)
            {
                throw ShimErrors.Join(new GoSyscallError(Err(c)), CloseFd(fd))!;
            }
            e = UnixSocket.Listen(fd, 32);
            if (e != 0)
            {
                throw ShimErrors.Join(new GoSyscallError((Errno)e), CloseFd(fd))!;
            }
            return new PollListener(fd);
        }
        catch (Exception ex) when (ex is RunscException or IOException)
        {
            throw ShimErrors.Join(ex, Try(() => RemoveBoundSocket(dir, r)))!;
        }
    }

    // bindPinnedSocket (platform_darwin.go): binds the relative name while the
    // calling thread's working directory is the pinned directory. A .NET
    // thread is one OS thread, so the change stays on this thread.
    private static OwnedEntry BindDarwin(PinnedDir dir, string name, int fd)
    {
        int e = DarwinFs.PthreadFchdirNp(dir.Handle);
        if (e != 0)
        {
            throw ShimErrors.Join(new GoSyscallError(HostErrno.FromHost(e)), CloseFd(fd))!;
        }
        int bindErr = UnixSocket.Bind(fd, name);
        OwnedEntry? r = null;
        Exception? refErr = null;
        if (bindErr == 0)
        {
            try
            {
                r = BoundSocketReference(dir, name);
            }
            catch (Exception ex) when (ex is RunscException or IOException)
            {
                refErr = ex;
            }
        }
        int resetErr = DarwinFs.PthreadFchdirNp(-1);
        Exception? bindEx = bindErr == 0 ? null : new GoSyscallError((Errno)bindErr);
        Exception? resetEx = resetErr == 0 ? null : new GoSyscallError(HostErrno.FromHost(resetErr));
        if (bindEx is not null || refErr is not null)
        {
            throw ShimErrors.Join(bindEx, refErr, resetEx, CloseFd(fd))!;
        }
        if (resetEx is not null)
        {
            throw ShimErrors.Join(resetEx, CloseFd(fd), Try(() => RemoveBoundSocket(dir, r!)))!;
        }
        return r!;
    }

    /// <summary>Go: listenLocal. stop selects the stop endpoint.</summary>
    public static OwnedEndpoint ListenLocal(ShimContext ctx, HostPaths paths, bool stop)
    {
        if (OperatingSystem.IsWindows())
        {
            return WinShimPlatform.ListenLocal(ctx, paths, stop);
        }
        ctx.ThrowIfDone();
        paths.Revalidate(paths.Snapshot);
        (string name, string address) = stop ? ("stop", paths.StopAddress) : ("task", paths.TaskAddress);
        if (paths.UnixEndpointDir is null)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        if (RootExists(paths.UnixEndpointDir, name))
        {
            throw new GoSyscallError(Errno.EEXIST);
        }
        PollListener listener = BindPinnedSocket(paths.UnixEndpointDir, name);
        OwnedEntry r;
        try
        {
            r = InspectEntry(paths.UnixEndpointDir, name, EntryKind.Socket);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            listener.Close();
            throw;
        }
        return new OwnedEndpoint { Listener = new OwnerListener(listener), Ref = new EndpointRef { Address = address, Socket = r } };
    }

    /// <summary>Go: dialLocal.</summary>
    public static ShimConn DialLocal(ShimContext ctx, string address)
    {
        if (OperatingSystem.IsWindows())
        {
            return WinShimPlatform.DialLocal(ctx, address);
        }
        if (!address.StartsWith("unix:///", StringComparison.Ordinal))
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        string path = address["unix://".Length..];
        if (Gvx.GoPath.Clean(path) != path || System.Text.Encoding.UTF8.GetByteCount(path) >= 104 || path.Contains('\0'))
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        ctx.ThrowIfDone();
        int e = UnixSocket.Socket(false, out int fd);
        if (e != 0)
        {
            throw new RunscException($"dial unix {path}: socket: {((Errno)e).HostMessage()}", new GoSyscallError((Errno)e));
        }
        e = UnixSocket.Connect(fd, path);
        if (e != 0)
        {
            CloseFd(fd);
            Errno errno = (Errno)e;
            throw new RunscException($"dial unix {path}: connect: {errno.HostMessage()}", new GoSyscallError(errno));
        }
        var s = new Socket(new SafeSocketHandle(fd, ownsHandle: true));
        try
        {
            AuthorizePeer(s);
        }
        catch (Exception ae) when (ae is RunscException or IOException)
        {
            s.Dispose();
            throw;
        }
        return new SocketShimConn(s);
    }
}


/// <summary>An *os.LinkError.</summary>
public sealed class GoLinkError(string op, string oldName, string newName, Errno err) : IOException($"{op} {oldName} {newName}: {err.HostMessage()}")
{
    public Errno Err { get; } = err;
}
