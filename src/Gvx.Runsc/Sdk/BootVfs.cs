// Port of pkg/gvx/boot_vfs.go (file system registration, the guest root
// overlay, /proc, /sys, /dev, and the user mounts) and guestfile.go
// (readGuestFile).
//
// ext4lite volumes mount through Gvx.Sentry.Fsimpl.Ext4lite: a user volume,
// a read-only volume shared by several mounts, an overlay lower or upper
// volume, and the persistent upper layer of RootVolume.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using BlockdevPkg = Gvx.Sentry.Blockdev.Blockdev;
using Cgroup2fsPkg = Gvx.Sentry.Fsimpl.Cgroup2fs.Cgroup2fs;
using ErofsPkg = Gvx.Sentry.Fsimpl.Erofs.Erofs;
using FileMode = Gvx.Abi.FileMode;
using Ext4Pkg = Gvx.Sentry.Fsimpl.Ext4lite.Ext4lite;
using Ext4Volume = Gvx.Sentry.Fsimpl.Ext4lite.Volume;
using FusePkg = Gvx.Sentry.Fsimpl.Fuse.Fuse;
using HostfsWorkspace = Gvx.Sentry.Fsimpl.Hostfs.Workspace;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using Linux = Gvx.Abi.Linux;
using MqfsPkg = Gvx.Sentry.Fsimpl.Mqfs.Mqfs;
using VfsMount = Gvx.Sentry.Vfs.Mount;
using VfsPkg = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sdk;

/// <summary>A failed VFS call of the guest boot, with Go's error text.</summary>
public sealed class GuestVfsException(string message, Errno errno) : GvxException(message, new LinuxErrorException(errno))
{
    /// <summary>The errno of the failed call.</summary>
    public Errno Errno { get; } = errno;
}

public static partial class GvxSdk
{
    // Go: rootUpperOptions. The memory guard limits the root upper tmpfs.
    internal static GetFilesystemOptions RootUpperOptions() => new()
    {
        Data = "",
        InternalData = new Gvx.Sentry.Fsimpl.Tmpfs.FilesystemOpts { DisableDefaultSizeLimit = true },
    };

    /// <summary>A path operation rooted and started at root (Go: vfs.PathOperation{Root: root, Start: root, Path: makeFPath(p)}).</summary>
    internal static PathOperation Pop(VirtualDentry root, string p, bool follow = false)
    {
        byte[] b = Encoding.UTF8.GetBytes(p);
        return new PathOperation { Root = root, Start = root, Path = Gvx.Fspath.Path.Parse(b), FollowFinalSymlink = follow };
    }

    private static Errno Check(Errno e) => e;

    /// <summary>
    /// Registers the file system types and devices of the guest kernel (Go:
    /// registerKernelVFS). erofs and hostfs take a host resource as their
    /// source, so mount(2) cannot create them.
    /// </summary>
    internal static void RegisterKernelVFS(VirtualFilesystem vfsObj, InetNamespace? rootNetNS)
    {
        var user = new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true };
        vfsObj.MustRegisterFilesystemType("erofs", new Gvx.Sentry.Fsimpl.Erofs.FilesystemType(), new RegisterFilesystemTypeOptions { GoByPointer = false });
        vfsObj.MustRegisterFilesystemType("overlay", new Gvx.Sentry.Fsimpl.Overlay.FilesystemType(), new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true, GoByPointer = false });
        vfsObj.MustRegisterFilesystemType("tmpfs", new Gvx.Sentry.Fsimpl.Tmpfs.FilesystemType(), user);
        // Go registers proc and sysfs by value, and mqfs by pointer.
        var userByValue = new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true, GoByPointer = false };
        vfsObj.MustRegisterFilesystemType("proc", new Gvx.Sentry.Fsimpl.Proc.FilesystemType(), userByValue);
        vfsObj.MustRegisterFilesystemType("sysfs", new Gvx.Sentry.Fsimpl.Sys.FilesystemType(), userByValue);
        vfsObj.MustRegisterFilesystemType(Gvx.Sentry.Fsimpl.Sys.BPFFilesystemType.BPFName, new Gvx.Sentry.Fsimpl.Sys.BPFFilesystemType(), user);
        vfsObj.MustRegisterFilesystemType("devtmpfs", new Gvx.Sentry.Fsimpl.Dev.FilesystemType(), user);
        vfsObj.MustRegisterFilesystemType("devpts", new Gvx.Sentry.Fsimpl.Devpts.FilesystemType(), user);
        vfsObj.MustRegisterFilesystemType("cgroup2", new Gvx.Sentry.Fsimpl.Cgroup2fs.FilesystemType(), user);
        vfsObj.MustRegisterFilesystemType(MqfsPkg.Name, new Gvx.Sentry.Fsimpl.Mqfs.FilesystemType(), new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true, GoByPointer = true });
        vfsObj.MustRegisterFilesystemType(FusePkg.Name, new Gvx.Sentry.Fsimpl.Fuse.FilesystemType(), user);
        vfsObj.MustRegisterFilesystemType(HostfsWorkspace.Name, new Gvx.Sentry.Fsimpl.Hostfs.FilesystemType(), new RegisterFilesystemTypeOptions { AllowUserList = true });
        vfsObj.MustRegisterFilesystemType(Ext4Pkg.Name, new Gvx.Sentry.Fsimpl.Ext4lite.FilesystemType(), user);
        if (Ext4Pkg.Name != "ext4lite")
        {
            vfsObj.MustRegisterFilesystemType("ext4lite", new Gvx.Sentry.Fsimpl.Ext4lite.FilesystemType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
        }

        Gvx.Sentry.Devices.Memdev.Memdev.Register(vfsObj);
        Gvx.Sentry.Devices.Memdev.Memdev.RegisterKmsg(vfsObj);
        Gvx.Sentry.Devices.Ttydev.Ttydev.Register(vfsObj);
        FusePkg.Register(vfsObj);
        if (rootNetNS is null || Gvx.Sentry.Devices.Tundev.Tundev.IsNetTunSupported(rootNetNS.Stack()))
        {
            Gvx.Sentry.Devices.Tundev.Tundev.Register(vfsObj);
        }
    }

    /// <summary>
    /// Returns a file of the guest root up to maxBytes, or null when it does
    /// not exist (Go: readGuestFile). A longer file is truncated.
    /// </summary>
    internal static byte[]? ReadGuestFile(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string guestPath, int maxBytes)
    {
        PathOperation pop = Pop(root, guestPath, true);
        var oopts = new OpenOptions { Flags = Linux.O_RDONLY };
        Errno err = vfsObj.OpenAt(sctx, creds, ref pop, ref oopts, out FileDescription? fd);
        if (err != Errno.NOERRNO)
        {
            if (err == Errno.ENOENT)
            {
                return null;
            }
            throw new GuestVfsException($"gvx: open guest file {guestPath}: {err.Message()}", err);
        }
        try
        {
            var buf = new List<byte>(4096);
            byte[] chunk = new byte[4096];
            while (buf.Count < maxBytes)
            {
                int want = Math.Min(chunk.Length, maxBytes - buf.Count);
                byte[] part = want == chunk.Length ? chunk : new byte[want];
                Errno rerr = fd!.Read(sctx, IOSequence.OfBytes(part), default, out long n);
                for (int i = 0; i < n; i++)
                {
                    buf.Add(part[i]);
                }
                if (rerr != Errno.NOERRNO || n == 0)
                {
                    break;
                }
            }
            return [.. buf];
        }
        finally
        {
            fd!.DecRef(sctx);
        }
    }

    /// <summary>Writes data to a file and creates it when it is missing (Go: vfsWriteFile).</summary>
    internal static void VfsWriteFile(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string guestPath, byte[] data, ushort mode) =>
        VfsWriteFileLinks(sctx, vfsObj, creds, root, guestPath, data, mode, false);

    /// <summary>
    /// Writes data to a file; with followFinalLink, a final symbolic link is
    /// followed as open(2) does (Go: vfsWriteFileLinks). Throws with the bare
    /// errno text, which callers wrap.
    /// </summary>
    internal static void VfsWriteFileLinks(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string guestPath, byte[] data, ushort mode, bool followFinalLink)
    {
        string dir = Gvx.GoPath.Dir(guestPath);
        if (dir != "/" && dir != ".")
        {
            VfsEnsureDirAll(sctx, vfsObj, creds, root, dir, 0x1ED /* 0755 */);
        }
        PathOperation pop = Pop(root, guestPath, followFinalLink);
        var oopts = new OpenOptions { Flags = Linux.O_WRONLY | Linux.O_CREAT | Linux.O_TRUNC, Mode = new FileMode(mode) };
        Errno err = vfsObj.OpenAt(sctx, creds, ref pop, ref oopts, out FileDescription? fd);
        if (err != Errno.NOERRNO)
        {
            throw new GuestVfsException(err.Message(), err);
        }
        try
        {
            if (data.Length == 0)
            {
                return;
            }
            err = fd!.Write(sctx, IOSequence.OfBytes(data), default, out long n);
            if (err != Errno.NOERRNO)
            {
                throw new GuestVfsException(err.Message(), err);
            }
            if (n != data.Length)
            {
                throw new GvxException($"short write: {n} of {data.Length} bytes");
            }
        }
        finally
        {
            fd!.DecRef(sctx);
        }
    }

    // Go: ensureGuestFileIfAbsent.
    internal static void EnsureGuestFileIfAbsent(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string guestPath, byte[] data, ushort mode)
    {
        PathOperation pop = Pop(root, guestPath, true);
        if (vfsObj.StatAt(sctx, creds, ref pop, new StatOptions { Mask = Linux.STATX_SIZE }, out Statx st) == Errno.NOERRNO && st.Size > 0)
        {
            return;
        }
        VfsWriteFile(sctx, vfsObj, creds, root, guestPath, data, mode);
    }

    /// <summary>
    /// Creates dirPath and its missing parents; an existing component must be
    /// a directory (Go: vfsEnsureDirAll). Throws with Go's unwrapped text.
    /// </summary>
    internal static void VfsEnsureDirAll(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string dirPath, ushort mode)
    {
        string cleaned = Gvx.GoPath.Clean("/" + (dirPath.StartsWith('/') ? dirPath[1..] : dirPath));
        if (cleaned == "/")
        {
            return;
        }
        string cur = "";
        foreach (string p in cleaned[1..].Split('/'))
        {
            cur += "/" + p;
            PathOperation pop = Pop(root, cur, true);
            Errno err = vfsObj.StatAt(sctx, creds, ref pop, new StatOptions { Mask = Linux.STATX_TYPE }, out Statx st);
            if (err == Errno.NOERRNO)
            {
                if ((st.Mode & Linux.S_IFMT) != Linux.S_IFDIR)
                {
                    throw new GuestVfsException($"{cur}: {Errno.ENOTDIR.Message()}", Errno.ENOTDIR);
                }
                continue;
            }
            if (err != Errno.ENOENT)
            {
                throw new GuestVfsException($"stat {cur}: {err.Message()}", err);
            }
            PathOperation mkPop = Pop(root, cur);
            var mopts = new MkdirOptions { Mode = new FileMode(mode) };
            err = vfsObj.MkdirAt(sctx, creds, ref mkPop, ref mopts);
            if (err != Errno.NOERRNO)
            {
                throw new GuestVfsException($"mkdir {cur}: {err.Message()}", err);
            }
        }
    }

    /// <summary>
    /// Creates an empty regular file at guestPath and its missing parents; an
    /// existing regular file stays (Go: vfsEnsureEmptyFile).
    /// </summary>
    internal static void VfsEnsureEmptyFile(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string guestPath, ushort mode)
    {
        VfsEnsureDirAll(sctx, vfsObj, creds, root, Gvx.GoPath.Dir(guestPath), 0x1ED /* 0755 */);
        PathOperation pop = Pop(root, guestPath);
        Errno err = vfsObj.StatAt(sctx, creds, ref pop, new StatOptions { Mask = Linux.STATX_TYPE }, out Statx st);
        if (err == Errno.NOERRNO)
        {
            if ((st.Mode & Linux.S_IFMT) != Linux.S_IFREG)
            {
                throw new GvxException($"{guestPath}: not a regular file");
            }
            return;
        }
        if (err != Errno.ENOENT)
        {
            throw new GuestVfsException($"stat {guestPath}: {err.Message()}", err);
        }
        pop = Pop(root, guestPath);
        var oopts = new OpenOptions { Flags = Linux.O_WRONLY | Linux.O_CREAT | Linux.O_EXCL, Mode = new FileMode(mode) };
        err = vfsObj.OpenAt(sctx, creds, ref pop, ref oopts, out FileDescription? fd);
        if (err != Errno.NOERRNO)
        {
            throw new GuestVfsException($"create {guestPath}: {err.Message()}", err);
        }
        fd!.DecRef(sctx);
    }

    /// <summary>
    /// Returns the absolute guest path that execve(2) would run for cmd (Go:
    /// resolveGuestExecutable). Relative paths and PATH entries resolve from
    /// workDir through the VFS.
    /// </summary>
    internal static string ResolveGuestExecutable(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string cmd, string workDir, IReadOnlyList<string>? envv)
    {
        VirtualDentry wd = root;
        bool wdOwned = false;
        Errno wdErr = Errno.NOERRNO;
        if (workDir.Length != 0)
        {
            PathOperation wdPop = Pop(root, workDir, true);
            Errno err = vfsObj.GetDentryAt(sctx, creds, ref wdPop, new GetDentryOptions(), out VirtualDentry resolvedWD);
            if (err != Errno.NOERRNO)
            {
                wdErr = err;
            }
            else
            {
                var stPop = new PathOperation { Root = root, Start = resolvedWD };
                err = vfsObj.StatAt(sctx, creds, ref stPop, new StatOptions { Mask = Linux.STATX_TYPE }, out Statx st);
                if (err != Errno.NOERRNO)
                {
                    resolvedWD.DecRef(sctx);
                    wdErr = err;
                }
                else if ((st.Mode & Linux.S_IFMT) != Linux.S_IFDIR)
                {
                    resolvedWD.DecRef(sctx);
                    wdErr = Errno.ENOTDIR;
                }
                else
                {
                    wd = resolvedWD;
                    wdOwned = true;
                }
            }
        }
        try
        {
            if (cmd.Contains('/'))
            {
                if (ResolveCandidate(sctx, vfsObj, creds, root, wd, wdErr, cmd) is { } resolved)
                {
                    return resolved;
                }
                if (!cmd.StartsWith('/'))
                {
                    if (wdErr != Errno.NOERRNO)
                    {
                        throw new GvxException($"gvx: executable {GoText.Quote(cmd)} not found in guest rootfs (working directory {GoText.Quote(workDir)}: {wdErr.Message()})");
                    }
                    throw new GvxException($"gvx: executable {GoText.Quote(cmd)} not found in guest rootfs from working directory {GoText.Quote(workDir.Length == 0 ? "/" : workDir)}");
                }
                throw new GvxException($"gvx: executable {GoText.Quote(cmd)} not found in guest rootfs");
            }
            string pathEnv = DefaultPath;
            foreach (string kv in envv ?? [])
            {
                if (kv.StartsWith("PATH=", StringComparison.Ordinal) && kv.Length > 5)
                {
                    pathEnv = kv[5..];
                    break;
                }
            }
            foreach (string dir in pathEnv.Split(':'))
            {
                string candidate = JoinPathCandidate(dir, cmd);
                if (ResolveCandidate(sctx, vfsObj, creds, root, wd, wdErr, candidate) is { } resolved)
                {
                    return resolved;
                }
            }
            throw new GvxException($"gvx: executable {GoText.Quote(cmd)} not found in PATH ({pathEnv})");
        }
        finally
        {
            if (wdOwned)
            {
                wd.DecRef(sctx);
            }
        }
    }

    // The resolveCandidate closure of resolveGuestExecutable.
    private static string? ResolveCandidate(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, VirtualDentry wd, Errno wdErr, string candidate)
    {
        if (candidate.Length == 0)
        {
            return null;
        }
        byte[] b = Encoding.UTF8.GetBytes(candidate);
        Gvx.Fspath.Path fp = Gvx.Fspath.Path.Parse(b);
        VirtualDentry start = root;
        if (!fp.Absolute)
        {
            if (wdErr != Errno.NOERRNO)
            {
                return null;
            }
            start = wd;
        }
        var statPop = new PathOperation { Root = root, Start = start, Path = fp, FollowFinalSymlink = true };
        Errno err = vfsObj.StatAt(sctx, creds, ref statPop, new StatOptions { Mask = Linux.STATX_TYPE }, out Statx st);
        if (err != Errno.NOERRNO || (st.Mode & Linux.S_IFMT) != Linux.S_IFREG)
        {
            return null;
        }
        if (fp.Absolute)
        {
            return candidate;
        }
        // Keep the final symlink name so that $0, AT_EXECFN, and comm show the
        // invoked link path.
        var dentryPop = new PathOperation { Root = root, Start = start, Path = Gvx.Fspath.Path.Parse(b), FollowFinalSymlink = false };
        err = vfsObj.GetDentryAt(sctx, creds, ref dentryPop, new GetDentryOptions(), out VirtualDentry vd);
        if (err != Errno.NOERRNO)
        {
            return null;
        }
        try
        {
            err = vfsObj.PathnameReachable(sctx, root, vd, out ByteString abs);
            if (err != Errno.NOERRNO || abs.Length == 0 || vd.Dentry.IsDead())
            {
                return null;
            }
            return abs.ToString();
        }
        finally
        {
            vd.DecRef(sctx);
        }
    }

    /// <summary>Joins a PATH entry and a bare command without collapsing ".." (Go: joinPathCandidate).</summary>
    internal static string JoinPathCandidate(string dir, string cmd)
    {
        if (dir.Length == 0)
        {
            return cmd;
        }
        return dir.EndsWith('/') ? dir + cmd : dir + "/" + cmd;
    }

    /// <summary>The mount data of a tmpfs mount; zero keeps the default limit (Go: tmpfsMountData).</summary>
    internal static string TmpfsMountData(long sizeBytes) => sizeBytes == 0 ? "mode=1777" : $"size={sizeBytes},mode=1777";

    // Go: releaseVirtualDentries.
    private static void ReleaseVirtualDentries(IContext sctx, List<VirtualDentry> dentries)
    {
        foreach (VirtualDentry vd in dentries)
        {
            vd.DecRef(sctx);
        }
    }

    // Go: createDefaultGuestDirs.
    internal static void CreateDefaultGuestDirs(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, bool preserveRootMode)
    {
        // The tmpfs of the guest writes has mode 01777, and the overlay shows
        // it as the mode of "/". Images use 0755.
        if (!preserveRootMode)
        {
            PathOperation pop = Pop(root, "/");
            Errno err = vfsObj.SetStatAt(sctx, creds, ref pop, new SetStatOptions { Stat = new Statx { Mask = Linux.STATX_MODE, Mode = 0x1ED } });
            if (err != Errno.NOERRNO)
            {
                throw new GuestVfsException($"gvx: set the mode of the guest root: {err.Message()}", err);
            }
        }
        foreach (string dir in (string[])["/proc", "/sys", "/dev", "/etc", "/root", "/workspace", "/bin", "/usr/bin"])
        {
            EnsureDir(sctx, vfsObj, creds, root, dir, 0x1ED);
        }
        // Programs expect a sticky, world-writable /tmp. An image that has one keeps it.
        EnsureDir(sctx, vfsObj, creds, root, "/tmp", 0x3FF /* 01777 */);
    }

    // vfsEnsureDirAll wrapped as "gvx: create guest directory %s: %w".
    private static void EnsureDir(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string dir, ushort mode)
    {
        try
        {
            VfsEnsureDirAll(sctx, vfsObj, creds, root, dir, mode);
        }
        catch (GvxException e)
        {
            throw GvxErrors.Errorf($"gvx: create guest directory {dir}: {e.Message}", e);
        }
    }

    /// <summary>Creates dirPath under root, or clears it when it exists (Go: ensureEmptyDir).</summary>
    internal static Errno EnsureEmptyDir(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string dirPath)
    {
        PathOperation pop = Pop(root, dirPath);
        var mopts = new MkdirOptions { Mode = new FileMode(0x1ED) };
        Errno err = vfsObj.MkdirAt(sctx, creds, ref pop, ref mopts);
        if (err == Errno.NOERRNO)
        {
            return Errno.NOERRNO;
        }
        if (err != Errno.EEXIST)
        {
            return err;
        }
        return ClearDirContents(sctx, vfsObj, creds, root, dirPath);
    }

    // Go: clearDirContents.
    private static Errno ClearDirContents(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string dirPath)
    {
        PathOperation pop = Pop(root, dirPath);
        var oopts = new OpenOptions { Flags = (uint)(Linux.O_RDONLY | Linux.O_DIRECTORY) };
        Errno err = vfsObj.OpenAt(sctx, creds, ref pop, ref oopts, out FileDescription? fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var children = new List<(string Name, bool IsDir)>();
        Errno iterErr = fd!.IterDirents(sctx, new IterDirentsCallbackFunc(d =>
        {
            string name = d.Name.ToString();
            if (name is "." or "..")
            {
                return Errno.NOERRNO;
            }
            children.Add((name, d.Type == Linux.DT_DIR));
            return Errno.NOERRNO;
        }));
        fd.DecRef(sctx);
        if (iterErr != Errno.NOERRNO)
        {
            return iterErr;
        }
        foreach (var (name, isDir) in children)
        {
            string childPath = Gvx.GoPath.Join(dirPath, name);
            if (isDir)
            {
                err = ClearDirContents(sctx, vfsObj, creds, root, childPath);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                PathOperation c = Pop(root, childPath);
                err = vfsObj.RmdirAt(sctx, creds, ref c);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                continue;
            }
            PathOperation u = Pop(root, childPath);
            err = vfsObj.UnlinkAt(sctx, creds, ref u);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        return Errno.NOERRNO;
    }
}

public sealed partial class Sandbox
{
    // Mounts a sub file system that the Sentry creates from the host
    // configuration (the mountSubfs closure of setupKernelSubmountsAndFiles).
    private delegate void MountSubfs(string target, string fsName, MountOptions opts);

    /// <summary>
    /// Creates the mount namespace of the guest: a read-only, locked tmpfs
    /// root, with the guest root file system mounted on top of it (Go:
    /// buildKernelRootMountNamespace).
    /// </summary>
    private MountNamespace BuildKernelRootMountNamespace(IContext sctx, KernelT k, Credentials creds)
    {
        VirtualFilesystem vfsObj = k.VFS();
        Errno err = vfsObj.NewMountNamespace(sctx, creds, "rootfs", "tmpfs", new MountOptions { ReadOnly = true, Locked = true, GetFilesystemOptions = new GetFilesystemOptions { Data = "" } }, k, out MountNamespace? mntns);
        if (err != Errno.NOERRNO)
        {
            throw new GuestVfsException($"gvx: create guest mount namespace: {err.Message()}", err);
        }
        VfsMount rootMnt;
        try
        {
            rootMnt = MountGuestRoot(VfsPkg.WithMountNamespace(sctx, mntns!), vfsObj, creds);
        }
        catch
        {
            mntns!.DecRef(sctx);
            throw;
        }
        try
        {
            VirtualDentry nsRoot = mntns!.Root(sctx);
            try
            {
                var target = new PathOperation { Root = nsRoot, Start = nsRoot };
                err = vfsObj.ConnectMountAt(sctx, creds, rootMnt, ref target);
                if (err != Errno.NOERRNO)
                {
                    mntns.DecRef(sctx);
                    throw new GuestVfsException($"gvx: mount the guest root file system: {err.Message()}", err);
                }
            }
            finally
            {
                nsRoot.DecRef(sctx);
            }
        }
        finally
        {
            rootMnt.DecRef(sctx);
        }
        return mntns;
    }

    /// <summary>
    /// Creates the disconnected root mount of the guest: an overlay of a tmpfs
    /// upper layer on the EROFS layers, or a plain tmpfs without an image (Go:
    /// mountGuestRoot).
    /// </summary>
    private VfsMount MountGuestRoot(IContext sctx, VirtualFilesystem vfsObj, Credentials creds)
    {
        Errno err;
        if (_layerHandles.Count == 0)
        {
            if (_rootVolume is not null)
            {
                throw GvxSdk.InvalidConfig("RootVolume requires OCI image layers");
            }
            err = vfsObj.MountDisconnected(sctx, creds, "", "tmpfs", new MountOptions { GetFilesystemOptions = GvxSdk.RootUpperOptions() }, out VfsMount? tmnt);
            if (err != Errno.NOERRNO)
            {
                throw new GuestVfsException($"gvx: create tmpfs root: {err.Message()}", err);
            }
            return tmnt!;
        }

        // The EROFS layers are the root disk of the guest. Its reads show in
        // /proc/diskstats as vda, and the root overlay reports its numbers.
        var rootStats = BlockdevPkg.NewStats(null);
        var disks = BlockdevPkg.Of(vfsObj);
        if (!disks.TryAdd(new Gvx.Sentry.Blockdev.Options
        {
            Stats = rootStats,
            SectorsCount = _layerBytes / (ulong)Gvx.Sentry.Blockdev.Blockdev.SectorSize,
            ReadOnly = true,
        }, out Gvx.Sentry.Blockdev.Device? rootDisk))
        {
            throw new GvxException($"gvx: add the root disk: {BlockdevPkg.ErrFullText}");
        }
        bool mounted = false;
        try
        {
            List<VirtualDentry> lowerRoots = MountEROFSLowerLayers(sctx, vfsObj, creds, rootStats);
            try
            {
                VirtualDentry upperRoot;
                if (_rootVolume is not null)
                {
                    upperRoot = GvxSdk.PrepareExt4UpperOverlay(sctx, vfsObj, creds, _rootVolume, GvxSdk.RootVolumeUniqueID, out bool upperExisting);
                    _rootUpperExisting = upperExisting;
                }
                else
                {
                    err = new Gvx.Sentry.Fsimpl.Tmpfs.FilesystemType().GetFilesystem(sctx, vfsObj, creds, "", GvxSdk.RootUpperOptions(), out Filesystem? upperFS, out Dentry? upperRootDentry);
                    if (err != Errno.NOERRNO)
                    {
                        throw new GuestVfsException($"gvx: create tmpfs upper layer: {err.Message()}", err);
                    }
                    VfsMount upperMnt = vfsObj.NewDisconnectedMount(upperFS!, upperRootDentry, default);
                    upperFS!.DecRef(sctx);
                    upperRoot = new VirtualDentry(upperMnt, upperRootDentry);
                }
                try
                {
                    err = vfsObj.MountDisconnected(sctx, creds, "overlay", "overlay", new MountOptions
                    {
                        GetFilesystemOptions = new GetFilesystemOptions
                        {
                            Data = "",
                            InternalData = new Gvx.Sentry.Fsimpl.Overlay.FilesystemOptions
                            {
                                UpperRoot = upperRoot,
                                LowerRoots = [.. lowerRoots],
                                DirDevMajor = rootDisk!.Major,
                                DirDevMinor = rootDisk.Minor,
                            },
                        },
                    }, out VfsMount? mnt);
                    if (err != Errno.NOERRNO)
                    {
                        throw new GuestVfsException($"gvx: create overlay root: {err.Message()}", err);
                    }
                    mounted = true;
                    return mnt!;
                }
                finally
                {
                    upperRoot.DecRef(sctx);
                }
            }
            finally
            {
                GvxSdk.ReleaseVirtualDentriesPublic(sctx, lowerRoots);
            }
        }
        finally
        {
            if (!mounted)
            {
                disks.Remove(rootDisk!);
            }
        }
    }

    /// <summary>Mounts each EROFS layer from top to bottom (Go: mountEROFSLowerLayers).</summary>
    private List<VirtualDentry> MountEROFSLowerLayers(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, Gvx.Sentry.Blockdev.Stats rootStats)
    {
        var lowerRoots = new List<VirtualDentry>(_layerHandles.Count);
        for (int i = _layerHandles.Count - 1; i >= 0; i--)
        {
            int dupFD = Gvx.Interop.Posix.Dup((int)_layerHandles[i].SafeFileHandle.DangerousGetHandle());
            if (dupFD < 0)
            {
                GvxSdk.ReleaseVirtualDentriesPublic(sctx, lowerRoots);
                Errno derr = Gvx.Host.HostErrno.FromResult(dupFD);
                throw new GvxException($"gvx: dup EROFS layer handle: {derr.Message()}");
            }
            Gvx.Interop.Posix.Fcntl(dupFD, 2 /* F_SETFD */, 1 /* FD_CLOEXEC */);
            string digest = i < _layerDigests.Count ? _layerDigests[i] : "";
            Errno err;
            Filesystem? fs;
            Dentry? rootDentry;
            try
            {
                err = new Gvx.Sentry.Fsimpl.Erofs.FilesystemType().GetFilesystem(sctx, vfsObj, creds, "", new GetFilesystemOptions
                {
                    Data = $"ifd={dupFD}",
                    InternalData = new Gvx.Sentry.Fsimpl.Erofs.InternalFilesystemOptions
                    {
                        UniqueID = GvxSdk.EROFSUniqueID("/", i, digest),
                        BlockStats = rootStats,
                    },
                }, out fs, out rootDentry);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                GvxSdk.ReleaseVirtualDentriesPublic(sctx, lowerRoots);
                throw GvxErrors.Errorf($"gvx: mount EROFS layer {i}: {e.Message}", e);
            }
            if (err != Errno.NOERRNO)
            {
                GvxSdk.ReleaseVirtualDentriesPublic(sctx, lowerRoots);
                throw new GuestVfsException($"gvx: mount EROFS layer {i}: {err.Message()}", err);
            }
            VfsMount mnt = vfsObj.NewDisconnectedMount(fs!, rootDentry, new MountOptions { ReadOnly = true });
            fs!.DecRef(sctx);
            lowerRoots.Add(new VirtualDentry(mnt, rootDentry));
        }
        return lowerRoots;
    }

    /// <summary>
    /// Creates the default directories, the standard sub file systems, the
    /// /etc files, and the user mounts (Go: setupKernelSubmountsAndFiles).
    /// </summary>
    private void SetupKernelSubmountsAndFiles(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root)
    {
        GvxSdk.CreateDefaultGuestDirs(sctx, vfsObj, creds, root, _rootUpperExisting);
        void MountSub(string target, string fsName, MountOptions opts)
        {
            PathOperation pop = GvxSdk.Pop(root, target);
            // The Sentry creates these mounts from the host configuration.
            opts.GetFilesystemOptions.InternalMount = true;
            opts.GetFilesystemOptions.Data ??= "";
            // MountAt returns the mount without a reference for the caller.
            Errno err = vfsObj.MountAt(sctx, creds, "", ref pop, fsName, opts, out _);
            if (err != Errno.NOERRNO)
            {
                throw new GuestVfsException($"gvx: mount {fsName} at {target}: {err.Message()}", err);
            }
        }
        MountStandardSubfilesystems(sctx, vfsObj, creds, root, MountSub);
        PopulateDefaultEtcFiles(sctx, vfsObj, creds, root, _guestResolvConf);
        WriteGuestHostFiles(sctx, vfsObj, creds, root);
        InstallHostCACerts(sctx, vfsObj, creds, root);
        InstallProxyTrust(sctx, vfsObj, creds, root);
        MountImageVolumes(sctx, vfsObj, creds, root);

        var sharedRO = new Dictionary<Ext4Volume, SharedExt4FS>(ReferenceEqualityComparer.Instance);
        try
        {
            // _mounts is ordered by increasing path depth.
            foreach (SandboxMount m in _mounts)
            {
                MountUserMount(sctx, vfsObj, creds, root, m, MountSub, sharedRO);
            }
        }
        finally
        {
            foreach (SharedExt4FS entry in sharedRO.Values)
            {
                entry.Root.DecRef(sctx);
                entry.Fs.DecRef(sctx);
            }
        }

        if (_cfg.ReadOnlyRoot)
        {
            Errno err = vfsObj.SetMountReadOnly(root.Mount, true);
            if (err != Errno.NOERRNO)
            {
                throw new GuestVfsException($"gvx: mount the root read-only: {err.Message()}", err);
            }
        }
    }

    // Go: mountStandardSubfilesystems.
    private void MountStandardSubfilesystems(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, MountSubfs mountSubfs)
    {
        static MountOptions DataOpts(string data) => new() { GetFilesystemOptions = new GetFilesystemOptions { Data = data } };
        mountSubfs("/proc", "proc", DataOpts(""));
        MountOptions sysOpts = DataOpts("");
        if (ExtSysfsInternalData() is { } idata)
        {
            sysOpts.GetFilesystemOptions.InternalData = idata;
        }
        mountSubfs("/sys", "sysfs", sysOpts);
        // Attach extensions once per kernel right before devtmpfs mounts, so
        // character devices registered in AttachKernel appear in /dev.
        AttachKernelExtensions(CancellationToken.None, vfsObj);
        mountSubfs("/dev", "devtmpfs", DataOpts(""));
        try
        {
            GvxSdk.VfsEnsureDirAll(sctx, vfsObj, creds, root, "/dev/pts", 0x1ED);
        }
        catch (GvxException e)
        {
            throw GvxErrors.Errorf($"gvx: create guest directory /dev/pts: {e.Message}", e);
        }
        try
        {
            GvxSdk.VfsEnsureDirAll(sctx, vfsObj, creds, root, "/dev/shm", 0x3FF);
        }
        catch (GvxException e)
        {
            throw GvxErrors.Errorf($"gvx: create guest directory /dev/shm: {e.Message}", e);
        }
        mountSubfs("/dev/pts", "devpts", DataOpts("ptmxmode=0666,mode=0620"));
        mountSubfs("/dev/shm", "tmpfs", DataOpts(""));
        // Docker mounts the cgroup2 hierarchy of a private cgroup namespace at
        // /sys/fs/cgroup.
        mountSubfs("/sys/fs/cgroup", "cgroup2", DataOpts(""));
        try
        {
            GvxSdk.VfsEnsureDirAll(sctx, vfsObj, creds, root, "/dev/mqueue", 0x3FF);
        }
        catch (GvxException e)
        {
            throw GvxErrors.Errorf($"gvx: create guest directory /dev/mqueue: {e.Message}", e);
        }
        mountSubfs("/dev/mqueue", MqfsPkg.Name, DataOpts(""));
    }

    /// <summary>
    /// Creates the mount point of m and mounts it there: hostfs for a bind
    /// mount or a hostfs volume, the Sentry tmpfs for a tmpfs mount (Go:
    /// mountUserMount).
    /// </summary>
    private void MountUserMount(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, SandboxMount m, MountSubfs mountSubfs, Dictionary<Ext4Volume, SharedExt4FS> sharedRO)
    {
        ushort dirMode = m.Mount.Kind == MountKind.Tmpfs ? (ushort)0x3FF : (ushort)0x1ED;
        if (m.HostFile)
        {
            try
            {
                GvxSdk.VfsEnsureEmptyFile(sctx, vfsObj, creds, root, m.Mount.GuestPath, 0x1A4);
            }
            catch (GvxException e)
            {
                throw GvxErrors.Errorf($"gvx: create guest file {m.Mount.GuestPath}: {e.Message}", e);
            }
        }
        else
        {
            try
            {
                GvxSdk.VfsEnsureDirAll(sctx, vfsObj, creds, root, m.Mount.GuestPath, dirMode);
            }
            catch (GvxException e)
            {
                throw GvxErrors.Errorf($"gvx: create guest directory {m.Mount.GuestPath}: {e.Message}", e);
            }
        }
        if (m.Mount.Kind == MountKind.Tmpfs)
        {
            mountSubfs(m.Mount.GuestPath, "tmpfs", new MountOptions
            {
                ReadOnly = m.Mount.ReadOnly,
                GetFilesystemOptions = new GetFilesystemOptions { Data = GvxSdk.TmpfsMountData(m.Mount.TmpfsSizeBytes) },
            });
            return;
        }
        if (m.Mount.Kind == MountKind.Overlay)
        {
            MountOverlayUserMount(sctx, vfsObj, creds, m, mountSubfs, sharedRO);
            return;
        }
        if (m.Volume is not null)
        {
            if (m.Mount.ReadOnly)
            {
                SharedExt4FS entry;
                try
                {
                    entry = GvxSdk.EnsureSharedExt4ReadOnly(sctx, vfsObj, creds, m.Volume, m.Mount.GuestPath, sharedRO);
                }
                catch (GuestVfsException e)
                {
                    throw new GuestVfsException($"gvx: mount read-only volume at {m.Mount.GuestPath}: {e.Errno.Message()}", e.Errno);
                }
                VfsMount mnt = vfsObj.NewDisconnectedMount(entry.Fs, entry.Root, new MountOptions { ReadOnly = true });
                try
                {
                    PathOperation pop = GvxSdk.Pop(root, m.Mount.GuestPath);
                    Errno cerr = vfsObj.ConnectMountAt(sctx, creds, mnt, ref pop);
                    if (cerr != Errno.NOERRNO)
                    {
                        throw new GuestVfsException($"gvx: connect read-only volume at {m.Mount.GuestPath}: {cerr.Message()}", cerr);
                    }
                }
                finally
                {
                    mnt.DecRef(sctx);
                }
                return;
            }
            mountSubfs(m.Mount.GuestPath, Ext4Pkg.Name, new MountOptions
            {
                ReadOnly = false,
                GetFilesystemOptions = new GetFilesystemOptions
                {
                    Data = "",
                    InternalData = new Gvx.Sentry.Fsimpl.Ext4lite.InternalFilesystemOptions { Volume = m.Volume, UniqueID = m.Mount.GuestPath },
                },
            });
            return;
        }
        mountSubfs(m.Mount.GuestPath, HostfsWorkspace.Name, new MountOptions
        {
            ReadOnly = m.Workspace!.ReadOnly(),
            GetFilesystemOptions = new GetFilesystemOptions
            {
                Data = "",
                InternalData = new Gvx.Sentry.Fsimpl.Hostfs.InternalFilesystemOptions { Workspace = m.Workspace, UniqueID = HostfsUniqueID(m.Mount.GuestPath) },
            },
        });
    }

    // The unique ID of a hostfs mount, the key of its workspace in a
    // restore (Go: checkpoint.ResourceID{cmp.Or(cfg.Name, "gvx-default"), path}).
    internal Gvx.Sentry.Checkpoint.ResourceID HostfsUniqueID(string path) => new(_cfg.Name.Length == 0 ? "gvx-default" : _cfg.Name, path);

    // Go: mountOverlayUserMount. The lower is a read-only host directory or
    // ext4lite volume; the upper is a tmpfs or a persistent ext4lite volume.
    private void MountOverlayUserMount(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, SandboxMount m, MountSubfs mountSubfs, Dictionary<Ext4Volume, SharedExt4FS> sharedRO)
    {
        Errno err;
        VirtualDentry lowerVD;
        if (m.Workspace is not null)
        {
            err = new Gvx.Sentry.Fsimpl.Hostfs.FilesystemType().GetFilesystem(sctx, vfsObj, creds, "", new GetFilesystemOptions
            {
                InternalMount = true,
                Data = "",
                InternalData = new Gvx.Sentry.Fsimpl.Hostfs.InternalFilesystemOptions { Workspace = m.Workspace, UniqueID = HostfsUniqueID(GvxSdk.OverlayLowerUniqueID(m.Mount.GuestPath)) },
            }, out Filesystem? lowerFS, out Dentry? lowerRootDentry);
            if (err != Errno.NOERRNO)
            {
                throw new GuestVfsException($"gvx: mount overlay lower host directory for {m.Mount.GuestPath}: {err.Message()}", err);
            }
            VfsMount lowerMnt = vfsObj.NewDisconnectedMount(lowerFS!, lowerRootDentry, new MountOptions { ReadOnly = true });
            lowerFS!.DecRef(sctx);
            lowerVD = new VirtualDentry(lowerMnt, lowerRootDentry);
        }
        else
        {
            SharedExt4FS lowerEntry;
            try
            {
                lowerEntry = GvxSdk.EnsureSharedExt4ReadOnly(sctx, vfsObj, creds, m.Volume!, GvxSdk.OverlayLowerUniqueID(m.Mount.GuestPath), sharedRO);
            }
            catch (GuestVfsException e)
            {
                throw new GuestVfsException($"gvx: mount overlay lower volume for {m.Mount.GuestPath}: {e.Errno.Message()}", e.Errno);
            }
            VfsMount lowerMnt = vfsObj.NewDisconnectedMount(lowerEntry.Fs, lowerEntry.Root, new MountOptions { ReadOnly = true });
            lowerEntry.Root.IncRef();
            lowerVD = new VirtualDentry(lowerMnt, lowerEntry.Root);
        }
        try
        {
            VirtualDentry upperVD;
            bool initFromLower;
            if (m.UpperVolume is not null)
            {
                upperVD = GvxSdk.PrepareExt4UpperOverlay(sctx, vfsObj, creds, m.UpperVolume, GvxSdk.OverlayUpperUniqueID(m.Mount.GuestPath), out bool upperExisting);
                initFromLower = !upperExisting;
            }
            else
            {
                err = new Gvx.Sentry.Fsimpl.Tmpfs.FilesystemType().GetFilesystem(sctx, vfsObj, creds, "", new GetFilesystemOptions { Data = GvxSdk.TmpfsMountData(m.Mount.TmpfsSizeBytes) }, out Filesystem? upperFS, out Dentry? upperRootDentry);
                if (err != Errno.NOERRNO)
                {
                    throw new GuestVfsException($"gvx: create overlay tmpfs upper for {m.Mount.GuestPath}: {err.Message()}", err);
                }
                VfsMount upperMnt = vfsObj.NewDisconnectedMount(upperFS!, upperRootDentry, default);
                upperFS!.DecRef(sctx);
                upperVD = new VirtualDentry(upperMnt, upperRootDentry);
                initFromLower = true;
            }
            try
            {
                PathOperation lowerPop = GvxSdk.Pop(lowerVD, "/");
                if (initFromLower && vfsObj.StatAt(sctx, creds, ref lowerPop, new StatOptions { Mask = Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID }, out Statx st) == Errno.NOERRNO)
                {
                    PathOperation upperPop = GvxSdk.Pop(upperVD, "/");
                    _ = vfsObj.SetStatAt(sctx, creds, ref upperPop, new SetStatOptions
                    {
                        Stat = new Statx
                        {
                            Mask = Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID,
                            Mode = (ushort)(st.Mode & 0xFFF),
                            UID = st.UID,
                            GID = st.GID,
                        },
                    });
                }
                mountSubfs(m.Mount.GuestPath, "overlay", new MountOptions
                {
                    ReadOnly = m.Mount.ReadOnly,
                    GetFilesystemOptions = new GetFilesystemOptions
                    {
                        Data = "",
                        InternalData = new Gvx.Sentry.Fsimpl.Overlay.FilesystemOptions
                        {
                            UpperRoot = upperVD,
                            LowerRoots = [lowerVD],
                            Scratch = m.Mount.Scratch,
                        },
                    },
                });
            }
            finally
            {
                upperVD.DecRef(sctx);
            }
        }
        finally
        {
            lowerVD.DecRef(sctx);
        }
    }
}

/// <summary>A read-only ext4lite file system that several mounts share (Go: sharedExt4FS).</summary>
internal readonly record struct SharedExt4FS(Filesystem Fs, Dentry Root);

public static partial class GvxSdk
{
    // Go: ensureSharedExt4ReadOnly. Throws a GuestVfsException with the bare errno text.
    internal static SharedExt4FS EnsureSharedExt4ReadOnly(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, Ext4Volume vol, string uniqueID, Dictionary<Ext4Volume, SharedExt4FS> shared)
    {
        if (shared.TryGetValue(vol, out SharedExt4FS entry))
        {
            return entry;
        }
        Errno err = new Gvx.Sentry.Fsimpl.Ext4lite.FilesystemType().GetFilesystem(sctx, vfsObj, creds, "", new GetFilesystemOptions
        {
            Data = "",
            InternalData = new Gvx.Sentry.Fsimpl.Ext4lite.InternalFilesystemOptions { Volume = vol, UniqueID = uniqueID },
        }, out Filesystem? fs, out Dentry? rootDentry);
        if (err != Errno.NOERRNO)
        {
            throw new GuestVfsException(err.Message(), err);
        }
        entry = new SharedExt4FS(fs!, rootDentry!);
        shared[vol] = entry;
        return entry;
    }

    /// <summary>
    /// Mounts vol, prepares the upper directory and an empty work directory
    /// in it, and returns a disconnected mount rooted at the upper directory
    /// (Go: prepareExt4UpperOverlay).
    /// </summary>
    internal static VirtualDentry PrepareExt4UpperOverlay(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, Ext4Volume vol, string uniqueID, out bool upperExisting)
    {
        Errno err = new Gvx.Sentry.Fsimpl.Ext4lite.FilesystemType().GetFilesystem(sctx, vfsObj, creds, "", new GetFilesystemOptions
        {
            Data = "",
            InternalData = new Gvx.Sentry.Fsimpl.Ext4lite.InternalFilesystemOptions { Volume = vol, UniqueID = uniqueID },
        }, out Filesystem? ext4FS, out Dentry? ext4RootDentry);
        if (err != Errno.NOERRNO)
        {
            throw new GuestVfsException($"gvx: mount overlay upper volume {GoText.Quote(uniqueID)}: {err.Message()}", err);
        }
        VfsMount ext4Mnt = vfsObj.NewDisconnectedMount(ext4FS!, ext4RootDentry, default);
        ext4FS!.DecRef(sctx);
        var ext4Root = new VirtualDentry(ext4Mnt, ext4RootDentry);
        try
        {
            PathOperation upperPop = Pop(ext4Root, "/upper");
            var gopts = new GetDentryOptions { CheckSearchable = true };
            err = vfsObj.GetDentryAt(sctx, creds, ref upperPop, gopts, out VirtualDentry upperVD);
            upperExisting = true;
            if (err == Errno.ENOENT)
            {
                upperExisting = false;
                var mopts = new MkdirOptions { Mode = new FileMode(0x1ED) };
                upperPop = Pop(ext4Root, "/upper");
                Errno mkErr = vfsObj.MkdirAt(sctx, creds, ref upperPop, ref mopts);
                if (mkErr != Errno.NOERRNO)
                {
                    throw new GuestVfsException($"gvx: create overlay upper directory: {mkErr.Message()}", mkErr);
                }
                upperPop = Pop(ext4Root, "/upper");
                err = vfsObj.GetDentryAt(sctx, creds, ref upperPop, gopts, out upperVD);
            }
            if (err != Errno.NOERRNO)
            {
                throw new GuestVfsException($"gvx: open overlay upper directory: {err.Message()}", err);
            }
            try
            {
                Errno werr = EnsureEmptyDir(sctx, vfsObj, creds, ext4Root, "/work");
                if (werr != Errno.NOERRNO)
                {
                    throw new GuestVfsException($"gvx: prepare overlay work directory: {werr.Message()}", werr);
                }
                Dentry upperDentry = upperVD.Dentry!;
                VfsMount upperMnt = vfsObj.NewDisconnectedMount(ext4FS, upperDentry, default);
                upperDentry.IncRef();
                return new VirtualDentry(upperMnt, upperDentry);
            }
            finally
            {
                upperVD.DecRef(sctx);
            }
        }
        finally
        {
            ext4Root.DecRef(sctx);
        }
    }

    internal static void ReleaseVirtualDentriesPublic(IContext sctx, List<VirtualDentry> dentries) => ReleaseVirtualDentries(sctx, dentries);
}
