// Port of pkg/sentry/fsimpl/dev/dev.go: the filesystem for /dev, a tmpfs
// populated with device files and the symlinks userspace creates.
//
// Errors that Go builds with fmt.Errorf are thrown as VfsException with
// Go's message.

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using FileMode = Gvx.Abi.FileMode;
using TmpfsOpts = Gvx.Sentry.Fsimpl.Tmpfs.FilesystemOpts;
using TmpfsPkg = Gvx.Sentry.Fsimpl.Tmpfs.Tmpfs;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Sentry.Fsimpl.Dev;

/// <summary>Data passed to the dev filesystem through GetFilesystemOptions.InternalData (Go InternalData).</summary>
public sealed class InternalData
{
    /// <summary>The mode to create the /dev/shm directory with, if not null.</summary>
    public ushort? ShmMode;
}

/// <summary>The dev filesystem type (Go dev.FilesystemType).</summary>
public sealed class FilesystemType : IFilesystemType
{
    public string Name() => Dev.Name;

    public void Release(IContext ctx)
    {
    }

    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? fs, out VfsDentry? root)
    {
        fs = null;
        root = null;
        var mopts = new MountOptions
        {
            GetFilesystemOptions = new GetFilesystemOptions
            {
                Data = "mode=0755", // opts from drivers/base/devtmpfs.c:devtmpfs_init()
                InternalData = new TmpfsOpts { FilesystemType = this },
            },
        };
        Errno err = vfsObj.NewMountNamespace(ctx, creds, source, TmpfsPkg.Name, mopts, null, out MountNamespace? mntns);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            VirtualDentry r = mntns!.Root(ctx);
            try
            {
                // If not provided, the zero value is fine.
                ushort? shmMode = (opts.InternalData as InternalData)?.ShmMode;
                Dev.UserspaceInit(ctx, vfsObj, creds, r, shmMode);
                err = vfsObj.ForEachDevice((pathname, kind, major, minor, perms) =>
                {
                    if (pathname.Length == 0)
                    {
                        return Errno.NOERRNO;
                    }
                    uint mode = perms;
                    mode |= kind switch
                    {
                        DeviceKind.CharDevice => (uint)Linux.S_IFCHR,
                        DeviceKind.BlockDevice => (uint)Linux.S_IFBLK,
                        _ => throw new InvalidOperationException(string.Create(CultureInfo.InvariantCulture, $"invalid DeviceKind: {kind.String()}")),
                    };
                    Dev.CreateDeviceFile(ctx, vfsObj, creds, r, pathname, major, minor, new FileMode((ushort)mode), null, null);
                    return Errno.NOERRNO;
                });
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                r.Mount.Filesystem().IncRef();
                r.Dentry.IncRef();
                fs = r.Mount.Filesystem();
                root = r.Dentry;
                return Errno.NOERRNO;
            }
            finally
            {
                r.DecRef(ctx);
            }
        }
        finally
        {
            mntns!.DecRef(ctx);
        }
    }
}

/// <summary>Package-level functions of dev.</summary>
public static class Dev
{
    /// <summary>The dev filesystem name.</summary>
    public const string Name = "dev";

    private static PathOperation PathOperationAt(VirtualDentry root, string pathname) => new()
    {
        Root = root,
        Start = root,
        Path = Fspath.Path.Parse(System.Text.Encoding.UTF8.GetBytes(pathname)),
    };

    private static string Q(string s) => GoText.Quote(s);

    private static string MessageOf(Errno err) => err.Message();

    /// <summary>
    /// Creates a device special file at pathname from root, with its parent
    /// directories and its /dev/{char,block}/major:minor symlink (Go
    /// CreateDeviceFile). Throws VfsException with Go's message on failure.
    /// </summary>
    public static void CreateDeviceFile(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string pathname, uint major, uint minor, FileMode mode, uint? uid, uint? gid)
    {
        // Create any parent directories. See
        // devtmpfs.c:handle_create()=>create_path().
        string parent = GoPath.Dir(pathname);
        var mkdirOpts = new MkdirOptions { Mode = new FileMode(0x1ED /* 0755 */) };
        Errno err;
        try
        {
            err = vfsObj.MkdirAllAt(ctx, parent, root, creds, ref mkdirOpts, true);
        }
        catch (VfsException e)
        {
            throw new VfsException($"failed to create device parent directory {Q(parent)}: {e.Message}", e.Errno);
        }
        if (err != Errno.NOERRNO)
        {
            throw new VfsException($"failed to create device parent directory {Q(parent)}: {MessageOf(err)}", err);
        }
        bool created = true;
        byte[] pathBytes = System.Text.Encoding.UTF8.GetBytes(pathname);
        var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(pathBytes) };
        err = vfsObj.MknodAt(ctx, creds, ref pop, new MknodOptions { Mode = mode, DevMajor = major, DevMinor = minor });
        if (err != Errno.NOERRNO)
        {
            if (err == Errno.EEXIST)
            {
                // EEXIST is silently ignored; compare
                // opencontainers/runc:libcontainer/rootfs_linux.go:createDeviceNode().
                created = false;
            }
            else
            {
                throw new VfsException($"failed to create device file at {Q(pathname)}: {MessageOf(err)}", err);
            }
        }
        if (created && (uid is not null || gid is not null))
        {
            var opts = new SetStatOptions();
            if (uid is uint u)
            {
                opts.Stat.Mask |= Linux.STATX_UID;
                opts.Stat.UID = u;
            }
            if (gid is uint g)
            {
                opts.Stat.Mask |= Linux.STATX_GID;
                opts.Stat.GID = g;
            }
            pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(pathBytes) };
            err = vfsObj.SetStatAt(ctx, creds, ref pop, opts);
            if (err != Errno.NOERRNO)
            {
                throw new VfsException($"failed to set UID/GID for device file {Q(pathname)}: {MessageOf(err)}", err);
            }
        }
        CreateDeviceNumberSymlink(ctx, vfsObj, creds, root, pathname, major, minor, mode);
    }

    // CreateDeviceNumberSymlink creates a /dev/{char,block}/<major>:<minor>
    // symlink to the device file at pathname. On Linux, udev maintains these
    // symlinks for the device nodes it manages (systemd: src/udev/udev-node.c).
    private static void CreateDeviceNumberSymlink(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string pathname, uint major, uint minor, FileMode mode)
    {
        string subdir;
        switch (mode.FileType().Value)
        {
            case Linux.S_IFCHR:
                subdir = "char";
                break;
            case Linux.S_IFBLK:
                subdir = "block";
                break;
            default:
                return;
        }
        // pathname is relative to the devtmpfs root, or absolute (with a
        // /dev/ prefix) when root is a container root.
        string prefix = "";
        string relPath = pathname;
        if (GoPath.IsAbs(pathname))
        {
            const string devDir = "/dev/";
            if (!pathname.StartsWith(devDir, StringComparison.Ordinal))
            {
                // udev only manages device nodes under /dev.
                return;
            }
            prefix = devDir;
            relPath = pathname[devDir.Length..];
        }
        string linkDir = prefix + subdir;
        var mkdirOpts = new MkdirOptions { Mode = new FileMode(0x1ED /* 0755 */) };
        Errno err;
        try
        {
            err = vfsObj.MkdirAllAt(ctx, linkDir, root, creds, ref mkdirOpts, true);
        }
        catch (VfsException e)
        {
            throw new VfsException($"failed to create directory {Q(linkDir)}: {e.Message}", e.Errno);
        }
        if (err != Errno.NOERRNO)
        {
            throw new VfsException($"failed to create directory {Q(linkDir)}: {MessageOf(err)}", err);
        }
        string linkPath = string.Create(CultureInfo.InvariantCulture, $"{linkDir}/{major}:{minor}");
        string target = "../" + relPath;
        PathOperation pop = PathOperationAt(root, linkPath);
        err = vfsObj.SymlinkAt(ctx, creds, ref pop, ByteString.FromString(target));
        if (err != Errno.NOERRNO && err != Errno.EEXIST)
        {
            throw new VfsException($"failed to create symlink {Q(linkPath)} => {Q(target)}: {MessageOf(err)}", err);
        }
    }

    private static readonly (string Source, string Target)[] s_symlinks =
    [
        // systemd: src/shared/dev-setup.c:dev_setup()
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
        // /proc/kcore is not implemented.

        // Linux implements /dev/ptmx as a device node, but advises container
        // implementations to create /dev/ptmx as a symlink to pts/ptmx
        // (Documentation/filesystems/devpts.txt). Systemd follows this advice
        // (src/nspawn/nspawn.c:setup_pts()), while LXC tries to create a bind
        // mount and falls back to a symlink (src/lxc/conf.c:lxc_setup_devpts()).
        ("ptmx", "pts/ptmx"),
    ];

    /// <summary>
    /// Creates the symlinks and mount points that userspace creates in a
    /// Linux devtmpfs. It does not create mounts.
    /// </summary>
    internal static void UserspaceInit(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, ushort? shmMode)
    {
        foreach ((string source, string target) in s_symlinks)
        {
            PathOperation pop = PathOperationAt(root, source);
            Errno err = vfsObj.SymlinkAt(ctx, creds, ref pop, ByteString.FromString(target));
            if (err != Errno.NOERRNO)
            {
                throw new VfsException($"failed to create symlink {Q(source)} => {Q(target)}: {MessageOf(err)}", err);
            }
        }

        // systemd: src/core/mount-setup.c:mount_table
        foreach (string dir in (ReadOnlySpan<string>)["shm", "pts"])
        {
            // "The access mode here doesn't really matter too much, since the
            // mounted file system will take precedence anyway"
            //   - systemd: src/core/mount-setup.c:mount_one()
            ushort accessMode = 0x1ED; // 0755
            if (shmMode is ushort m && dir == "shm")
            {
                accessMode = m;
            }
            PathOperation pop = PathOperationAt(root, dir);
            var opts = new MkdirOptions { Mode = new FileMode(accessMode) };
            Errno err = vfsObj.MkdirAt(ctx, creds, ref pop, ref opts);
            if (err != Errno.NOERRNO)
            {
                throw new VfsException($"failed to create directory {Q(dir)}: {MessageOf(err)}", err);
            }
        }
    }
}
