// Port of pkg/sentry/fsimpl/overlay/overlay.go, dirdev_xplat.go,
// mountopts_xplat.go, upper_xplat.go, and save_restore.go: the filesystem
// type, mount options, and the filesystem object.
//
// Lock order (as in Go):
//
//	DirectoryFD.Mu / RegularFileFD.Mu
//		Filesystem.RenameMu
//			Dentry.DirMu
//		    Dentry.CopyMu
//		      Filesystem.DevMu
//		      Dentry.MapsMu
//		        Dentry.DataMu
//		      Filesystem.AncestryMu
//
// Locking DirMu of several dentries requires parents before children, with
// RenameMu held to keep that relationship stable. Go keeps lockdep subclasses
// per stacking depth; the port uses plain locks. Landlock is not ported in
// the port's VFS, so the Landlock slots, the Landlock domain check in
// GetFilesystem, and ShareLandlockObject are omitted. TarUpperLayer and the
// stateify hooks are not ported.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using FileMode = Gvx.Abi.FileMode;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;
using SyncLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Overlay;

/// <summary>Package-level functions and constants of overlay.</summary>
public static class Overlay
{
    /// <summary>The default filesystem name (Go overlay.Name).</summary>
    public const string Name = "overlay";

    /// <summary>
    /// Creates a whiteout at pop, a character device with device number 0
    /// (Go CreateWhiteout). pop's parent directory must be copied up.
    /// </summary>
    public static Errno CreateWhiteout(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, ref PathOperation pop)
    {
        (ushort major, uint minor) = Linux.DecodeDeviceID((uint)Linux.WHITEOUT_DEV);
        return vfsObj.MknodAt(ctx, creds, ref pop, new MknodOptions
        {
            Mode = new FileMode((ushort)(Linux.S_IFCHR | Linux.WHITEOUT_MODE)),
            DevMajor = major,
            DevMinor = minor,
        });
    }

    /// <summary>Reports whether d is an overlay dentry that was copied up (Go IsCopiedUp).</summary>
    public static bool IsCopiedUp(VfsDentry d) => d.Impl() is Dentry od && od.IsCopiedUp();

    /// <summary>Reports whether d is an overlay dentry on a lower layer (Go IsOnLower).</summary>
    public static bool IsOnLower(VfsDentry d) => d.Impl() is Dentry od && od.IsOnLower();

    /// <summary>
    /// Returns the upper layer root of fs, with a reference, if fs is an
    /// overlay with an upper layer (Go UpperRoot).
    /// </summary>
    public static bool UpperRoot(VfsFilesystem? fs, out VirtualDentry vd)
    {
        vd = default;
        if (fs?.Impl() is not Filesystem ovfs || !ovfs.Opts.UpperRoot.Ok())
        {
            return false;
        }
        ovfs.Opts.UpperRoot.IncRef();
        vd = ovfs.Opts.UpperRoot;
        return true;
    }

    /// <summary>
    /// Drains the unused dentry cache of an overlay, as Go's PrepareSave
    /// does. Returns false if fs is not an overlay.
    /// </summary>
    public static bool PrepareSave(IContext ctx, VfsFilesystem fs)
    {
        if (fs.Impl() is not Filesystem ovfs)
        {
            return false;
        }
        ovfs.DrainUnusedDentries(ctx, false);
        return true;
    }

    // The upper filesystem types that mounts through the mount syscall accept
    // (Go userMountUpperFSNames).
    internal static bool IsUserMountUpperFS(string fsName) => fsName is "tmpfs" or "9p" or "ext4" or "hostfs";

    // Removes options that Linux accepts and gVisor ignores (Go
    // stripBenignMountOptions). Returns false with the first bad option.
    internal static bool StripBenignMountOptions(Dictionary<string, string> mopts, out string badKey, out string badVal)
    {
        badKey = "";
        badVal = "";
        foreach (string key in (string[])["index", "metacopy"])
        {
            if (!mopts.TryGetValue(key, out string? val))
            {
                continue;
            }
            if (val != "off")
            {
                (badKey, badVal) = (key, val);
                return false;
            }
            mopts.Remove(key);
        }
        if (mopts.TryGetValue("redirect_dir", out string? rd))
        {
            if (rd != "off" && rd != "nofollow")
            {
                (badKey, badVal) = ("redirect_dir", rd);
                return false;
            }
            mopts.Remove("redirect_dir");
        }
        if (mopts.TryGetValue("xino", out string? xino))
        {
            if (xino != "off" && xino != "auto")
            {
                (badKey, badVal) = ("xino", xino);
                return false;
            }
            mopts.Remove("xino");
        }
        if (mopts.TryGetValue("volatile", out string? vol))
        {
            if (vol != "")
            {
                (badKey, badVal) = ("volatile", vol);
                return false;
            }
            mopts.Remove("volatile");
        }
        return true;
    }
}

/// <summary>
/// Options passed as GetFilesystemOptions.InternalData (Go
/// FilesystemOptions). Callers ensure that the layer mounts have no submounts.
/// </summary>
public struct FilesystemOptions
{
    /// <summary>The root of the writable upper layer, if Ok().</summary>
    public VirtualDentry UpperRoot;

    /// <summary>The roots of the immutable lower layers.</summary>
    public VirtualDentry[]? LowerRoots;

    /// <summary>When DirDevMajor is not 0, the device number of directories.</summary>
    public uint DirDevMajor;

    /// <summary>See DirDevMajor.</summary>
    public uint DirDevMinor;

    /// <summary>
    /// Grants write permission on regular files and directories and ignores
    /// the sticky bit on removal, since writes stay in the upper layer.
    /// </summary>
    public bool Scratch;

    // Returns the device number of directories (Go dirDevice).
    internal readonly Errno DirDevice(VirtualFilesystem vfsObj, out uint major, out uint minor)
    {
        if (DirDevMajor != Linux.UNNAMED_MAJOR)
        {
            major = DirDevMajor;
            minor = DirDevMinor;
            return Errno.NOERRNO;
        }
        major = Linux.UNNAMED_MAJOR;
        return vfsObj.GetAnonBlockDevMinor(out minor);
    }
}

/// <summary>The overlay filesystem type (Go overlay.FilesystemType).</summary>
public sealed partial class FilesystemType : IFilesystemType
{
    /// <inheritdoc/>
    public string Name() => Overlay.Name;

    /// <inheritdoc/>
    public void Release(IContext ctx)
    {
    }

    /// <inheritdoc/>
    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? fsOut, out VfsDentry? rootOut)
    {
        fsOut = null;
        rootOut = null;
        // The layers of an overlay that a Landlock-restricted task creates
        // would escape its domain, so such tasks may not create overlays.
        if (creds.LandlockDomain is not null)
        {
            return Errno.EPERM;
        }
        Dictionary<string, string> mopts = VfsFns.GenericParseMountOptions(opts.Data ?? "");
        FilesystemOptions fsopts = default;
        if (opts.InternalData is not null)
        {
            if (opts.InternalData is not FilesystemOptions fo)
            {
                Log.Infof($"overlay.FilesystemType.GetFilesystem: GetFilesystemOptions.InternalData has type {opts.InternalData.GetType()}, wanted overlay.FilesystemOptions or nil");
                return Errno.EINVAL;
            }
            fsopts = fo;
        }
        VirtualDentry vfsroot = VfsFns.RootFromContext(ctx);
        VirtualDentry vfscwd = VfsFns.WorkingDirectoryFromContext(ctx);
        // References this call drops when it returns (Go's deferred DecRefs).
        var held = new List<VirtualDentry>();
        try
        {
            if (vfsroot.Ok())
            {
                held.Add(vfsroot);
            }
            if (vfscwd.Ok())
            {
                held.Add(vfscwd);
            }
            Errno err = ParseLayers(ctx, vfsObj, creds, opts, mopts, vfsroot, vfscwd, held, ref fsopts, out bool userXattr);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return Build(ctx, vfsObj, creds, fsopts, userXattr, out fsOut, out rootOut);
        }
        finally
        {
            for (int i = held.Count - 1; i >= 0; i--)
            {
                held[i].DecRef(ctx);
            }
        }
    }

    private Errno ParseLayers(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, GetFilesystemOptions opts, Dictionary<string, string> mopts,
        VirtualDentry vfsroot, VirtualDentry vfscwd, List<VirtualDentry> held, ref FilesystemOptions fsopts, out bool userXattr)
    {
        userXattr = mopts.TryGetValue("userxattr", out string? userXattrVal);
        if (userXattr && userXattrVal != "")
        {
            Log.Infof($"overlay.FilesystemType.GetFilesystem: userxattr option does not take a value but got {GoText.Quote(userXattrVal!)}");
            return Errno.EINVAL;
        }
        mopts.Remove("userxattr");

        if (mopts.TryGetValue("upperdir", out string? upperPathname))
        {
            if (fsopts.UpperRoot.Ok())
            {
                Log.Infof($"overlay.FilesystemType.GetFilesystem: both upperdir and FilesystemOptions.UpperRoot are specified");
                return Errno.EINVAL;
            }
            mopts.Remove("upperdir");
            // Linux overlayfs requires a workdir with upperdir; gVisor
            // ignores it, but creates "work" in it since Docker chowns it.
            if (mopts.TryGetValue("workdir", out string? workdir))
            {
                if (workdir.Length == 0)
                {
                    Log.Infof($"overlay.FilesystemType.GetFilesystem: workdir must not be empty");
                    return Errno.EINVAL;
                }
                byte[] workdirBytes = System.Text.Encoding.UTF8.GetBytes(workdir + "/work");
                Fspath.Path workdirPath = Fspath.Path.Parse(workdirBytes);
                Errno werr = ResolveStart(vfsroot, vfscwd, workdirPath.Absolute, out VirtualDentry workdirStart);
                if (werr != Errno.NOERRNO)
                {
                    Log.Infof($"overlay.FilesystemType.GetFilesystem: workdir {GoText.Quote(workdir)} is relative, but the mount has no working directory");
                    return werr;
                }
                var pop = new PathOperation { Root = vfsroot, Start = workdirStart, Path = workdirPath, FollowFinalSymlink = false };
                var mode = new MkdirOptions { Mode = new FileMode((ushort)Linux.ModeUserAll) };
                werr = vfsObj.MkdirAt(ctx, creds, ref pop, ref mode);
                if (werr != Errno.NOERRNO && werr != Errno.EEXIST)
                {
                    Log.Infof($"overlay.FilesystemType.GetFilesystem: failed to create {workdir}/work: {werr.Message()}");
                }
                mopts.Remove("workdir");
            }
            if (upperPathname.Length == 0)
            {
                Log.Infof($"overlay.FilesystemType.GetFilesystem: upperdir must not be empty");
                return Errno.EINVAL;
            }
            byte[] upperBytes = System.Text.Encoding.UTF8.GetBytes(upperPathname);
            Fspath.Path upperPath = Fspath.Path.Parse(upperBytes);
            Errno err = ResolveStart(vfsroot, vfscwd, upperPath.Absolute, out VirtualDentry upperStart);
            if (err != Errno.NOERRNO)
            {
                Log.Infof($"overlay.FilesystemType.GetFilesystem: upperdir {GoText.Quote(upperPathname)} is relative, but the mount has no working directory");
                return err;
            }
            var upop = new PathOperation { Root = vfsroot, Start = upperStart, Path = upperPath, FollowFinalSymlink = true };
            err = vfsObj.GetDentryAt(ctx, creds, ref upop, new GetDentryOptions { CheckSearchable = true }, out VirtualDentry upperRoot);
            if (err != Errno.NOERRNO)
            {
                Log.Infof($"overlay.FilesystemType.GetFilesystem: failed to resolve upperdir {GoText.Quote(upperPathname)}: {err.Message()}");
                return err;
            }
            // Only filesystems that support whiteouts and overlay xattrs can
            // be upper layers; mounts from the mount syscall are restricted.
            string upperFSName = upperRoot.Mount.Filesystem().FilesystemType().Name();
            if (!opts.InternalMount && !Overlay.IsUserMountUpperFS(upperFSName))
            {
                upperRoot.DecRef(ctx);
                return Errno.EINVAL;
            }
            if (upperFSName == "9p" && !userXattr)
            {
                // Neither the gofer nor the sentry may set trusted xattrs on
                // the host, so use user.overlay.* instead.
                Log.Infof($"overlay.FilesystemType.GetFilesystem: gofer filesystem used as overlay upper layer; enabling userxattr");
                userXattr = true;
            }
            err = ClonePrivateMount(ctx, vfsObj, creds, upperRoot, false, out VirtualDentry privateUpperRoot);
            upperRoot.DecRef(ctx);
            if (err != Errno.NOERRNO)
            {
                Log.Infof($"overlay.FilesystemType.GetFilesystem: failed to make private bind mount of upperdir {GoText.Quote(upperPathname)}: {err.Message()}");
                return err;
            }
            held.Add(privateUpperRoot);
            fsopts.UpperRoot = privateUpperRoot;
        }

        if (mopts.TryGetValue("lowerdir", out string? lowerPathnamesStr))
        {
            if (fsopts.LowerRoots is { Length: > 0 })
            {
                Log.Infof($"overlay.FilesystemType.GetFilesystem: both lowerdir and FilesystemOptions.LowerRoots are specified");
                return Errno.EINVAL;
            }
            mopts.Remove("lowerdir");
            var lowers = new List<VirtualDentry>();
            foreach (string lowerPathname in lowerPathnamesStr.Split(':'))
            {
                if (lowerPathname.Length == 0)
                {
                    Log.Infof($"overlay.FilesystemType.GetFilesystem: lowerdir must not contain an empty pathname");
                    return Errno.EINVAL;
                }
                byte[] lowerBytes = System.Text.Encoding.UTF8.GetBytes(lowerPathname);
                Fspath.Path lowerPath = Fspath.Path.Parse(lowerBytes);
                Errno err = ResolveStart(vfsroot, vfscwd, lowerPath.Absolute, out VirtualDentry lowerStart);
                if (err != Errno.NOERRNO)
                {
                    Log.Infof($"overlay.FilesystemType.GetFilesystem: lowerdir {GoText.Quote(lowerPathname)} is relative, but the mount has no working directory");
                    return err;
                }
                var lpop = new PathOperation { Root = vfsroot, Start = lowerStart, Path = lowerPath, FollowFinalSymlink = true };
                err = vfsObj.GetDentryAt(ctx, creds, ref lpop, new GetDentryOptions { CheckSearchable = true }, out VirtualDentry lowerRoot);
                if (err != Errno.NOERRNO)
                {
                    Log.Infof($"overlay.FilesystemType.GetFilesystem: failed to resolve lowerdir {GoText.Quote(lowerPathname)}: {err.Message()}");
                    return err;
                }
                err = ClonePrivateMount(ctx, vfsObj, creds, lowerRoot, true, out VirtualDentry privateLowerRoot);
                lowerRoot.DecRef(ctx);
                if (err != Errno.NOERRNO)
                {
                    Log.Infof($"overlay.FilesystemType.GetFilesystem: failed to make private bind mount of lowerdir {GoText.Quote(lowerPathname)}: {err.Message()}");
                    return err;
                }
                held.Add(privateLowerRoot);
                lowers.Add(privateLowerRoot);
            }
            fsopts.LowerRoots = [.. lowers];
        }

        if (!Overlay.StripBenignMountOptions(mopts, out string badKey, out string badVal))
        {
            Log.Infof($"overlay.FilesystemType.GetFilesystem: unsupported option {badKey}={GoText.Quote(badVal)}");
            return Errno.EINVAL;
        }
        if (mopts.Count != 0)
        {
            Log.Infof($"overlay.FilesystemType.GetFilesystem: unused options: {mopts.Count}");
            return Errno.EINVAL;
        }
        int nLower = fsopts.LowerRoots?.Length ?? 0;
        if (nLower == 0)
        {
            Log.Infof($"overlay.FilesystemType.GetFilesystem: at least one lower layer is required");
            return Errno.EINVAL;
        }
        if (nLower < 2 && !fsopts.UpperRoot.Ok())
        {
            Log.Infof($"overlay.FilesystemType.GetFilesystem: at least two lower layers are required when no upper layer is present");
            return Errno.EINVAL;
        }
        if (fsopts.Scratch && !fsopts.UpperRoot.Ok())
        {
            Log.Infof($"overlay.FilesystemType.GetFilesystem: scratch requires an upper layer");
            return Errno.EINVAL;
        }
        return Errno.NOERRNO;
    }

    private Errno Build(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, FilesystemOptions fsopts, bool userXattr, out VfsFilesystem? fsOut, out VfsDentry? rootOut)
    {
        fsOut = null;
        rootOut = null;
        VirtualDentry[] lowerRoots = fsopts.LowerRoots!;
        int stackDepth = ComputeStackDepth(fsopts);
        if (stackDepth > Linux.FILESYSTEM_MAX_STACK_DEPTH)
        {
            Log.Infof($"overlay.FilesystemType.GetFilesystem: stacking depth {stackDepth} exceeds maximum {Linux.FILESYSTEM_MAX_STACK_DEPTH}");
            return Errno.EINVAL;
        }
        const int maxLowerLayers = 500; // Linux: fs/overlay/super.c:OVL_MAX_STACK
        if (lowerRoots.Length > maxLowerLayers)
        {
            Log.Infof($"overlay.FilesystemType.GetFilesystem: {lowerRoots.Length} lower layers specified, maximum {maxLowerLayers}");
            return Errno.EINVAL;
        }

        // Allocate the directory device number; lower ones are allocated lazily.
        Errno err = fsopts.DirDevice(vfsObj, out uint dirDevMajor, out uint dirDevMinor);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        // Take the references that the filesystem holds.
        if (fsopts.UpperRoot.Ok())
        {
            fsopts.UpperRoot.IncRef();
        }
        foreach (VirtualDentry lowerRoot in lowerRoots)
        {
            lowerRoot.IncRef();
        }

        // Linux uses user.overlay.* with userxattr (fs/overlayfs/params.c).
        string xattrPrefix = (userXattr ? Linux.XATTR_USER_PREFIX : Linux.XATTR_TRUSTED_PREFIX) + "overlay.";
        var fs = new Filesystem(fsopts, creds.Fork(), xattrPrefix, dirDevMajor, dirDevMinor, stackDepth);
        fs.Vfsfs.Init(vfsObj, this, fs);

        // Configure the maximum name length, as Linux's ovl_check_namelen().
        if (fsopts.UpperRoot.Ok())
        {
            err = fs.UpdateMaxNameLen(ctx, creds, vfsObj, fsopts.UpperRoot);
            if (err != Errno.NOERRNO)
            {
                Log.Debugf($"overlay.FilesystemType.GetFilesystem: failed to StatFSAt on upper layer root: {err.Message()}");
            }
        }
        foreach (VirtualDentry lowerRoot in lowerRoots)
        {
            err = fs.UpdateMaxNameLen(ctx, creds, vfsObj, lowerRoot);
            if (err != Errno.NOERRNO)
            {
                Log.Debugf($"overlay.FilesystemType.GetFilesystem: failed to StatFSAt on lower layer root: {err.Message()}");
            }
        }

        // Probe overlay xattr support on the upper layer, as Linux's
        // ovl_make_workdir() does.
        if (fsopts.UpperRoot.Ok())
        {
            var pop = new PathOperation { Root = fsopts.UpperRoot, Start = fsopts.UpperRoot };
            err = vfsObj.SetXattrAt(ctx, creds, ref pop, new SetXattrOptions { Name = fs.XattrOpaque, Value = "0"u8.ToArray(), Flags = Linux.XATTR_CREATE });
            if (err == Errno.EEXIST)
            {
                // The upper root already has an opaque marker; leave it.
            }
            else if (err != Errno.NOERRNO)
            {
                Log.Debugf($"overlay.FilesystemType.GetFilesystem: failed to set xattr on upper layer root: {err.Message()}");
                fs.Noxattr = true;
                if (userXattr && (err == Errno.EPERM || err == Errno.EACCES))
                {
                    fs.NoxattrInconclusive = true;
                }
                if (err == Errno.EPERM && !userXattr)
                {
                    Log.Infof($"overlay.FilesystemType.GetFilesystem: try mounting with 'userxattr' option");
                }
            }
            else
            {
                var rpop = new PathOperation { Root = fsopts.UpperRoot, Start = fsopts.UpperRoot };
                vfsObj.RemoveXattrAt(ctx, creds, ref rpop, fs.XattrOpaque);
            }
        }

        // Construct the root dentry.
        Dentry root = fs.NewDentry();
        root.Refs = 1;
        if (fs.Opts.UpperRoot.Ok())
        {
            fs.Opts.UpperRoot.IncRef();
            root.CopiedUp = 1;
            root.UpperVD = fs.Opts.UpperRoot;
        }
        foreach (VirtualDentry lowerRoot in lowerRoots)
        {
            lowerRoot.IncRef();
            root.AppendLower(lowerRoot);
        }
        err = InitRoot(ctx, vfsObj, creds, fs, root);
        if (err != Errno.NOERRNO)
        {
            root.DecRef(ctx);
            fs.Vfsfs.DecRef(ctx);
            return err;
        }
        fsOut = fs.Vfsfs;
        rootOut = root.Vfsd;
        return Errno.NOERRNO;
    }

    private static Errno InitRoot(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, Filesystem fs, Dentry root)
    {
        VirtualDentry rootTopVD = root.TopLayer();
        // Metadata comes from the topmost layer. See Filesystem.LookupLocked.
        const uint rootStatMask = Linux.STATX_TYPE | Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_INO;
        var rootPop = new PathOperation { Root = rootTopVD, Start = rootTopVD };
        Errno err = vfsObj.StatAt(ctx, creds, ref rootPop, new StatOptions { Mask = rootStatMask }, out Statx rootStat);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        rootPop = new PathOperation { Root = rootTopVD, Start = rootTopVD };
        err = vfsObj.GetPosixACLAt(ctx, creds, ref rootPop, ACLType.AccessACL, out PosixACL? rootACL);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        rootPop = new PathOperation { Root = rootTopVD, Start = rootTopVD };
        err = vfsObj.GetPosixACLAt(ctx, creds, ref rootPop, ACLType.DefaultACL, out PosixACL? rootDefaultACL);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if ((rootStat.Mask & rootStatMask) != rootStatMask)
        {
            return Errno.EREMOTE;
        }
        if (Filesystem.IsWhiteout(rootStat))
        {
            Log.Infof($"overlay.FilesystemType.GetFilesystem: filesystem root is a whiteout");
            return Errno.EINVAL;
        }
        root.Mode = rootStat.Mode;
        root.AccessACL = rootACL;
        root.DefaultACL = rootDefaultACL;
        root.Uid = rootStat.UID;
        root.Gid = rootStat.GID;
        if ((rootStat.Mode & Linux.S_IFMT) == Linux.S_IFDIR)
        {
            root.DevMajor = fs.DirDevMajor;
            root.DevMinor = fs.DirDevMinor;
            // Copy-up never happens to roots, so the topmost layer's stat
            // can name the inode.
            var orig = new LayerDevNoAndIno(rootStat.DevMajor, rootStat.DevMinor, rootStat.Ino);
            root.Ino = fs.NewDirIno(orig);
            root.DirInoHash = orig;
        }
        else if (!root.UpperVD.Ok())
        {
            root.DevMajor = Linux.UNNAMED_MAJOR;
            err = fs.GetLowerDevMinor(rootStat.DevMajor, rootStat.DevMinor, out uint rootDevMinor);
            if (err != Errno.NOERRNO)
            {
                Log.Infof($"overlay.FilesystemType.GetFilesystem: failed to get device number for root: {err.Message()}");
                return err;
            }
            root.DevMinor = rootDevMinor;
            root.Ino = rootStat.Ino;
        }
        else
        {
            root.DevMajor = rootStat.DevMajor;
            root.DevMinor = rootStat.DevMinor;
            root.Ino = rootStat.Ino;
        }
        return Errno.NOERRNO;
    }

    private static int LayerStackDepth(VirtualDentry vd)
    {
        if (!vd.Ok())
        {
            return 0;
        }
        return vd.Mount.Filesystem().Impl() is Filesystem ovl ? ovl.StackDepth : 0;
    }

    private static int ComputeStackDepth(in FilesystemOptions opts)
    {
        int depth = LayerStackDepth(opts.UpperRoot);
        foreach (VirtualDentry lowerRoot in opts.LowerRoots!)
        {
            depth = Math.Max(depth, LayerStackDepth(lowerRoot));
        }
        return depth + 1;
    }

    // Returns where a pathname in the mount options resolves from (Go
    // resolveStart): the root for absolute paths, the working directory
    // otherwise. Relative paths without a working directory are rejected.
    private static Errno ResolveStart(VirtualDentry vfsroot, VirtualDentry vfscwd, bool absolute, out VirtualDentry start)
    {
        if (absolute)
        {
            start = vfsroot;
            return Errno.NOERRNO;
        }
        start = vfscwd;
        return vfscwd.Ok() ? Errno.NOERRNO : Errno.EINVAL;
    }

    // Returns the root of a new non-recursive bind mount of vd that belongs to
    // no namespace, with a reference (Go clonePrivateMount). Each layer is
    // then one mount and cannot cross into the overlay itself.
    private static Errno ClonePrivateMount(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry vd, bool forceReadOnly, out VirtualDentry result)
    {
        result = default;
        Errno err = vfsObj.CheckClonePrivateMount(ctx, creds, vd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Mount oldmnt = vd.Mount;
        MountOptions opts = oldmnt.Options();
        if (forceReadOnly)
        {
            opts.ReadOnly = true;
        }
        Mount newmnt = vfsObj.NewDisconnectedMount(oldmnt.Filesystem(), vd.Dentry, opts);
        // The returned VirtualDentry owns a reference on the dentry.
        vd.Dentry.IncRef();
        result = new VirtualDentry(newmnt, vd.Dentry);
        return Errno.NOERRNO;
    }
}

internal readonly record struct LayerDevNumber(uint Major, uint Minor);

internal readonly record struct LayerDevNoAndIno(uint Major, uint Minor, ulong Ino);

internal readonly record struct CreateCredsKey(KUID Uid, KGID Gid);

/// <summary>The overlay filesystem (Go overlay.filesystem).</summary>
internal sealed partial class Filesystem : IFilesystemImpl
{
    public readonly VfsFilesystem Vfsfs = new();

    // Immutable options.
    public readonly FilesystemOptions Opts;

    // A copy of the creator's credentials, used for layer accesses. Immutable.
    public readonly Credentials Creds;

    // The xattr key prefix for overlay metadata, and that prefix + "opaque".
    public readonly string XattrPrefix;
    public readonly string XattrOpaque;

    private readonly SyncLock _createCredsMu = new();
    private Dictionary<CreateCredsKey, Credentials>? _createCreds;

    public readonly uint DirDevMinor;
    public readonly uint DirDevMajor;

    // Overlay device minors of lower layer device numbers. Protected by DevMu.
    public RWMutex DevMu;
    private readonly Dictionary<LayerDevNumber, uint> _lowerDevMinors = [];

    // Serializes renames with other operations.
    public RWMutex RenameMu;

    // Additionally protects Dentry.Parent and Dentry.Name.
    public RWMutex AncestryMu;

    // Directory inode numbers by bottommost device and inode number.
    private readonly SyncLock _dirInoCacheMu = new();
    private readonly Dictionary<LayerDevNoAndIno, ulong> _dirInoCache = [];
    private ulong _lastDirIno;

    // Overlay metadata xattrs cannot be used on the upper layer. Protected by
    // RenameMu after mount. See Go's noxattr comment.
    public bool Noxattr;

    // Noxattr was set only because a userxattr probe was denied permission.
    public bool NoxattrInconclusive;

    public ulong MaxFilenameLen = Linux.NAME_MAX;

    // The dentries without references (Go unused, dentry_cache_xplat.go).
    internal readonly DentryCache Unused = new();

    // The 1-based stacking depth. Immutable.
    public readonly int StackDepth;

    public Filesystem(FilesystemOptions opts, Credentials creds, string xattrPrefix, uint dirDevMajor, uint dirDevMinor, int stackDepth)
    {
        Opts = opts;
        Creds = creds;
        XattrPrefix = xattrPrefix;
        XattrOpaque = xattrPrefix + "opaque";
        DirDevMajor = dirDevMajor;
        DirDevMinor = dirDevMinor;
        StackDepth = stackDepth;
    }

    /// <inheritdoc/>
    public void Release(IContext ctx)
    {
        EvictUnusedDentries(ctx);
        VirtualFilesystem vfsObj = Vfsfs.VirtualFilesystem();
        if (DirDevMajor == Linux.UNNAMED_MAJOR)
        {
            vfsObj.PutAnonBlockDevMinor(DirDevMinor);
        }
        foreach (uint lowerDevMinor in _lowerDevMinors.Values)
        {
            vfsObj.PutAnonBlockDevMinor(lowerDevMinor);
        }
        if (Opts.UpperRoot.Ok())
        {
            Opts.UpperRoot.DecRef(ctx);
        }
        foreach (VirtualDentry lowerRoot in Opts.LowerRoots!)
        {
            lowerRoot.DecRef(ctx);
        }
    }

    // Raises MaxFilenameLen to the layer's, as Linux's ovl_check_namelen().
    public Errno UpdateMaxNameLen(IContext ctx, Credentials creds, VirtualFilesystem vfsObj, VirtualDentry vd)
    {
        var pop = new PathOperation { Root = vd, Start = vd };
        Errno err = vfsObj.StatFSAt(ctx, creds, ref pop, out Statfs statfs);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (statfs.NameLength > MaxFilenameLen)
        {
            MaxFilenameLen = statfs.NameLength;
        }
        return Errno.NOERRNO;
    }

    // Statfs of the topmost layer root, as Linux's ovl_statfs().
    public Errno StatFS(IContext ctx, out Statfs fsstat)
    {
        VirtualDentry rootVD = Opts.UpperRoot.Ok() ? Opts.UpperRoot : Opts.LowerRoots![0];
        var pop = new PathOperation { Root = rootVD, Start = rootVD };
        Errno err = Vfsfs.VirtualFilesystem().StatFSAt(ctx, Creds, ref pop, out fsstat);
        if (err != Errno.NOERRNO)
        {
            fsstat = default;
            return err;
        }
        fsstat.Type = Linux.OVERLAYFS_SUPER_MAGIC;
        return Errno.NOERRNO;
    }

    public ulong NewDirIno(LayerDevNoAndIno orig)
    {
        lock (_dirInoCacheMu)
        {
            if (_dirInoCache.TryGetValue(orig, out ulong ino))
            {
                return ino;
            }
            ulong newIno = ++_lastDirIno;
            _dirInoCache[orig] = newIno;
            return newIno;
        }
    }

    public void ReleaseDirIno(LayerDevNoAndIno orig)
    {
        lock (_dirInoCacheMu)
        {
            _dirInoCache.Remove(orig);
        }
    }

    public Errno GetLowerDevMinor(uint layerMajor, uint layerMinor, out uint minor)
    {
        var orig = new LayerDevNumber(layerMajor, layerMinor);
        DevMu.RLock();
        bool found = _lowerDevMinors.TryGetValue(orig, out minor);
        DevMu.RUnlock();
        if (found)
        {
            return Errno.NOERRNO;
        }
        DevMu.Lock();
        try
        {
            if (_lowerDevMinors.TryGetValue(orig, out minor))
            {
                return Errno.NOERRNO;
            }
            Errno err = Vfsfs.VirtualFilesystem().GetAnonBlockDevMinor(out minor);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            _lowerDevMinors[orig] = minor;
            return Errno.NOERRNO;
        }
        finally
        {
            DevMu.Unlock();
        }
    }

    // Returns a new dentry with no references and no layers (Go newDentry).
    public Dentry NewDentry() => new(this);

    // Returns the credentials for creating a file in a directory (Go
    // dentry.credsForCreate): fs.Creds with the caller's fsuid and fsgid.
    public Credentials CredsForCreate(Dentry parent, Credentials creds, bool isSGIDSet)
    {
        var key = new CreateCredsKey(creds.FilesystemKUID, creds.FilesystemKGID);
        if (isSGIDSet)
        {
            key = key with { Gid = new KGID(parent.Gid) };
        }
        if (Creds.FilesystemKUID == key.Uid && Creds.FilesystemKGID == key.Gid)
        {
            return Creds;
        }
        lock (_createCredsMu)
        {
            _createCreds ??= [];
            if (!_createCreds.TryGetValue(key, out Credentials? newCreds))
            {
                newCreds = Creds.Fork();
                newCreds.FilesystemKUID = key.Uid;
                newCreds.FilesystemKGID = key.Gid;
                _createCreds[key] = newCreds;
            }
            return newCreds;
        }
    }

    // Upper layer I/O of a block-backed rootfs overlay with a tmpfs upper
    // layer is charged to the block device (Go shouldAccountUpperTmpfsIO).
    public bool ShouldAccountUpperTmpfsIO() =>
        DirDevMajor != Linux.UNNAMED_MAJOR && Opts.UpperRoot.Ok() &&
        Opts.UpperRoot.Mount.Filesystem().FilesystemType().Name() == "tmpfs";

    /// <inheritdoc/>
    public string MountOptions()
    {
        // The topmost layer's options.
        VirtualDentry vd = Opts.UpperRoot.Ok() ? Opts.UpperRoot : Opts.LowerRoots![0];
        return vd.Mount.Filesystem().Impl().MountOptions();
    }
}
