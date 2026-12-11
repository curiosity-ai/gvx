// Port of pkg/sentry/fsimpl/fuse/fusefs.go, register.go, and the
// filesystem hooks of save_restore.go.
//
// Filesystem save and restore is not ported in the VFS, so PrepareSave is a
// plain method that nothing calls yet.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Kernfs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Interop;
using FileMode = Gvx.Abi.FileMode;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KFilesystem = Gvx.Sentry.Fsimpl.Kernfs.Filesystem;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using KtimeFns = Gvx.Sentry.Ktime.Ktime;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsPkg = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Fuse;

/// <summary>Package members of fuse.</summary>
public static class Fuse
{
    /// <summary>The default filesystem name.</summary>
    public const string Name = "fuse";

    // maxActiveRequestsDefault bounds the active requests at any time.
    internal const ulong MaxActiveRequestsDefault = 10000;

    /// <summary>The upper bound of MaxBackground for servers without CAP_SYS_ADMIN. Not adjustable yet.</summary>
    public static ushort MaxUserBackgroundRequest = Connection.FuseDefaultMaxBackground;

    /// <summary>The upper bound of CongestionThreshold for servers without CAP_SYS_ADMIN. Not adjustable yet.</summary>
    public static ushort MaxUserCongestionThreshold = Connection.FuseDefaultCongestionThreshold;

    /// <summary>Registers the FUSE device with vfsObj (Go Register). Throws if the number is taken.</summary>
    public static void Register(VirtualFilesystem vfsObj) =>
        vfsObj.RegisterDevice(DeviceKind.CharDevice, Linux.MISC_MAJOR, Dev.FuseDevMinor, new FuseDevice(), new RegisterDeviceOptions
        {
            GroupName = "misc",
            Pathname = "fuse",
            FilePerms = 0x1B6, // 0666
        });

    /// <summary>Reports whether mode has a file type FUSE accepts (Go isValidType, Linux fuse_valid_type).</summary>
    internal static bool IsValidType(uint mode) => (mode & Linux.S_IFMT) switch
    {
        Linux.S_IFREG or Linux.S_IFDIR or Linux.S_IFLNK or Linux.S_IFCHR or Linux.S_IFBLK or Linux.S_IFIFO or Linux.S_IFSOCK => true,
        _ => false,
    };

    /// <summary>Parses the mount options (Go parseOptions).</summary>
    internal static Errno ParseOptions(IContext ctx, Credentials creds, string data, out FilesystemOptions? fsopts, out int fd)
    {
        fsopts = null;
        fd = 0;
        var o = new FilesystemOptions
        {
            Mopts = data,
            MaxActiveRequests = MaxActiveRequestsDefault,
            MaxRead = uint.MaxValue,
        };

        Dictionary<string, string> mopts = VfsPkg.GenericParseMountOptions(data);

        // Parse 'fd'.
        if (!mopts.Remove("fd", out string? deviceDescriptorStr))
        {
            Log.Warningf($"fusefs.FilesystemType.GetFilesystem: mandatory mount option fd missing");
            return Errno.EINVAL;
        }
        if (!GoText.TryParseInt(System.Text.Encoding.UTF8.GetBytes(deviceDescriptorStr), 10, out long deviceDescriptor, 32))
        {
            Log.Debugf($"fusefs.FilesystemType.GetFilesystem: invalid fd: {GoText.Quote(deviceDescriptorStr)}");
            return Errno.EINVAL;
        }

        // Parse 'user_id'.
        if (mopts.Remove("user_id", out string? uidStr))
        {
            if (!GoText.TryParseUint(System.Text.Encoding.UTF8.GetBytes(uidStr), 10, out ulong uid, 32))
            {
                Log.Warningf($"fusefs.parseOptions: invalid user_id: {uidStr}");
                return Errno.EINVAL;
            }
            KUID kuid = creds.UserNamespace.MapToKUID(new UID((uint)uid));
            if (!kuid.Ok())
            {
                Log.Warningf($"fusefs.parseOptions: unmapped uid: {uid}");
                return Errno.EINVAL;
            }
            o.Uid = kuid;
        }
        else
        {
            Log.Warningf($"fusefs.parseOptions: mandatory mount option user_id missing");
            return Errno.EINVAL;
        }

        // Parse 'group_id'.
        if (mopts.Remove("group_id", out string? gidStr))
        {
            if (!GoText.TryParseUint(System.Text.Encoding.UTF8.GetBytes(gidStr), 10, out ulong gid, 32))
            {
                Log.Warningf($"fusefs.parseOptions: invalid group_id: {gidStr}");
                return Errno.EINVAL;
            }
            KGID kgid = creds.UserNamespace.MapToKGID(new GID((uint)gid));
            if (!kgid.Ok())
            {
                Log.Warningf($"fusefs.parseOptions: unmapped gid: {gid}");
                return Errno.EINVAL;
            }
            o.Gid = kgid;
        }
        else
        {
            Log.Warningf($"fusefs.parseOptions: mandatory mount option group_id missing");
            return Errno.EINVAL;
        }

        // Parse 'rootmode'.
        if (mopts.Remove("rootmode", out string? modeStr))
        {
            if (!GoText.TryParseUint(System.Text.Encoding.UTF8.GetBytes(modeStr), 8, out ulong mode, 32))
            {
                Log.Warningf($"fusefs.parseOptions: invalid mode: {GoText.Quote(modeStr)}");
                return Errno.EINVAL;
            }
            o.RootMode = new FileMode((ushort)mode);
        }
        else
        {
            Log.Warningf($"fusefs.parseOptions: mandatory mount option rootmode missing");
            return Errno.EINVAL;
        }

        // Parse 'max_read'.
        if (mopts.Remove("max_read", out string? maxReadStr))
        {
            if (!GoText.TryParseUint(System.Text.Encoding.UTF8.GetBytes(maxReadStr), 10, out ulong maxRead, 32))
            {
                Log.Warningf($"fusefs.parseOptions: invalid max_read: {maxReadStr}");
                return Errno.EINVAL;
            }
            if (maxRead < Connection.FuseMinMaxRead)
            {
                maxRead = Connection.FuseMinMaxRead;
            }
            o.MaxRead = (uint)maxRead;
        }

        // Parse 'default_permissions'.
        if (mopts.Remove("default_permissions"))
        {
            o.DefaultPermissions = true;
        }

        // Parse 'allow_other'.
        if (mopts.Remove("allow_other"))
        {
            o.AllowOther = true;
        }

        // Check for unparsed options.
        if (mopts.Count != 0)
        {
            Log.Warningf($"fusefs.parseOptions: unsupported or unknown options: {mopts.Count}");
            return Errno.EINVAL;
        }

        fsopts = o;
        fd = (int)deviceDescriptor;
        return Errno.NOERRNO;
    }
}

/// <summary>The mount options of a FUSE filesystem (Go filesystemOptions).</summary>
internal sealed class FilesystemOptions
{
    /// <summary>The raw, unparsed mount options.</summary>
    public string Mopts = "";

    /// <summary>The mount owner.</summary>
    public KUID Uid;
    public KGID Gid;

    /// <summary>The file mode of the root.</summary>
    public FileMode RootMode;

    /// <summary>The maximum number of active requests; more block in Call.</summary>
    public ulong MaxActiveRequests;

    /// <summary>The "max_read" option, or uint.MaxValue.</summary>
    public uint MaxRead;

    /// <summary>The default_permissions option: standard Unix permission checks. Immutable after mount.</summary>
    public bool DefaultPermissions;

    /// <summary>The allow_other option: other users may call into the mount. Immutable after mount.</summary>
    public bool AllowOther;
}

/// <summary>The FUSE filesystem type (Go FilesystemType).</summary>
public sealed class FilesystemType : IFilesystemType
{
    /// <inheritdoc/>
    public string Name() => Fuse.Name;

    /// <inheritdoc/>
    public void Release(IContext ctx)
    {
    }

    /// <summary>
    /// Mounts a FUSE filesystem served through the /dev/fuse FD or the host
    /// FD named by the "fd" mount option (Go GetFilesystem).
    /// </summary>
    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? fs, out VfsDentry? root)
    {
        fs = null;
        root = null;
        Errno err = vfsObj.GetAnonBlockDevMinor(out uint devMinor);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        err = Fuse.ParseOptions(ctx, creds, opts.Data ?? "", out FilesystemOptions? fsopts, out int fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        KTask? kernelTask = KernelT.TaskFromContext(ctx);
        if (kernelTask is null)
        {
            Log.Warningf($"{Name()}.GetFilesystem: couldn't get kernel task from context");
            return Errno.EINVAL;
        }

        FileDescription? fuseFDGeneric = kernelTask.GetFile(fd);
        if (fuseFDGeneric is null)
        {
            return Errno.EINVAL;
        }
        try
        {
            if (fuseFDGeneric.Impl() is DeviceFD fuseFD)
            {
                return GetFilesystemDeviceFD(ctx, vfsObj, creds, kernelTask, fuseFD, devMinor, fsopts!, out fs, out root);
            }

            // A host FD: the file description (regular files, pipes) or the
            // dentry's inode (sockets) provides it.
            int rawHostFD = -1;
            if (fuseFDGeneric.Impl() is IHostFDProvider hfd)
            {
                rawHostFD = hfd.HostFD();
            }
            else if (fuseFDGeneric.Dentry() is { } d && d.Impl() is KDentry kd && kd.Inode() is IHostFDProvider ihfd)
            {
                rawHostFD = ihfd.HostFD();
            }
            if (rawHostFD == -1)
            {
                Log.Warningf($"{Name()}.GetFilesystem: fd is {fuseFDGeneric.Impl().GetType()}, not a FUSE device or host FD");
                return Errno.EINVAL;
            }
            return GetFilesystemHostFD(ctx, vfsObj, creds, kernelTask, rawHostFD, devMinor, fsopts!, out fs, out root);
        }
        finally
        {
            fuseFDGeneric.DecRef(ctx);
        }
    }

    // getFilesystemDeviceFD creates a filesystem backed by an in-sandbox
    // /dev/fuse DeviceFD.
    private Errno GetFilesystemDeviceFD(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, KTask kernelTask, DeviceFD fuseFD, uint devMinor, FilesystemOptions fsopts, out VfsFilesystem? vfs, out VfsDentry? root)
    {
        vfs = null;
        root = null;
        bool needsInit;
        FuseFilesystem? fs;
        lock (fuseFD.Mu)
        {
            needsInit = fuseFD.Conn is null;
            Errno err = FuseFilesystem.NewFUSEFilesystem(ctx, vfsObj, this, fuseFD, devMinor, fsopts, out fs);
            if (err != Errno.NOERRNO)
            {
                Log.Warningf($"{Name()}.NewFUSEFilesystem: failed with error: {err}");
                return err;
            }
        }

        // Send FUSE_INIT to the daemon before returning. It does not block.
        if (needsInit)
        {
            Errno err = fs!.Conn.InitSend(creds, (uint)kernelTask.ThreadID().Value);
            if (err != Errno.NOERRNO)
            {
                Log.Warningf($"{Name()}.InitSend: failed with error: {err}");
                return err;
            }
        }

        KDentry r = fs!.NewRoot(ctx, creds, fsopts.RootMode);
        vfs = fs.VFSFilesystem();
        root = r.VFSDentry();
        return Errno.NOERRNO;
    }

    // getFilesystemHostFD creates a filesystem served by a FUSE server on the
    // host through a host FD.
    private Errno GetFilesystemHostFD(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, KTask kernelTask, int hostFD, uint devMinor, FilesystemOptions fsopts, out VfsFilesystem? vfs, out VfsDentry? root)
    {
        vfs = null;
        root = null;
        // The connection owns a dup: the host import path may share or close
        // the original (socket endpoints take ownership of it).
        int dupFD = Posix.Dup(hostFD);
        if (dupFD < 0)
        {
            Log.Warningf($"{Name()}.getFilesystemHostFD: dup failed: {(Errno)(-dupFD)}");
            return (Errno)(-dupFD);
        }
        // The host import path makes the FD non-blocking for epoll; the
        // passthrough connection uses blocking I/O.
        int r = HostConnection.SetBlocking(dupFD);
        if (r < 0)
        {
            Posix.Close(dupFD);
            Log.Warningf($"{Name()}.getFilesystemHostFD: SetNonblock failed: {(Errno)(-r)}");
            return (Errno)(-r);
        }

        Connection conn = Connection.NewFUSEConnectionOpts(fsopts);
        var hostConn = new HostConnection(conn, dupFD);
        conn.FuseConn = hostConn;
        conn.HostTransport = true;

        var fs = new FuseFilesystem(devMinor, fsopts, conn, KtimeFns.RealtimeClockFromContext(ctx)!);
        fs.VFSFilesystem().Init(vfsObj, this, fs);

        UserNamespace rootUserNs = KernelT.KernelFromContext(ctx)!.RootUserNamespace()!;
        bool hasSysAdmin = creds.HasCapabilityIn(Linux.CAP_SYS_ADMIN, rootUserNs);
        Errno err = hostConn.InitSend(creds, (uint)kernelTask.ThreadID().Value, hasSysAdmin);
        if (err != Errno.NOERRNO)
        {
            Log.Warningf($"{Name()}.getFilesystemHostFD: InitSend failed: {err}");
            return err;
        }

        KDentry rootD = fs.NewRoot(ctx, creds, fsopts.RootMode);
        vfs = fs.VFSFilesystem();
        root = rootD.VFSDentry();
        return Errno.NOERRNO;
    }
}

/// <summary>A FUSE filesystem (Go filesystem).</summary>
internal sealed partial class FuseFilesystem : KFilesystem
{
    internal readonly uint DevMinor;

    /// <summary>The connection to the FUSE server daemon.</summary>
    internal readonly Connection Conn;

    /// <summary>The mount options.</summary>
    internal readonly FilesystemOptions Opts;

    /// <summary>The realtime clock that timestamps file operations.</summary>
    internal readonly Ktime.IClock Clock;

    internal FuseFilesystem(uint devMinor, FilesystemOptions opts, Connection conn, Ktime.IClock clock)
    {
        DevMinor = devMinor;
        Opts = opts;
        Conn = conn;
        Clock = clock;
    }

    /// <summary>Creates a filesystem on fuseFD, creating its connection if needed (Go newFUSEFilesystem). fuseFD.Mu must be held.</summary>
    internal static Errno NewFUSEFilesystem(IContext ctx, VirtualFilesystem vfsObj, FilesystemType fsType, DeviceFD fuseFD, uint devMinor, FilesystemOptions opts, out FuseFilesystem? fs)
    {
        fuseFD.Conn ??= Connection.NewFUSEConnection(ctx, fuseFD, opts);
        fs = new FuseFilesystem(devMinor, opts, fuseFD.Conn, KtimeFns.RealtimeClockFromContext(ctx)!);
        fs.VFSFilesystem().Init(vfsObj, fsType, fs);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override void Release(IContext ctx)
    {
        Conn.FuseConn.Release(ctx);
        VFSFilesystem().VirtualFilesystem().PutAnonBlockDevMinor(DevMinor);
        base.Release(ctx);
    }

    /// <inheritdoc/>
    public override string MountOptions() => Opts.Mopts;

    /// <summary>Creates the root dentry (Go newRoot).</summary>
    internal KDentry NewRoot(IContext ctx, Credentials creds, FileMode mode)
    {
        var i = new FuseInode(this, 1, 0);
        lock (i.AttrMu)
        {
            i.Init(creds, Linux.UNNAMED_MAJOR, DevMinor, 1, new FileMode((ushort)(Linux.ModeDirectory | 0x1ED /* 0755 */)), 2);
        }
        i.Children.Init(default);
        i.InitRefs();

        var d = new KDentry();
        d.InitRoot(this, i);
        return d;
    }

    /// <summary>Creates an inode from an entry reply (Go newInode).</summary>
    internal Errno NewInode(IContext ctx, in FUSEEntryOut @out, out FuseInode? inode)
    {
        inode = null;
        FUSEAttr attr = @out.Attr;
        if (!Fuse.IsValidType(attr.Mode))
        {
            return Errno.EIO;
        }
        var i = new FuseInode(this, @out.NodeID, @out.Generation);
        lock (i.AttrMu)
        {
            var creds = new Credentials { FilesystemKUID = new KUID(attr.UID), FilesystemKGID = new KGID(attr.GID) };
            i.Init(creds, Linux.UNNAMED_MAJOR, DevMinor, @out.NodeID, new FileMode((ushort)attr.Mode), attr.Nlink);
            i.UpdateAttrs(attr, (long)@out.AttrValid, @out.AttrValidNSec);
            i.UpdateEntryTimeLocked((long)@out.EntryValid, @out.EntryValidNSec);
            i.Children.Init(default);
            i.InitRefs();
        }
        inode = i;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Aborts a connection to a server outside the sandbox before a save:
    /// its host FD cannot be saved (Go PrepareSave). As when a server dies,
    /// outstanding requests fail with ECONNABORTED and later ones with
    /// ENOTCONN until the filesystem is remounted.
    /// </summary>
    internal Errno PrepareSave(IContext ctx)
    {
        if (Conn.HostTransport)
        {
            Log.Warningf($"fusefs: aborting connection to FUSE server outside the sandbox, which can't be checkpointed");
            Conn.Abort(ctx);
        }
        return Errno.NOERRNO;
    }
}
