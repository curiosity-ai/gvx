// Port of pkg/sentry/control/fs.go: the Fs control functions (Cat, Read,
// Mount, Umount, TarRootfsUpperLayer).

using System.Text;
using System.Text.Json.Serialization;
using Gvx.Abi;
using Gvx.Control.Api;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Urpc;
using Gvx.Usermem;
using Microsoft.Win32.SafeHandles;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using ThreadGroupT = Gvx.Sentry.Kernel.ThreadGroup;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Control;

/// <summary>The options of Fs.Cat (Go: CatOpts).</summary>
public sealed class CatOpts : Gvx.Urpc.FilePayload
{
    /// <summary>The paths of the files to print.</summary>
    [JsonPropertyName("files")]
    public string[]? FilePaths { get; set; }
}

/// <summary>The options of Fs.Mount (Go: MountOpts).</summary>
public sealed class MountOpts : Gvx.Urpc.FilePayload
{
    /// <summary>The container whose mount namespace receives the mount.</summary>
    [JsonPropertyName("container_id")]
    public string ContainerID { get; set; } = "";

    /// <summary>The mount source, such as a device name or host path.</summary>
    [JsonPropertyName("source")]
    public string Source { get; set; } = "";

    /// <summary>The absolute path inside the container to mount on.</summary>
    [JsonPropertyName("target")]
    public string Target { get; set; } = "";

    /// <summary>The filesystem type name, such as "gofer" or "tmpfs".</summary>
    [JsonPropertyName("fs_type")]
    public string FSType { get; set; } = "";

    /// <summary>Linux mount flags (MS_RDONLY and the like).</summary>
    [JsonPropertyName("flags")]
    public ulong Flags { get; set; }

    /// <summary>Filesystem-specific mount options.</summary>
    [JsonPropertyName("data")]
    public string Data { get; set; } = "";
}

/// <summary>The options of Fs.Umount (Go: UmountOpts).</summary>
public sealed class UmountOpts
{
    /// <summary>The container whose mount namespace loses the mount.</summary>
    [JsonPropertyName("container_id")]
    public string ContainerID { get; set; } = "";

    /// <summary>The absolute path inside the container to unmount.</summary>
    [JsonPropertyName("target")]
    public string Target { get; set; } = "";

    /// <summary>umount2 flags, such as MNT_DETACH.</summary>
    [JsonPropertyName("flags")]
    public uint Flags { get; set; }
}

/// <summary>File system control functions (Go: Fs).</summary>
public sealed class Fs
{
    /// <summary>The kernel whose file systems the functions use.</summary>
    public KernelT Kernel { get; set; } = null!;

    /// <summary>
    /// Checked before a gofer mount with the "directfs" option; it throws to
    /// refuse. Null refuses every directfs mount (Go: CheckDirectFSMount).
    /// </summary>
    public Action? CheckDirectFSMount { get; set; }

    // Go: mountNamespaceForContainer. The caller owns a reference.
    private MountNamespace MountNamespaceForContainer(string containerID)
    {
        KTask leader = FindContainerInitProcess(Kernel, containerID);
        MountNamespace? mntns = leader.MountNamespace();
        if (mntns is null || !mntns.TryIncRef())
        {
            throw new InvalidOperationException($"mount namespace for container {containerID} has been destroyed");
        }
        return mntns;
    }

    /// <summary>
    /// The init task of the container, or of the global init for an empty
    /// ID (Go: findContainerInitProcess in state.go).
    /// </summary>
    internal static KTask FindContainerInitProcess(KernelT k, string containerID)
    {
        if (containerID.Length == 0)
        {
            ThreadGroupT? init = k.GlobalInit();
            if (init is null)
            {
                throw new InvalidOperationException("sandbox has no global init process");
            }
            return init.Leader()!;
        }
        foreach (ThreadGroupT tg in k.RootPIDNamespace().ThreadGroups())
        {
            if (tg.Leader() is { } leader && tg.IsContainerInit() && leader.ContainerID() == containerID)
            {
                return leader;
            }
        }
        throw new InvalidOperationException($"failed to find process associated with container {containerID}");
    }

    /// <summary>Writes the rootfs upper layer as a tar file; the rootfs must be an overlay (Go: TarRootfsUpperLayer).</summary>
    public void TarRootfsUpperLayer(TarRootfsUpperLayerOpts o, Empty _)
    {
        if (o.Files is not { Length: 1 })
        {
            throw new InvalidOperationException(StateControl.ErrInvalidFiles);
        }
        using SafeFileHandle outFD = o.Files[0];
        IContext ctx = Kernel.SupervisorContext();
        MountNamespace mntns = MountNamespaceForContainer(o.ContainerID);
        try
        {
            VirtualDentry root = mntns.Root(ctx);
            try
            {
                if (root.Mount.Filesystem().Impl() is not ITarSerializer ts)
                {
                    throw new InvalidOperationException("rootfs is not an overlayfs");
                }
                try
                {
                    ts.TarUpperLayer(ctx, outFD);
                }
                catch (Exception e) when (e is IOException or InvalidOperationException)
                {
                    throw new InvalidOperationException($"failed to serialize rootfs upper layer to tar: {e.Message}", e);
                }
            }
            finally
            {
                root.DecRef(ctx);
            }
        }
        finally
        {
            mntns.DecRef(ctx);
        }
    }

    /// <summary>Writes the content of the files to the payload file (Go: Cat).</summary>
    public void Cat(CatOpts o, Empty _)
    {
        if (o.Files is not { Length: 1 })
        {
            throw new InvalidOperationException(StateControl.ErrInvalidFiles);
        }
        SafeFileHandle output = o.Files[0];
        foreach (string file in o.FilePaths ?? [])
        {
            if (CatFile(Kernel, file, output) is { } err)
            {
                throw new InvalidOperationException($"cannot read from file {file}: {err}");
            }
        }
    }

    // Go: cat.
    private static string? CatFile(KernelT k, string path, SafeFileHandle output)
    {
        IContext ctx = k.SupervisorContext();
        Credentials creds = Credentials.NewRootCredentials(k.RootUserNamespace()!);
        MountNamespace? mns = k.GlobalInitMountNamespace();
        if (mns is null)
        {
            return $"cannot read file {path}: sandbox has no root mount namespace";
        }
        VirtualDentry root = mns.Root(ctx);
        try
        {
            if (Open(k, ctx, creds, root, path, out FileDescription? fd) is { } oerr)
            {
                return oerr;
            }
            try
            {
                return Copy(ctx, fd!, 0, -1, output);
            }
            finally
            {
                fd!.DecRef(ctx);
            }
        }
        finally
        {
            root.DecRef(ctx);
        }
    }

    private static string? Open(KernelT k, IContext ctx, Credentials creds, VirtualDentry root, string path, out FileDescription? fd)
    {
        var pop = new PathOperation { Root = root, Start = root, Path = Gvx.Fspath.Path.Parse(Encoding.UTF8.GetBytes(path)) };
        var opts = new OpenOptions { Flags = Linux.O_RDONLY };
        Errno err = k.VFS().OpenAt(ctx, creds, ref pop, ref opts, out fd);
        return err == Errno.NOERRNO ? null : $"failed to open file {path}: {err.Message()}";
    }

    /// <summary>
    /// Copies fd to output (Go: io.Copy over fdReader, with io.LimitReader
    /// when limit is not negative). A zero offset reads through the file
    /// offset; any other offset reads with PRead from that offset on.
    /// </summary>
    private static string? Copy(IContext ctx, FileDescription fd, long offset, long limit, SafeFileHandle output)
    {
        byte[] buf = new byte[32 * 1024];
        int outFD = (int)output.DangerousGetHandle();
        while (limit != 0)
        {
            int want = limit < 0 || limit > buf.Length ? buf.Length : (int)limit;
            byte[] chunk = want == buf.Length ? buf : new byte[want];
            IOSequence dst = IOSequence.OfBytes(chunk);
            Errno err;
            long n;
            if (offset == 0)
            {
                err = fd.Read(ctx, dst, default, out n);
            }
            else
            {
                err = fd.PRead(ctx, dst, offset, default, out n);
                offset += n;
            }
            if (n > 0)
            {
                if (limit > 0)
                {
                    limit -= n;
                }
                ReadOnlySpan<byte> data = chunk.AsSpan(0, (int)n);
                while (!data.IsEmpty)
                {
                    long w = Posix.Write(outFD, data);
                    if (w == -(long)Errno.EINTR)
                    {
                        continue;
                    }
                    if (w < 0)
                    {
                        return Gvx.Host.HostErrno.FromResult(w).HostMessage();
                    }
                    data = data[(int)w..];
                }
            }
            if (err == GoErr.EOF)
            {
                return null;
            }
            if (err != Errno.NOERRNO)
            {
                return err.Message();
            }
            if (n == 0)
            {
                // Go's io.Copy keeps reading; a zero-length read without an
                // error does not occur for the files read here.
                return null;
            }
        }
        return null;
    }

    /// <summary>Writes the file's content, up to Size bytes from Offset, to the payload file (Go: Read).</summary>
    public void Read(ReadOpts o, Empty _)
    {
        if (o.Files is not { Length: 1 })
        {
            throw new InvalidOperationException(StateControl.ErrInvalidFiles);
        }
        SafeFileHandle output = o.Files[0];
        IContext ctx = Kernel.SupervisorContext();
        MountNamespace mntns = MountNamespaceForContainer(o.ContainerID);
        try
        {
            Credentials creds = Credentials.NewRootCredentials(Kernel.RootUserNamespace()!);
            VirtualDentry root = mntns.Root(ctx);
            try
            {
                if (Open(Kernel, ctx, creds, root, o.Path, out FileDescription? fd) is { } oerr)
                {
                    throw new InvalidOperationException(oerr);
                }
                try
                {
                    if (Copy(ctx, fd!, o.Offset, o.Size > 0 ? o.Size : -1, output) is { } cerr)
                    {
                        throw new InvalidOperationException(cerr);
                    }
                }
                finally
                {
                    fd!.DecRef(ctx);
                }
            }
            finally
            {
                root.DecRef(ctx);
            }
        }
        finally
        {
            mntns.DecRef(ctx);
        }
    }

    // Go: isDirectFSMount.
    private static bool IsDirectFSMount(string fsType, string data)
    {
        int dot = fsType.IndexOf('.', StringComparison.Ordinal);
        string b = dot < 0 ? fsType : fsType[..dot];
        if (b != "9p" && b != "gofer")
        {
            return false;
        }
        return VfsFns.GenericParseMountOptions(data).ContainsKey("directfs");
    }

    /// <summary>Mounts a filesystem into a container's mount namespace (Go: Mount).</summary>
    public void Mount(MountOpts o, Empty _)
    {
        string target = GoPath.Clean(o.Target);
        if (target.Length == 0 || !target.StartsWith('/'))
        {
            throw new InvalidOperationException($"target must be an absolute path: {GoText.Quote(o.Target)}");
        }
        const ulong supportedFlags = Linux.MS_RDONLY | Linux.MS_NOEXEC | Linux.MS_NODEV | Linux.MS_NOSUID | Linux.MS_NOATIME;
        if ((o.Flags & ~supportedFlags) != 0)
        {
            throw new ControlException(Errno.EINVAL.HostMessage(), Errno.EINVAL);
        }
        int goferFD = -1;
        bool keepGoferFD = false;
        try
        {
            string fsType = o.FSType;
            if (fsType == "gofer")
            {
                fsType = "9p";
            }
            if (IsDirectFSMount(fsType, o.Data))
            {
                if (CheckDirectFSMount is null)
                {
                    throw new InvalidOperationException("directfs mounts are not permitted");
                }
                CheckDirectFSMount();
            }

            IContext ctx = Kernel.SupervisorContext();
            MountNamespace mntns = MountNamespaceForContainer(o.ContainerID);
            try
            {
                Credentials creds = Credentials.NewRootCredentials(Kernel.RootUserNamespace()!);
                VirtualDentry root = mntns.Root(ctx);
                try
                {
                    string data = o.Data;
                    // A 9p mount receives the gofer connection in the payload.
                    // Dup it: the payload closes when the call returns, and
                    // the mount keeps the connection.
                    if (o.Files is { Length: > 0 } files && fsType == "9p")
                    {
                        long dup = Posix.Dup((int)files[0].DangerousGetHandle());
                        if (dup < 0)
                        {
                            throw new InvalidOperationException($"failed to dup gofer FD: {Gvx.Host.HostErrno.FromResult(dup).HostMessage()}");
                        }
                        goferFD = (int)dup;
                        if (!data.Contains("trans=fd", StringComparison.Ordinal))
                        {
                            if (data.Length > 0)
                            {
                                data += ",";
                            }
                            data += $"trans=fd,rfdno={goferFD},wfdno={goferFD}";
                        }
                    }

                    // The parent must exist, as for Linux mounts.
                    string parent = GoPath.Dir(target);
                    var parentPop = new PathOperation
                    {
                        Root = root,
                        Start = root,
                        Path = Gvx.Fspath.Path.Parse(Encoding.UTF8.GetBytes(parent)),
                        FollowFinalSymlink = true,
                    };
                    Errno serr = Kernel.VFS().StatAt(ctx, creds, ref parentPop, new StatOptions { Mask = Linux.STATX_TYPE }, out Statx stat);
                    if (serr != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException($"parent directory {parent} does not exist: {serr.Message()}");
                    }
                    if ((stat.Mask & Linux.STATX_TYPE) == 0 || (stat.Mode & Linux.FileTypeMask) != Linux.ModeDirectory)
                    {
                        throw new InvalidOperationException($"parent {parent} is not a directory");
                    }

                    // Create the target directory if the parent is writable.
                    var mkdirOpts = new MkdirOptions { Mode = new Gvx.Abi.FileMode(0x1ED /* 0755 */), ForSyntheticMountpoint = true };
                    Errno merr = Kernel.VFS().MkdirAllAt(ctx, target, root, creds, ref mkdirOpts, mustBeDir: true);
                    if (merr != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException($"failed to ensure target directory {target} exists: {merr.Message()}");
                    }

                    var opts = new MountOptions
                    {
                        ReadOnly = (o.Flags & Linux.MS_RDONLY) != 0,
                        Flags = new MountFlags
                        {
                            NoExec = (o.Flags & Linux.MS_NOEXEC) != 0,
                            NoDev = (o.Flags & Linux.MS_NODEV) != 0,
                            NoSUID = (o.Flags & Linux.MS_NOSUID) != 0,
                            NoATime = (o.Flags & Linux.MS_NOATIME) != 0,
                        },
                        GetFilesystemOptions = new GetFilesystemOptions { Data = data, InternalMount = true },
                    };
                    var pop = new PathOperation
                    {
                        Root = root,
                        Start = root,
                        Path = Gvx.Fspath.Path.Parse(Encoding.UTF8.GetBytes(target)),
                        FollowFinalSymlink = true,
                    };
                    Errno err = Kernel.VFS().MountAt(ctx, creds, o.Source, ref pop, fsType, opts, out Mount? _mnt);
                    if (err != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException($"failed to mount {o.FSType} at {target}: {err.Message()}");
                    }
                    keepGoferFD = true;
                }
                finally
                {
                    root.DecRef(ctx);
                }
            }
            finally
            {
                mntns.DecRef(ctx);
            }
        }
        finally
        {
            if (goferFD >= 0 && !keepGoferFD)
            {
                Posix.Close(goferFD);
            }
            // Close all payload files.
            o.Close();
        }
    }

    /// <summary>Unmounts a filesystem from a container's mount namespace (Go: Umount).</summary>
    public void Umount(UmountOpts o, Empty _)
    {
        string target = GoPath.Clean(o.Target);
        if (target.Length == 0 || !target.StartsWith('/'))
        {
            throw new InvalidOperationException($"target must be an absolute path: {GoText.Quote(o.Target)}");
        }
        IContext ctx = Kernel.SupervisorContext();
        MountNamespace mntns = MountNamespaceForContainer(o.ContainerID);
        try
        {
            Credentials creds = Credentials.NewRootCredentials(Kernel.RootUserNamespace()!);
            VirtualDentry root = mntns.Root(ctx);
            try
            {
                var pop = new PathOperation
                {
                    Root = root,
                    Start = root,
                    Path = Gvx.Fspath.Path.Parse(Encoding.UTF8.GetBytes(target)),
                    FollowFinalSymlink = (o.Flags & Linux.UMOUNT_NOFOLLOW) == 0,
                };
                Errno err = Kernel.VFS().UmountAt(ctx, creds, ref pop, new UmountOptions { Flags = o.Flags });
                if (err != Errno.NOERRNO)
                {
                    throw new InvalidOperationException($"failed to unmount {target}: {err.Message()}");
                }
            }
            finally
            {
                root.DecRef(ctx);
            }
        }
        finally
        {
            mntns.DecRef(ctx);
        }
    }
}
