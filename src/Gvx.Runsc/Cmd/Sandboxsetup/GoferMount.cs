// Port of runsc/cmd/sandboxsetup/gofer_mount.go: prepares the mount tree that
// the gofer serves to the sandbox.

using System.Globalization;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc.Specutils;
using Gvx.Specs;
using LinuxAbi = Gvx.Abi.Linux;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;
using SU = Gvx.Runsc.Specutils.Specutils;

namespace Gvx.Runsc.Cmd.Sandboxsetup;

/// <summary>
/// Opens a mount source that the gofer cannot open itself, or an id-mapped
/// detached mount. The caller closes the result (Go: MountOpener).
/// </summary>
public delegate GoFile MountOpener(Mount m, uint flags);

public static partial class Sandboxsetup
{
    /// <summary>Where /proc/self/fd is bind-mounted in the gofer's mount tree.</summary>
    public const string ProcFDBindMount = "/proc/fs";

    private const string VfioPathDir = "/dev/vfio";

    /// <summary>Wraps fd in a Unix socket; exits fatally on failure.</summary>
    public static Gvx.Unet.Socket NewSocket(int ioFD)
    {
        Errno e = Gvx.Unet.Socket.NewSocket(ioFD, out Gvx.Unet.Socket? socket);
        if (e != Errno.NOERRNO)
        {
            RunscUtil.Fatalf($"creating server on FD {ioFD}: {e.HostMessage()}");
        }
        return socket!;
    }

    /// <summary>Writes mounts as JSON to mountsFD and closes it.</summary>
    public static void WriteMounts(int mountsFD, List<ResolvedMount> mounts)
    {
        byte[] bytes = SpecJson.MarshalList(mounts);
        using var f = new GoFile(mountsFD, "mounts file", FileAccess.Write);
        GoOs.WriteAll(mountsFD, "mounts file", bytes);
    }

    private static Exception? TryMount(string src, string dst, string fstype, ulong flags, string data)
    {
        int r = Posix.Mount(GoOs.CString(src), GoOs.CString(dst), GoOs.CString(fstype), flags, GoOs.CString(data));
        return r < 0 ? new GoSyscallError(ErrOf(r)) : null;
    }

    /// <summary>
    /// Prepares the filesystem that the gofer serves: steps 1 to 4 of the
    /// Go comment (staging tmpfs at /proc/fs, the rootfs bind, OCI mounts,
    /// createContainer hooks, then pivot_root into /proc/fs).
    /// mountConfs[0] is the rootfs configuration. bindRuntime, if set, runs
    /// on the staging root before the OCI mounts, to bind what a .NET
    /// re-exec needs there (see docs/port/divergences.md).
    /// </summary>
    public static void SetupRootFS(Spec spec, Config conf, IReadOnlyList<GoferMountConf> mountConfs, int devIoFD, MountOpener? mountOpener, Func<bool, Exception?>? syncChroot, string containerID, string bundleDir, Action<string>? bindRuntime = null)
    {
        GoferMountConf rootfsConf = mountConfs[0];
        bool hasCreateContainerHooks = spec.Hooks is not null && spec.Hooks.CreateContainer is { Count: > 0 };
        bool runCreateHooks = rootfsConf.ShouldUseLisafs() && hasCreateContainerHooks;
        bool gpuHook = rootfsConf.ShouldUseLisafs() && SU.GPUFunctionalityRequestedViaHook(spec, conf);
        bool needsSpecRoot = runCreateHooks || gpuHook;
        string specRoot = spec.Root!.Path;
        if (needsSpecRoot)
        {
            string root0;
            try
            {
                root0 = GoOs.EvalSymlinks(specRoot);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"resolving rootfs for hooks: {e.Message}", e);
            }
            // A self-bind cannot safely cover the process root.
            if (root0 == "/")
            {
                throw new RunscException($"hooks are not supported with rootfs {GoText.Quote(specRoot)} resolving to /");
            }
        }

        // Keep mounts from propagating out of this namespace.
        string procPath = "/proc";
        CatchFatal(() => SU.SafeMount("", "/", "", LinuxAbi.MS_SLAVE | LinuxAbi.MS_REC, "", procPath), "error converting mounts");

        string goferRootFs = specRoot;
        if (!conf.TestOnlyAllowRunAsCurrentUserWithoutChroot)
        {
            // runsc cannot re-execute without /proc, so stage the new root
            // in a tmpfs at /proc/fs with ./proc and ./root inside.
            ulong flags = LinuxAbi.MS_NOSUID | LinuxAbi.MS_NODEV | LinuxAbi.MS_NOEXEC;
            CatchFatal(() => SU.SafeMount("runsc-root", "/proc/fs", "tmpfs", flags, "", procPath), "error mounting tmpfs");
            if (TryMount("", "/proc/fs", "", LinuxAbi.MS_UNBINDABLE, "") is not null)
            {
                RunscUtil.Fatalf("error setting MS_UNBINDABLE");
            }
            foreach (string d in (ReadOnlySpan<string>)["/proc/fs/proc", "/proc/fs/root", "/proc/fs/etc"])
            {
                try
                {
                    GoOs.Mkdir(d, 0x1ed /* 0o755 */);
                }
                catch (GoPathError e)
                {
                    RunscUtil.Fatalf($"error creating {d}: {e.Message}");
                }
            }
            // /proc/fs is an empty tmpfs, so a plain mount is safe here.
            if (TryMount("/proc", "/proc/fs/proc", "", flags | LinuxAbi.MS_RDONLY | LinuxAbi.MS_BIND | LinuxAbi.MS_REC, "") is { } e1)
            {
                RunscUtil.Fatalf($"error mounting /proc/fs/proc: {e1.Message}");
            }
            // Bind self/fd so that OpenProcSelfFD cannot walk ".." out of it.
            if (TryMount("/proc/fs/proc/self/fd", "/proc/fs/" + ProcFDBindMount, "", LinuxAbi.MS_RDONLY | LinuxAbi.MS_BIND | flags, "") is { } e2)
            {
                RunscUtil.Fatalf($"error mounting proc/self/fd: {e2.Message}");
            }
            try
            {
                CopyFile("/proc/fs/etc/localtime", "/etc/localtime");
            }
            catch (IOException e)
            {
                Log.Warningf($"Failed to copy /etc/localtime: {e.Message}. UTC timezone will be used.");
            }
            bindRuntime?.Invoke("/proc/fs");
            goferRootFs = "/proc/fs/root";
            procPath = "/proc/fs/proc";
        }
        else if (rootfsConf.ShouldUseLisafs() && !gpuHook && syncChroot is not null)
        {
            // Without staging, the root is bound over itself; let runsc open
            // writable filestores on the original mount first.
            if (syncChroot(false) is { } err)
            {
                throw err;
            }
            syncChroot = null;
        }

        string root = needsSpecRoot ? specRoot : goferRootFs;
        if (rootfsConf.ShouldUseLisafs())
        {
            // The host-controlled rootfs path may contain symlinks.
            if (TryMount(specRoot, root, "", LinuxAbi.MS_BIND | LinuxAbi.MS_REC, "") is { } e)
            {
                throw new RunscException($"binding rootfs {GoText.Quote(specRoot)} at {GoText.Quote(root)}: {e.Message}", e);
            }
            if (SetGoferTreeAttrs(LinuxAbi.AT_FDCWD, root, conf.CharacterDevicePolicy, false) is { } e3)
            {
                throw new RunscException($"setting rootfs mount attributes: {e3.Message}", e3);
            }
        }
        if (syncChroot is not null && syncChroot(gpuHook) is { } serr)
        {
            throw serr;
        }

        void SetupOCIMounts(string r)
        {
            if (rootfsConf.ShouldUseLisafs())
            {
                uint flags = LinuxAbi.MS_SLAVE | LinuxAbi.MS_REC;
                if (spec.Linux is not null && spec.Linux.RootfsPropagation.Length != 0)
                {
                    flags = SU.PropOptionsToFlags([spec.Linux.RootfsPropagation]);
                }
                if (TryMount("", r, "", flags, "") is { } e)
                {
                    throw new RunscException($"setting rootfs propagation on {GoText.Quote(r)}: {e.Message}", e);
                }
            }
            try
            {
                SetupMounts(conf, spec.Mounts, r, procPath, mountConfs, mountOpener);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"setting up mounts: {e.Message}", e);
            }
            if (devIoFD >= 0)
            {
                SetupDev(spec, conf, r, procPath);
            }
        }

        if (runCreateHooks)
        {
            SetupOCIMounts(root);
            var state = new SpecState
            {
                Version = SpecsGo.Version,
                ID = containerID,
                Status = SpecsGo.StateCreating,
                // The sandbox pid is not available here.
                Pid = -1,
                Bundle = bundleDir,
                Annotations = spec.Annotations,
            };
            try
            {
                SU.ExecuteHooks(spec.Hooks!.CreateContainer, state);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"executing createContainer hooks: {e.Message}", e);
            }
        }
        if (needsSpecRoot)
        {
            try
            {
                SU.SafeMount(root, goferRootFs, "", LinuxAbi.MS_BIND | LinuxAbi.MS_REC, "", procPath);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"binding prepared rootfs to gofer root: {e.Message}", e);
            }
        }
        if (!runCreateHooks)
        {
            // A recursive bind omits unbindable children, so install OCI
            // mounts on the final root.
            SetupOCIMounts(goferRootFs);
        }

        if (rootfsConf.ShouldUseLisafs())
        {
            if (spec.Root.Readonly || rootfsConf.ShouldUseOverlayfs())
            {
                // MS_NOSUID and MS_NODEV may be locked, so keep them set.
                Log.Infof($"Remounting root as readonly: {GoText.Quote(goferRootFs)}");
                ulong flags = LinuxAbi.MS_BIND | LinuxAbi.MS_REMOUNT | LinuxAbi.MS_RDONLY | LinuxAbi.MS_NOSUID | LinuxAbi.MS_NODEV;
                try
                {
                    SU.SafeMount(goferRootFs, goferRootFs, "bind", flags, "", procPath);
                }
                catch (Exception e) when (e is IOException or RunscException)
                {
                    throw new RunscException($"remounting root as read-only with source: {GoText.Quote(goferRootFs)}, target: {GoText.Quote(goferRootFs)}, flags: 0x{flags.ToString("x", CultureInfo.InvariantCulture)}, err: {e.Message}", e);
                }
            }
        }
        else if (hasCreateContainerHooks)
        {
            Log.Warningf($"CreateContainer hooks are not executed since container rootfs is not on lisafs");
        }

        if (!conf.TestOnlyAllowRunAsCurrentUserWithoutChroot)
        {
            if (TryMount("", "/proc/fs", "", LinuxAbi.MS_REMOUNT | LinuxAbi.MS_BIND | LinuxAbi.MS_RDONLY | LinuxAbi.MS_NOSUID | LinuxAbi.MS_NODEV | LinuxAbi.MS_NOEXEC, "") is { } e)
            {
                RunscUtil.Fatalf($"cannot remount /proc/fs as read-only: {e.Message}");
            }
            try
            {
                PivotRoot("/proc/fs");
            }
            catch (RunscException e2)
            {
                RunscUtil.Fatalf($"failed to change the root file system: {e2.Message}");
            }
            if (Posix.Chdir("/\0"u8) < 0)
            {
                RunscUtil.Fatalf("failed to change working directory");
            }
        }
    }

    private static void CatchFatal(Action a, string what)
    {
        try
        {
            a();
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            RunscUtil.Fatalf($"{what}: {e.Message}");
        }
    }

    /// <summary>
    /// The MS_* flags to keep from an existing mount with statfs ST_* flags
    /// when flags are applied with MS_BIND|MS_REMOUNT or mount_setattr.
    /// </summary>
    internal static uint LockedMountFlags(uint flags, long statfsFlags)
    {
        uint locked = 0;
        foreach ((long st, uint ms) in (ReadOnlySpan<(long, uint)>)[
            (LinuxAbi.ST_RDONLY, LinuxAbi.MS_RDONLY),
            (LinuxAbi.ST_NOEXEC, LinuxAbi.MS_NOEXEC),
            (LinuxAbi.ST_NODEV, LinuxAbi.MS_NODEV),
            (LinuxAbi.ST_NODIRATIME, LinuxAbi.MS_NODIRATIME)])
        {
            if ((statfsFlags & st) == st)
            {
                locked |= ms;
            }
        }
        if ((flags & (LinuxAbi.MS_NOATIME | LinuxAbi.MS_RELATIME | LinuxAbi.MS_STRICTATIME)) == 0)
        {
            if ((statfsFlags & LinuxAbi.ST_NOATIME) == LinuxAbi.ST_NOATIME)
            {
                locked |= LinuxAbi.MS_NOATIME;
            }
            else if ((statfsFlags & LinuxAbi.ST_RELATIME) == LinuxAbi.ST_RELATIME)
            {
                locked |= LinuxAbi.MS_RELATIME;
            }
            else
            {
                locked |= LinuxAbi.MS_STRICTATIME;
            }
        }
        return locked;
    }

    /// <summary>Converts MS_* flags to mount_setattr attributes to set and clear.</summary>
    internal static (ulong Set, ulong Clr) MsFlagsToMountAttr(uint flags)
    {
        ulong set = 0, clr = 0;
        if ((flags & LinuxAbi.MS_RDONLY) != 0)
        {
            set |= LinuxAbi.MOUNT_ATTR_RDONLY;
        }
        if ((flags & LinuxAbi.MS_NOSUID) != 0)
        {
            set |= LinuxAbi.MOUNT_ATTR_NOSUID;
        }
        if ((flags & LinuxAbi.MS_NODEV) != 0)
        {
            set |= LinuxAbi.MOUNT_ATTR_NODEV;
        }
        if ((flags & LinuxAbi.MS_NOEXEC) != 0)
        {
            set |= LinuxAbi.MOUNT_ATTR_NOEXEC;
        }
        if ((flags & LinuxAbi.MS_NODIRATIME) != 0)
        {
            set |= LinuxAbi.MOUNT_ATTR_NODIRATIME;
        }
        if ((flags & LinuxAbi.MS_NOATIME) != 0)
        {
            set |= LinuxAbi.MOUNT_ATTR_NOATIME;
            clr |= LinuxAbi.MOUNT_ATTR__ATIME;
        }
        else if ((flags & LinuxAbi.MS_RELATIME) != 0)
        {
            set |= LinuxAbi.MOUNT_ATTR_RELATIME;
            clr |= LinuxAbi.MOUNT_ATTR__ATIME;
        }
        else if ((flags & LinuxAbi.MS_STRICTATIME) != 0)
        {
            set |= LinuxAbi.MOUNT_ATTR_STRICTATIME;
            clr |= LinuxAbi.MOUNT_ATTR__ATIME;
        }
        return (set, clr);
    }

    // setGoferTreeAttrs applies host restrictions to the inherited mount
    // tree before later mounts attach beneath it.
    private static GoSyscallError? SetGoferTreeAttrs(int dirFD, string target, CharacterDevicePolicy policy, bool recursiveReadOnly)
    {
        ulong set = LinuxAbi.MOUNT_ATTR_NOSUID;
        if (!policy.AllowsPassthrough())
        {
            set |= LinuxAbi.MOUNT_ATTR_NODEV;
        }
        if (recursiveReadOnly)
        {
            set |= LinuxAbi.MOUNT_ATTR_RDONLY;
        }
        int r = Posix.MountSetattr(dirFD, GoOs.CString(target), (uint)(LinuxAbi.AT_EMPTY_PATH | LinuxAbi.AT_RECURSIVE), set, 0, 0, 0);
        if (r >= 0)
        {
            return null;
        }
        Errno e = ErrOf(r);
        // Kernels without mount_setattr keep the existing mount policy.
        return e == Errno.ENOSYS && !recursiveReadOnly ? null : new GoSyscallError(e);
    }

    private static void SafeSetupAndMoveMount(int srcFileFD, string src, string dst, string procPath)
    {
        Errno se = GoOs.TryStat(src, out GoFileInfo fi);
        if (se != Errno.NOERRNO)
        {
            throw new RunscException($"stat({GoText.Quote(src)}) failed: stat {src}: {se.HostMessage()}");
        }
        if (fi.IsDir)
        {
            try
            {
                GoOs.MkdirAll(dst, 0x1ff);
            }
            catch (GoPathError e)
            {
                throw new RunscException($"mkdir({GoText.Quote(dst)}) failed: {e.Message}", e);
            }
        }
        else
        {
            string parent = GoPath.Dir(dst);
            try
            {
                GoOs.MkdirAll(parent, 0x1ff);
            }
            catch (GoPathError e)
            {
                throw new RunscException($"mkdir({GoText.Quote(parent)}) failed: {e.Message}", e);
            }
            SU.CreateMountPointFile(dst);
        }
        (int fd, _) = SU.OpenMountTarget(dst, procPath);
        try
        {
            int r = Posix.MoveMount(srcFileFD, "\0"u8, fd, "\0"u8, (uint)(LinuxAbi.MOVE_MOUNT_F_EMPTY_PATH | LinuxAbi.MOVE_MOUNT_T_EMPTY_PATH));
            if (r < 0)
            {
                throw new RunscException($"MoveMount({srcFileFD}, {GoText.Quote(dst)}) failed: {ErrOf(r).HostMessage()}", new GoSyscallError(ErrOf(r)));
            }
        }
        finally
        {
            Posix.Close(fd);
        }
    }

    /// <summary>
    /// Bind-mounts the gofer-served mounts of the spec inside root,
    /// resolving relative paths and symlinks and creating directories.
    /// mountConfs[0] is the rootfs; mounts start at index 1.
    /// </summary>
    public static void SetupMounts(Config conf, IReadOnlyList<Mount>? mounts, string root, string procPath, IReadOnlyList<GoferMountConf> mountConfs, MountOpener? mountOpener)
    {
        var deferred = new List<Action>();
        var dstFDs = new List<int>();
        Exception? retErr = null;
        try
        {
            int mountIdx = 1;
            foreach (Mount m in mounts ?? [])
            {
                if (!SU.HasMountConfig(m))
                {
                    continue;
                }
                GoferMountConf mountConf = mountConfs[mountIdx];
                mountIdx++;
                if (!mountConf.ShouldUseLisafs())
                {
                    continue;
                }
                string dst;
                try
                {
                    dst = ResolveSymlinks(root, m.Destination);
                }
                catch (Exception e) when (e is IOException or RunscException)
                {
                    throw new RunscException($"resolving symlinks to {GoText.Quote(m.Destination)}: {e.Message}", e);
                }
                uint flags = SU.OptionsToFlags(m.Options) | LinuxAbi.MS_BIND;
                if (mountConf.ShouldUseOverlayfs())
                {
                    // Writes are not sent to this mount.
                    flags |= LinuxAbi.MS_RDONLY;
                }
                bool isIDMapped = SU.IsIDMappedMount(m);
                Log.Infof($"Mounting src: {GoText.Quote(m.Source)}, dst: {GoText.Quote(dst)}, flags: 0x{flags.ToString("x", CultureInfo.InvariantCulture)}, idMapped: {(isIDMapped ? "true" : "false")}");
                string src = m.Source;
                GoFile? srcFile = null;
                if (isIDMapped || Posix.Access(GoOs.CString(src), 4 /* R_OK */) != 0)
                {
                    if (mountOpener is null && isIDMapped)
                    {
                        throw new RunscException($"cannot set up id-mapped mount source {GoText.Quote(src)}: no mount opener provided");
                    }
                    try
                    {
                        srcFile = mountOpener is not null ? mountOpener(m, flags) : GoOs.OpenFile(src, LinuxAbi.O_PATH | LinuxAbi.O_CLOEXEC, 0);
                    }
                    catch (Exception e) when (e is IOException or RunscException)
                    {
                        throw new RunscException($"opening {m.Source}: {e.Message}", e);
                    }
                    src = $"{procPath}/self/fd/{srcFile.Fd.ToString(CultureInfo.InvariantCulture)}";
                }
                Exception? err = null;
                try
                {
                    if (isIDMapped)
                    {
                        SafeSetupAndMoveMount(srcFile!.Fd, src, dst, procPath);
                    }
                    else
                    {
                        SU.SafeSetupAndMount(src, dst, m.Type, flags, procPath);
                    }
                }
                catch (Exception e) when (e is IOException or RunscException)
                {
                    err = e;
                }
                srcFile?.Dispose();
                if (err is not null)
                {
                    throw new RunscException($"mounting {GoSyntax.PlusV(m)}: {err.Message}", err);
                }

                (int dstFD, string path) = SU.OpenMountTarget(dst, procPath);
                dstFDs.Add(dstFD);
                bool recursiveReadOnly = m.Options is not null && m.Options.Contains("rro");
                if (!isIDMapped && (recursiveReadOnly || (flags & LinuxAbi.MS_REC) != 0))
                {
                    if (SetGoferTreeAttrs(dstFD, "", conf.CharacterDevicePolicy, recursiveReadOnly) is { } e)
                    {
                        throw new RunscException($"setting mount attributes on {GoText.Quote(dst)}: {e.Message}", e);
                    }
                }
                void ApplyFlags(uint f)
                {
                    // The gofer executes nothing natively.
                    f |= LinuxAbi.MS_NOSUID;
                    if (!conf.CharacterDevicePolicy.AllowsPassthrough())
                    {
                        f |= LinuxAbi.MS_NODEV;
                    }
                    Span<byte> st = stackalloc byte[120];
                    int r = Posix.Fstatfs(dstFD, st);
                    if (r < 0)
                    {
                        throw new RunscException($"stat dst {GoText.Quote(dst)}: {ErrOf(r).HostMessage()}", new GoSyscallError(ErrOf(r)));
                    }
                    uint lockedFlags = LockedMountFlags(f, MemoryMarshal.Read<long>(st[80..]));
                    if (isIDMapped)
                    {
                        (ulong set, ulong clr) = MsFlagsToMountAttr(f | lockedFlags);
                        uint setattrFlags = (uint)LinuxAbi.AT_EMPTY_PATH;
                        if ((f & LinuxAbi.MS_REC) != 0 || recursiveReadOnly)
                        {
                            setattrFlags |= (uint)LinuxAbi.AT_RECURSIVE;
                        }
                        r = Posix.MountSetattr(dstFD, "\0"u8, setattrFlags, set, clr, 0, 0);
                        if (r < 0)
                        {
                            throw new RunscException($"mount_setattr dst: {GoText.Quote(dst)}, flags: 0x{f.ToString("x", CultureInfo.InvariantCulture)}: {ErrOf(r).HostMessage()}", new GoSyscallError(ErrOf(r)));
                        }
                    }
                    else if (TryMount("", path, "", f | lockedFlags | LinuxAbi.MS_REMOUNT, "") is { } me)
                    {
                        // The bind above does not change mount flags; a
                        // separate MS_BIND|MS_REMOUNT applies them.
                        throw new RunscException($"mount dst: {GoText.Quote(dst)}, flags: 0x{f.ToString("x", CultureInfo.InvariantCulture)}: {me.Message}", me);
                    }
                }
                if (recursiveReadOnly)
                {
                    // Apply rro before later OCI mounts attach beneath.
                    ApplyFlags(flags | LinuxAbi.MS_RDONLY);
                }
                else
                {
                    // Defer plain ro so later mounts can create their destinations.
                    uint captured = flags;
                    deferred.Add(() => ApplyFlags(captured));
                }
                // Propagation options cannot be set together with others.
                uint pflags = SU.PropOptionsToFlags(m.Options);
                if (pflags != 0 && TryMount("", path, "", pflags, "") is { } pe)
                {
                    throw new RunscException($"mount dst: {GoText.Quote(dst)}, flags: 0x{pflags.ToString("x", CultureInfo.InvariantCulture)}, err: {pe.Message}", pe);
                }
            }
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            retErr = e;
        }
        // Go runs the deferred calls in reverse order; the last failure wins.
        for (int i = deferred.Count - 1; i >= 0; i--)
        {
            try
            {
                deferred[i]();
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                retErr = e;
            }
        }
        foreach (int fd in dstFDs)
        {
            Posix.Close(fd);
        }
        if (retErr is not null)
        {
            throw retErr;
        }
    }

    /// <summary>Reports whether path is an NVIDIA device to expose. Precondition: nvproxy is on.</summary>
    public static bool ShouldExposeNvidiaDevice(string path)
    {
        if (!path.StartsWith("/dev/nvidia", StringComparison.Ordinal))
        {
            return false;
        }
        if (path is "/dev/nvidiactl" or "/dev/nvidia-uvm" or "/dev/nvidia-uvm-tools")
        {
            return true;
        }
        // Go: regexp ^/dev/nvidia(\d+)$, where \d is an ASCII number.
        return path.Length > 11 && path.AsSpan(11).IndexOfAnyExceptInRange('0', '9') < 0;
    }

    /// <summary>Reports whether path is a VFIO device.</summary>
    public static bool ShouldExposeVFIODevice(string path) => path.StartsWith(VfioPathDir, StringComparison.Ordinal);

    /// <summary>Reports whether path is a TPU device to expose. Precondition: tpuproxy is on.</summary>
    public static bool ShouldExposeTpuDevice(string path)
    {
        if (ShouldExposeVFIODevice(path))
        {
            return true;
        }
        // Only accelerator devices need the hardware check.
        if (!path.StartsWith("/dev/accel", StringComparison.Ordinal))
        {
            return false;
        }
        try
        {
            return RunscUtil.IsTPUDeviceValid(path);
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            return false;
        }
    }

    /// <summary>Reports whether path is an RDMA uverbs device. Precondition: rdmaproxy is on.</summary>
    public static bool ShouldExposeRDMADevice(string path) => path.StartsWith("/dev/infiniband/uverbs", StringComparison.Ordinal);

    /// <summary>Reports whether an enabled device proxy uses the device at path.</summary>
    public static bool ShouldExposeDevice(string path, bool nvproxy, bool tpuproxy, bool rdmaproxy) =>
        (nvproxy && ShouldExposeNvidiaDevice(path)) || (tpuproxy && ShouldExposeTpuDevice(path)) || (rdmaproxy && ShouldExposeRDMADevice(path));

    /// <summary>Bind-mounts the proxied devices of the spec into root/dev.</summary>
    public static void SetupDev(Spec spec, Config conf, string root, string procPath)
    {
        try
        {
            GoOs.MkdirAll(GoPath.Join(root, "dev"), 0x1ff);
        }
        catch (GoPathError e)
        {
            throw new RunscException($"creating dev directory: {e.Message}", e);
        }
        if (spec.Linux is null)
        {
            return;
        }
        bool nv = SU.NVProxyEnabled(spec, conf);
        bool tpu = SU.TPUProxyEnabled(spec, conf);
        bool rdma = SU.RDMAEnabled(spec, conf);
        foreach (LinuxDevice dev in spec.Linux.Devices ?? [])
        {
            if (!ShouldExposeDevice(dev.Path, nv, tpu, rdma))
            {
                continue;
            }
            // Resolve dev.Path inside root so the mount point stays there.
            string dst;
            try
            {
                dst = ResolveSymlinks(root, dev.Path);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"resolving symlinks to {GoText.Quote(dev.Path)}: {e.Message}", e);
            }
            Log.Infof($"Mounting device {GoText.Quote(dev.Path)} as bind mount at {GoText.Quote(dst)}");
            try
            {
                SU.SafeSetupAndMount(dev.Path, dst, "bind", LinuxAbi.MS_BIND, procPath);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"mounting {GoText.Quote(dev.Path)}: {e.Message}", e);
            }
        }
    }

    /// <summary>
    /// Resolves the destinations of the gofer-served mounts inside root,
    /// adjusts their options for the filesystem type, and reports whether
    /// each target is not a directory. Call after SetupMounts.
    /// </summary>
    public static List<ResolvedMount> ResolveMounts(Config conf, IReadOnlyList<Mount>? mounts, string root, IReadOnlyList<GoferMountConf> mountConfs)
    {
        int mountIdx = 1;
        var resolved = new List<ResolvedMount>(mounts?.Count ?? 0);
        foreach (Mount m in mounts ?? [])
        {
            if (!SU.HasMountConfig(m))
            {
                resolved.Add(new ResolvedMount { Spec = m });
                continue;
            }
            GoferMountConf mountConf = mountConfs[mountIdx];
            mountIdx++;
            if (!mountConf.ShouldUseLisafs())
            {
                resolved.Add(new ResolvedMount { Spec = m });
                continue;
            }
            string dst;
            GoFileInfo? fi;
            try
            {
                dst = ResolveSymlinksImpl(root, root, m.Destination, 255, out fi);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"resolving symlinks to {GoText.Quote(m.Destination)}: {e.Message}", e);
            }
            string? relDst = GoPath.Rel(root, dst, out string? relErr) ?? throw new InvalidOperationException($"{GoText.Quote(dst)} could not be made relative to {GoText.Quote(root)}: {relErr}");
            List<string> opts = AdjustMountOptions(conf, GoPath.Join(root, relDst), m.Options);
            Mount cpy = m.Copy<Mount>();
            cpy.Destination = GoPath.Join("/", relDst);
            cpy.Options = opts;
            resolved.Add(new ResolvedMount { Spec = cpy, NonDir = fi is { } f && !f.IsDir });
        }
        return resolved;
    }
}
