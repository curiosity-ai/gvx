// Port of runsc/boot/vfs.go and mount_hints.go: filesystem registration,
// the container mount plan (compileMounts, prepareMounts,
// getMountNameAndOptions), and the rootfs, submount, /tmp, cgroup, shared,
// and overlay mounts of each container.
//
// Filesystem checkpoints are not
// ported; specs that need them fail with a clear error.

using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Runsc.Specutils;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Specs;
using Gvx.Timing;
using Cgroup2fsPkg = Gvx.Sentry.Fsimpl.Cgroup2fs.Cgroup2fs;
using CgroupfsPkg = Gvx.Sentry.Fsimpl.Cgroupfs.Cgroupfs;
using DevPkg = Gvx.Sentry.Fsimpl.Dev.Dev;
using DevptsPkg = Gvx.Sentry.Fsimpl.Devpts.Devpts;
using DevtmpfsPkg = Gvx.Sentry.Fsimpl.Devtmpfs.Devtmpfs;
using ErofsPkg = Gvx.Sentry.Fsimpl.Erofs.Erofs;
using FileMode = Gvx.Abi.FileMode;
using FusePkg = Gvx.Sentry.Fsimpl.Fuse.Fuse;
using GoferPkg = Gvx.Sentry.Fsimpl.Gofer.Gofer;
using HostFD = Gvx.Fd.FD;
using HostFSAccess = Gvx.Runsc.Boot.Filter.Config.HostFSAccess;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using MqfsPkg = Gvx.Sentry.Fsimpl.Mqfs.Mqfs;
using OverlayPkg = Gvx.Sentry.Fsimpl.Overlay.Overlay;
using ProcPkg = Gvx.Sentry.Fsimpl.Proc.Proc;
using SpecMount = Gvx.Specs.Mount;
using SpecUtil = Gvx.Runsc.Specutils.Specutils;
using SysPkg = Gvx.Sentry.Fsimpl.Sys.Sys;
using TmpfsPkg = Gvx.Sentry.Fsimpl.Tmpfs.Tmpfs;
using UserPkg = Gvx.Sentry.Fsimpl.User.User;
using VfsMount = Gvx.Sentry.Vfs.Mount;
using VfsPkg = Gvx.Sentry.Vfs.Vfs;

using Gvx.Runsc.Boot.Filter.Config;
using Linux = Gvx.Abi.Linux;
using KCgroup = Gvx.Sentry.Kernel.Cgroup;

namespace Gvx.Runsc.Boot;

/// <summary>Hands out descriptors in order (Go: fdDispenser).</summary>
internal sealed class FDDispenser(List<HostFD> fds)
{
    private int _next;

    /// <summary>Removes the next descriptor and releases it (Go: remove).</summary>
    public int Remove() => (int)RemoveAsFD().Release();

    /// <summary>Removes the next descriptor (Go: removeAsFD).</summary>
    public HostFD RemoveAsFD()
    {
        if (Empty())
        {
            throw new InvalidOperationException("fdDispenser out of fds");
        }
        return fds[_next++];
    }

    /// <summary>Reports whether every descriptor was handed out (Go: empty).</summary>
    public bool Empty() => _next >= fds.Count;

    // Go prints %v of the *fd.FD pointers; this prints identity hashes in their place.
    public override string ToString() => "{[" + string.Join(' ', fds.Skip(_next).Select(f => "0x" + System.Runtime.CompilerServices.RuntimeHelpers.GetHashCode(f).ToString("x", CultureInfo.InvariantCulture))) + "]}";
}

/// <summary>A mount of a container and what backs it (Go: mountInfo).</summary>
internal sealed class MountInfo
{
    public SpecMount Mount = null!;
    public HostFD? GoferFD;
    public MountHint? Hint;
    public GoferMountConf GoferMountConf = new();
    public HostFD? FilestoreFD;
}

/// <summary>Sets up the filesystem of one container (Go: containerMounter).</summary>
internal sealed class ContainerMounter
{
    public Loader L = null!;
    public Root? Root;

    /// <summary>The mounts to set up: the spec's, plus mandatory ones.</summary>
    public List<SpecMount> Mounts = [];

    public FDDispenser GoferFDs = null!;
    public FDDispenser GoferFilestoreFDs = null!;
    public HostFD? DevGoferFD;
    public List<GoferMountConf> GoferMountConfs = [];

    /// <summary>Mounts shared between containers, by source. Loader.Mu guards it.</summary>
    public Dictionary<string, VfsMount> SharedMounts = null!;

    public string ContainerID = "";
    public string ContainerName = "";

    /// <summary>Whether container-specific cgroups are mounted.</summary>
    public bool CgroupsMounted;

    public HostFD? RootfsUpperTarFD;
    public Config Conf = null!;

    /// <summary>The host filesystem access that the seccomp filters allow.</summary>
    public HostFSAccess HostFS;
}

public sealed partial class Loader
{
    // Go: tmpfsAllowedData.
    private static readonly string[] s_tmpfsAllowedData = ["mode", "size", "uid", "gid", "huge"];

    // Go: cgroupfsCPUDefaults.
    internal static Dictionary<string, long> CgroupfsCPUDefaults(long rawQuota, long rawPeriod)
    {
        const long defaultPeriod = 100000;
        const long defaultQuota = -1;
        long period = rawPeriod <= 0 ? defaultPeriod : rawPeriod;
        long quota = rawQuota <= 0 ? defaultQuota : rawQuota;
        return new Dictionary<string, long>(StringComparer.Ordinal)
        {
            ["cpu.cfs_quota_us"] = quota,
            ["cpu.cfs_period_us"] = period,
        };
    }

    // Go: cgroupfsMemoryDefaults.
    internal static Dictionary<string, long>? CgroupfsMemoryDefaults(ulong memoryLimit) =>
        memoryLimit == 0 ? null : new Dictionary<string, long>(StringComparer.Ordinal) { ["memory.limit_in_bytes"] = (long)memoryLimit };

    // Go: registerFilesystems.
    internal static void RegisterFilesystems(KernelT k, ContainerInfo info, Gvx.Rdma.Snapshot? rdmaSnapshot = null)
    {
        VirtualFilesystem vfsObj = k.VFS();
        // Go registers every type by pointer here.
        var userAll = new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true, GoByPointer = true };
        vfsObj.MustRegisterFilesystemType(CgroupfsPkg.Name, new Gvx.Sentry.Fsimpl.Cgroupfs.FilesystemType(), userAll);
        if (info.Conf.InSandboxCgroup == InSandboxCgroupType.V2)
        {
            vfsObj.MustRegisterFilesystemType(Cgroup2fsPkg.Name, new Gvx.Sentry.Fsimpl.Cgroup2fs.FilesystemType(), userAll);
        }
        vfsObj.MustRegisterFilesystemType(DevptsPkg.Name, new Gvx.Sentry.Fsimpl.Devpts.FilesystemType(), userAll);
        vfsObj.MustRegisterFilesystemType(DevPkg.Name, new Gvx.Sentry.Fsimpl.Dev.FilesystemType(), new RegisterFilesystemTypeOptions { GoByPointer = true });
        vfsObj.MustRegisterFilesystemType(DevtmpfsPkg.Name, new Gvx.Sentry.Fsimpl.Devtmpfs.FilesystemType(), userAll);
        vfsObj.MustRegisterFilesystemType(ErofsPkg.Name, new Gvx.Sentry.Fsimpl.Erofs.FilesystemType(), new RegisterFilesystemTypeOptions { AllowUserList = true, GoByPointer = true });
        vfsObj.MustRegisterFilesystemType(FusePkg.Name, new Gvx.Sentry.Fsimpl.Fuse.FilesystemType(), userAll);
        vfsObj.MustRegisterFilesystemType(GoferPkg.Name, new Gvx.Sentry.Fsimpl.Gofer.FilesystemType(), new RegisterFilesystemTypeOptions { AllowUserList = true, GoByPointer = true });
        vfsObj.MustRegisterFilesystemType(OverlayPkg.Name, new Gvx.Sentry.Fsimpl.Overlay.FilesystemType(), userAll);
        vfsObj.MustRegisterFilesystemType(ProcPkg.Name, new Gvx.Sentry.Fsimpl.Proc.FilesystemType(), userAll);
        vfsObj.MustRegisterFilesystemType(SysPkg.Name, new Gvx.Sentry.Fsimpl.Sys.FilesystemType(), userAll);
        vfsObj.MustRegisterFilesystemType(TmpfsPkg.Name, new Gvx.Sentry.Fsimpl.Tmpfs.FilesystemType(), userAll);
        vfsObj.MustRegisterFilesystemType(MqfsPkg.Name, new Gvx.Sentry.Fsimpl.Mqfs.FilesystemType(), userAll);

        // Register devices.
        Gvx.Sentry.Devices.Memdev.Memdev.Register(vfsObj);
        Gvx.Sentry.Devices.Ttydev.Ttydev.Register(vfsObj);
        if (Gvx.Sentry.Devices.Tundev.Tundev.IsNetTunSupported(k.RootNetworkNamespace()?.Stack()))
        {
            Gvx.Sentry.Devices.Tundev.Tundev.Register(vfsObj);
        }
        try
        {
            FusePkg.Register(vfsObj);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"registering fusedev: {e.Message}", e);
        }
        NvproxyRegisterDevices(info, vfsObj, k.NvidiaDriverVersion);
        RdmaproxyRegisterDevices(info, vfsObj, rdmaSnapshot);
    }

    // Go: nvproxyRegisterDevices.
    /// <summary>
    /// Registers a proxied uverbs device for each /dev/infiniband/uverbs*
    /// device of the spec, choosing the vendor plug-in from the PCI driver
    /// name in the host sysfs snapshot (Go: rdmaproxyRegisterDevices).
    /// </summary>
    internal static void RdmaproxyRegisterDevices(ContainerInfo info, VirtualFilesystem vfsObj, Gvx.Rdma.Snapshot? snapshot)
    {
        if (snapshot is null || !SpecUtil.RDMAEnabled(info.Spec, info.Conf))
        {
            return;
        }
        // Host uverbs minor to PCI driver name, from the leaf PCI node's uevent.
        var leafUevent = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var node in snapshot.PCINodes ?? [])
        {
            leafUevent[node.Path] = node.Attrs?.GetValueOrDefault("uevent") ?? "";
        }
        var driverByMinor = new Dictionary<uint, string>();
        foreach (var dev in snapshot.Devices ?? [])
        {
            string devStr = dev.Dev.Trim();
            int sep = devStr.IndexOf(':');
            if (sep < 0)
            {
                continue;
            }
            if (!GoText.TryParseUint(devStr[(sep + 1)..], 10, 32, out ulong minor64, out _))
            {
                continue;
            }
            foreach (string line in leafUevent.GetValueOrDefault(dev.LeafPCI, "").Split('\n'))
            {
                if (line.StartsWith("DRIVER=", StringComparison.Ordinal))
                {
                    driverByMinor[(uint)minor64] = line["DRIVER=".Length..];
                    break;
                }
            }
        }
        foreach (LinuxDevice devSpec in info.Spec.Linux?.Devices ?? [])
        {
            if (!devSpec.Path.StartsWith("/dev/infiniband/uverbs", StringComparison.Ordinal))
            {
                continue;
            }
            // Host uverbs devices carry the fixed uverbs major; a host with
            // over 32 RDMA devices assigns dynamic majors, which are not
            // supported.
            if ((uint)devSpec.Major != Gvx.Abi.Ib.Ib.IB_UVERBS_MAJOR)
            {
                throw new InvalidOperationException($"rdma: uverbs device {devSpec.Path} has char-device major {devSpec.Major}, want {Gvx.Abi.Ib.Ib.IB_UVERBS_MAJOR}: devices with a dynamically-allocated major are not supported");
            }
            uint minor = (uint)devSpec.Minor;
            string devName = GoPath.Base(devSpec.Path);
            string driverName = driverByMinor.GetValueOrDefault(minor, "");
            try
            {
                Gvx.Sentry.Devices.Rdmaproxy.Rdmaproxy.Register(vfsObj, devName, minor, driverName, snapshot.VerbsABIVersion);
            }
            catch (InvalidOperationException e)
            {
                Log.Warningf($"rdma: register {devSpec.Path}: {e.Message}");
                continue;
            }
            Log.Infof($"rdma: registered {devSpec.Path} minor={minor} driver={GoText.Quote(driverName)}");
        }
    }

    private static void NvproxyRegisterDevices(ContainerInfo info, VirtualFilesystem vfsObj, Gvx.Sentry.Devices.Nvproxy.Nvconf.DriverVersion version)
    {
        if (!SpecUtil.NVProxyEnabled(info.Spec, info.Conf))
        {
            return;
        }
        Gvx.Sentry.Devices.Nvproxy.Nvconf.DriverCaps driverCaps;
        try
        {
            driverCaps = SpecUtil.NVProxyDriverCapsAllowed(info.Conf);
        }
        catch (RunscException e)
        {
            throw new InvalidOperationException($"NVIDIA driver capabilities: {e.Message}", e);
        }
        try
        {
            info.NvproxyDevInfo = Gvx.Sentry.Devices.Nvproxy.Nvproxy.Register(vfsObj, new Gvx.Sentry.Devices.Nvproxy.Options
            {
                DriverVersion = version,
                DriverCaps = driverCaps,
                AllowUnsupportedDriver = info.Conf.NVProxyAllowUnsupportedDriver,
                HostSettings = info.NvidiaHostSettings ?? new(),
                UseDevGofer = true,
            });
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"registering nvproxy driver: {e.Message}", e);
        }
    }

    // Go: setupContainerVFS.
    private void SetupContainerVFS(IContext ctx, ContainerInfo info, ContainerMounter mntr, CreateProcessArgs procArgs)
    {
        // Create a context with root credentials to mount the filesystem (the
        // current user may not be privileged enough).
        Credentials rootCreds = Credentials.NewRootCredentials(procArgs.Credentials.UserNamespace);
        CreateProcessArgs rootProcArgs = procArgs.Clone();
        rootProcArgs.WorkingDirectory = "/";
        rootProcArgs.Credentials = rootCreds;
        rootProcArgs.Umask = 0x12; // 0022
        rootProcArgs.MaxSymlinkTraversals = Linux.MaxSymlinkTraversals;
        IContext rootCtx = rootProcArgs.NewContext(K);

        MountNamespace mns;
        try
        {
            mns = MountAll(mntr, rootCtx, rootCreds, info.Spec, info.Conf, rootProcArgs, info.StartupTimeline);
        }
        catch (Exception e) when (e is InvalidOperationException or VfsException)
        {
            throw new InvalidOperationException($"failed to setupFS: {e.Message}", e);
        }
        procArgs.MountNamespace = mns;

        // If cgroups are mounted, only check for the cgroup mounts of the container.
        if (mntr.CgroupsMounted && info.Conf.InSandboxCgroup != InSandboxCgroupType.V2)
        {
            CgroupRegistry cgroupRegistry = K.CgroupRegistry()!;
            foreach (string ctrl in CgroupControllerType.All)
            {
                if (cgroupRegistry.FindCgroup(ctx, ctrl, "/" + mntr.ContainerID, out KCgroup cg) is not null)
                {
                    throw new InvalidOperationException($"cgroup mount for controller {ctrl} not found");
                }
                procArgs.InitialCgroups ??= new Dictionary<KCgroup, byte>(CgroupControllerType.All.Length);
                procArgs.InitialCgroups[cg] = 0;
            }
        }

        VirtualDentry mnsRoot = mns.Root(rootCtx);
        try
        {
            try
            {
                CreateDeviceFiles(rootCtx, rootCreds, info, K.VFS(), mnsRoot);
            }
            catch (Exception e) when (e is InvalidOperationException or VfsException)
            {
                throw new InvalidOperationException($"failed to create device files: {e.Message}", e);
            }
            info.StartupTimeline.Reached("device files created");
            InstallHttpProxyTrust(rootCtx, rootCreds, info, mnsRoot, procArgs);

            var mkdirOpts = new MkdirOptions { Mode = new FileMode(0x1ED) }; // 0755
            if (K.VFS().MkdirAllAt(ctx, procArgs.WorkingDirectory, mnsRoot, rootCreds, ref mkdirOpts, true) is var merr && merr != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"failed to create process working directory {GoText.Quote(procArgs.WorkingDirectory)}: {merr.Message()}");
            }
        }
        finally
        {
            mnsRoot.DecRef(rootCtx);
        }

        // We are executing a file directly. Do not resolve the executable path.
        if (procArgs.File is not null)
        {
            return;
        }
        // Resolve the executable path from the working dir and environment.
        procArgs.Filename = UserPkg.ResolveExecutablePath(ctx, procArgs);
        info.StartupTimeline.Reached("executable path resolved");
    }

    private static SpecMount CloneMount(SpecMount m) => new()
    {
        Destination = m.Destination,
        Type = m.Type,
        Source = m.Source,
        Options = m.Options is null ? null : [.. m.Options],
        UIDMappings = m.UIDMappings,
        GIDMappings = m.GIDMappings,
    };

    /// <summary>
    /// The supported mounts of the spec plus the mandatory ones (Go:
    /// compileMounts). It must not add or remove gofer mounts or reorder them.
    /// </summary>
    internal static List<SpecMount> CompileMounts(Spec spec, Config conf, string containerID)
    {
        _ = containerID;
        bool procMounted = false, sysMounted = false, devMounted = false, devptsMounted = false, cgroupsMounted = false;
        var mounts = new List<SpecMount>();
        foreach (SpecMount orig in spec.Mounts ?? [])
        {
            SpecMount m = CloneMount(orig);
            if (conf.InSandboxCgroup == InSandboxCgroupType.V2)
            {
                // Only a single unified mount at /sys/fs/cgroup.
                if ((m.Type == CgroupfsPkg.Name || m.Type == Cgroup2fsPkg.Name) && GoPath.Clean(m.Destination).StartsWith("/sys/fs/cgroup/", StringComparison.Ordinal))
                {
                    continue;
                }
            }
            else if (m.Type == CgroupfsPkg.Name && cgroupsMounted)
            {
                continue;
            }
            switch (GoPath.Clean(m.Destination))
            {
                case "/proc":
                    procMounted = true;
                    break;
                case "/sys":
                    sysMounted = true;
                    break;
                case "/dev":
                    m.Type = DevPkg.Name;
                    devMounted = true;
                    break;
                case "/dev/pts":
                    m.Type = DevptsPkg.Name;
                    devptsMounted = true;
                    break;
                case "/sys/fs/cgroup":
                    cgroupsMounted = true;
                    break;
            }
            mounts.Add(m);
        }
        // Mount proc and sys even if the user did not ask for them, as the spec says.
        var mandatoryMounts = new List<SpecMount>();
        if (!procMounted)
        {
            mandatoryMounts.Add(new SpecMount { Type = ProcPkg.Name, Destination = "/proc" });
        }
        if (!sysMounted)
        {
            mandatoryMounts.Add(new SpecMount { Type = SysPkg.Name, Destination = "/sys" });
        }
        if (!devMounted)
        {
            mandatoryMounts.Add(new SpecMount { Type = DevPkg.Name, Destination = "/dev" });
        }
        if (!devptsMounted)
        {
            mandatoryMounts.Add(new SpecMount { Type = DevptsPkg.Name, Destination = "/dev/pts" });
        }
        // The mandatory mounts go first: they are needed before others are mounted.
        mandatoryMounts.AddRange(mounts);
        return mandatoryMounts;
    }

    /// <summary>The gofer mount data for a connection descriptor (Go: goferMountData).</summary>
    internal static List<string> GoferMountData(int fd, FileAccessType fa, Config conf, bool suppressDirectFS)
    {
        string f = fd.ToString(CultureInfo.InvariantCulture);
        var opts = new List<string> { "trans=fd", "rfdno=" + f, "wfdno=" + f };
        if (fa == FileAccessType.Shared)
        {
            opts.Add("cache=remote_revalidating");
        }
        if (conf.DirectFS && !suppressDirectFS)
        {
            opts.Add("directfs");
        }
        if (!conf.HostFifo.AllowOpen())
        {
            opts.Add("disable_fifo_open");
        }
        if (conf.CharacterDevicePolicy.AllowsPassthrough())
        {
            opts.Add("char_device_policy=" + conf.CharacterDevicePolicy.String());
        }
        if (conf.InodeNumbers == InodeNumbers.Virtual)
        {
            opts.Add("virtual_inode_numbers");
        }
        return opts;
    }

    /// <summary>
    /// Splits opts into those with an allowed key and the rest (Go:
    /// consumeMountOptions). Throws for a malformed option.
    /// </summary>
    internal static (List<string>? Rem, List<string>? Out) ConsumeMountOptions(List<string>? opts, params string[] allowedKeys)
    {
        List<string>? rem = null, @out = null;
        foreach (string o in opts ?? [])
        {
            if (ParseMountOption(o, allowedKeys))
            {
                (@out ??= []).Add(o);
            }
            else
            {
                (rem ??= []).Add(o);
            }
        }
        return (rem, @out);
    }

    // Go: parseMountOption.
    private static bool ParseMountOption(string opt, string[] allowedKeys)
    {
        string[] kv = opt.Split('=', 3);
        if (kv.Length > 2)
        {
            throw new InvalidOperationException($"invalid option {GoText.Quote(opt)}");
        }
        if (!allowedKeys.Contains(kv[0]))
        {
            return false;
        }
        if (opt.Contains(','))
        {
            throw new InvalidOperationException($"invalid option {GoText.Quote(opt)}: contains ','");
        }
        return true;
    }

    // Go: newContainerMounter. Callers hold Mu.
    private ContainerMounter NewContainerMounter(ContainerInfo info) => new()
    {
        L = this,
        Root = info.Spec.Root,
        Mounts = CompileMounts(info.Spec, info.Conf, info.ProcArgs.ContainerID),
        GoferFDs = new FDDispenser(info.GoferFDs),
        GoferFilestoreFDs = new FDDispenser(info.GoferFilestoreFDs),
        DevGoferFD = info.DevGoferFD,
        GoferMountConfs = info.GoferMountConfs,
        SharedMounts = SharedMounts,
        ContainerID = info.Cid,
        ContainerName = info.ContainerName,
        RootfsUpperTarFD = info.RootfsUpperTarFD,
        Conf = info.Conf,
        HostFS = HostFS,
    };

    // Go: containerMounter.checkDispenser.
    private static void CheckDispenser(ContainerMounter c)
    {
        if (!c.GoferFDs.Empty())
        {
            throw new InvalidOperationException($"not all gofer FDs were consumed, remaining: {c.GoferFDs}");
        }
        if (!c.GoferFilestoreFDs.Empty())
        {
            throw new InvalidOperationException($"not all gofer Filestore FDs were consumed, remaining: {c.GoferFilestoreFDs}");
        }
        if (c.DevGoferFD is not null && c.DevGoferFD.FD >= 0)
        {
            throw new InvalidOperationException($"dev gofer FD was not consumed: {c.DevGoferFD.FD}");
        }
    }

    // Go: getMountAccessType.
    private static FileAccessType GetMountAccessType(Config conf, MountHint? hint) =>
        hint is not null ? hint.FileAccessType() : conf.FileAccessMounts;

    // Go: mountAll.
    private MountNamespace MountAll(ContainerMounter c, IContext rootCtx, Credentials rootCreds, Spec spec, Config conf, CreateProcessArgs rootProcArgs, Timeline? timeline)
    {
        Log.Infof($"Configuring container's file system");
        MountNamespace mns;
        try
        {
            mns = CreateMountNamespace(c, rootCtx, spec, conf, rootCreds);
        }
        catch (Exception e) when (e is InvalidOperationException or VfsException)
        {
            throw new InvalidOperationException($"creating mount namespace: {e.Message}", e);
        }
        rootProcArgs.MountNamespace = mns;
        bool ok = false;
        try
        {
            timeline.Reached("rootfs mounted");
            VirtualDentry root = mns.Root(rootCtx);
            try
            {
                // Make the root writable to create submount points, and restore its mode after.
                bool wasRO = root.Mount.ReadOnly();
                if (wasRO && K.VFS().SetMountReadOnly(root.Mount, false) is var rerr && rerr != Errno.NOERRNO)
                {
                    throw new InvalidOperationException($"failed to set mount at \"/\" readwrite: {rerr.Message()}");
                }
                try
                {
                    try
                    {
                        MountSubmounts(c, rootCtx, spec, conf, mns, rootCreds, timeline);
                    }
                    catch (Exception e) when (e is InvalidOperationException or VfsException)
                    {
                        throw new InvalidOperationException($"mounting submounts: {e.Message}", e);
                    }
                }
                finally
                {
                    if (wasRO && K.VFS().SetMountReadOnly(root.Mount, true) is var r2 && r2 != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException($"failed to restore mount at \"/\" back to readonly: {r2.Message()}");
                    }
                }
            }
            finally
            {
                root.DecRef(rootCtx);
            }
            timeline.Reached("submounts mounted");
            ok = true;
            return mns;
        }
        finally
        {
            if (!ok)
            {
                rootProcArgs.MountNamespace = null;
                mns.DecRef(rootCtx);
            }
        }
    }

    private static Errno Check(Errno e, string context)
    {
        if (e != Errno.NOERRNO)
        {
            throw new InvalidOperationException(context.Length == 0 ? e.Message() : $"{context}: {e.Message()}");
        }
        return e;
    }

    // Go: createMountNamespace.
    private MountNamespace CreateMountNamespace(ContainerMounter c, IContext ctx, Spec spec, Config conf, Credentials creds)
    {
        GoferMountConf rootfsConf = c.GoferMountConfs[0];
        RootfsHint? rootfsHint;
        try
        {
            rootfsHint = RootfsHint.NewRootfsHint(spec);
        }
        catch (Exception e) when (e is InvalidOperationException or FormatException or ArgumentException)
        {
            throw new InvalidOperationException($"parsing rootfs hint: {e.Message}", e);
        }
        bool suppressDirectFS = rootfsHint is not null && rootfsHint.SuppressDirectFS;
        if (rootfsConf.ShouldUseLisafs() && conf.DirectFS && !suppressDirectFS && !Root.Conf.DisableSeccomp)
        {
            HostFSAccess need = rootfsConf.ShouldUseOverlayfs() ? HostFSAccess.ReadOnly : HostFSAccess.ReadWrite;
            if (c.HostFS < need)
            {
                throw new InvalidOperationException($"root mount needs {need.String()} access to the host filesystem, but the seccomp filters of the sandbox only allow {c.HostFS.String()}");
            }
        }
        int ioFD = c.GoferFDs.Remove();
        string fsName;
        MountOptions opts;
        if (rootfsConf.ShouldUseLisafs())
        {
            fsName = GoferPkg.Name;
            List<string> data = GoferMountData(ioFD, conf.FileAccess, conf, suppressDirectFS);
            // We can't check for overlayfs here because sandbox is chroot'ed and gofer
            // can only send mount options for specs.Mounts (specs.Root is missing
            // Options field). So assume root is always on top of overlayfs.
            data.Add("overlayfs_stale_read");
            // Configure the dentry cache size of the gofer.
            GoferPkg.SetDentryCacheSize(conf.DCache);
            opts = new MountOptions
            {
                ReadOnly = c.Root?.Readonly ?? false,
                GetFilesystemOptions = new GetFilesystemOptions
                {
                    InternalMount = true,
                    Data = string.Join(',', data),
                    InternalData = new Gvx.Sentry.Fsimpl.Gofer.InternalFilesystemOptions { UniqueID = new Gvx.Sentry.Checkpoint.ResourceID(c.ContainerName, "/") },
                },
            };
        }
        else if (rootfsConf.ShouldUseErofs())
        {
            fsName = ErofsPkg.Name;
            opts = new MountOptions
            {
                ReadOnly = c.Root?.Readonly ?? false,
                GetFilesystemOptions = new GetFilesystemOptions
                {
                    InternalMount = true,
                    Data = $"ifd={ioFD}",
                    InternalData = new Gvx.Sentry.Fsimpl.Erofs.InternalFilesystemOptions { UniqueID = new Gvx.Sentry.Checkpoint.ResourceID(c.ContainerName, "/") },
                },
            };
        }
        else
        {
            throw new InvalidOperationException($"unsupported rootfs config: {rootfsConf}");
        }
        Log.Infof($"Mounting root with {fsName}, ioFD: {ioFD}");

        Action? cleanup = null;
        try
        {
            if (rootfsConf.ShouldUseOverlayfs())
            {
                Log.Infof($"Adding overlay on top of root");
                HostFD? filestoreFD = rootfsConf.IsFilestorePresent() ? c.GoferFilestoreFDs.RemoveAsFD() : null;
                try
                {
                    (opts, cleanup) = ConfigureOverlay(c, ctx, conf, creds, opts, fsName, filestoreFD, rootfsConf, "/", c.RootfsUpperTarFD);
                }
                catch (Exception e) when (e is InvalidOperationException or VfsException)
                {
                    throw new InvalidOperationException($"mounting root with overlay: {e.Message}", e);
                }
                fsName = OverlayPkg.Name;
            }
            else if (c.RootfsUpperTarFD is not null)
            {
                throw new InvalidOperationException($"rootfs-upper-tar-fd is set when overlay is disabled for rootfs: rootfsConf={rootfsConf}");
            }

            // Mount the root on an internal tmpfs mount namespace root so the
            // root can be unmounted and replaced.
            if (K.VFS().NewMountNamespace(ctx, creds, "rootfs", "tmpfs", new MountOptions { ReadOnly = true, Locked = true }, K, out MountNamespace? mns) is var nerr && nerr != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"setting up mount namespace: {nerr.Message()}");
            }
            try
            {
                if (K.VFS().MountDisconnected(ctx, creds, "root", fsName, opts, out VfsMount? mnt) is var merr && merr != Errno.NOERRNO)
                {
                    throw new InvalidOperationException($"creating root file system: {merr.Message()}");
                }
                try
                {
                    VirtualDentry root = mns!.Root(ctx);
                    try
                    {
                        var target = new PathOperation { Root = root, Start = root };
                        if (K.VFS().ConnectMountAt(ctx, creds, mnt!, ref target) is var cerr && cerr != Errno.NOERRNO)
                        {
                            throw new InvalidOperationException($"mounting root file system: {cerr.Message()}");
                        }
                    }
                    finally
                    {
                        root.DecRef(ctx);
                    }
                }
                finally
                {
                    mnt!.DecRef(ctx);
                }
                mns!.IncRef();
                return mns;
            }
            finally
            {
                mns!.DecRef(ctx);
            }
        }
        finally
        {
            cleanup?.Invoke();
        }
    }

    // Go: configureOverlay. Returns the overlay mount options and a cleanup
    // that drops the layer references.
    private (MountOptions, Action) ConfigureOverlay(ContainerMounter c, IContext ctx, Config conf, Credentials creds, MountOptions lowerOpts, string lowerFSName, HostFD? filestoreFD, GoferMountConf mountConf, string dst, HostFD? rootfsUpperTarFD)
    {
        // Upper and lower layers share the mount options, but the upper gets
        // its own filesystem options.
        MountOptions upperOpts = lowerOpts;
        upperOpts.GetFilesystemOptions = new GetFilesystemOptions { InternalMount = true };
        if (mountConf.Size.Length != 0)
        {
            upperOpts.GetFilesystemOptions.Data = "size=" + mountConf.Size;
        }
        MountOptions overlayOpts = lowerOpts;
        overlayOpts.GetFilesystemOptions = new GetFilesystemOptions { InternalMount = true };

        // All writes go to the upper layer, so the lower can be read-only.
        lowerOpts.ReadOnly = true;
        Check(K.VFS().MountDisconnected(ctx, creds, "", lowerFSName, lowerOpts, out VfsMount? lower), "");
        var cleanups = new List<Action> { () => lower!.DecRef(ctx) };
        bool ok = false;
        try
        {
            var lowerRootVD = new VirtualDentry(lower, lower!.Root());
            var lpop = new PathOperation { Root = lowerRootVD, Start = lowerRootVD };
            if (K.VFS().StatAt(ctx, creds, ref lpop, new StatOptions { Mask = Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_MODE | Linux.STATX_TYPE }, out Statx stat) is var serr && serr != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"failed to stat lower layer's root: {serr.Message()}");
            }
            if ((stat.Mask & Linux.STATX_TYPE) == 0)
            {
                throw new InvalidOperationException("failed to get file type of lower layer's root");
            }
            uint rootType = (uint)(stat.Mode & Linux.S_IFMT);
            if (rootType != Linux.S_IFDIR && rootType != Linux.S_IFREG)
            {
                throw new InvalidOperationException($"lower layer's root has unsupported file type {rootType}");
            }

            // Create the upper layer.
            var tmpfsOpts = new Gvx.Sentry.Fsimpl.Tmpfs.FilesystemOpts
            {
                RootFileType = (ushort)rootType,
                // If a mount is being overlaid, it should not be limited by the default tmpfs size limit.
                DisableDefaultSizeLimit = true,
                TarNanosecondTimestamps = conf.TarTimestampResolution == TarTimestampResolution.Nanoseconds,
            };
            if (filestoreFD is not null)
            {
                // Create the memory file of a disk-backed overlay.
                var resourceID = new Gvx.Sentry.Checkpoint.ResourceID(c.ContainerName, dst);
                Gvx.Sentry.Pgalloc.MemoryFile mf;
                try
                {
                    (mf, _) = CreatePrivateMemoryFile(filestoreFD, resourceID, c.ContainerID, FsRestore);
                }
                catch (InvalidOperationException e)
                {
                    throw new InvalidOperationException($"failed to create memory file for overlay: {e.Message}", e);
                }
                tmpfsOpts.MemoryFile = mf;
                Stream? sourceTar;
                try
                {
                    sourceTar = FsRestore.TmpfsSourceTarOrNone(resourceID, c.ContainerID);
                }
                catch (InvalidOperationException e)
                {
                    mf.Destroy();
                    throw new InvalidOperationException($"failed to get tar archive from filesystem checkpoint: {e.Message}", e);
                }
                if (sourceTar is not null)
                {
                    Log.Infof($"Loading filesystem checkpoint tree for {GoText.Quote(resourceID.ToString())}");
                    tmpfsOpts.SourceTar = sourceTar;
                    tmpfsOpts.SourceTarFSCheckpoint = true;
                }
            }
            // The rootfs upper tar file, if any, fills the upper tmpfs of the
            // root's overlay.
            if (rootfsUpperTarFD is not null)
            {
                tmpfsOpts.SourceTar = new Gvx.Fd.FDStream(rootfsUpperTarFD);
            }
            upperOpts.GetFilesystemOptions.InternalData = tmpfsOpts;
            if (K.VFS().MountDisconnected(ctx, creds, "", TmpfsPkg.Name, upperOpts, out VfsMount? upper) is var uerr && uerr != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"failed to create upper layer for overlay, opts: {upperOpts.GetFilesystemOptions.Data}: {uerr.Message()}");
            }
            cleanups.Add(() => upper!.DecRef(ctx));
            var upperRootVD = new VirtualDentry(upper, upper!.Root());

            // If the root is a regular file, copy its contents to the upper layer.
            if (rootType == Linux.S_IFREG)
            {
                var p1 = new PathOperation { Root = lowerRootVD, Start = lowerRootVD };
                var o1 = new OpenOptions { Flags = (uint)Linux.O_RDONLY };
                Check(K.VFS().OpenAt(ctx, creds, ref p1, ref o1, out FileDescription? lowerFD), "failed to open lower layer root for copying");
                try
                {
                    var p2 = new PathOperation { Root = upperRootVD, Start = upperRootVD };
                    var o2 = new OpenOptions { Flags = (uint)Linux.O_WRONLY };
                    Check(K.VFS().OpenAt(ctx, creds, ref p2, ref o2, out FileDescription? upperFD), "failed to open upper layer root for copying");
                    try
                    {
                        Check(CopyRegularFileData(ctx, upperFD!, lowerFD!), "failed to copy up overlay file");
                    }
                    finally
                    {
                        upperFD!.DecRef(ctx);
                    }
                }
                finally
                {
                    lowerFD!.DecRef(ctx);
                }
            }

            // Propagate the lower layer's root's owner, group, and mode to the upper
            // layer's root for consistency with VFS1.
            var upperRootSetStat = new SetStatOptions
            {
                Stat = new Statx
                {
                    Mask = (uint)((Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_MODE) & stat.Mask),
                    UID = stat.UID,
                    GID = stat.GID,
                    Mode = stat.Mode,
                },
            };
            if (mountConf.IsSelfBacked())
            {
                // Preserve the root's mtime, then hide the self filestore with a whiteout.
                var up = new PathOperation { Root = upperRootVD, Start = upperRootVD };
                Check(K.VFS().StatAt(ctx, creds, ref up, new StatOptions { Mask = Linux.STATX_MTIME }, out Statx upperRootStat), "failed to stat upper layer's root");
                upperRootSetStat.Stat.Mask |= Linux.STATX_MTIME;
                upperRootSetStat.Stat.Mtime = upperRootStat.Mtime;
                var wpop = new PathOperation
                {
                    Root = upperRootVD,
                    Start = upperRootVD,
                    Path = Gvx.Fspath.Path.Parse(Encoding.UTF8.GetBytes(Sentryapi.Sentryapi.SelfFilestoreName(SandboxID))),
                };
                Check(OverlayPkg.CreateWhiteout(ctx, K.VFS(), creds, ref wpop), "failed to create whiteout to hide self overlay filestore");
            }
            var sp = new PathOperation { Root = upperRootVD, Start = upperRootVD };
            Check(K.VFS().SetStatAt(ctx, creds, ref sp, upperRootSetStat), "");

            overlayOpts.GetFilesystemOptions.InternalData = new Gvx.Sentry.Fsimpl.Overlay.FilesystemOptions
            {
                UpperRoot = upperRootVD,
                LowerRoots = [lowerRootVD],
            };
            ok = true;
            return (overlayOpts, () =>
            {
                foreach (Action a in cleanups)
                {
                    a();
                }
            });
        }
        finally
        {
            if (!ok)
            {
                foreach (Action a in cleanups)
                {
                    a();
                }
            }
        }
    }

    // Go: vfs.CopyRegularFileData.
    private static Errno CopyRegularFileData(IContext ctx, FileDescription dstFD, FileDescription srcFD)
    {
        byte[] buf = new byte[32 * 1024];
        while (true)
        {
            Errno readErr = srcFD.Read(ctx, Gvx.Usermem.IOSequence.OfBytes(buf), default, out long readN);
            if (readErr != Errno.NOERRNO && readErr != GoErr.EOF)
            {
                return readErr;
            }
            var src = Gvx.Usermem.IOSequence.OfBytes(buf).TakeFirst(readN);
            while (src.NumBytes != 0)
            {
                Errno writeErr = dstFD.Write(ctx, src, default, out long writeN);
                src = src.DropFirst(writeN);
                if (writeErr != Errno.NOERRNO)
                {
                    return writeErr;
                }
            }
            if (readErr == GoErr.EOF || readN == 0)
            {
                return Errno.NOERRNO;
            }
        }
    }

    // Go: mountSubmounts.
    private void MountSubmounts(ContainerMounter c, IContext ctx, Spec spec, Config conf, MountNamespace mns, Credentials creds, Timeline? timeline)
    {
        List<MountInfo> mounts = PrepareMounts(c, conf);
        timeline.Reached("submounts prepared");
        var restore = new List<VfsMount>();
        try
        {
            foreach (MountInfo submount in mounts)
            {
                Log.Debugf($"Mounting {GoText.Quote(submount.Mount.Source)} to {GoText.Quote(submount.Mount.Destination)}, type: {submount.Mount.Type}, options: [{string.Join(' ', submount.Mount.Options ?? [])}]");
                VfsMount? mnt;
                if (submount.Hint is not null && submount.Hint.ShouldShareMount())
                {
                    VfsMount sharedMount;
                    try
                    {
                        sharedMount = GetSharedMount(c, ctx, spec, conf, submount, creds);
                    }
                    catch (Exception e) when (e is InvalidOperationException or VfsException)
                    {
                        throw new InvalidOperationException($"getting shared mount {GoText.Quote(submount.Hint.Name)}: {e.Message}", e);
                    }
                    try
                    {
                        mnt = MountSharedSubmount(c, ctx, conf, mns, creds, submount, sharedMount);
                    }
                    catch (Exception e) when (e is InvalidOperationException or VfsException)
                    {
                        throw new InvalidOperationException($"mount shared mount {GoText.Quote(submount.Hint.Name)} to {GoText.Quote(submount.Mount.Destination)}: {e.Message}", e);
                    }
                }
                else if (submount.Mount.Type == CgroupfsPkg.Name || submount.Mount.Type == Cgroup2fsPkg.Name)
                {
                    if (conf.InSandboxCgroup == InSandboxCgroupType.V2)
                    {
                        if (submount.Mount.Type == CgroupfsPkg.Name)
                        {
                            submount.Mount.Type = Cgroup2fsPkg.Name;
                        }
                        try
                        {
                            mnt = MountSubmount(c, ctx, spec, conf, mns, creds, submount);
                        }
                        catch (Exception e) when (e is InvalidOperationException or VfsException)
                        {
                            throw new InvalidOperationException($"mount cgroup2 {GoText.Quote(submount.Mount.Destination)}: {e.Message}", e);
                        }
                    }
                    else
                    {
                        try
                        {
                            MountCgroupSubmounts(c, ctx, spec, conf, mns, creds, submount);
                        }
                        catch (Exception e) when (e is InvalidOperationException or VfsException)
                        {
                            throw new InvalidOperationException($"mount cgroup {GoText.Quote(submount.Mount.Destination)}: {e.Message}", e);
                        }
                        mnt = null;
                    }
                }
                else
                {
                    try
                    {
                        mnt = MountSubmount(c, ctx, spec, conf, mns, creds, submount);
                    }
                    catch (Exception e) when (e is InvalidOperationException or VfsException)
                    {
                        throw new InvalidOperationException($"mount submount {GoText.Quote(submount.Mount.Destination)}: {e.Message}", e);
                    }
                }
                if (mnt is not null && mnt.ReadOnly())
                {
                    // Make the mount writable to create submount points; restore it after.
                    Check(K.VFS().SetMountReadOnly(mnt, false), $"failed to set mount at {GoText.Quote(submount.Mount.Destination)} readwrite");
                    restore.Add(mnt);
                }
                timeline.Reached($"mounted {GoText.Quote(submount.Mount.Destination)}");
            }
            try
            {
                MountTmp(c, ctx, spec, conf, creds, mns);
            }
            catch (Exception e) when (e is InvalidOperationException or VfsException)
            {
                throw new InvalidOperationException($"mount submount \"/tmp\": {e.Message}", e);
            }
        }
        finally
        {
            for (int i = restore.Count - 1; i >= 0; i--)
            {
                if (K.VFS().SetMountReadOnly(restore[i], true) is var e && e != Errno.NOERRNO)
                {
                    throw new InvalidOperationException($"failed to restore mount back to readonly: {e.Message()}");
                }
            }
        }
    }

    /// <summary>
    /// Matches the mounts to their gofer configurations and descriptors and
    /// sorts them by destination length (Go: prepareMounts).
    /// </summary>
    internal List<MountInfo> PrepareMounts(ContainerMounter c, Config? conf)
    {
        if (c.DevGoferFD is not null)
        {
            if (conf is not null && conf.DirectFS && !Root.Conf.DisableSeccomp && c.HostFS < HostFSAccess.ReadWrite)
            {
                throw new InvalidOperationException($"device gofer needs {HostFSAccess.ReadWrite.String()} access to the host filesystem, but the seccomp filters of the sandbox only allow {c.HostFS.String()}");
            }
            int devFD = (int)c.DevGoferFD.Release();
            if (Gvx.Devutil.GoferClient.NewGoferClient(K.SupervisorContext(), c.ContainerName, devFD, out var client) is var derr && derr != Errno.NOERRNO)
            {
                throw new InvalidOperationException(derr.Message());
            }
            K.AddDevGofer(c.ContainerName, new DevGoferHandle(client!));
        }
        var mounts = new List<MountInfo>();
        int goferMntIdx = 1; // The first index is for rootfs.
        foreach (SpecMount m in c.Mounts)
        {
            var info = new MountInfo
            {
                Mount = m,
                Hint = MountHints?.FindMount(m.Source),
            };
            bool isErofs = SpecUtil.IsErofsMount(info.Mount);
            if (!isErofs)
            {
                SpecUtil.MaybeConvertToBindMount(info.Mount);
            }
            if (SpecUtil.HasMountConfig(info.Mount))
            {
                if (goferMntIdx >= c.GoferMountConfs.Count)
                {
                    throw new InvalidOperationException($"missing gofer mount config for mount {GoText.Quote(info.Mount.Source)} (dest: {GoText.Quote(info.Mount.Destination)})");
                }
                info.GoferMountConf = c.GoferMountConfs[goferMntIdx];
                if (!info.GoferMountConf.ShouldUseTmpfs() && info.GoferMountConf.ShouldUseErofs() != isErofs)
                {
                    throw new InvalidOperationException($"mount {GoText.Quote(info.Mount.Source)} (dest: {GoText.Quote(info.Mount.Destination)}, type: {GoText.Quote(info.Mount.Type)}) does not match gofer mount config {info.GoferMountConf}");
                }
                if (info.GoferMountConf.ShouldUseLisafs() || info.GoferMountConf.ShouldUseErofs())
                {
                    info.GoferFD = c.GoferFDs.RemoveAsFD();
                }
                if (info.GoferMountConf.IsFilestorePresent())
                {
                    info.FilestoreFD = c.GoferFilestoreFDs.RemoveAsFD();
                }
                if (info.GoferMountConf.ShouldUseTmpfs())
                {
                    SpecUtil.ChangeMountType(info.Mount, TmpfsPkg.Name);
                }
                goferMntIdx++;
            }
            mounts.Add(info);
        }
        CheckDispenser(c);
        // Sort the mounts so that parents are mounted before children.
        GoSort.Slice(mounts, (a, b) => a.Mount.Destination.Length < b.Mount.Destination.Length);
        return mounts;
    }

    // Go: isDirectFSBindMount.
    private bool IsDirectFSBindMount(Config conf, MountInfo submount) =>
        conf.DirectFS && (submount.Hint is null || !submount.Hint.SuppressDirectFS) && !Root.Conf.DisableSeccomp && submount.Mount.Type == Sentryapi.Sentryapi.Bind;

    // Go: checkDirectFSMountAllowed.
    private void CheckDirectFSMountAllowed(ContainerMounter c, Config conf, MountInfo submount, bool overlaid)
    {
        if (!IsDirectFSBindMount(conf, submount))
        {
            return;
        }
        HostFSAccess need = overlaid ? HostFSAccess.ReadOnly : submount.GoferMountConf.NonDir ? HostFSAccess.ReadWriteExistingFiles : HostFSAccess.ReadWrite;
        if (c.HostFS < need)
        {
            throw new InvalidOperationException($"mount {GoText.Quote(submount.Mount.Source)} (dest: {GoText.Quote(submount.Mount.Destination)}) needs {need.String()} access to the host filesystem, but the seccomp filters of the sandbox only allow {c.HostFS.String()}");
        }
    }

    // Go: checkMountRootMode.
    private void CheckMountRootMode(ContainerMounter c, Config conf, MountInfo submount, FileMode rootMode, bool overlaid)
    {
        if (!IsDirectFSBindMount(conf, submount))
        {
            return;
        }
        string pre = $"mount {GoText.Quote(submount.Mount.Source)} (dest: {GoText.Quote(submount.Mount.Destination)})";
        if (overlaid)
        {
            if (c.HostFS < HostFSAccess.ReadOnly)
            {
                throw new InvalidOperationException($"{pre} needs {HostFSAccess.ReadOnly.String()} access to the host filesystem, but the seccomp filters of the sandbox only allow {c.HostFS.String()}");
            }
            return;
        }
        if (c.HostFS >= HostFSAccess.ReadWrite)
        {
            return;
        }
        if (rootMode.IsDir())
        {
            throw new InvalidOperationException($"{pre} is a directory and needs {HostFSAccess.ReadWrite.String()} access to the host filesystem, but the seccomp filters of the sandbox only allow {c.HostFS.String()}");
        }
        if (rootMode.FileType().Value == Linux.S_IFLNK)
        {
            throw new InvalidOperationException($"{pre} is a symlink and needs {HostFSAccess.ReadWrite.String()} access to the host filesystem, but the seccomp filters of the sandbox only allow {c.HostFS.String()}");
        }
        if (c.HostFS < HostFSAccess.ReadWriteExistingFiles)
        {
            throw new InvalidOperationException($"{pre} needs {HostFSAccess.ReadWriteExistingFiles.String()} access to the host filesystem, but the seccomp filters of the sandbox only allow {c.HostFS.String()}");
        }
    }

    // Go: getPathMode.
    private Errno GetPathMode(IContext ctx, Credentials creds, ref PathOperation path, out FileMode mode)
    {
        mode = default;
        Errno err = K.VFS().StatAt(ctx, creds, ref path, new StatOptions { Mask = Linux.STATX_TYPE }, out Statx stat);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if ((stat.Mask & Linux.STATX_TYPE) == 0)
        {
            throw new InvalidOperationException("failed to get file type");
        }
        mode = new FileMode(stat.Mode);
        return Errno.NOERRNO;
    }

    // Go: mountSubmount.
    private VfsMount? MountSubmount(ContainerMounter c, IContext ctx, Spec spec, Config conf, MountNamespace mns, Credentials creds, MountInfo submount)
    {
        CheckDirectFSMountAllowed(c, conf, submount, submount.GoferMountConf.ShouldUseOverlayfs());
        string fsName;
        MountOptions opts;
        try
        {
            (fsName, opts) = GetMountNameAndOptions(spec, conf, submount, ProductName, c.ContainerName, c.ContainerID, RdmaSysfs, FsRestore);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"mountOptions failed: {e.Message}", e);
        }
        if (fsName.Length == 0)
        {
            // Filesystem is not supported (e.g. cgroup), just skip it.
            return null;
        }
        Action? cleanup = null;
        try
        {
            if (submount.GoferMountConf.ShouldUseOverlayfs())
            {
                Log.Infof($"Adding overlay on top of mount {GoText.Quote(submount.Mount.Destination)}");
                try
                {
                    (opts, cleanup) = ConfigureOverlay(c, ctx, conf, creds, opts, fsName, submount.FilestoreFD, submount.GoferMountConf, submount.Mount.Destination, null);
                }
                catch (Exception e) when (e is InvalidOperationException or VfsException)
                {
                    throw new InvalidOperationException($"mounting volume with overlay at {GoText.Quote(submount.Mount.Destination)}: {e.Message}", e);
                }
                fsName = OverlayPkg.Name;
            }
            SpecMount mount = submount.Mount;
            if (K.VFS().MountDisconnected(ctx, creds, "", fsName, opts, out VfsMount? mnt) is var merr && merr != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"mounting {GoText.Quote(mount.Source)} (type:{mount.Type}, dest: {GoText.Quote(mount.Destination)}): {merr.Message()}, opts: {FormatOpts(opts)}");
            }
            try
            {
                var vd = new VirtualDentry(mnt, mnt!.Root());
                var rootPath = new PathOperation { Root = vd, Start = vd };
                if (GetPathMode(ctx, creds, ref rootPath, out FileMode rootMode) is var serr && serr != Errno.NOERRNO)
                {
                    throw new InvalidOperationException($"stat mount {GoText.Quote(mount.Source)} (dest: {GoText.Quote(mount.Destination)}): {serr.Message()}");
                }
                CheckMountRootMode(c, conf, submount, rootMode, submount.GoferMountConf.ShouldUseOverlayfs());
                try
                {
                    MakeMountPoint(ctx, creds, mns, mount.Destination, rootMode);
                }
                catch (InvalidOperationException e)
                {
                    throw new InvalidOperationException($"creating mount point {GoText.Quote(mount.Destination)}: {e.Message}", e);
                }
                VirtualDentry root = mns.Root(ctx);
                try
                {
                    var target = new PathOperation
                    {
                        Root = root,
                        Start = root,
                        Path = Gvx.Fspath.Path.Parse(Encoding.UTF8.GetBytes(mount.Destination)),
                        FollowFinalSymlink = true,
                    };
                    if (K.VFS().ConnectMountAt(ctx, creds, mnt, ref target) is var cerr && cerr != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException($"attaching {GoText.Quote(mount.Source)} to {GoText.Quote(mount.Destination)} (type: {mount.Type}): {cerr.Message()}, opts: {FormatOpts(opts)}");
                    }
                }
                finally
                {
                    root.DecRef(ctx);
                }
                Log.Infof($"Mounted {GoText.Quote(mount.Source)} to {GoText.Quote(mount.Destination)} type: {mount.Type}, internal-options: {GoText.Quote(opts.GetFilesystemOptions.Data ?? "")}");
                return mnt;
            }
            finally
            {
                mnt!.DecRef(ctx);
            }
        }
        finally
        {
            cleanup?.Invoke();
        }
    }

    private static string FormatOpts(MountOptions o) =>
        $"&{{Flags:{{NoATime:{B(o.Flags.NoATime)} NoExec:{B(o.Flags.NoExec)} NoDev:{B(o.Flags.NoDev)} NoSUID:{B(o.Flags.NoSUID)}}} ReadOnly:{B(o.ReadOnly)} Data:{o.GetFilesystemOptions.Data}}}";

    private static string B(bool b) => b ? "true" : "false";

    /// <summary>
    /// The filesystem name and mount options of a mount (Go:
    /// getMountNameAndOptions). An empty name skips the mount.
    /// </summary>
    internal static (string FsName, MountOptions Opts) GetMountNameAndOptions(Spec spec, Config conf, MountInfo m, string productName, string containerName, string containerID, Gvx.Rdma.Snapshot? rdmaSysfs = null, FsRestore? fsr = null)
    {
        _ = containerID;
        string fsName = m.Mount.Type;
        List<string>? mopts = m.Mount.Options;
        List<string>? data = null;
        object? internalData = null;
        switch (m.Mount.Type)
        {
            case DevptsPkg.Name:
                data = ["newinstance", "ptmxmode=0666"];
                break;
            case DevPkg.Name or DevtmpfsPkg.Name or Cgroup2fsPkg.Name:
                break;
            case Sentryapi.Sentryapi.Nonefs:
                fsName = SysPkg.Name;
                break;
            case ProcPkg.Name:
                internalData = NewProcInternalData(conf, spec, containerName);
                break;
            case SysPkg.Name:
                {
                    var sysData = new Gvx.Sentry.Fsimpl.Sys.InternalData { EnableTPUProxyPaths = SpecUtil.TPUProxyEnabled(spec, conf), RDMASysfs = rdmaSysfs };
                    if (productName.Length > 0)
                    {
                        sysData.ProductName = productName;
                    }
                    internalData = sysData;
                    break;
                }
            case TmpfsPkg.Name:
                (mopts, data) = ConsumeMountOptions(mopts, s_tmpfsAllowedData);
                if (m.FilestoreFD is not null)
                {
                    var resourceID = new Gvx.Sentry.Checkpoint.ResourceID(containerName, m.Mount.Destination);
                    Gvx.Sentry.Pgalloc.MemoryFile mf;
                    try
                    {
                        (mf, _) = CreatePrivateMemoryFile(m.FilestoreFD, resourceID, containerID, fsr);
                    }
                    catch (InvalidOperationException e)
                    {
                        throw new InvalidOperationException($"failed to create memory file for tmpfs: {e.Message}", e);
                    }
                    m.FilestoreFD = null;
                    var tmpfsOpts = new Gvx.Sentry.Fsimpl.Tmpfs.FilesystemOpts
                    {
                        MemoryFile = mf,
                        // If a mount is being overlaid with tmpfs, it should not be limited by the default size limit.
                        DisableDefaultSizeLimit = true,
                        TarNanosecondTimestamps = conf.TarTimestampResolution == TarTimestampResolution.Nanoseconds,
                    };
                    Stream? sourceTar;
                    try
                    {
                        sourceTar = fsr.TmpfsSourceTarOrNone(resourceID, containerID);
                    }
                    catch (InvalidOperationException e)
                    {
                        if (!mf.IsAsyncLoading())
                        {
                            mf.Destroy();
                        }
                        throw new InvalidOperationException($"failed to get tar archive from filesystem checkpoint: {e.Message}", e);
                    }
                    if (sourceTar is not null)
                    {
                        Log.Infof($"Loading filesystem checkpoint tree for {GoText.Quote(resourceID.ToString())}");
                        tmpfsOpts.SourceTar = sourceTar;
                        tmpfsOpts.SourceTarFSCheckpoint = true;
                    }
                    internalData = tmpfsOpts;
                }
                break;
            case Sentryapi.Sentryapi.Bind:
                fsName = GoferPkg.Name;
                if (m.GoferFD is null)
                {
                    throw new InvalidOperationException("gofer mount requires a connection FD");
                }
                (mopts, data) = ConsumeMountOptions(mopts, GoferPkg.SupportedMountOptions);
                data ??= [];
                data.AddRange(GoferMountData((int)m.GoferFD.Release(), GetMountAccessType(conf, m.Hint), conf, m.Hint is not null && m.Hint.SuppressDirectFS));
                internalData = new Gvx.Sentry.Fsimpl.Gofer.InternalFilesystemOptions { UniqueID = new Gvx.Sentry.Checkpoint.ResourceID(containerName, m.Mount.Destination) };
                break;
            case CgroupfsPkg.Name:
                (mopts, data) = ConsumeMountOptions(mopts, CgroupfsPkg.SupportedMountOptions);
                break;
            case ErofsPkg.Name:
                if (m.GoferFD is null)
                {
                    throw new InvalidOperationException("EROFS mount requires an image file FD");
                }
                data = [$"ifd={m.GoferFD.Release()}"];
                internalData = new Gvx.Sentry.Fsimpl.Erofs.InternalFilesystemOptions { UniqueID = new Gvx.Sentry.Checkpoint.ResourceID(containerName, m.Mount.Destination) };
                break;
            default:
                Log.Warningf($"ignoring unknown filesystem type {GoText.Quote(m.Mount.Type)}");
                return ("", default);
        }
        MountOptions opts = ParseMountOptions(mopts);
        opts.GetFilesystemOptions = new GetFilesystemOptions
        {
            Data = string.Join(',', data ?? []),
            InternalData = internalData,
            InternalMount = true,
        };
        return (fsName, opts);
    }

    // Go: newProcInternalData (restore.go).
    internal static Gvx.Sentry.Fsimpl.Proc.InternalData NewProcInternalData(Config conf, Spec spec, string containerName)
    {
        var data = new Gvx.Sentry.Fsimpl.Proc.InternalData
        {
            GVisorMarkerFile = conf.GVisorMarkerFile,
            OverrideProcs = conf.OverrideProcs.Length == 0 ? [] : conf.OverrideProcs.Split(','),
            SaveTriggerEnabled = SpecUtil.AnnotationToBool(spec, Sentryapi.Sentryapi.AnnotationCheckpointPrefix + "enable"),
            FSCheckpointEnabled = SpecUtil.AnnotationToBool(spec, Sentryapi.Sentryapi.AnnotationFSCheckpointPrefix + "enable"),
            ContainerName = containerName,
        };
        if (spec.Process is not null)
        {
            data.ContainerUID = new KUID(spec.Process.User.UID);
            data.ContainerGID = new KGID(spec.Process.User.GID);
        }
        return data;
    }

    /// <summary>Converts mount options to VFS mount options (Go: ParseMountOptions).</summary>
    public static MountOptions ParseMountOptions(IEnumerable<string>? opts)
    {
        var mountOpts = new MountOptions { GetFilesystemOptions = new GetFilesystemOptions { InternalMount = true } };
        foreach (string o in opts ?? [])
        {
            switch (o)
            {
                case "ro" or "rro":
                    mountOpts.ReadOnly = true;
                    break;
                case "noatime":
                    mountOpts.Flags.NoATime = true;
                    break;
                case "noexec":
                    mountOpts.Flags.NoExec = true;
                    break;
                case "nosuid":
                    mountOpts.Flags.NoSUID = true;
                    break;
                case "rw" or "atime" or "exec":
                    // These use the default value and don't need to be set.
                    break;
                case "bind" or "rbind":
                    // These are the same as a mount with type="bind".
                    break;
                default:
                    Log.Warningf($"ignoring unknown mount option {GoText.Quote(o)}");
                    break;
            }
        }
        return mountOpts;
    }

    // Go: createPrivateMemoryFile. Creates a private MemoryFile over file,
    // which it takes, and loads it from the filesystem checkpoint when fsr
    // holds one for resourceID. Returns whether it was loaded.
    internal static (Gvx.Sentry.Pgalloc.MemoryFile Mf, bool Loaded) CreatePrivateMemoryFile(HostFD file, Gvx.Sentry.Checkpoint.ResourceID resourceID, string cid, FsRestore? fsr)
    {
        long fd = file.Release();
        bool closeFile = true;
        try
        {
            (Stream? pagesMetadataReader, Gvx.Sentry.Pgalloc.LoadOpts? loadOpts) = fsr.MemoryFileLoadArgsOrNone(resourceID, cid);
            bool loaded = pagesMetadataReader is not null;
            Gvx.Sentry.Pgalloc.MemoryFile mf;
            try
            {
                mf = NewPrivateMemoryFile(fd, resourceID);
            }
            catch (InvalidOperationException e)
            {
                loadOpts?.DoneCallback?.Invoke(e);
                throw;
            }
            closeFile = false;
            if (loaded)
            {
                Log.Infof($"Loading filesystem checkpoint data for {GoText.Quote(resourceID.ToString())}");
                try
                {
                    mf.LoadFrom(Gvx.Context.Background(), pagesMetadataReader!, loadOpts);
                }
                catch (Gvx.State.StateException e)
                {
                    mf.Destroy();
                    throw new InvalidOperationException(e.Message, e);
                }
            }
            return (mf, loaded);
        }
        finally
        {
            if (closeFile)
            {
                Gvx.Interop.Posix.Close((int)fd);
            }
        }
    }

    // The MemoryFile of createPrivateMemoryFile. The file takes fd on success.
    private static Gvx.Sentry.Pgalloc.MemoryFile NewPrivateMemoryFile(long fd, Gvx.Sentry.Checkpoint.ResourceID resourceID)
    {
        var mfOpts = new Gvx.Sentry.Pgalloc.MemoryFileOpts
        {
            // Private memory files are usually backed by regular files on disk.
            DiskBackedFile = true,
            // The file is deleted when the mount is released.
            DecommitOnDestroy = true,
            // sentry's cgroup does not account this memory.
            DisableMemoryAccounting = true,
            // The file is not mapped by the application, so no IMA workaround is needed.
            DisableIMAWorkAround = true,
            ResourceID = resourceID,
        };
        if (Gvx.Sentry.Pgalloc.MemoryFile.NewMemoryFile(fd, mfOpts, out var mf) is var err && err != Errno.NOERRNO)
        {
            throw new InvalidOperationException(err.Message());
        }
        return mf!;
    }

    // Go: mountTmp. Mounts an internal tmpfs at "/tmp" if it is empty or missing.
    private void MountTmp(ContainerMounter c, IContext ctx, Spec spec, Config conf, Credentials creds, MountNamespace mns)
    {
        foreach (SpecMount m in c.Mounts)
        {
            // Mounts are always absolute, so a simple compare works.
            if (m.Destination == "/tmp")
            {
                Log.Debugf($"Explicit \"/tmp\" mount found, skipping internal tmpfs, mount: {m.Source}");
                return;
            }
        }
        VirtualDentry root = mns.Root(ctx);
        Errno err;
        try
        {
            var pop = new PathOperation
            {
                Root = root,
                Start = root,
                Path = Gvx.Fspath.Path.Parse("/tmp"u8),
                FollowFinalSymlink = true,
            };
            var oopts = new OpenOptions { Flags = (uint)(Linux.O_RDONLY | Linux.O_DIRECTORY) };
            err = K.VFS().OpenAt(ctx, creds, ref pop, ref oopts, out FileDescription? fd);
            if (err == Errno.NOERRNO)
            {
                try
                {
                    Errno ierr = fd!.IterDirents(ctx, new IterDirentsCallbackFunc(dirent =>
                    {
                        string name = dirent.Name.ToString();
                        return name != "." && name != ".." ? Errno.ENOTEMPTY : Errno.NOERRNO;
                    }));
                    if (ierr == Errno.ENOTEMPTY)
                    {
                        Log.Infof($"Skipping internal tmpfs mount for \"/tmp\" because it's not empty");
                        return;
                    }
                    if (ierr != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException($"fd.IterDirents failed: {ierr.Message()}");
                    }
                    Log.Infof($"Mounting internal tmpfs on top of empty \"/tmp\"");
                }
                finally
                {
                    fd!.DecRef(ctx);
                }
            }
        }
        finally
        {
            root.DecRef(ctx);
        }
        if (err == Errno.NOERRNO || err == Errno.ENOENT)
        {
            // No /tmp, or an empty one: mount an internal tmpfs.
            var tmpMount = new SpecMount
            {
                Type = TmpfsPkg.Name,
                Destination = "/tmp",
                // Sticky bit is added to prevent accidental deletion of files from another user.
                Options = ["mode=01777"],
            };
            try
            {
                MountSubmount(c, ctx, spec, conf, mns, creds, new MountInfo { Mount = tmpMount });
            }
            catch (Exception e) when (e is InvalidOperationException or VfsException)
            {
                throw new InvalidOperationException($"mountSubmount failed: {e.Message}", e);
            }
            return;
        }
        if (err == Errno.ENOTDIR)
        {
            // /tmp is a file: leave it alone.
            return;
        }
        throw new InvalidOperationException($"opening \"/tmp\" inside container: {err.Message()}");
    }

    // Go: getSharedMount.
    private VfsMount GetSharedMount(ContainerMounter c, IContext ctx, Spec spec, Config conf, MountInfo mount, Credentials creds)
    {
        if (c.SharedMounts.TryGetValue(mount.Hint!.Mount.Source, out VfsMount? sharedMount))
        {
            Log.Infof($"Using existing shared mount {GoText.Quote(mount.Hint.Name)} from {GoText.Quote(mount.Hint.Mount.Source)} type {GoText.Quote(mount.Hint.Mount.Type)}");
            if (mount.GoferFD is not null)
            {
                throw new InvalidOperationException($"extra goferFD provided for shared mount {GoText.Quote(mount.Hint.Name)}");
            }
            mount.FilestoreFD?.Close();
            return sharedMount;
        }
        Log.Infof($"Mounting master of shared mount {GoText.Quote(mount.Hint.Name)} from {GoText.Quote(mount.Hint.Mount.Source)} type {GoText.Quote(mount.Hint.Mount.Type)}");
        try
        {
            sharedMount = MountSharedMaster(c, ctx, spec, conf, mount, creds);
        }
        catch (Exception e) when (e is InvalidOperationException or VfsException)
        {
            throw new InvalidOperationException($"mounting shared master {GoText.Quote(mount.Hint.Name)}: {e.Message}", e);
        }
        c.SharedMounts[mount.Hint.Mount.Source] = sharedMount;
        return sharedMount;
    }

    // Go: setupCgroup2.
    private void SetupCgroup2()
    {
        if (Cgroup2fsPkg.InitHierarchy(K.SupervisorContext(), K, out VfsMount? cg2Mount) is { } err)
        {
            throw new InvalidOperationException(err.Message, err);
        }
        Cgroup2Mount = cg2Mount;
    }

    // Go: specHasCgroupMount.
    private static bool SpecHasCgroupMount(Spec spec) =>
        (spec.Mounts ?? []).Any(m => m.Type == CgroupfsPkg.Name || m.Type == Cgroup2fsPkg.Name);

    // Go: setupContainerCgroup2. Returns the cleanup to run after the
    // container's process is created. Callers hold Mu.
    private Action SetupContainerCgroup2(ContainerInfo info)
    {
        IContext ctx = K.SupervisorContext();
        Credentials creds = Credentials.NewRootCredentials(K.RootUserNamespace()!);
        ICgroup2 cg;
        VirtualDentry vd = default;
        if (SpecHasCgroupMount(info.Spec))
        {
            var root = new VirtualDentry(Cgroup2Mount, Cgroup2Mount!.Root());
            var pop = new PathOperation { Root = root, Start = root, Path = Gvx.Fspath.Path.Parse(Encoding.UTF8.GetBytes(info.Cid)) };
            var mopts = new MkdirOptions { Mode = new FileMode(0x1ED) };
            if (K.VFS().MkdirAt(ctx, creds, ref pop, ref mopts) is var merr && merr != Errno.NOERRNO && merr != Errno.EEXIST)
            {
                throw new InvalidOperationException($"creating container cgroup {GoText.Quote(info.Cid)}: {merr.Message()}");
            }
            var pop2 = new PathOperation { Root = root, Start = root, Path = Gvx.Fspath.Path.Parse(Encoding.UTF8.GetBytes(info.Cid)) };
            if (K.VFS().GetDentryAt(ctx, creds, ref pop2, new GetDentryOptions(), out vd) is var gerr && gerr != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"resolving container cgroup {GoText.Quote(info.Cid)}: {gerr.Message()}");
            }
            ICgroup2? c2 = Cgroup2fsPkg.CgroupFromDentry(vd.Dentry);
            if (c2 is null)
            {
                vd.DecRef(ctx);
                throw new InvalidOperationException($"container cgroup {GoText.Quote(info.Cid)} is not a cgroup");
            }
            cg = c2;
            info.ProcArgs.InitialCgroupV2 = cg;
        }
        else
        {
            cg = K.Cgroup2FS().RootCgroup();
        }
        VirtualDentry held = vd;
        if (!SpecUtil.GetNS(SpecsGo.CgroupNamespace, info.Spec, out LinuxNamespace ns))
        {
            return () =>
            {
                if (held.Ok())
                {
                    held.DecRef(ctx);
                }
            };
        }
        CgroupNamespace? cgroupns = null;
        if (ns.Path.Length != 0)
        {
            cgroupns = FindCgroupNamespace(ns.Path);
        }
        if (cgroupns is not null)
        {
            Log.Debugf($"Joining cgroup namespace named {GoText.Quote(ns.Path)}");
        }
        else
        {
            if (ns.Path.Length != 0)
            {
                Log.Warningf($"Cgroup namespace {GoText.Quote(ns.Path)} not found, running in new cgroup namespace");
            }
            cgroupns = K.NewCgroupNamespace(ctx, cg, info.ProcArgs.Credentials.UserNamespace);
        }
        info.ProcArgs.CgroupNamespace = cgroupns;
        if (Processes.TryGetValue(new ExecID(info.Cid, 0), out ExecProcess? ep))
        {
            ep.CgroupnsPath = ns.Path;
        }
        return () =>
        {
            if (held.Ok())
            {
                held.DecRef(ctx);
            }
            cgroupns.DecRef(ctx);
        };
    }

    // Go: findCgroupNamespace. Returns a referenced namespace, or null.
    private CgroupNamespace? FindCgroupNamespace(string path)
    {
        foreach (ExecProcess p in Processes.Values)
        {
            if (p.CgroupnsPath != path || p.Tg is null)
            {
                continue;
            }
            if (p.Tg.Leader()?.GetCgroupNamespace() is { } nsref)
            {
                return nsref;
            }
        }
        return null;
    }

    // Go: removeContainerCgroup2.
    private void RemoveContainerCgroup2(string cid)
    {
        if (Cgroup2Mount is null)
        {
            return;
        }
        IContext ctx = K.SupervisorContext();
        Credentials creds = Credentials.NewRootCredentials(K.RootUserNamespace()!);
        var root = new VirtualDentry(Cgroup2Mount, Cgroup2Mount.Root());
        if (RemoveCgroup2Subtree(ctx, creds, root, cid) is var err && err != Errno.NOERRNO && err != Errno.ENOENT)
        {
            Log.Warningf($"Failed to remove cgroup of container {GoText.Quote(cid)}: {err.Message()}");
        }
    }

    // Go: removeCgroup2Subtree. Children go first, as rmdir needs empty cgroups.
    private Errno RemoveCgroup2Subtree(IContext ctx, Credentials creds, VirtualDentry root, string path)
    {
        var pop = new PathOperation { Root = root, Start = root, Path = Gvx.Fspath.Path.Parse(Encoding.UTF8.GetBytes(path)) };
        var oopts = new OpenOptions { Flags = (uint)(Linux.O_RDONLY | Linux.O_DIRECTORY) };
        if (K.VFS().OpenAt(ctx, creds, ref pop, ref oopts, out FileDescription? fd) == Errno.NOERRNO)
        {
            var children = new List<string>();
            fd!.IterDirents(ctx, new IterDirentsCallbackFunc(d =>
            {
                string name = d.Name.ToString();
                if (d.Type == Linux.DT_DIR && name != "." && name != "..")
                {
                    children.Add(name);
                }
                return Errno.NOERRNO;
            }));
            fd.DecRef(ctx);
            foreach (string child in children)
            {
                RemoveCgroup2Subtree(ctx, creds, root, path + "/" + child);
            }
        }
        var pop2 = new PathOperation { Root = root, Start = root, Path = Gvx.Fspath.Path.Parse(Encoding.UTF8.GetBytes(path)) };
        return K.VFS().RmdirAt(ctx, creds, ref pop2);
    }

    // Go: mountCgroupMounts. Creates a cgroupfs hierarchy for each controller.
    private void MountCgroupMounts(Config conf, Credentials creds)
    {
        _ = conf;
        IContext ctx = K.SupervisorContext();
        foreach (string sopts in CgroupControllerType.All)
        {
            object? internalData = null;
            switch (sopts)
            {
                case "cpu":
                    {
                        var defaults = CgroupfsCPUDefaults(CpuQuota, CpuPeriod);
                        internalData = new Gvx.Sentry.Fsimpl.Cgroupfs.InternalData { DefaultControlValues = defaults };
                        Log.Infof($"Setting cgroupfs cpu defaults: quota={defaults["cpu.cfs_quota_us"]}, period={defaults["cpu.cfs_period_us"]} (raw quota={CpuQuota}, raw period={CpuPeriod})");
                        break;
                    }
                case "memory":
                    if (CgroupfsMemoryDefaults(Gvx.Sentry.Usage.Usage.MaximumTotalMemoryBytes) is { } defaults2)
                    {
                        internalData = new Gvx.Sentry.Fsimpl.Cgroupfs.InternalData { DefaultControlValues = defaults2 };
                        Log.Infof($"Setting cgroupfs memory defaults: limit={Gvx.Sentry.Usage.Usage.MaximumTotalMemoryBytes} bytes");
                    }
                    break;
            }
            var mopts = new MountOptions
            {
                GetFilesystemOptions = new GetFilesystemOptions { Data = sopts, InternalMount = true, InternalData = internalData },
                Internal = true,
            };
            Check(K.VFS().NewFilesystem(ctx, creds, "cgroup", CgroupfsPkg.Name, mopts, out var fs, out var root), "");
            VfsMount mount = K.VFS().NewDisconnectedMount(fs!, root, mopts);
            // Private so that bind mounts in container are not propagated.
            K.VFS().SetMountPropagation(mount, (uint)Linux.MS_PRIVATE, false);
            K.AddCgroupMount(sopts, new CgroupMount { Fs = fs!, Root = root!, Mount = mount });
        }
        Log.Infof($"created cgroup mounts for controllers [{string.Join(' ', CgroupControllerType.All)}]");
    }

    // Go: mountCgroupSubmounts. Binds the container's cgroup of each
    // controller under /sys/fs/cgroup.
    private void MountCgroupSubmounts(ContainerMounter c, IContext ctx, Spec spec, Config conf, MountNamespace mns, Credentials creds, MountInfo submount)
    {
        VirtualDentry root = mns.Root(ctx);
        try
        {
            // Mount "/sys/fs/cgroup" in the container as a tmpfs to hold the controller dirs.
            submount.Mount.Type = TmpfsPkg.Name;
            VfsMount? mnt = MountSubmount(c, ctx, spec, conf, mns, creds, submount);
            bool restore = mnt is not null && mnt.ReadOnly();
            if (restore)
            {
                Check(K.VFS().SetMountReadOnly(mnt!, false), $"failed to set mount at {GoText.Quote(submount.Mount.Destination)} readwrite");
            }
            try
            {
                IContext mountCtx = VfsPkg.WithRoot(VfsPkg.WithMountNamespace(ctx, mns), root);
                foreach (string ctrlName in CgroupControllerType.All)
                {
                    CgroupMount cgroupMnt = K.GetCgroupMount(ctrlName) ?? throw new InvalidOperationException($"cgroup mount for controller {ctrlName} not found");
                    var cgroupMntVD = new VirtualDentry(cgroupMnt.Mount, cgroupMnt.Root);
                    var mkopts = new MkdirOptions { Mode = new FileMode(0x1ED) };
                    var sourcePop = new PathOperation { Root = cgroupMntVD, Start = cgroupMntVD, Path = Gvx.Fspath.Path.Parse(Encoding.UTF8.GetBytes(c.ContainerID)) };
                    if (K.VFS().MkdirAt(mountCtx, creds, ref sourcePop, ref mkopts) is var merr && merr != Errno.NOERRNO)
                    {
                        Log.Infof($"error in creating directory {merr.Message()}");
                        throw new InvalidOperationException(merr.Message());
                    }
                    string destination = "/sys/fs/cgroup/" + ctrlName;
                    K.VFS().MakeSyntheticMountpoint(mountCtx, destination, root, creds);
                    var src2 = new PathOperation { Root = cgroupMntVD, Start = cgroupMntVD, Path = Gvx.Fspath.Path.Parse(Encoding.UTF8.GetBytes(c.ContainerID)) };
                    var target = new PathOperation { Root = root, Start = root, Path = Gvx.Fspath.Path.Parse(Encoding.UTF8.GetBytes(destination)) };
                    if (K.VFS().BindAt(mountCtx, creds, ref src2, ref target, false) is var berr && berr != Errno.NOERRNO)
                    {
                        Log.Infof($"error in bind mounting {berr.Message()}");
                        throw new InvalidOperationException(berr.Message());
                    }
                }
                c.CgroupsMounted = true;
            }
            finally
            {
                if (restore)
                {
                    Check(K.VFS().SetMountReadOnly(mnt!, true), $"failed to restore mount at {GoText.Quote(submount.Mount.Destination)} back to readonly");
                }
            }
        }
        finally
        {
            root.DecRef(ctx);
        }
    }

    // Go: mountSharedMaster.
    private VfsMount MountSharedMaster(ContainerMounter c, IContext ctx, Spec spec, Config conf, MountInfo mntInfo, Credentials creds)
    {
        CheckDirectFSMountAllowed(c, conf, mntInfo, false);
        // Mount the master using the options from the hint (mount annotations).
        List<string>? origOpts = mntInfo.Mount.Options;
        mntInfo.Mount.Options = mntInfo.Hint!.Mount.Options;
        string fsName;
        MountOptions opts;
        try
        {
            (fsName, opts) = GetMountNameAndOptions(spec, conf, mntInfo, ProductName, c.ContainerName, c.ContainerID, RdmaSysfs, FsRestore);
        }
        finally
        {
            mntInfo.Mount.Options = origOpts;
        }
        if (fsName.Length == 0)
        {
            throw new InvalidOperationException($"mount type not supported {GoText.Quote(mntInfo.Hint.Mount.Type)}");
        }
        Check(K.VFS().MountDisconnected(ctx, creds, "", fsName, opts, out VfsMount? mnt), "");
        if (IsDirectFSBindMount(conf, mntInfo) && c.HostFS < HostFSAccess.ReadWrite)
        {
            bool ok = false;
            try
            {
                var vd = new VirtualDentry(mnt, mnt!.Root());
                var rootPath = new PathOperation { Root = vd, Start = vd };
                if (GetPathMode(ctx, creds, ref rootPath, out FileMode rootMode) is var serr && serr != Errno.NOERRNO)
                {
                    throw new InvalidOperationException($"stat shared mount {GoText.Quote(mntInfo.Mount.Source)} (dest: {GoText.Quote(mntInfo.Mount.Destination)}): {serr.Message()}");
                }
                CheckMountRootMode(c, conf, mntInfo, rootMode, false);
                ok = true;
            }
            finally
            {
                if (!ok)
                {
                    mnt!.DecRef(ctx);
                }
            }
        }
        return mnt!;
    }

    // Go: mountSharedSubmount.
    private VfsMount MountSharedSubmount(ContainerMounter c, IContext ctx, Config conf, MountNamespace mns, Credentials creds, MountInfo mntInfo, VfsMount sharedMount)
    {
        _ = c;
        _ = conf;
        CheckCompatible(mntInfo.Hint!, mntInfo.Mount);
        MountOptions opts = ParseMountOptions(mntInfo.Mount.Options);
        VfsMount newMnt = K.VFS().NewDisconnectedMount(sharedMount.Filesystem(), sharedMount.Root(), opts);
        try
        {
            var vd = new VirtualDentry(newMnt, newMnt.Root());
            var rootPath = new PathOperation { Root = vd, Start = vd };
            Check(GetPathMode(ctx, creds, ref rootPath, out FileMode rootMode), "");
            try
            {
                MakeMountPoint(ctx, creds, mns, mntInfo.Mount.Destination, rootMode);
            }
            catch (InvalidOperationException e)
            {
                throw new InvalidOperationException($"creating mount point {GoText.Quote(mntInfo.Mount.Destination)}: {e.Message}", e);
            }
            VirtualDentry root = mns.Root(ctx);
            try
            {
                var target = new PathOperation
                {
                    Root = root,
                    Start = root,
                    Path = Gvx.Fspath.Path.Parse(Encoding.UTF8.GetBytes(mntInfo.Mount.Destination)),
                    FollowFinalSymlink = true,
                };
                Check(K.VFS().ConnectMountAt(ctx, creds, newMnt, ref target), "");
            }
            finally
            {
                root.DecRef(ctx);
            }
            Log.Infof($"Mounted {GoText.Quote(mntInfo.Mount.Destination)} type shared bind to {GoText.Quote(mntInfo.Hint!.Name)}");
            return newMnt;
        }
        finally
        {
            newMnt.DecRef(ctx);
        }
    }

    // Go: makeMountPoint. Creates a directory or file mount point for a mount of rootMode.
    private void MakeMountPoint(IContext ctx, Credentials creds, MountNamespace mns, string dest, FileMode rootMode)
    {
        VirtualDentry root = mns.Root(ctx);
        try
        {
            var target = new PathOperation
            {
                Root = root,
                Start = root,
                Path = Gvx.Fspath.Path.Parse(Encoding.UTF8.GetBytes(dest)),
                FollowFinalSymlink = true,
            };
            VirtualFilesystem fs = K.VFS();
            Errno err = GetPathMode(ctx, creds, ref target, out FileMode mode);
            if (err == Errno.NOERRNO)
            {
                if (mode.IsDir() != rootMode.IsDir())
                {
                    if (rootMode.IsDir())
                    {
                        throw new InvalidOperationException($"mountpoint {GoText.Quote(dest)} isn't a directory, got mode {mode}");
                    }
                    throw new InvalidOperationException($"mountpoint {GoText.Quote(dest)} isn't not a file, got mode {mode}");
                }
                return;
            }
            if (err != Errno.ENOENT)
            {
                throw new InvalidOperationException($"stat failed for {GoText.Quote(dest)} during mountpoint creation: {err.Message()}");
            }
            // The mount point does not exist: create it with its parents.
            var mkdirOpts = new MkdirOptions { Mode = new FileMode(0x1ED), ForSyntheticMountpoint = true };
            if (fs.MkdirAllAt(ctx, GoPath.Dir(dest), root, creds, ref mkdirOpts, true) is var perr && perr != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"failed to create parent directory of mountpoint {GoText.Quote(dest)}: {perr.Message()}");
            }
            var t2 = new PathOperation { Root = root, Start = root, Path = Gvx.Fspath.Path.Parse(Encoding.UTF8.GetBytes(dest)) };
            if (rootMode.IsDir())
            {
                if (fs.MkdirAt(ctx, creds, ref t2, ref mkdirOpts) is var derr && derr != Errno.NOERRNO)
                {
                    throw new InvalidOperationException($"failed to create directory mountpoint {GoText.Quote(dest)}: {derr.Message()}");
                }
            }
            else
            {
                var mknodOpts = new MknodOptions { Mode = new FileMode((ushort)(Linux.S_IFREG | 0x1A4)) }; // 0644
                if (fs.MknodAt(ctx, creds, ref t2, mknodOpts) is var ferr && ferr != Errno.NOERRNO)
                {
                    throw new InvalidOperationException($"failed to create file mountpoint {GoText.Quote(dest)}: {ferr.Message()}");
                }
            }
        }
        finally
        {
            root.DecRef(ctx);
        }
    }

    // Go: createDeviceFiles.
    private static void CreateDeviceFiles(IContext ctx, Credentials creds, ContainerInfo info, VirtualFilesystem vfsObj, VirtualDentry root)
    {
        if (info.Spec.Linux is { } linux)
        {
            // Register the vfio control device early if TPUv5 is enabled, so
            // that later TPU devices can find the tpuproxy object.
            if ((linux.Devices ?? []).Any(dev => Gvx.Sentry.Devices.Tpuproxy.Tpuproxy.TPUv5DeviceRegex.IsMatch(dev.Path)))
            {
                RegisterVfio(vfsObj);
            }
            foreach (LinuxDevice dev in linux.Devices ?? [])
            {
                CreateDeviceFile(ctx, creds, vfsObj, root, dev, info.NvproxyDevInfo);
            }
        }
        if (SpecUtil.GPUFunctionalityRequestedViaHook(info.Spec, info.Conf))
        {
            if (info.NvproxyDevInfo is not { } nv)
            {
                throw new InvalidOperationException("container requests GPU functionality via the NVIDIA hook, but nvproxy is not enabled in the sandbox");
            }
            // With nvidia-container-runtime-hook, devices are not injected
            // into spec.Linux.Devices, so create them here. No flag enables
            // fabric-imex-mgmt, so no nvidia-caps file is created.
            var nvidiaDevs = new List<LinuxDevice>
            {
                new() { Path = "/dev/nvidiactl", Type = "c", Major = Gvx.Abi.Nvgpu.Nvgpu.NV_MAJOR_DEVICE_NUMBER, Minor = Gvx.Abi.Nvgpu.Nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE },
                new() { Path = "/dev/nvidia-uvm", Type = "c", Major = nv.UVMDevMajor, Minor = Gvx.Abi.Nvgpu.Nvgpu.NVIDIA_UVM_PRIMARY_MINOR_NUMBER },
            };
            if (nv.HaveUVMTools)
            {
                nvidiaDevs.Add(new() { Path = "/dev/nvidia-uvm-tools", Type = "c", Major = nv.UVMDevMajor, Minor = Gvx.Abi.Nvgpu.Nvgpu.NVIDIA_UVM_TOOLS_MINOR_NUMBER });
            }
            var devClient = Gvx.Devutil.Devutil.GoferClientFromContext(ctx) ?? throw new InvalidOperationException("dev gofer client not found in context");
            foreach (uint minor in NvidiaRegularDeviceMinorsFromGofer(ctx, devClient))
            {
                nvidiaDevs.Add(new() { Path = $"/dev/nvidia{minor}", Type = "c", Major = Gvx.Abi.Nvgpu.Nvgpu.NV_MAJOR_DEVICE_NUMBER, Minor = minor });
            }
            foreach (LinuxDevice d in nvidiaDevs)
            {
                CreateDeviceFile(ctx, creds, vfsObj, root, d, nv);
            }
        }
    }

    // Go: vfio.Register with useDevGofer, wrapped as createDeviceFile does.
    private static void RegisterVfio(VirtualFilesystem vfsObj)
    {
        try
        {
            Gvx.Sentry.Devices.Tpuproxy.Vfio.Vfio.Register(vfsObj, true);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"registering vfio driver: {e.Message}", e);
        }
    }

    // Go: nvidiaRegularDeviceMinorsFromGofer.
    internal static List<uint> NvidiaRegularDeviceMinorsFromGofer(IContext ctx, Gvx.Devutil.GoferClient? devClient)
    {
        if (devClient is null)
        {
            throw new InvalidOperationException("dev gofer client not found");
        }
        Errno err = devClient.DirentNames(ctx, out List<string> names);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"failed to get names of dirents from dev gofer: {err.Message()}");
        }
        return NvidiaRegularDeviceMinors(names);
    }

    // Go: createDeviceFile.
    internal static void CreateDeviceFile(IContext ctx, Credentials creds, VirtualFilesystem vfsObj, VirtualDentry root, LinuxDevice devSpec, Gvx.Sentry.Devices.Nvproxy.DeviceInfo? nvInfo = null)
    {
        uint mode = 0x1B6; // 0666
        if (devSpec.FileMode is { } fm)
        {
            mode = fm & 0x1FF; // fs.FileMode.Perm
        }
        uint major = 0, minor = 0;
        switch (devSpec.Type)
        {
            case "b":
                mode |= Linux.S_IFBLK;
                major = (uint)devSpec.Major;
                minor = (uint)devSpec.Minor;
                break;
            case "c" or "u":
                mode |= Linux.S_IFCHR;
                major = (uint)devSpec.Major;
                minor = (uint)devSpec.Minor;
                break;
            case "p":
                mode |= Linux.S_IFIFO;
                break;
            default:
                throw new InvalidOperationException($"specified device at {GoText.Quote(devSpec.Path)} has invalid type {GoText.Quote(devSpec.Type)}");
        }
        // Convert host-assigned device major numbers to sentry-assigned ones.
        if (devSpec.Path.StartsWith("/dev/vfio", StringComparison.Ordinal) || devSpec.Path.StartsWith("/dev/accel", StringComparison.Ordinal))
        {
            if (devSpec.Path == "/dev/vfio/vfio")
            {
                RegisterVfio(vfsObj);
            }
            else if (Gvx.Sentry.Devices.Tpuproxy.Tpuproxy.TPUv4DeviceRegex.IsMatch(devSpec.Path))
            {
                try
                {
                    Gvx.Sentry.Devices.Tpuproxy.Tpuproxy.RegisterTPUv4Device(ctx, creds, root, vfsObj, devSpec.Path, minor);
                }
                catch (InvalidOperationException e)
                {
                    throw new InvalidOperationException($"registering TPUv4 device: {e.Message}", e);
                }
            }
            else if (Gvx.Sentry.Devices.Tpuproxy.Tpuproxy.TPUv5DeviceRegex.IsMatch(devSpec.Path))
            {
                try
                {
                    Gvx.Sentry.Devices.Tpuproxy.Tpuproxy.RegisterTPUv5Device(vfsObj, devSpec.Path, minor);
                }
                catch (InvalidOperationException e)
                {
                    throw new InvalidOperationException($"registering TPUv5 device: {e.Message}", e);
                }
                try
                {
                    major = Gvx.Sentry.Devices.Tpuproxy.Vfio.Vfio.GetTPUDeviceMajor(vfsObj);
                }
                catch (InvalidOperationException e)
                {
                    throw new InvalidOperationException($"getting TPU device major number: {e.Message}", e);
                }
                Log.Infof($"Switching {devSpec.Path} device major number from {devSpec.Major} to {major}");
            }
        }
        else if (nvInfo is not null)
        {
            uint nvMajor = 0;
            if (devSpec.Path is "/dev/nvidia-uvm" or "/dev/nvidia-uvm-tools")
            {
                nvMajor = nvInfo.UVMDevMajor;
            }
            else if (devSpec.Path.StartsWith("/dev/nvidia-caps/", StringComparison.Ordinal))
            {
                nvMajor = nvInfo.CapsDevMajor;
            }
            else if (devSpec.Path.StartsWith("/dev/nvidia-caps-imex-channels/", StringComparison.Ordinal))
            {
                nvMajor = nvInfo.CapsIMEXChannelsDevMajor;
            }
            if (nvMajor != 0 && major != nvMajor)
            {
                major = nvMajor;
                Log.Infof($"Switching {devSpec.Path} device major number from {devSpec.Major} to {major}");
            }
        }
        DevPkg.CreateDeviceFile(ctx, vfsObj, creds, root, devSpec.Path, major, minor, new FileMode((ushort)mode), devSpec.UID, devSpec.GID);
    }

    /// <summary>
    /// Checks that a shared mount is compatible with its master: the master
    /// may be less restrictive (Go: checkCompatible, mount_hints.go).
    /// </summary>
    internal static void CheckCompatible(MountHint m, SpecMount replica)
    {
        MountOptions masterOpts = ParseMountOptions(m.Mount.Options);
        MountOptions replicaOpts = ParseMountOptions(replica.Options);
        string r = GoSyntaxMount(replica);
        if (masterOpts.ReadOnly && !replicaOpts.ReadOnly)
        {
            throw new InvalidOperationException($"cannot mount read-write shared mount because master is read-only, mount: {r}");
        }
        if (masterOpts.Flags.NoExec && !replicaOpts.Flags.NoExec)
        {
            throw new InvalidOperationException($"cannot mount exec enabled shared mount because master is noexec, mount: {r}");
        }
        if (masterOpts.Flags.NoATime && !replicaOpts.Flags.NoATime)
        {
            throw new InvalidOperationException($"cannot mount atime enabled shared mount because master is noatime, mount: {r}");
        }
        if (masterOpts.Flags.NoSUID && !replicaOpts.Flags.NoSUID)
        {
            throw new InvalidOperationException($"cannot mount suid enabled shared mount because master is nosuid, mount: {r}");
        }
    }

    // Go's %+v of a *specs.Mount.
    private static string GoSyntaxMount(SpecMount m) =>
        $"&{{Destination:{m.Destination} Type:{m.Type} Source:{m.Source} Options:[{string.Join(' ', m.Options ?? [])}] UIDMappings:[] GIDMappings:[]}}";
}

/// <summary>Closes a dev gofer client when the kernel drops it.</summary>
internal sealed class DevGoferHandle(Gvx.Devutil.GoferClient client) : IDisposable
{
    public Gvx.Devutil.GoferClient Client => client;

    public void Dispose() => client.Close();
}
