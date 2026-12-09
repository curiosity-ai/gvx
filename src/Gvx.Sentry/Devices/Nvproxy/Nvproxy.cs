// Port of pkg/sentry/devices/nvproxy/nvproxy.go, nvproxy_unsafe.go,
// handlers.go, open_only.go, and procfs.go: device registration, the ioctl
// handler tables' entry types, and nvidia-caps files.
//
// Lock ordering: Nvp.FdsMu, then RootClient.ObjsMu, then Nvp.ClientsMu.

using Gvx.Abi.Nvgpu;
using Gvx.Errors;
using Gvx.Sentry.Devices.Nvproxy.Nvconf;
using Gvx.Sentry.Vfs;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using DevutilPkg = Gvx.Devutil.Devutil;
using NvconfPkg = Gvx.Sentry.Devices.Nvproxy.Nvconf.Nvconf;
using NvgpuPkg = Gvx.Abi.Nvgpu.Nvgpu;

namespace Gvx.Sentry.Devices.Nvproxy;

/// <summary>Arguments to Register (Go: Options).</summary>
public sealed class Options
{
    /// <summary>The Nvidia GPU driver version.</summary>
    public DriverVersion DriverVersion;

    /// <summary>Allows nvproxy to be initialized with an unsupported driver version.</summary>
    public bool AllowUnsupportedDriver;

    /// <summary>The set of driver capabilities exposed to applications.</summary>
    public DriverCaps DriverCaps;

    /// <summary>Host driver settings.</summary>
    public HostSettings HostSettings = new();

    /// <summary>If true, open device files through the device gofer.</summary>
    public bool UseDevGofer;
}

/// <summary>Information on registered nvproxy devices (Go: DeviceInfo).</summary>
public sealed class DeviceInfo
{
    /// <summary>nvidia-caps' device major number, or 0 if nvidia-caps is not enabled.</summary>
    public uint CapsDevMajor;

    /// <summary>Whether the fabric-imex-mgmt capability is enabled.</summary>
    public bool HaveFabricIMEXManagement;

    /// <summary>The fabric-imex-mgmt capability's device minor number, which matches the host's.</summary>
    public uint FabricIMEXManagementDevMinor;

    /// <summary>Whether the mncc-mgmt capability is enabled.</summary>
    public bool HaveMNCCManagement;

    /// <summary>The mncc-mgmt capability's device minor number, which matches the host's.</summary>
    public uint MNCCManagementDevMinor;

    /// <summary>nvidia-caps-imex-channels' device major number, or 0 if it is not enabled.</summary>
    public uint CapsIMEXChannelsDevMajor;

    /// <summary>nvidia-uvm's device major number.</summary>
    public uint UVMDevMajor;

    /// <summary>Whether nvidia-uvm-tools is enabled, with device major number UVMDevMajor.</summary>
    public bool HaveUVMTools;
}

/// <summary>Contents of procfs files maintained by nvproxy (Go: ProcfsInfo).</summary>
public sealed class ProcfsInfo
{
    /// <summary>Maps paths relative to /proc/driver/nvidia/ to file contents.</summary>
    public Dictionary<string, string> StaticFiles = [];
}

/// <summary>Implemented by every FileDescriptionImpl of Nvidia devices (Go: NvidiaDeviceFD).</summary>
public interface INvidiaDeviceFD
{
    /// <summary>Marks the type.</summary>
    void IsNvidiaDeviceFD();
}

/// <summary>Package-level functions of nvproxy.</summary>
public static partial class Nvproxy
{
    /// <summary>
    /// Registers all devices implemented by this package, and specified by
    /// opts, in vfsObj (Go: Register). Throws InvalidOperationException with
    /// Go's error text on failure.
    /// </summary>
    public static DeviceInfo Register(VirtualFilesystem vfsObj, Options opts)
    {
        // The kernel driver's interface is unstable, so only allow versions of
        // the driver that are known to be supported.
        Log.Infof($"NVIDIA driver version: {opts.DriverVersion}");
        if (!Abis().TryGetValue(opts.DriverVersion, out DriverABIEntry abiEntry))
        {
            throw new InvalidOperationException($"unsupported Nvidia driver version: {opts.DriverVersion}");
        }
        if (!abiEntry.Supported)
        {
            if (!opts.AllowUnsupportedDriver)
            {
                throw new InvalidOperationException($"unsupported Nvidia driver version: {opts.DriverVersion}");
            }
            Log.Warningf($"NVIDIA driver version {opts.DriverVersion} is not officially supported");
        }
        if (opts.DriverCaps.Value == 0)
        {
            Log.Warningf($"nvproxy: NVIDIA driver capability set is empty; all GPU operations will fail");
        }
        var nvp = new NvidiaProxy
        {
            Abi = abiEntry.Cons(),
            Version = opts.DriverVersion,
            CapsEnabled = opts.DriverCaps,
            UseDevGofer = opts.UseDevGofer,
            ProcDriverNvidiaParams = opts.HostSettings.ProcDriverNvidiaParams,
        };
        // Force ModifyDeviceFiles in /proc/driver/nvidia/params to 0. This is
        // consistent with libnvidia-container's src/nvc_mount.c:mount_procfs().
        nvp.ProcDriverNvidiaParams = ReplaceFirst(nvp.ProcDriverNvidiaParams, "ModifyDeviceFiles: 1", "ModifyDeviceFiles: 0");

        for (uint minor = 0; minor <= NvgpuPkg.NV_MINOR_DEVICE_NUMBER_REGULAR_MAX; minor++)
        {
            var dev = new FrontendDevice(nvp, minor);
            nvp.RegularDevs[minor] = dev;
            RegisterDevice(vfsObj, NvgpuPkg.NV_MAJOR_DEVICE_NUMBER, minor, dev, "nvidia");
        }
        RegisterDevice(vfsObj, NvgpuPkg.NV_MAJOR_DEVICE_NUMBER, NvgpuPkg.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE,
            new FrontendDevice(nvp, NvgpuPkg.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE), "nvidiactl");

        if (vfsObj.GetDynamicCharDevMajor(out uint uvmDevMajor) is var err && err != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"allocating device major number for nvidia-uvm: {err.Message()}");
        }
        nvp.DevInfo.UVMDevMajor = uvmDevMajor;
        RegisterDevice(vfsObj, uvmDevMajor, NvgpuPkg.NVIDIA_UVM_PRIMARY_MINOR_NUMBER, new UvmDevice(nvp), "nvidia-uvm");
        if ((opts.DriverCaps & DriverCaps.CapProfiling).Value != 0)
        {
            RegisterDevice(vfsObj, uvmDevMajor, NvgpuPkg.NVIDIA_UVM_TOOLS_MINOR_NUMBER, new UvmToolsDevice(nvp), "nvidia-uvm");
            nvp.DevInfo.HaveUVMTools = true;
        }

        if ((opts.DriverCaps & DriverCaps.CapFabricIMEXManagement).Value != 0)
        {
            if (!opts.HostSettings.HaveFabricIMEXManagement)
            {
                throw new InvalidOperationException($"driver capability {DriverCaps.CapFabricIMEXManagement} is enabled, but fabric-imex-mgmt device minor number is unavailable");
            }
            if (vfsObj.GetDynamicCharDevMajor(out uint capsDevMajor) is var cerr && cerr != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"allocating device major number for nvidia-caps: {cerr.Message()}");
            }
            nvp.DevInfo.CapsDevMajor = capsDevMajor;
            uint fabricMinor = opts.HostSettings.FabricIMEXManagementDevMinor;
            RegisterDevice(vfsObj, capsDevMajor, fabricMinor, new OpenOnlyDevice(nvp, $"nvidia-caps/nvidia-cap{fabricMinor}"), "nvidia-caps");
            nvp.DevInfo.HaveFabricIMEXManagement = true;
            nvp.DevInfo.FabricIMEXManagementDevMinor = fabricMinor;
            if (opts.HostSettings.HaveMNCCManagement)
            {
                uint mnccMinor = opts.HostSettings.MNCCManagementDevMinor;
                RegisterDevice(vfsObj, capsDevMajor, mnccMinor, new OpenOnlyDevice(nvp, $"nvidia-caps/nvidia-cap{mnccMinor}"), "nvidia-caps");
                nvp.DevInfo.HaveMNCCManagement = true;
                nvp.DevInfo.MNCCManagementDevMinor = mnccMinor;
            }
        }

        uint imexChannelCount = opts.HostSettings.IMEXChannelCount();
        if (imexChannelCount != 0)
        {
            if (vfsObj.GetDynamicCharDevMajor(out uint imexMajor) is var ierr && ierr != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"allocating device major number for nvidia-caps-imex-channels: {ierr.Message()}");
            }
            nvp.DevInfo.CapsIMEXChannelsDevMajor = imexMajor;
            for (uint minor = 0; minor < imexChannelCount; minor++)
            {
                RegisterDevice(vfsObj, imexMajor, minor, new OpenOnlyDevice(nvp, $"nvidia-caps-imex-channels/channel{minor}"), "nvidia-caps-imex-channels");
            }
        }
        return nvp.DevInfo;
    }

    private static void RegisterDevice(VirtualFilesystem vfsObj, uint major, uint minor, IDevice dev, string group) =>
        vfsObj.RegisterDevice(DeviceKind.CharDevice, major, minor, dev, new RegisterDeviceOptions { GroupName = group });

    private static string ReplaceFirst(string s, string old, string repl)
    {
        int i = s.IndexOf(old, StringComparison.Ordinal);
        return i < 0 ? s : string.Concat(s.AsSpan(0, i), repl, s.AsSpan(i + old.Length));
    }

    /// <summary>
    /// Returns information on nvproxy devices registered in vfsObj, or null
    /// if Register has not been called (Go: DeviceInfoFromVFS).
    /// </summary>
    public static DeviceInfo? DeviceInfoFromVFS(VirtualFilesystem vfsObj) => NvproxyFromVFS(vfsObj)?.DevInfo;

    internal static NvidiaProxy? NvproxyFromVFS(VirtualFilesystem vfsObj) =>
        vfsObj.GetRegisteredDevice(DeviceKind.CharDevice, NvgpuPkg.NV_MAJOR_DEVICE_NUMBER, NvgpuPkg.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE) is FrontendDevice ctl
            ? ctl.Nvp
            : null;

    /// <summary>
    /// Returns procfs information for nvproxy devices registered in vfsObj,
    /// or null if Register has not been called (Go: ProcfsInfoFromVFS).
    /// </summary>
    public static ProcfsInfo? ProcfsInfoFromVFS(VirtualFilesystem vfsObj)
    {
        NvidiaProxy? nvp = NvproxyFromVFS(vfsObj);
        if (nvp is null)
        {
            return null;
        }
        var info = new ProcfsInfo();
        info.StaticFiles["params"] = nvp.ProcDriverNvidiaParams;
        if (nvp.DevInfo.HaveFabricIMEXManagement)
        {
            info.StaticFiles["capabilities/fabric-imex-mgmt"] = ProcfsCapability(nvp.DevInfo.FabricIMEXManagementDevMinor, 0x100 /* 0400 */);
        }
        if (nvp.DevInfo.HaveMNCCManagement)
        {
            info.StaticFiles["capabilities/mncc-mgmt"] = ProcfsCapability(nvp.DevInfo.MNCCManagementDevMinor, 0x100 /* 0400 */);
        }
        return info;
    }

    // Force DeviceFileModify to 0 regardless of the host value, as for
    // ModifyDeviceFiles in /proc/driver/nvidia/params.
    internal static string ProcfsCapability(uint devMinor, uint mode) =>
        $"DeviceFileMinor: {devMinor}\nDeviceFileMode: {mode}\nDeviceFileModify: 0\n";

    internal static Addr AddrFromP64(P64 p) => new(p.Value);

    /// <summary>
    /// Opens the host device file /dev/relpath, through the device gofer if
    /// useDevGofer (Go: openHostDevFile).
    /// </summary>
    internal static Errno OpenHostDevFile(IContext ctx, string relpath, bool useDevGofer, uint openFlags, out int hostFD, out string containerName)
    {
        containerName = "";
        hostFD = -1;
        if (useDevGofer)
        {
            var devClient = DevutilPkg.GoferClientFromContext(ctx);
            if (devClient is null)
            {
                Log.Warningf($"nvproxy: failed to open device gofer {relpath}: devutil.CtxDevGoferClient is not set");
                return Errno.ENOENT;
            }
            containerName = devClient.ContainerName();
            Errno gerr = devClient.OpenAt(ctx, relpath, openFlags, out hostFD);
            if (gerr != Errno.NOERRNO)
            {
                Log.Warningf($"nvproxy: failed to open device gofer {relpath}: {gerr.Message()}");
                hostFD = -1;
                return gerr;
            }
            return Errno.NOERRNO;
        }
        string abspath = "/dev/" + relpath;
        int fd = DeviceProxyHost.Current.Openat(abspath, (int)(openFlags & Gvx.Abi.Linux.O_ACCMODE) | HostONofollow);
        if (fd < 0)
        {
            Errno err = DeviceProxyHost.Err(fd);
            Log.Warningf($"nvproxy: failed to open host {abspath}: {err.Message()}");
            return err;
        }
        hostFD = fd;
        return Errno.NOERRNO;
    }

    /// <summary>The host's O_NOFOLLOW.</summary>
    internal static readonly int HostONofollow = Gvx.Abi.Arch.IsArm64 ? 0x8000 : 0x20000;
}

/// <summary>The state of a registered nvproxy (Go: nvproxy).</summary>
internal sealed partial class NvidiaProxy
{
    public DriverABI Abi = null!;
    public DriverVersion Version;
    public DriverCaps CapsEnabled;
    public bool UseDevGofer;
    public string ProcDriverNvidiaParams = "";
    public readonly DeviceInfo DevInfo = new();
    public readonly FrontendDevice[] RegularDevs = new FrontendDevice[NvgpuPkg.NV_MINOR_DEVICE_NUMBER_REGULAR_MAX + 1];

    public readonly Lock FdsMu = new();
    public readonly HashSet<FrontendFD> FrontendFDs = [];

    public readonly Lock ClientsMu = new();
    public readonly Dictionary<Handle, RootClient> Clients = [];
}

/// <summary>A device that only opens the host file (Go: openOnlyDevice), for nvidia-caps.</summary>
internal sealed class OpenOnlyDevice(NvidiaProxy nvp, string relpath) : IDevice
{
    public readonly NvidiaProxy Nvp = nvp;
    public readonly string Relpath = relpath;

    public Errno Open(IContext ctx, Mount mnt, Dentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        var impl = new OpenOnlyFD(this);
        Errno err = Nvproxy.OpenHostDevFile(ctx, Relpath, Nvp.UseDevGofer, opts.Flags, out impl.HostFD, out impl.ContainerName);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = impl.Vfsfd.Init(impl, opts.Flags, AuthPkg.CredentialsFromContext(ctx), mnt, d, new FileDescriptionOptions
        {
            UseDentryMetadata = true,
            SpecialFile = true,
        });
        if (err != Errno.NOERRNO)
        {
            DeviceProxyHost.Current.Close(impl.HostFD);
            return err;
        }
        fd = impl.Vfsfd;
        return Errno.NOERRNO;
    }
}

/// <summary>A file description of an open-only device (Go: openOnlyFD).</summary>
internal sealed class OpenOnlyFD(OpenOnlyDevice dev) : FileDescriptionImpl, INvidiaDeviceFD
{
    public readonly FileDescription Vfsfd = new();
    public readonly OpenOnlyDevice Dev = dev;
    public string ContainerName = "";
    public int HostFD;

    public void IsNvidiaDeviceFD()
    {
    }

    public override void Release(IContext ctx) => DeviceProxyHost.Current.Close(HostFD);

    public override Errno Stat(IContext ctx, StatOptions opts, out Gvx.Abi.Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();
}
