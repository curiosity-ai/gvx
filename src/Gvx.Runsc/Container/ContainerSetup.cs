// Port of the host setup helpers of runsc/container: the cgroup setup and
// CPU limits of container.go, devices.go, the directfs user namespace, the
// nvproxy host setup, and gofer_to_host_rpc.go.

using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc.Cgroup;
using Gvx.Runsc.Donation;
using Gvx.Specs;
using Gvx.Urpc;
using LinuxAbi = Gvx.Abi.Linux;
using RunscSandbox = Gvx.Runsc.Sandbox.Sandbox;
using SandboxCPULimits = Gvx.Runsc.Sandbox.CPULimits;
using SU = Gvx.Runsc.Specutils.Specutils;
using UnetSocket = Gvx.Unet.Socket;

namespace Gvx.Runsc.Container;

public sealed partial class Container
{
    private ICgroup CreateParentCgroup(string parentPath, Config conf)
    {
        bool useSystemd = conf.SystemdCgroup;
        if (conf.SystemdCgroup)
        {
            parentPath = Cgroup.Cgroup.TransformSystemdPath(parentPath, ID, conf.Rootless);
        }
        else if (Cgroup.Cgroup.LikelySystemdPath(parentPath))
        {
            // Docker's --runtime flag passes systemd paths to the shim directly.
            Log.Infof($"Detected systemd cgroup path {GoText.Quote(parentPath)}, enabling systemd cgroup handling");
            useSystemd = true;
            parentPath = Cgroup.Cgroup.TransformSystemdPath(parentPath, ID, conf.Rootless);
        }
        return Cgroup.Cgroup.NewFromPath(parentPath, useSystemd);
    }

    /// <summary>
    /// Logs that the sandbox CPU policies do not apply; it warns only when a
    /// policy was set explicitly.
    /// </summary>
    private static void LogCPUPoliciesNotApplied(Config conf, string reason)
    {
        string msg = $"PERF: [Lifecycle CPU] Not applying --sandbox-creation-cpu-policy={conf.SandboxCreationCPUPolicy.String()} and --sandbox-lifecycle-cpu-policy={conf.SandboxLifecycleCPUPolicy.String()}: {reason}.";
        if (!conf.SandboxCreationCPUPolicy.Implicit() || !conf.SandboxLifecycleCPUPolicy.Implicit())
        {
            Log.Warningf($"{msg}");
        }
        else
        {
            Log.Infof($"{msg}");
        }
    }

    /// <summary>res as the sandbox cgroup should have it now: with the creation limit until the application starts.</summary>
    private LinuxResources? CgroupResources(LinuxResources? res)
    {
        bool creating = Sandbox!.Creating || (Status == Gvx.Runsc.Container.Status.Created && !Sandbox.NoRootContainer);
        if (creating && Sandbox.CPULimits is { } limits && res is not null)
        {
            return limits.CreationResources(res);
        }
        return res;
    }

    /// <summary>The CPU limits of a sandbox with resources res (Go: newCPULimits).</summary>
    private static SandboxCPULimits? NewCPULimits(Config conf, LinuxResources? res, bool willRestore)
    {
        SandboxCPULimits? limits = SandboxCPULimits.New(conf.SandboxCreationCPUPolicy, conf.SandboxLifecycleCPUPolicy, res);
        if (limits is not null && willRestore)
        {
            limits.WillRestore = true;
            limits.Creation = limits.Lifecycle;
        }
        return limits;
    }

    /// <summary>
    /// Whether creating the sandbox restores application data, which runs
    /// under the lifecycle CPU limit.
    /// </summary>
    private static bool WillRestoreSandbox(Args args) =>
        args.FSRestoreImagePaths.Any(p => p.Length != 0) || SU.RootfsTarUpperPath(args.Spec).Length != 0;

    /// <summary>
    /// The cgroups of the sandbox and of the root container. With the cgroup
    /// parent annotation, that path is the sandbox cgroup and CgroupsPath
    /// the root container's.
    /// </summary>
    private (ICgroup? Parent, ICgroup? Sub) SetupCgroupForRoot(Config conf, Spec spec, SandboxCPULimits? cpuLimits)
    {
        ICgroup? parentCgroup;
        if (spec.Annotations?.TryGetValue(CgroupParentAnnotation, out string? parentPath) == true)
        {
            parentCgroup = CreateParentCgroup(parentPath, conf);
        }
        else
        {
            if (spec.Linux is null || spec.Linux.CgroupsPath.Length == 0)
            {
                return (null, null);
            }
            parentCgroup = CreateParentCgroup(spec.Linux.CgroupsPath, conf);
        }
        LinuxResources? res = spec.Linux!.Resources;
        if (cpuLimits is not null && res is not null)
        {
            res = cpuLimits.CreationResources(res);
        }
        parentCgroup = CgroupInstall(conf, parentCgroup, res);
        if (parentCgroup is null)
        {
            return (null, null);
        }
        if (!Cgroup.Cgroup.IsOnlyV2())
        {
            // A v1 devices controller cannot stop allowing all devices once
            // it has children, so confine the sandbox cgroup first.
            try
            {
                AllowDevices(conf, parentCgroup, spec);
            }
            catch
            {
                parentCgroup.Uninstall();
                throw;
            }
        }
        try
        {
            return (parentCgroup, SetupCgroupForSubcontainer(conf, spec));
        }
        catch
        {
            parentCgroup.Uninstall();
            throw;
        }
    }

    /// <summary>
    /// Sets up the empty cgroup of a subcontainer. It has no effect on the
    /// subcontainer, but tools such as cAdvisor find containers through it.
    /// </summary>
    private ICgroup? SetupCgroupForSubcontainer(Config conf, Spec spec)
    {
        if (SU.IsRootContainer(spec) && spec.Annotations?.ContainsKey(CgroupParentAnnotation) != true)
        {
            return null;
        }
        if (spec.Linux is null || spec.Linux.CgroupsPath.Length == 0)
        {
            return null;
        }
        ICgroup cg = CreateParentCgroup(spec.Linux.CgroupsPath, conf);
        // Create the directory with the spec-limit files, so inotify-based
        // tools discover the subcontainer. The compat cgroup holds no
        // processes, so the limits have no effect.
        try
        {
            Cgroup.Cgroup.InstallSubcontainerCompatDir(cg, spec.Linux.Resources);
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            HandleCgroupInstallErr(conf, "subcontainer cgroup", e);
            return null;
        }
        return cg;
    }

    /// <summary>
    /// Maps a cgroup install error. Rootless permission errors and EROFS are
    /// logged and ignored, so the caller runs without the cgroup.
    /// </summary>
    private static void HandleCgroupInstallErr(Config conf, string what, Exception err)
    {
        if ((GoOs.IsPermission(err) || RunscException.ErrnoOf(err) == Errno.EROFS) && conf.Rootless)
        {
            Log.Warningf($"Skipping {what} configuration in rootless mode: {err.Message}");
            return;
        }
        throw new RunscException($"configuring {what}: {err.Message}", err);
    }

    /// <summary>
    /// Creates the cgroup directories and sets their resources. Rootless
    /// permission failures return null: no cgroup is configured.
    /// </summary>
    private static ICgroup? CgroupInstall(Config conf, ICgroup cg, LinuxResources? res)
    {
        try
        {
            cg.Install(res);
            return cg;
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            HandleCgroupInstallErr(conf, "cgroup", e);
            return null;
        }
    }

    // ----------------------------------------------------------------- devices

    private static readonly RunscException s_errNotDevice = new("not a device");

    /// <summary>The host devices that runsc, the sentry, and the gofer open for a container with spec.</summary>
    internal static List<DeviceRule> SandboxDeviceRules(Config conf, Spec spec)
    {
        var rules = new List<DeviceRule>
        {
            // runsc opens /dev/null and pseudo-terminals for the sandbox
            // processes, inside the sandbox cgroup when it cannot clone them
            // into it.
            new() { Type = "c", Major = 1, Minor = 3, Access = "rw" },
            new() { Type = "c", Major = 5, Minor = 2, Access = "rw" },
            new() { Type = "c", Major = 136, Minor = DeviceRule.DeviceAny, Access = "rw" },
            // The gofer creates overlayfs whiteouts in overlay upper layers.
            new() { Type = "c", Major = 0, Minor = 0, Access = "m" },
        };
        // A missing device is left to whatever opens it later.
        bool Add(string path, string access)
        {
            DeviceRule? r = DeviceRuleForPath(path, access, out Errno e, out bool notDevice);
            if (e == Errno.ENOENT)
            {
                return true;
            }
            if (notDevice)
            {
                return false;
            }
            if (e != Errno.NOERRNO)
            {
                throw new RunscException($"stat({GoText.Quote(path)}): {e.HostMessage()}");
            }
            rules.Add(r!);
            return true;
        }
        // The sentry holds /dev/cpu_dma_latency open to cap CPU idle states.
        if (!Add("/dev/cpu_dma_latency", "w"))
        {
            throw new RunscException($"{GoText.Quote("/dev/cpu_dma_latency")}: {s_errNotDevice.Message}");
        }
        // runsc opens the platform's device for the sentry.
        Sentry.Platform.Platformdesc.Desc p;
        try
        {
            p = Sentry.Platform.Platformdesc.Platformdesc.Lookup(conf.Platform);
        }
        catch (Exception e) when (e is InvalidOperationException or KeyNotFoundException)
        {
            throw new RunscException(e.Message, e);
        }
        if (p.Device.Length != 0)
        {
            string path = conf.PlatformDeviceFor(conf.Platform);
            if (path.Length == 0)
            {
                path = p.Device;
            }
            if (!Add(path, "rw"))
            {
                throw new RunscException($"{GoText.Quote(path)}: {s_errNotDevice.Message}");
            }
        }
        if (spec.Linux is not null)
        {
            bool hooks = spec.Hooks is { CreateContainer.Count: > 0 };
            bool passthrough = conf.CharacterDevicePolicy.AllowsPassthrough();
            bool nvproxy = SU.NVProxyEnabled(spec, conf);
            bool tpuproxy = SU.TPUProxyEnabled(spec, conf);
            bool rdmaproxy = SU.RDMAEnabled(spec, conf);
            foreach (LinuxDevice dev in spec.Linux.Devices ?? [])
            {
                // Hooks run as host programs that may open any listed
                // device; passthrough opens character devices on the host;
                // device proxies use what the dev gofer mounts.
                bool needs = hooks || ((dev.Type == "c" || dev.Type == "u") && passthrough) ||
                    Cmd.Sandboxsetup.Sandboxsetup.ShouldExposeDevice(dev.Path, nvproxy, tpuproxy, rdmaproxy);
                if (needs)
                {
                    // A spec entry whose host path is no device needs nothing.
                    Add(dev.Path, "rw");
                }
            }
        }
        if (SU.GPUFunctionalityRequestedViaHook(spec, conf))
        {
            // nvidia-container-cli creates the GPU device files inside the
            // rootfs, where the image can spoof them; allow the NVIDIA
            // drivers' devices by major number instead.
            foreach (long major in NvidiaCharMajors())
            {
                rules.Add(new DeviceRule { Type = "c", Major = major, Minor = DeviceRule.DeviceAny, Access = "rwm" });
            }
        }
        return rules;
    }

    private static DeviceRule? DeviceRuleForPath(string path, string access, out Errno err, out bool notDevice)
    {
        notDevice = false;
        Span<byte> st = stackalloc byte[256];
        int r = Posix.Fstatat(LinuxAbi.AT_FDCWD, GoOs.CString(path), st, 0);
        if (r < 0)
        {
            err = Gvx.Host.HostErrno.FromResult(r);
            return null;
        }
        err = Errno.NOERRNO;
        bool x64 = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64;
        uint mode = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(st[(x64 ? 24 : 16)..]);
        ulong rdev = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(st[(x64 ? 40 : 32)..]);
        long major = (long)(((rdev >> 32) & 0xfffff000) | ((rdev >> 8) & 0xfff));
        long minor = (long)(((rdev >> 12) & 0xffffff00) | (rdev & 0xff));
        string type;
        switch (mode & 0xf000)
        {
            case 0x2000:
                type = "c";
                break;
            case 0x6000:
                type = "b";
                break;
            default:
                notDevice = true;
                return null;
        }
        return new DeviceRule { Type = type, Major = major, Minor = minor, Access = access };
    }

    /// <summary>The character device majors of the NVIDIA drivers that nvproxy exposes.</summary>
    private static List<long> NvidiaCharMajors()
    {
        string text;
        try
        {
            text = Encoding.UTF8.GetString(GoOs.ReadFile("/proc/devices"));
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            throw new RunscException(e.Message, e);
        }
        // The frontend's major number is fixed; the others are dynamic.
        var majors = new List<long> { Gvx.Abi.Nvgpu.Nvgpu.NV_MAJOR_DEVICE_NUMBER };
        majors.AddRange(ParseDeviceMajors(text, ["nvidia-uvm", "nvidia-caps", "nvidia-caps-imex-channels"]));
        return majors;
    }

    /// <summary>The major numbers of the named devices in /proc/devices.</summary>
    internal static List<long> ParseDeviceMajors(string text, string[] names)
    {
        var majors = new List<long>();
        foreach (string line in text.Split('\n'))
        {
            string[] fields = line.Split([' ', '\t', '\r', '\v', '\f'], StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length != 2 || !names.Contains(fields[1]))
            {
                continue;
            }
            if (!GoText.TryParseInt(Encoding.UTF8.GetBytes(fields[0]), 10, 64, out long major, out string? err))
            {
                throw new RunscException($"parsing /proc/devices line {GoText.Quote(line)}: {err}");
            }
            majors.Add(major);
        }
        return majors;
    }

    /// <summary>Extends the sandbox cgroup with the host devices the sandbox opens for a container.</summary>
    private static void AllowDevices(Config conf, ICgroup? cg, Spec spec)
    {
        if (cg is null)
        {
            return;
        }
        List<DeviceRule> rules = SandboxDeviceRules(conf, spec);
        try
        {
            cg.AllowDevices(rules);
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            HandleCgroupInstallErr(conf, "device cgroup", e);
        }
    }

    // ---------------------------------------------------------------- directfs

    /// <summary>
    /// With directfs, runs the sandbox in a new user namespace with identity
    /// mappings into the current one, unless the spec has one.
    /// </summary>
    internal static void ModifySpecForDirectfs(Config conf, Spec spec)
    {
        if (!conf.DirectFS || conf.TestOnlyAllowRunAsCurrentUserWithoutChroot)
        {
            return;
        }
        if (conf.Network == NetworkType.Host)
        {
            // Host networking runs in the current user namespace, where the
            // network namespace is configured.
            return;
        }
        if (SU.GetNS(SpecsGo.UserNamespace, spec, out _))
        {
            return;
        }
        spec.Linux ??= new Linux();
        if (spec.Linux.UIDMappings is { Count: > 0 } || spec.Linux.GIDMappings is { Count: > 0 })
        {
            // A spec can only map ids with a user namespace (checked above).
            throw new RunscException("spec defines UID/GID mappings without defining userns");
        }
        Log.Debugf($"Configuring container with a new userns with identity user mappings into current userns");
        (spec.Linux.Namespaces ??= []).Add(new LinuxNamespace { Type = SpecsGo.UserNamespace });
        spec.Linux.UIDMappings = GetIdentityMapping("uid_map");
        LogIDMappings(spec.Linux.UIDMappings, "UID");
        spec.Linux.GIDMappings = GetIdentityMapping("gid_map");
        LogIDMappings(spec.Linux.GIDMappings, "GID");
    }

    /// <summary>
    /// Whether the gofer may need this process to open mounts it cannot
    /// open itself (Go: goferWillNeedHostRPC).
    /// </summary>
    internal static bool GoferWillNeedHostRPC(Spec spec)
    {
        if (spec.Mounts?.Any(m => SU.IsIDMappedMount(m) || m.Source.StartsWith("/proc/", StringComparison.Ordinal)) == true)
        {
            return true;
        }
        static bool AllIDs(List<LinuxIDMapping>? l) => l is [{ ContainerID: 0, HostID: 0, Size: uint.MaxValue }];
        foreach (string f in (ReadOnlySpan<string>)["uid_map", "gid_map"])
        {
            if (!AllIDs(GetIdentityMapping(f)))
            {
                return true;
            }
        }
        if (SU.GetNS(SpecsGo.UserNamespace, spec, out _))
        {
            return !AllIDs(spec.Linux!.UIDMappings) || !AllIDs(spec.Linux.GIDMappings);
        }
        return false;
    }

    /// <summary>Identity mappings over the ranges of /proc/self/{uid,gid}_map.</summary>
    internal static List<LinuxIDMapping>? GetIdentityMapping(string mapFileName)
    {
        string mapFile = GoPath.Join("/proc/self", mapFileName);
        string text;
        try
        {
            text = Encoding.UTF8.GetString(GoOs.ReadFile(mapFile));
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            throw new RunscException($"failed to open {mapFile}: {e.Message}", e);
        }
        List<LinuxIDMapping>? mappings = null;
        foreach (string line in text.Split('\n'))
        {
            if (line.Length == 0)
            {
                continue;
            }
            string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (f.Length < 3 || !uint.TryParse(f[0], CultureInfo.InvariantCulture, out uint start) ||
                !uint.TryParse(f[1], CultureInfo.InvariantCulture, out _) || !uint.TryParse(f[2], CultureInfo.InvariantCulture, out uint len))
            {
                throw new RunscException($"failed to parse line {GoText.Quote(line)} in file {mapFile}: unexpected EOF");
            }
            (mappings ??= []).Add(new LinuxIDMapping { ContainerID = start, HostID = start, Size = len });
        }
        return mappings;
    }

    private static void LogIDMappings(List<LinuxIDMapping>? mappings, string idType)
    {
        Log.Debugf($"{idType} Mappings:");
        foreach (LinuxIDMapping m in mappings ?? [])
        {
            Log.Debugf($"\tContainer ID: {m.ContainerID}, Host ID: {m.HostID}, Range Length: {m.Size}");
        }
    }

    // ----------------------------------------------------------------- nvproxy

    /// <summary>
    /// Prepares the host so `nvidia-container-cli configure` can run later:
    /// loads kernel modules and makes sure the device files exist.
    /// </summary>
    private static void NvProxyPreGoferHostSetup(Spec spec, Config conf)
    {
        if (!SU.GPUFunctionalityRequestedViaHook(spec, conf))
        {
            return;
        }
        // Unlike nvidia-container-runtime-hook, do not search the container's
        // filesystem or read config.toml.
        string cliPath = ExecCmd.LookPath("nvidia-container-cli") ?? throw new RunscException("failed to locate nvidia-container-cli in PATH: exec: \"nvidia-container-cli\": executable file not found in $PATH");
        // --load-kmods seems to do nothing; load the modules here.
        NvproxyLoadKernelModules();
        if (GoOs.TryStat("/dev/nvidiactl", out _) is var e && e != Errno.NOERRNO)
        {
            if (e != Errno.ENOENT)
            {
                throw new RunscException($"stat(2) for /dev/nvidiactl failed: stat /dev/nvidiactl: {e.HostMessage()}");
            }
            // `nvidia-container-cli info` creates the GPU device files.
            string[] argv = [cliPath, "--load-kmods", "info"];
            Log.Debugf($"Executing {QList(argv)}");
            (int code, string stdout, string stderr) = RunCapture(argv);
            if (code != 0)
            {
                throw new RunscException($"nvidia-container-cli info failed, err: exit status {code}\nstdout: {stdout}\nstderr: {stderr}");
            }
            Log.Debugf($"nvidia-container-cli info: {stdout}");
        }
    }

    private static void NvproxyLoadKernelModules()
    {
        foreach (string mod in (ReadOnlySpan<string>)["nvidia", "nvidia-uvm"])
        {
            string[] argv = ["/sbin/modprobe", mod];
            Log.Debugf($"Executing {QList(argv)}");
            (int code, string stdout, string stderr) = RunCapture(argv);
            if (code != 0)
            {
                // The modules may be loaded already.
                Log.Warningf($"modprobe {mod} failed, err: exit status {code}\nstdout: {stdout}\nstderr: {stderr}");
            }
        }
    }

    // Go's %q of a []string.
    private static string QList(string[] a) => "[" + string.Join(' ', a.Select(GoText.Quote)) + "]";

    // Runs argv with this process's environment and returns its exit code and output.
    internal static (int Code, string Stdout, string Stderr) RunCapture(string[] argv)
    {
        var psi = new System.Diagnostics.ProcessStartInfo(argv[0])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (string a in argv.Skip(1))
        {
            psi.ArgumentList.Add(a);
        }
        try
        {
            using var p = System.Diagnostics.Process.Start(psi)!;
            Task<string> err = p.StandardError.ReadToEndAsync();
            string o = p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            return (p.ExitCode, o, err.Result);
        }
        catch (System.ComponentModel.Win32Exception e)
        {
            return (-1, "", e.Message);
        }
    }

    /// <summary>
    /// Runs `nvidia-container-cli configure` in the gofer's mount namespace,
    /// before it pivots root, to bind the NVIDIA devices and libraries into
    /// the container filesystem (Go: nvproxySetup).
    /// </summary>
    private static void NvproxySetup(Spec spec, Config conf, long goferPid)
    {
        if (spec.Root is null)
        {
            throw new RunscException("spec missing root filesystem");
        }
        // nvidia-container-cli does not create this directory.
        try
        {
            GoOs.MkdirAll(GoPath.Join(spec.Root.Path, "proc", "driver", "nvidia"), 0x16d /* 0555 */);
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            throw new RunscException($"failed to create /proc/driver/nvidia in app filesystem: {e.Message}", e);
        }
        string cliPath = ExecCmd.LookPath("nvidia-container-cli") ?? throw new RunscException("failed to locate nvidia-container-cli in PATH: exec: \"nvidia-container-cli\": executable file not found in $PATH");
        // Ubuntu's ldconfig wraps ldconfig.real, which is the one needed.
        string ldconfigPath = GoOs.TryStat("/sbin/ldconfig.real", out _) == Errno.NOERRNO ? "/sbin/ldconfig.real" : "/sbin/ldconfig";
        string devices;
        try
        {
            devices = SU.ParseNvidiaVisibleDevices(spec, conf);
        }
        catch (Exception e) when (e is RunscException or InvalidOperationException)
        {
            throw new RunscException($"failed to get nvidia device numbers: {e.Message}", e);
        }
        var argv = new List<string>
        {
            cliPath,
            "--load-kmods",
            "configure",
            $"--ldconfig=@{ldconfigPath}",
            "--no-cgroups", // runsc configures the device cgroup itself.
            $"--pid={goferPid}",
            $"--device={devices}",
        };
        if (NvidiaContainerCliConfigureNeedsCudaCompatModeFlag(cliPath))
        {
            argv.Add("--cuda-compat-mode=mount");
        }
        Gvx.Sentry.Devices.Nvproxy.Nvconf.DriverCaps driverCaps;
        try
        {
            driverCaps = SU.NVProxyDriverCapsFromEnv(spec, conf);
        }
        catch (Exception e) when (e is RunscException or InvalidOperationException)
        {
            throw new RunscException($"failed to get driver capabilities: {e.Message}", e);
        }
        argv.AddRange(driverCaps.NVIDIAFlags() ?? []);
        argv.Add(spec.Root.Path);
        Log.Debugf($"Executing {QList([.. argv])}");
        (int code, string stdout, string stderr) = RunCapture([.. argv]);
        if (code != 0)
        {
            throw new RunscException($"nvidia-container-cli configure failed, err: exit status {code}\nstdout: {stdout}\nstderr: {stderr}");
        }
    }

    private static bool NvidiaContainerCliConfigureNeedsCudaCompatModeFlag(string cliPath)
    {
        (int code, string output, _) = RunCapture([cliPath, "--version"]);
        if (code != 0)
        {
            Log.Warningf($"Failed to execute nvidia-container-cli --version: exit status {code}");
            return false;
        }
        Match m = Regex.Match(output, @"^cli-version: (\d+)\.(\d+)\.(\d+)");
        if (!m.Success)
        {
            Log.Warningf($"Failed to find version number in nvidia-container-cli --version: {output}");
            return false;
        }
        // 1.17.7 ignores all other configure flags without this one.
        return m.Groups[1].Value == "1" && m.Groups[2].Value == "17" && m.Groups[3].Value == "7";
    }

    // ------------------------------------------------------ gofer-to-host RPC

    /// <summary>Arguments of goferToHostRPC.OpenMount (Go: OpenMountArgs).</summary>
    public sealed class OpenMountArgs
    {
        [System.Text.Json.Serialization.JsonConverter(typeof(Boot.Sentryapi.MountJsonConverter))]
        public Mount? Mount { get; set; }

        public uint Flags { get; set; }
    }

    /// <summary>The result of goferToHostRPC.OpenMount (Go: OpenMountResult).</summary>
    public sealed class OpenMountResult : FilePayload;

    /// <summary>
    /// Serves the gofer's OpenMount calls on rpcServ once the gofer runs,
    /// on a thread that joined the gofer's mount namespace.
    /// </summary>
    private void StartGoferToHostRPC(UnetSocket rpcServ, long goferPID)
    {
        ManualResetEventSlim done = _goferRPCDone!;
        var t = new Thread(() =>
        {
            try
            {
                var s = new Server();
                var rpc = new GoferToHostRPC(goferPID);
                s.Register<OpenMountArgs, OpenMountResult>("goferToHostRPC.OpenMount", rpc.OpenMount, ContainerJson.Default.OpenMountArgs, ContainerJson.Default.OpenMountResult);
                s.Handle(rpcServ);
            }
            finally
            {
                done.Set();
            }
        })
        { IsBackground = true, Name = "gofer-to-host-rpc" };
        t.Start();
    }

    internal sealed class GoferToHostRPC(long goferPID)
    {
        private readonly Lock _mu = new();
        private readonly long _goferPID = goferPID;
        private System.Collections.Concurrent.BlockingCollection<(OpenMountArgs Args, OpenMountResult Result, TaskCompletionSource Done)>? _requests;

        // Opens a mount that the gofer's user namespace cannot reach.
        public void OpenMount(OpenMountArgs arg, OpenMountResult res)
        {
            lock (_mu)
            {
                if (_requests is null)
                {
                    _requests = [];
                    // The thread never exits: children can set PDEATHSIG,
                    // and it unshares its filesystem attributes.
                    var t = new Thread(OpenMountThread) { IsBackground = true, Name = "open-mount" };
                    t.Start();
                }
                var done = new TaskCompletionSource();
                _requests.Add((arg, res, done));
                done.Task.GetAwaiter().GetResult();
            }
        }

        private void OpenMountThread()
        {
            string? err = null;
            long r = Posix.Syscall6((System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64 ? 272 : 97), 0x200 /* CLONE_FS */, 0, 0, 0, 0, 0);
            if (r < 0)
            {
                err = $"open mount thread: unshare filesystem attributes: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}";
            }
            else
            {
                string nsPath = $"/proc/{_goferPID}/ns/mnt";
                int fd = Posix.Open(GoOs.CString(nsPath), LinuxAbi.O_RDONLY | LinuxAbi.O_CLOEXEC, 0);
                if (fd < 0)
                {
                    err = $"open mount thread: open container mntns: open {nsPath}: {Gvx.Host.HostErrno.FromResult(fd).HostMessage()}";
                }
                else
                {
                    long sr = Posix.Syscall6(Gvx.Host.Sysno.Setns, (ulong)fd, 0x20000 /* CLONE_NEWNS */, 0, 0, 0, 0);
                    Posix.Close(fd);
                    if (sr < 0)
                    {
                        err = $"open mount thread: join container mntns: {Gvx.Host.HostErrno.FromResult(sr).HostMessage()}";
                    }
                }
            }
            foreach ((OpenMountArgs args, OpenMountResult result, TaskCompletionSource done) in _requests!.GetConsumingEnumerable())
            {
                if (err is not null)
                {
                    done.SetException(new UrpcException(err));
                    continue;
                }
                try
                {
                    result.Files = [HandleRequest(args)];
                    done.SetResult();
                }
                catch (Exception e)
                {
                    done.SetException(new UrpcException(e.Message));
                }
            }
        }

        /// <summary>
        /// Returns a descriptor of the user namespace of a helper process
        /// started in a new user namespace with the given mappings (Go:
        /// createIDMappedUserNS). The helper stops at exec under ptrace and
        /// is killed once the descriptor is open. It is forked from the
        /// calling thread, which lives as long as the process, as Go's is.
        /// </summary>
        internal static int CreateIDMappedUserNS(List<LinuxIDMapping>? uidMappings, List<LinuxIDMapping>? gidMappings)
        {
            static List<IdMap> Maps(List<LinuxIDMapping>? ms) => ms?.Select(x => new IdMap(x.ContainerID, x.HostID, x.Size)).ToList() ?? [];
            var fa = new ForkExecArgs
            {
                Path = "/proc/self/exe",
                Argv = ["runsc[getUsernsFD]"],
                Env = [.. GoOs.Environ()],
                Cloneflags = 0x10000000 /* CLONE_NEWUSER */,
                UidMappings = Maps(uidMappings),
                GidMappings = Maps(gidMappings),
                Ptrace = true,
                Pdeathsig = 9 /* SIGKILL */,
            };
            int pid = ForkExec.Start(fa);
            if (pid < 0)
            {
                throw new RunscException($"failed to start helper process for userns unshare: fork/exec /proc/self/exe: {Gvx.Host.HostErrno.FromResult(pid).HostMessage()}");
            }
            try
            {
                string path = $"/proc/{pid}/ns/user";
                int fd = Posix.Open(GoOs.CString(path), LinuxAbi.O_RDONLY | LinuxAbi.O_CLOEXEC, 0);
                if (fd < 0)
                {
                    throw new RunscException($"failed to open user namespace descriptor for child PID {pid}: open {path}: {Gvx.Host.HostErrno.FromResult(fd).HostMessage()}");
                }
                // The helper is an unreaped child, so its PID cannot be reused
                // before this check: the descriptor names its namespace.
                int kr = Posix.Kill(pid, 0);
                if (kr < 0)
                {
                    Posix.Close(fd);
                    throw new RunscException($"failed to verify userns helper process validity: {Gvx.Host.HostErrno.FromResult(kr).HostMessage()}");
                }
                return fd;
            }
            finally
            {
                Posix.Kill(pid, 9 /* SIGKILL */);
                while (Posix.Wait4(pid, out _, 0x40000000 /* __WALL */) == -(long)Errno.EINTR)
                {
                }
            }
        }

        // Go: openIDMappedMount. Clones the mount tree of the source and
        // makes it ID-mapped through the helper's user namespace.
        internal static Microsoft.Win32.SafeHandles.SafeFileHandle OpenIDMappedMount(OpenMountArgs req)
        {
            Mount m = req.Mount!;
            int usernsFD = CreateIDMappedUserNS(m.UIDMappings, m.GIDMappings);
            try
            {
                ulong openTreeFlags = 1 /* OPEN_TREE_CLONE */ | (ulong)LinuxAbi.O_CLOEXEC /* OPEN_TREE_CLOEXEC */;
                if ((req.Flags & 0x4000 /* MS_REC */) != 0)
                {
                    openTreeFlags |= 0x8000 /* AT_RECURSIVE */;
                }
                long r = Posix.SyscallPtr2(428 /* open_tree */, unchecked((ulong)(long)LinuxAbi.AT_FDCWD), GoOs.CString(m.Source), openTreeFlags);
                if (r < 0)
                {
                    throw new RunscException($"open_tree({GoText.Quote(m.Source)}) failed: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
                }
                int fd = (int)r;
                uint setattrFlags = (uint)LinuxAbi.AT_EMPTY_PATH;
                if (m.Options?.Contains("ridmap") == true)
                {
                    setattrFlags |= 0x8000 /* AT_RECURSIVE */;
                }
                int sr = Posix.MountSetattr(fd, "\0"u8, setattrFlags, 0x100000 /* MOUNT_ATTR_IDMAP */, 0, 0, (ulong)usernsFD);
                if (sr < 0)
                {
                    Posix.Close(fd);
                    throw new RunscException($"mount_setattr({GoText.Quote(m.Source)}) failed: {Gvx.Host.HostErrno.FromResult(sr).HostMessage()}");
                }
                return new Microsoft.Win32.SafeHandles.SafeFileHandle(fd, ownsHandle: true);
            }
            finally
            {
                Posix.Close(usernsFD);
            }
        }

        private static Microsoft.Win32.SafeHandles.SafeFileHandle HandleRequest(OpenMountArgs args)
        {
            Mount m = args.Mount ?? throw new RunscException("missing mount");
            if (SU.IsIDMappedMount(m))
            {
                return OpenIDMappedMount(args);
            }
            int fd = Posix.Open(GoOs.CString(m.Source), LinuxAbi.O_PATH | LinuxAbi.O_CLOEXEC, 0);
            if (fd < 0)
            {
                throw new GoPathError("open", m.Source, Gvx.Host.HostErrno.FromResult(fd));
            }
            return new Microsoft.Win32.SafeHandles.SafeFileHandle(fd, ownsHandle: true);
        }
    }
}

/// <summary>Contracts of the gofer-to-host RPC.</summary>
[System.Text.Json.Serialization.JsonSourceGenerationOptions(IncludeFields = true, PropertyNameCaseInsensitive = true)]
[System.Text.Json.Serialization.JsonSerializable(typeof(Container.OpenMountArgs))]
[System.Text.Json.Serialization.JsonSerializable(typeof(Container.OpenMountResult))]
internal sealed partial class ContainerJson : System.Text.Json.Serialization.JsonSerializerContext;
