// Port of pkg/rungvx/run.go, run_flags.go, and umask_linux.go,
// umask_other_unix.go, umask_windows.go: `rungvx run` and the sandbox flags
// that run and restore share.

using System.Globalization;
using System.Net.Sockets;
using Gvx.GvxControl;
using Gvx.Netbackend;
using Gvx.Runsc;
using Gvx.Sdk;
using IoStream = System.IO.Stream;
using SdkConfig = Gvx.Sdk.Config;

namespace Gvx.Rungvx;

/// <summary>flagDefaults.</summary>
internal sealed record FlagDefaults(string ArchDefault = "", string NetDefault = "", bool IncludeEntrypoint = false, bool IncludeCPUProfile = false);

/// <summary>sandboxFlagValues: the parsed sandbox flags.</summary>
internal sealed class SandboxFlagValues
{
    public StringValue Platform = new();
    public StringValue Backend = new();
    public BoolValue AllowUnconfinedSystrap = new();
    public StringValue Arch = new();
    public StringValue CpuProfile = new();
    public StringValue Net = new();
    public BoolValue IsolateLAN = new();
    public Uint64Value NetTXBPS = new();
    public Uint64Value NetRXBPS = new();
    public StringValue NatPolicyFile = new();
    public StringValue HttpPolicyFile = new();
    public StringValue HttpCAOut = new();
    public BoolValue HttpInstallCA = new();
    public StringValue HttpUpstreamCA = new();
    public BoolValue Privileged = new();
    public BoolValue NetRaw = new();
    public BoolValue PacketWrite = new();
    public BoolValue AllowSUID = new();
    public StringValue WgConf = new();
    public StringValue WgConfigAlias = new();
    public StringValue Image = new();
    public StringValue Bin = new();
    public StringValue Workspace = new();
    public BoolValue ReadOnly = new();
    public StringValue WorkDir = new();
    public StringValue CacheDir = new();
    public StringValue VolumeDir = new();
    public BoolValue KeepBlobs = new();
    public StringValue RegistryURL = new();
    public MultiStringFlag HostDNS = new();
    public StringValue Pull = new();
    public BoolValue Lockdown = new();
    public BoolValue Tty = new();
    public BoolValue It = new();
    public BoolValue Detach = new();
    public BoolValue PublishAll = new();
    public BoolValue AutoPublish = new();
    public StringValue AutoPublishAddr = new();
    public ListFlag EnvFlags = new();
    public ListFlag EnvFileFlags = new();
    public StringValue Entrypoint = new();
    public StringValue User = new();
    public StringValue Umask = new();
    public StringValue Hostname = new();
    public StringValue Name = new();
    public StringValue Memory = new();
    public StringValue Cpus = new();
    public Int64Value PidsLimit = new();
    public BoolValue HostCACerts = new();
    public BoolValue ReadOnlyRoot = new();
    public StringValue RootVolume = new();
    public ListFlag VolumeFlags = new();
    public ListFlag MountFlags = new();
    public ListFlag TmpfsFlags = new();
    public TuneFlags Tune = null!;
    public MultiStringFlag PortSpecs = new();
    public ListFlag UnixForwardSpecs = new();
    public StringValue CheckpointDir = new();
    public StringValue ControlSocket = new();
    public BoolValue ControlAuto = new();
    public StringValue ControlPolicy = new();
    public MultiStringFlag ControlDisable = new();
    public StringValue ControlTokenFile = new();
    public BoolValue DynamicPorts = new();
    public MultiStringFlag DynamicPortAddrs = new();
    public BoolValue AllowVolumeAttach = new();
    public BoolValue AllowBindAttach = new();
}

/// <summary>runConfig: a parsed `rungvx run` invocation.</summary>
internal sealed class RunConfig
{
    public SdkConfig Cfg = new();
    public bool AutoPlatform;
    public string ControlSocket = "";
    public string ControlTokenFile = "";
}

public static partial class Rungvx
{
    private static Command RunCommand() => new(
        "run",
        [],
        "Run a command in an OCI image or a Linux ELF64 binary inside the sandbox.",
        ["rungvx run [flags] -image=<oci-image> [-- command args...]", "rungvx run [flags] -bin=<linux-elf64>"],
        (ctx, args, s) => RunSubcommandWithPlugins(ctx, args, s.Stdin, s.Stdout, s.Stderr, s.Plugins));

    // ------------------------------------------------------------ run_flags.go

    internal static string[] ExpandShortClusters(string[] args)
    {
        var fs = new FlagSet("rungvx", ErrorHandling.ContinueOnError);
        RegisterSandboxFlags(fs, new FlagDefaults(IncludeEntrypoint: true, IncludeCPUProfile: true));
        return NormalizeRunArgs(fs, args);
    }

    internal static SandboxFlagValues RegisterSandboxFlags(FlagSet fs, FlagDefaults defs)
    {
        var f = new SandboxFlagValues();
        RegisterPlatformAndNetFlags(f, fs, defs);
        RegisterTargetAndMountFlags(f, fs);
        RegisterIdentityAndEnvFlags(f, fs, defs);
        RegisterResourceAndCheckpointFlags(f, fs);
        return f;
    }

    private static void RegisterPlatformAndNetFlags(SandboxFlagValues f, FlagSet fs, FlagDefaults defs)
    {
        fs.StringVar(f.Platform, "platform", PlatformType.Auto, "Execution backend (auto, whpx, hvf, kvm, or systrap) or image platform (linux/amd64 or linux/arm64)");
        fs.StringVar(f.Backend, "backend", "", "Execution backend: auto, whpx, hvf, kvm, or systrap");
        fs.BoolVar(f.AllowUnconfinedSystrap, "allow-unconfined-systrap", false, "Allow -platform=auto on Windows to fall back to systrap when whpx is unavailable");
        fs.StringVar(f.Arch, "arch", defs.ArchDefault, "Guest Linux architecture: amd64 or arm64");
        if (defs.IncludeCPUProfile)
        {
            fs.StringVar(f.CpuProfile, "cpu-profile", "host", "CPU features that the guest sees: host, portable, x86-64-v2 or x86-64-v3 (amd64), armv8.0, armv8.1, or armv8.2 (arm64)");
        }
        foreach (string n in (string[])["net", "network"])
        {
            fs.StringVar(f.Net, n, defs.NetDefault, "Network backend: nat (or bridge), wg, or none");
        }
        fs.BoolVar(f.IsolateLAN, "isolate-lan", false, "Block RFC1918 and loopback LAN destinations in NAT mode");
        (f.NetTXBPS, f.NetRXBPS) = RegisterNetworkBandwidthFlags(fs);
        fs.StringVar(f.NatPolicyFile, "nat-policy-file", "", "Read host NAT firewall policy (.json, .yaml, or .yml)");
        RungvxHttpProxy.RegisterFlags(f, fs);
        fs.BoolVar(f.Privileged, "privileged", true, "Turn on --net-raw, --allow-packet-socket-write, and --allow-suid; --privileged=false turns them off");
        fs.BoolVar(f.NetRaw, "net-raw", true, "Allow raw sockets and iptables in the guest (default from --privileged)");
        fs.BoolVar(f.PacketWrite, "allow-packet-socket-write", true, "Allow writes on AF_PACKET sockets; needs --net-raw (default from --privileged)");
        fs.BoolVar(f.AllowSUID, "allow-suid", true, "Obey the set-user-ID and set-group-ID bits of guest executables (default from --privileged)");
        fs.StringVar(f.WgConf, "wg-conf", "", "Path to WireGuard INI configuration file");
        fs.StringVar(f.WgConfigAlias, "wg-config", "", "Alias for -wg-conf");
        f.HostDNS = AddHostDNSFlag(fs);
        fs.BoolVar(f.PublishAll, "P", false, "Publish every port that the image exposes to a free port of 127.0.0.1");
        fs.BoolVar(f.AutoPublish, "auto-publish", false, "Automatically publish guest TCP listeners and iptables NAT DNAT ports on host 127.0.0.1 (or --auto-publish-addr)");
        fs.StringVar(f.AutoPublishAddr, "auto-publish-addr", "", "Host IP literal for --auto-publish (defaults to 127.0.0.1; e.g. 0.0.0.0 or a LAN IP)");
        fs.BoolVar(f.DynamicPorts, "dynamic-ports", false, "Allow runtime loopback port publishing via `rungvx port add` under host lockdown");
        fs.Var(f.DynamicPortAddrs, "dynamic-ports-addr", "Repeatable host IP literal allowed for runtime `rungvx port add` under host lockdown (e.g. 0.0.0.0 or a LAN IP)");
        foreach (string n in (string[])["p", "publish"])
        {
            fs.Var(f.PortSpecs, n, "Publish a guest port or Unix socket: [ip:][hostPort:]guestPort[/proto], unix:HOST_SOCK:guestPort, or unix:HOST_SOCK:unix:GUEST_SOCK");
        }
        fs.Var(f.UnixForwardSpecs, "unix-forward", "Forward a guest Unix socket to a host Unix socket: GUEST_PATH=HOST_SOCKET[,uid=N,gid=N,mode=0600]");
    }

    private static void RegisterTargetAndMountFlags(SandboxFlagValues f, FlagSet fs)
    {
        fs.StringVar(f.Image, "image", "", "OCI image reference or archive path");
        fs.StringVar(f.Bin, "bin", "", "Host path to a Linux ELF64 executable");
        fs.StringVar(f.Workspace, "workspace", "", "Host directory mounted at /workspace");
        foreach (string n in (string[])["workdir", "w"])
        {
            fs.StringVar(f.WorkDir, n, "", "Initial guest working directory");
        }
        fs.BoolVar(f.ReadOnly, "ro", false, "Mount /workspace read-only");
        fs.StringVar(f.CacheDir, "cache-dir", "", "EROFS layer cache directory (also sets named volumes to DIR/volumes unless -volume-dir is set)");
        fs.StringVar(f.VolumeDir, "volume-dir", "", "Named volume directory (overrides -cache-dir and GVX_VOLUME_DIR)");
        fs.BoolVar(f.KeepBlobs, "keep-blobs", DefaultKeepBlobs(), KeepBlobsUsage);
        fs.StringVar(f.RegistryURL, "registry-url", "", "OCI registry base URL");
        fs.StringVar(f.Pull, "pull", PullPolicy.Missing, "Pull the image: missing (use the cache first, the default), always (ask the registry first), or never (cache only)");
        fs.BoolVar(f.HostCACerts, "host-ca-certs", false, "Make the guest trust the root certificates that the host trusts");
        fs.BoolVar(f.ReadOnlyRoot, "read-only", false, "Mount the root file system of the guest read-only");
        fs.StringVar(f.RootVolume, "rootfs-volume", "", "Persistent ext4lite volume name or .ext4 image path for the container rootfs");
        foreach (string n in (string[])["v", "volume"])
        {
            fs.Var(f.VolumeFlags, n, "Mount a host directory, one host file, or a named volume (an ext4 image file): src:dst[:ro|rw]");
        }
        fs.Var(f.MountFlags, "mount", "Mount with Docker syntax: type=bind|volume|tmpfs|overlay,src=...,dst=...[,upper=...][,size=...][,ephemeral][,tmpfs-size=...][,readonly][,driver=ext4lite|hostfs][,symlinks=virtual|contained|host][,perms=virtual|host][,meta-dir=...][,scratch]");
        fs.Var(f.TmpfsFlags, "tmpfs", "Mount a tmpfs: /path[:size=64m,ro]");
    }

    private static void RegisterIdentityAndEnvFlags(SandboxFlagValues f, FlagSet fs, FlagDefaults defs)
    {
        fs.BoolVar(f.Lockdown, "lockdown", true, "Lock down the host process before guest entry (RestrictedToken and JobObject, or Seatbelt); use -lockdown=false to opt out");
        fs.BoolVar(f.Tty, "t", false, "Allocate a pseudo-TTY for guest stdio");
        fs.Bool("i", false, "Keep STDIN open (the guest always reads the standard input of rungvx)");
        fs.BoolVar(f.It, "it", false, "Allocate an interactive pseudo-TTY for guest stdio");
        fs.BoolVar(f.Detach, "d", false, "Run in the background (not supported: a run has no daemon)");
        fs.Bool("rm", false, "Remove the container at exit (every run does this)");
        foreach (string n in (string[])["e", "env"])
        {
            fs.Var(f.EnvFlags, n, "Set an environment variable: KEY=VALUE, or KEY to copy it from the host");
        }
        fs.Var(f.EnvFileFlags, "env-file", "Read environment variables from a file");
        if (defs.IncludeEntrypoint)
        {
            fs.StringVar(f.Entrypoint, "entrypoint", "", "Replace the image entrypoint; an empty value clears it");
        }
        foreach (string n in (string[])["u", "user"])
        {
            fs.StringVar(f.User, n, "", "Run as user[:group] by name or ID, or \"host\" on Unix hosts for the host user and groups");
        }
        fs.StringVar(f.Umask, "umask", "", "Initial guest umask in octal (e.g. 0002 or 0022) or \"host\" to inherit the host process umask");
        foreach (string n in (string[])["h", "hostname"])
        {
            fs.StringVar(f.Hostname, n, "", "Guest hostname");
        }
        fs.StringVar(f.Name, "name", "", "Container name");
    }

    private static void RegisterResourceAndCheckpointFlags(SandboxFlagValues f, FlagSet fs)
    {
        foreach (string n in (string[])["m", "memory"])
        {
            fs.StringVar(f.Memory, n, "", "Memory limit, such as 512m or 1g");
        }
        fs.StringVar(f.Cpus, "cpus", "", "CPU quota, such as 1.5");
        fs.Int64Var(f.PidsLimit, "pids-limit", 0, "Maximum number of guest processes/tasks (0 means unlimited)");
        f.Tune = AddTuneFlags(fs);
        fs.StringVar(f.CheckpointDir, "checkpoint-dir", "", "Host directory pre-opened before lockdown for checkpoint output");
        foreach (string n in (string[])["control-socket", "S"])
        {
            fs.StringVar(f.ControlSocket, n, "", "Host path or loopback address for the control listener");
        }
        fs.BoolVar(f.ControlAuto, "control", false, "Bind an owner-only control socket automatically for --name");
        fs.StringVar(f.ControlPolicy, "control-policy", Policy.Default, "Control capability profile: default, readonly, or checkpoint-only");
        fs.Var(f.ControlDisable, "control-disable", "Comma-separated control capabilities or groups to disable (e.g. exec,net.dial)");
        fs.StringVar(f.ControlTokenFile, "control-token-file", "", "Path for the control authentication token file (forces token auth on POSIX Unix sockets)");
        fs.BoolVar(f.AllowVolumeAttach, "allow-volume-attach", false, "Allow POSIX SCM_RIGHTS ext4lite volume attachment via `rungvx mount add --type volume` under lockdown");
        fs.BoolVar(f.AllowBindAttach, "allow-bind-attach", false, "Allow POSIX SCM_RIGHTS hostfs bind attachment via `rungvx mount add --type bind` under lockdown");
    }

    private static List<PortForward> BuildPortForwards(SandboxFlagValues f, Gvx.Tuning.Values tuned)
    {
        var outv = new List<PortForward>();
        foreach (string spec in f.PortSpecs.Items)
        {
            outv.AddRange(GvxSdk.ParsePortForwardsWith(spec, tuned));
        }
        return outv;
    }

    internal static List<string> BuildEnvv(List<string> envFiles, List<string> envFlags)
    {
        var envv = new List<string>();
        foreach (string path in envFiles)
        {
            try
            {
                envv.AddRange(ReadEnvFile(path));
            }
            catch (RungvxException e)
            {
                throw new RungvxException($"--env-file {path}: {e.Message}", e);
            }
        }
        foreach (string entry in envFlags)
        {
            try
            {
                if (ResolveEnvEntry(entry, LookupEnv, out string kv))
                {
                    envv.Add(kv);
                }
            }
            catch (RungvxException e)
            {
                throw new RungvxException("-e: " + e.Message, e);
            }
        }
        return envv;
    }

    private static List<Mount> BuildMounts(SandboxFlagValues f)
    {
        var mounts = new List<Mount>();
        foreach (string spec in f.VolumeFlags.Items)
        {
            mounts.Add(Prefixed("-v: ", () => GvxSdk.ParseVolume(spec)));
        }
        foreach (string spec in f.MountFlags.Items)
        {
            mounts.Add(Prefixed("--mount: ", () => GvxSdk.ParseMount(spec)));
        }
        foreach (string spec in f.TmpfsFlags.Items)
        {
            mounts.Add(Prefixed("--tmpfs: ", () => GvxSdk.ParseTmpfs(spec)));
        }
        return mounts;
    }

    private static T Prefixed<T>(string prefix, Func<T> f)
    {
        try
        {
            return f();
        }
        catch (Exception e) when (e is GvxException or RunscException or RungvxException)
        {
            throw new RungvxException(prefix + e.Message, e);
        }
    }

    private static Resources BuildResources(SandboxFlagValues f)
    {
        var resources = default(Resources);
        if (f.Memory.Value.Length != 0)
        {
            resources.MemoryBytes = Prefixed("-m: ", () => GvxSdk.ParseMemory(f.Memory.Value));
        }
        if (f.Cpus.Value.Length != 0)
        {
            resources.CPUMillis = Prefixed("--cpus: ", () => GvxSdk.ParseCPUs(f.Cpus.Value, Environment.ProcessorCount));
        }
        if (f.PidsLimit.Value < 0)
        {
            throw new RungvxException($"--pids-limit must be >= 0, got {f.PidsLimit.Value}");
        }
        resources.PidsLimit = f.PidsLimit.Value;
        return resources;
    }

    private static string ResolveControlSocket(SandboxFlagValues f)
    {
        string s = GoText.TrimSpace(f.ControlSocket.Value);
        if (s.Length != 0)
        {
            return s;
        }
        if (f.ControlAuto.Value)
        {
            string name = GoText.TrimSpace(f.Name.Value);
            if (name.Length == 0)
            {
                throw new RungvxException("--control requires --name <NAME> (or specify -S/--control-socket)");
            }
            return Prefixed("", () => Endpoint.NamedSocketPath(name));
        }
        return "";
    }

    private static (string Backend, string Arch, string Net, string Pull) ResolveBackendAndNetwork(SandboxFlagValues f, FlagSet fs, bool allowEmptyNet)
    {
        (string backend, string imageArch) = Prefixed("--platform: ", () => SplitPlatform(f.Platform.Value));
        if (FlagVisited(fs, "backend") || GoText.TrimSpace(f.Backend.Value).Length != 0)
        {
            string explicitBackend = Prefixed("--backend: ", () => ParseBackend(f.Backend.Value));
            if (FlagVisited(fs, "platform") && imageArch.Length == 0 && backend != explicitBackend)
            {
                throw new RungvxException($"--backend={explicitBackend} conflicts with --platform={backend}; pass --platform=linux/<arch> with --backend=<engine>");
            }
            backend = explicitBackend;
        }
        string arch = GoText.TrimSpace(f.Arch.Value).ToLowerInvariant();
        if (imageArch.Length != 0)
        {
            if (FlagVisited(fs, "arch") && arch.Length != 0 && arch != imageArch)
            {
                throw new RungvxException($"--arch={arch} conflicts with --platform=linux/{imageArch}");
            }
            arch = imageArch;
        }
        string netMode = "";
        if (!allowEmptyNet || GoText.TrimSpace(f.Net.Value).Length != 0)
        {
            netMode = Prefixed("--network: ", () => NetworkFor(f.Net.Value));
        }
        string pull;
        try
        {
            pull = GvxSdk.ParsePullPolicy(f.Pull.Value);
        }
        catch (GvxException e)
        {
            throw new RungvxException($"--pull: {GoText.Quote(f.Pull.Value)} must be always, missing, or never", e);
        }
        return (backend, arch, netMode, pull);
    }

    private static string WireGuardPath(SandboxFlagValues f)
    {
        string p = GoText.TrimSpace(f.WgConf.Value);
        return p.Length != 0 ? p : GoText.TrimSpace(f.WgConfigAlias.Value);
    }

    /// <summary>buildBaseConfig. Throws RungvxException with Go's text.</summary>
    internal static (SdkConfig Cfg, bool AutoPlatform) BuildBaseConfig(SandboxFlagValues f, FlagSet fs, IoStream? stdin, IoStream stdout, IoStream stderr, bool allowEmptyNet)
    {
        Gvx.Tuning.Values tuned = f.Tune.Values();
        Prefixed("--host-dns: ", () => GvxSdk.ParseHostDNSServers(f.HostDNS.Items));
        List<PortForward> portForwards = Prefixed("", () => BuildPortForwards(f, tuned));
        var unixForwards = new List<UnixForward>();
        foreach (string spec in f.UnixForwardSpecs.Items)
        {
            unixForwards.Add(Prefixed("--unix-forward: ", () => GvxSdk.ParseUnixForward(spec)));
        }
        List<string> envv = BuildEnvv(f.EnvFileFlags.Items, f.EnvFlags.Items);
        List<Mount> mounts = BuildMounts(f);
        Resources resources = BuildResources(f);
        (string backend, string arch, string netMode, string pullPolicy) = ResolveBackendAndNetwork(f, fs, allowEmptyNet);
        NATPolicyConfig? networkPolicy = null;
        if (FlagVisited(fs, "nat-policy-file"))
        {
            if (allowEmptyNet && !FlagVisited(fs, "net") && !FlagVisited(fs, "network"))
            {
                netMode = NetworkMode.NAT;
            }
            if (netMode != NetworkMode.NAT)
            {
                throw new RungvxException("--nat-policy-file requires -net=nat");
            }
            networkPolicy = Prefixed("--nat-policy-file: ", () => ReadNATPolicyFile(f.NatPolicyFile.Value));
        }
        if (FlagVisited(fs, "net-tx-bps") || FlagVisited(fs, "net-rx-bps"))
        {
            if (netMode.Length == 0)
            {
                netMode = NetworkMode.NAT;
            }
            if (netMode != NetworkMode.NAT)
            {
                throw new RungvxException("--net-tx-bps and --net-rx-bps require -net=nat");
            }
        }
        string cpuProfile = Prefixed("--cpu-profile: ", () => GvxSdk.ParseCPUProfile(f.CpuProfile.Value));
        GuestPrivileges priv = ResolvePrivileges(fs, f.Privileged.Value, f.NetRaw.Value, f.PacketWrite.Value, f.AllowSUID.Value);
        string ctrlPolicy = Prefixed("--control-policy: ", () => ControlProtocol.ParsePolicy(f.ControlPolicy.Value));
        string rootVolume = GoText.TrimSpace(f.RootVolume.Value);
        if (FlagVisited(fs, "rootfs-volume") && rootVolume.Length == 0)
        {
            throw new RungvxException("--rootfs-volume must not be empty");
        }
        uint? umask = null;
        if (FlagVisited(fs, "umask") || GoText.TrimSpace(f.Umask.Value).Length != 0)
        {
            string rawUmask = GoText.TrimSpace(f.Umask.Value);
            if (rawUmask.Length == 0)
            {
                throw new RungvxException("--umask must not be empty");
            }
            umask = GoText.EqualFold(rawUmask, "host") ? HostProcessUmask() : Prefixed("--umask: ", () => GvxSdk.ParseUmask(rawUmask));
        }
        string guestUser = GoText.TrimSpace(f.User.Value);
        bool hostIdentity = false;
        if (guestUser == "host")
        {
            guestUser = "";
            hostIdentity = true;
        }
        IoStream warningsOut = stderr;
        IoStream stderrOut = stderr;
        if (f.AutoPublish.Value)
        {
            var sw = new SyncWriter(stderr);
            warningsOut = sw;
            stderrOut = sw;
        }
        var cfg = new SdkConfig
        {
            Platform = backend,
            AllowUnconfinedSystrap = f.AllowUnconfinedSystrap.Value,
            Architecture = arch,
            CPUProfile = cpuProfile,
            NetworkMode = netMode,
            NetworkPolicy = networkPolicy,
            IsolateLAN = f.IsolateLAN.Value,
            HostDNSServers = f.HostDNS.Items.Count == 0 ? null : [.. f.HostDNS.Items],
            NetRaw = priv.NetRaw,
            AllowPacketSocketWrite = priv.PacketWrite,
            AllowSUID = priv.AllowSUID,
            PortForwards = portForwards.Count == 0 ? null : portForwards,
            UnixForwards = unixForwards.Count == 0 ? null : unixForwards,
            PublishAll = f.PublishAll.Value,
            AutoPublishPorts = f.AutoPublish.Value,
            AutoPublishAddr = GoText.TrimSpace(f.AutoPublishAddr.Value),
            WireGuardConfigPath = WireGuardPath(f),
            OCIImage = GoText.TrimSpace(f.Image.Value),
            OCICacheDir = GoText.TrimSpace(f.CacheDir.Value),
            VolumeDir = GoText.TrimSpace(f.VolumeDir.Value),
            OCIKeepBlobs = f.KeepBlobs.Value,
            RegistryBaseURL = GoText.TrimSpace(f.RegistryURL.Value),
            PullPolicy = pullPolicy,
            Warnings = warningsOut,
            BinaryPath = GoText.TrimSpace(f.Bin.Value),
            WorkspacePath = GoText.TrimSpace(f.Workspace.Value),
            WorkspaceReadOnly = f.ReadOnly.Value,
            Mounts = mounts.Count == 0 ? null : mounts,
            ReadOnlyRoot = f.ReadOnlyRoot.Value,
            RootVolume = rootVolume,
            HostCACerts = f.HostCACerts.Value,
            WorkDir = GoText.TrimSpace(f.WorkDir.Value),
            Envv = envv.Count == 0 ? null : envv,
            User = guestUser,
            HostIdentity = hostIdentity,
            Umask = umask,
            Hostname = GoText.TrimSpace(f.Hostname.Value),
            Name = GoText.TrimSpace(f.Name.Value),
            Resources = resources,
            Tuning = tuned,
            Stdin = stdin,
            Stdout = stdout,
            Stderr = stderrOut,
            TTY = f.Tty.Value || f.It.Value,
            DisableHostLockdown = !f.Lockdown.Value,
            CheckpointDir = GoText.TrimSpace(f.CheckpointDir.Value),
            ControlPolicy = ctrlPolicy,
            ControlDisable = f.ControlDisable.Items.Count == 0 ? null : [.. f.ControlDisable.Items],
            DynamicPorts = f.DynamicPorts.Value,
            DynamicPortAddrs = f.DynamicPortAddrs.Items.Count == 0 ? null : [.. f.DynamicPortAddrs.Items],
            AllowVolumeAttach = f.AllowVolumeAttach.Value,
            AllowBindAttach = f.AllowBindAttach.Value,
        };
        cfg.NetworkBandwidth = new BandwidthRates(f.NetTXBPS.Value, f.NetRXBPS.Value);
        if (cfg.NetworkBandwidth.Validate() is { } berr)
        {
            throw new RungvxException(berr.Message);
        }
        Prefixed("--control-disable: ", () =>
        {
            ControlProtocol.ValidateDisableList(cfg.ControlDisable);
            return 0;
        });
        RungvxHttpProxy.Apply(f, fs, cfg);
        return (cfg, backend == PlatformType.Auto);
    }

    /// <summary>syncWriter: serializes writes to one writer.</summary>
    private sealed class SyncWriter(IoStream w) : IoStream
    {
        private readonly Lock _mu = new();

        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush()
        {
            lock (_mu)
            {
                w.Flush();
            }
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            lock (_mu)
            {
                w.Write(buffer);
            }
        }
    }

    // ------------------------------------------------------------------ run.go

    /// <summary>parseRunArgs: returns null with the exit code when parsing ends the command.</summary>
    internal static RunConfig? ParseRunArgsWithPlugins(string[] args, IoStream? stdin, IoStream stdout, IoStream stderr, List<ICLIPlugin> plugins, out int exitCode)
    {
        exitCode = 0;
        var fs = new FlagSet("rungvx run", ErrorHandling.ContinueOnError);
        fs.SetOutput(TextOut(stderr));
        RunConfig? UsageError(string msg)
        {
            Fprintf(stderr, "rungvx run: " + msg + "\n");
            return null;
        }
        SandboxFlagValues flags = RegisterSandboxFlags(fs, new FlagDefaults(HostGoarch(), NetworkMode.NAT, true, true));
        foreach (ICLIPlugin p in plugins)
        {
            p.RegisterFlags(fs);
        }
        Exception? perr = fs.Parse(NormalizeRunArgs(fs, args));
        if (perr is not null)
        {
            exitCode = ReferenceEquals(perr, Gvx.Runsc.Flag.ErrHelp) ? 0 : 2;
            return null;
        }
        exitCode = 2;
        if (flags.Detach.Value)
        {
            return UsageError("-d is not supported: rungvx runs in the foreground and keeps no container after the guest exits");
        }
        string imageRef, binPath;
        List<string> guestArgs;
        try
        {
            (imageRef, binPath, guestArgs) = ResolveRunTarget(flags.Image.Value, flags.Bin.Value, fs.Args());
        }
        catch (RungvxException e)
        {
            return UsageError(e.Message);
        }
        SdkConfig cfg;
        bool autoPlatform;
        string ctrlSock;
        try
        {
            (cfg, autoPlatform) = BuildBaseConfig(flags, fs, stdin, stdout, stderr, false);
            ctrlSock = ResolveControlSocket(flags);
        }
        catch (Exception e) when (IsCliError(e))
        {
            return UsageError(e.Message);
        }
        cfg.OCIImage = imageRef;
        cfg.BinaryPath = binPath;
        ApplyGuestCommand(cfg, fs, flags.Entrypoint.Value, binPath, guestArgs);
        foreach (ICLIPlugin p in plugins)
        {
            try
            {
                p.ApplyConfig(cfg);
            }
            catch (Exception e) when (IsCliError(e))
            {
                return UsageError(e.Message);
            }
        }
        exitCode = 0;
        return new RunConfig
        {
            AutoPlatform = autoPlatform,
            Cfg = cfg,
            ControlSocket = ctrlSock,
            ControlTokenFile = GoText.TrimSpace(flags.ControlTokenFile.Value),
        };
    }

    internal static (string ImageRef, string BinPath, List<string> GuestArgs) ResolveRunTarget(string rawImage, string rawBin, string[] rawArgs)
    {
        List<string> guestArgs = [.. rawArgs];
        if (guestArgs.Count > 0 && guestArgs[0] == "--")
        {
            guestArgs.RemoveAt(0);
        }
        string imageRef = GoText.TrimSpace(rawImage);
        string binPath = GoText.TrimSpace(rawBin);
        if (imageRef.Length == 0 && binPath.Length == 0 && guestArgs.Count > 0)
        {
            string first = guestArgs[0];
            if (IsHostELFFile(first))
            {
                binPath = first;
            }
            else
            {
                imageRef = first;
            }
            guestArgs.RemoveAt(0);
        }
        if (imageRef.Length == 0 && binPath.Length == 0)
        {
            throw new RungvxException("specify -image=<image>, -bin=<elf>, or a positional target");
        }
        return (imageRef, binPath, guestArgs);
    }

    internal static void ApplyGuestCommand(SdkConfig cfg, FlagSet fs, string entrypointFlag, string binPath, List<string> guestArgs)
    {
        if (guestArgs.Count > 0)
        {
            if (binPath.Length != 0)
            {
                cfg.Argv = guestArgs;
            }
            else
            {
                cfg.Cmd = guestArgs;
            }
        }
        fs.Visit(f =>
        {
            if (f.Name == "entrypoint")
            {
                cfg.EntrypointSet = true;
                if (entrypointFlag.Length != 0)
                {
                    cfg.Entrypoint = [entrypointFlag];
                }
            }
        });
    }

    private static int RunSubcommandWithPlugins(CancellationToken ctx, string[] args, IoStream? stdin, IoStream stdout, IoStream stderr, List<ICLIPlugin> plugins)
    {
        RunConfig? rc = ParseRunArgsWithPlugins(args, stdin, stdout, stderr, plugins, out int exitCode);
        if (rc is null)
        {
            return exitCode;
        }
        Endpoint? ctrlEp = BindControlSocket(rc.Cfg, rc.ControlSocket, rc.ControlTokenFile, "rungvx run", stderr, out bool ok);
        if (!ok)
        {
            return 1;
        }
        Sandbox? sb = null;
        Action? stopHelper = null;
        try
        {
            if (rc.Cfg.UnixForwards is { Count: > 0 } && !rc.Cfg.DisableHostLockdown)
            {
                try
                {
                    stopHelper = StartBootUnixForwardHelper(ctx, rc.Cfg.UnixForwards);
                }
                catch (Exception e) when (IsCliError(e) || e is System.ComponentModel.Win32Exception)
                {
                    rc.Cfg.ControlListener?.Close();
                    Fprintf(stderr, $"rungvx run: start unix-forward helper: {e.Message}\n");
                    return 1;
                }
            }
            try
            {
                sb = Sandbox.New(ctx, rc.Cfg);
            }
            catch (Exception e) when (IsCliError(e))
            {
                rc.Cfg.ControlListener?.Close();
                Fprintf(stderr, $"rungvx run: init sandbox: {e.Message}\n");
                return GvxErrors.Is(e, GvxErrors.ErrInvalidConfig) ? 2 : 1;
            }
            finally
            {
                rc.Cfg.HttpProxy?.CAOut?.Dispose();
            }
            try
            {
                IoStream errOut = rc.Cfg.Stderr ?? stderr;
                return ExecuteSandboxWithControl(ctx, sb, rc.Cfg, rc.AutoPlatform, "rungvx run", errOut);
            }
            finally
            {
                sb.Close();
            }
        }
        finally
        {
            stopHelper?.Invoke();
            if (ctrlEp is not null && (sb is null || !sb.LockdownStatus().Applied))
            {
                ctrlEp.Cleanup();
            }
        }
    }

    internal static Endpoint? BindControlSocket(SdkConfig cfg, string socketSpec, string tokenFile, string cmdPrefix, IoStream stderr, out bool ok)
    {
        ok = true;
        if (socketSpec.Length == 0)
        {
            return null;
        }
        Endpoint ep;
        try
        {
            ep = Endpoint.Listen(socketSpec, new Endpoint.ListenOptions { TokenFile = tokenFile });
        }
        catch (Exception e) when (IsCliError(e))
        {
            Fprintf(stderr, $"{cmdPrefix}: listen control socket: {e.Message}\n");
            ok = false;
            return null;
        }
        cfg.ControlListener = ep.Listener;
        cfg.CheckpointListener = ep.Listener;
        cfg.ControlToken = ep.Token;
        return ep;
    }

    internal static int ExecuteSandboxWithControl(CancellationToken ctx, Sandbox sb, SdkConfig cfg, bool autoPlatform, string cmdPrefix, IoStream stderr)
    {
        Action stopControl = StartSandboxControl(ctx, sb, cfg);
        try
        {
            ReportSandboxStartup(stderr, sb, cfg, autoPlatform);
            (int exitCode, Exception? err) = sb.Run(ctx);
            stopControl();
            if (err is not null && GvxErrors.Is(err, GvxErrors.ErrMemoryLimit))
            {
                Fprintf(stderr, $"rungvx: the guest was killed: it passed the memory limit of {cfg.Resources.MemoryBytes} bytes\n");
                return exitCode;
            }
            if (err is not null)
            {
                Fprintf(stderr, $"{cmdPrefix}: {err.Message}\n");
                return exitCode == 0 ? 1 : exitCode;
            }
            return exitCode;
        }
        finally
        {
            stopControl();
        }
    }

    private static Action StartSandboxControl(CancellationToken ctx, Sandbox sb, SdkConfig cfg)
    {
        if (cfg.ControlListener is null && cfg.CheckpointListener is null)
        {
            return static () => { };
        }
        var ctrlCts = CancellationTokenSource.CreateLinkedTokenSource(ctx);
        var done = new ManualResetEventSlim();
        var t = new Thread(() =>
        {
            try
            {
                sb.ServeControl(ctrlCts.Token);
            }
            catch (Exception)
            {
                // Go ignores the error of ServeControl.
            }
            finally
            {
                done.Set();
            }
        })
        { IsBackground = true, Name = "rungvx-control" };
        t.Start();
        int once = 0;
        return () =>
        {
            if (Interlocked.Exchange(ref once, 1) != 0)
            {
                return;
            }
            using var drain = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            try
            {
                sb.ShutdownControl(drain.Token);
            }
            catch (Exception)
            {
            }
            ctrlCts.Cancel();
            done.Wait();
            ctrlCts.Dispose();
        };
    }

    private static void ReportSandboxStartup(IoStream stderr, Sandbox sb, SdkConfig cfg, bool autoPlatform)
    {
        if (autoPlatform)
        {
            Fprintf(stderr, $"rungvx: platform={sb.PlatformName()}\n");
            string reason = sb.FallbackReason();
            if (reason.Length != 0)
            {
                Fprintf(stderr, $"rungvx: warning: the hardware hypervisor is not available, so the guest runs on {sb.PlatformName()}, which is slower: {reason}\n");
            }
        }
        if (!sb.SecurityPosture().HardwareOrKernelSyscallIsolation)
        {
            Fprintln(stderr, "rungvx: warning: Windows systrap lacks hardware or kernel syscall isolation; use whpx for untrusted workloads");
        }
        if (cfg.DisableHostLockdown)
        {
            Fprintln(stderr, "rungvx: warning: host lockdown disabled");
        }
        ReportPublishedPorts(stderr, sb);
        if (cfg.AutoPublishPorts)
        {
            Fprintf(stderr, $"rungvx: auto-publish enabled for guest listeners on {(cfg.AutoPublishAddr.Length != 0 ? cfg.AutoPublishAddr : "127.0.0.1")}\n");
        }
        if (cfg.Resources.CPUMillis > 0 && !sb.Limits().CPUTime)
        {
            Fprintf(stderr, "rungvx: warning: --cpus sets the number of CPUs that the guest sees; this host does not cap the CPU time\n");
        }
    }

    internal readonly record struct GuestPrivileges(bool NetRaw, bool PacketWrite, bool AllowSUID);

    internal static GuestPrivileges ResolvePrivileges(FlagSet fs, bool privileged, bool netRaw, bool packetWrite, bool allowSUID)
    {
        var set = new HashSet<string>();
        fs.Visit(f => set.Add(f.Name));
        bool Pick(string name, bool value) => set.Contains(name) ? value : privileged;
        var p = new GuestPrivileges(Pick("net-raw", netRaw), Pick("allow-packet-socket-write", packetWrite), Pick("allow-suid", allowSUID));
        if (!set.Contains("allow-packet-socket-write") && !p.NetRaw)
        {
            p = p with { PacketWrite = false };
        }
        return p;
    }

    private static void ReportPublishedPorts(IoStream w, Sandbox sb)
    {
        foreach (PublishedPort p in sb.PublishedPorts())
        {
            string host = GoNet.JoinHostPort(p.HostAddr, p.HostPort.ToString(CultureInfo.InvariantCulture));
            if (p.HostSocket.Length != 0)
            {
                host = "unix:" + p.HostSocket;
            }
            string guest = $"{p.GuestPort}/{p.Protocol}";
            if (p.GuestSocket.Length != 0)
            {
                guest = "unix:" + p.GuestSocket;
            }
            Fprintf(w, $"rungvx: publishing {host} -> {guest}\n");
        }
    }

    internal static bool IsHostELFFile(string p)
    {
        try
        {
            using var f = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1);
            Span<byte> hdr = stackalloc byte[5];
            if (f.ReadAtLeast(hdr, 5, throwOnEndOfStream: false) < 5)
            {
                return false;
            }
            return hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F' && hdr[4] == 2;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return false;
        }
    }

    // ---------------------------------------------------------------- umask

    private static readonly Lock s_hostUmaskMu = new();

    /// <summary>hostProcessUmask: /proc/self/status on Linux, umask(2) elsewhere, 0022 on Windows.</summary>
    internal static uint HostProcessUmask()
    {
        if (OperatingSystem.IsWindows())
        {
            return 0x12 /* 0022 */;
        }
        if (OperatingSystem.IsLinux())
        {
            try
            {
                string status = File.ReadAllText("/proc/self/status");
                if (ParseProcStatusUmask(status, out uint mask))
                {
                    return mask;
                }
            }
            catch (IOException)
            {
            }
        }
        lock (s_hostUmaskMu)
        {
            uint old = Gvx.Interop.Posix.Umask(0x3F /* 0077 */);
            Gvx.Interop.Posix.Umask(old);
            return old & 0x1FF;
        }
    }

    internal static bool ParseProcStatusUmask(string status, out uint mask)
    {
        mask = 0;
        foreach (string line in status.Split('\n'))
        {
            if (!line.StartsWith("Umask:", StringComparison.Ordinal))
            {
                continue;
            }
            try
            {
                mask = GvxSdk.ParseUmask(GoText.TrimSpace(line["Umask:".Length..]));
                return true;
            }
            catch (GvxException)
            {
                return false;
            }
        }
        return false;
    }
}
