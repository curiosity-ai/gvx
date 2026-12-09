// Port of pkg/gvx/config.go: Config and its normalization, PlatformType,
// NetworkMode, and the parsers of Unix and port forwards, host DNS servers,
// and the umask.

using System.Text.RegularExpressions;
using Gvx.GvxControl;
using Stream = System.IO.Stream;
using Gvx.Netbackend;
using Gvx.Oci;
using Gvx.Runsc;
using GoError = Gvx.Errors.GoError;
using TuningValues = Gvx.Tuning.Values;
using NB = Gvx.Netbackend.Netbackend;
using WireGuard = Gvx.Netbackend.WireGuard;

namespace Gvx.Sdk;

/// <summary>The guest execution backends (Go: PlatformType).</summary>
public static class PlatformType
{
    /// <summary>The hardware hypervisor on Windows and macOS, systrap on Linux.</summary>
    public const string Auto = "auto";

    /// <summary>The Windows Hypervisor Platform backend.</summary>
    public const string WHPX = "whpx";

    /// <summary>The macOS Hypervisor.framework backend.</summary>
    public const string HVF = "hvf";

    /// <summary>The native stub-subprocess backend.</summary>
    public const string Systrap = "systrap";

    /// <summary>The upstream gVisor KVM platform on Linux.</summary>
    public const string KVM = "kvm";
}

/// <summary>The Netstack egress backends (Go: NetworkMode).</summary>
public static class NetworkMode
{
    /// <summary>Track A: L4 NAT and inbound port forwarding.</summary>
    public const string NAT = "nat";

    /// <summary>Track B: the in-memory WireGuard tunnel.</summary>
    public const string WireGuard = "wg";

    /// <summary>Loopback only.</summary>
    public const string None = "none";

    /// <summary>A caller-supplied length-prefixed L3 packet stream.</summary>
    public const string Link = "link";
}

/// <summary>A reverse Unix stream socket forward from the guest to the host (Go: UnixForward).</summary>
public sealed class UnixForward
{
    /// <summary>The absolute path of the listening Unix socket inside the guest VFS.</summary>
    public string GuestPath = "";

    /// <summary>The host Unix socket path dialed for each guest connection when Dial is null.</summary>
    public string HostSocket = "";

    /// <summary>The owner of the guest socket inode.</summary>
    public uint UID;

    /// <summary>The group of the guest socket inode.</summary>
    public uint GID;

    /// <summary>The permission bits (0..0777) of the guest socket inode; zero selects 0666.</summary>
    public uint Mode;

    /// <summary>Establishes one host connection per accepted guest connection.</summary>
    public Func<CancellationToken, Stream>? Dial;
}

/// <summary>An inbound host-to-guest port forward (Go: PortForward).</summary>
public sealed record PortForward
{
    public ushort HostPort { get; init; }

    public ushort GuestPort { get; init; }

    public string Protocol { get; init; } = "";

    public string BindAddress { get; init; } = "";

    /// <summary>A host Unix socket that forwards to GuestPort or GuestSocket.</summary>
    public string HostSocket { get; init; } = "";

    /// <summary>A Unix stream socket listening inside the guest VFS.</summary>
    public string GuestSocket { get; init; } = "";
}

/// <summary>What the guest may use; zero means no limit (Go: Resources).</summary>
public record struct Resources(long MemoryBytes, long CPUMillis, long PidsLimit);

/// <summary>An rpcfs mount to reattach during Restore (Go: ServeMount).</summary>
public sealed record ServeMount
{
    public string HostPath { get; init; } = "";

    public string GuestPath { get; init; } = "";

    public bool ReadOnly { get; init; }

    public bool SingleFile { get; init; }

    /// <summary>A pre-opened rpcfs client; when null, Restore opens HostPath.</summary>
    public Gvx.Sentry.Fsimpl.Rpcfs.IClient? Client { get; init; }
}


/// <summary>Configures a gvx Sandbox (Go: Config).</summary>
public sealed partial class Config
{
    public string Platform = "";
    public bool AllowUnconfinedSystrap;
    public string NetworkMode = "";
    public Stream? LinkConn;
    public uint LinkMTU;
    public BandwidthRates NetworkBandwidth;
    public NATPolicyConfig? NetworkPolicy;
    internal CompiledNATPolicy? CompiledNATPolicy;
    public bool IsolateLAN;
    public List<string>? HostDNSServers;
    public bool NetRaw;
    public bool AllowPacketSocketWrite;
    public List<PortForward>? PortForwards;
    public List<UnixForward>? UnixForwards;
    public string WireGuardConfigPath = "";
    public WireGuardConfig? WireGuardConfig;
    public StreamInterceptor? StreamInterceptor;

    /// <summary>The C#-only HTTP egress proxy (docs/port/http-proxy.md); null keeps Go's behavior.</summary>
    public HttpProxyConfig? HttpProxy;
    public string OCIImage = "";
    public List<byte[]>? OCILayerTars;
    public string OCICacheDir = "";
    public LayerCache? LayerCache;
    public string VolumeDir = "";
    public bool OCIKeepBlobs;
    public string RegistryBaseURL = "";
    public string PullPolicy = "";
    public Stream? Warnings;
    public Stream? DebugLog;
    public string BinaryPath = "";
    public byte[]? ELFBytes;
    public string WorkspacePath = "";
    public bool WorkspaceReadOnly;
    public string WorkspaceMetaDir = "";
    public string WorkspaceSymlinkMode = "";
    public string WorkspacePermMode = "";
    public List<Mount>? Mounts;
    public List<ServeMount>? ServeMounts;
    public bool ReadOnlyRoot;
    public string RootVolume = "";
    public List<string>? Argv;
    public List<string>? Entrypoint;
    public bool EntrypointSet;
    public List<string>? Cmd;
    public List<string>? Envv;
    public string User = "";
    public uint? Umask;
    public bool HostIdentity;
    public string Hostname = "";
    public bool HostCACerts;
    public bool AllowSUID;
    public string Name = "";
    public Resources Resources;
    public TuningValues Tuning;
    public bool PublishAll;
    public bool AutoPublishPorts;
    public string AutoPublishAddr = "";
    public bool DynamicPorts;
    public List<string>? DynamicPortAddrs;
    public bool AllowVolumeAttach;
    public bool AllowBindAttach;
    public string WorkDir = "";
    public Stream? Stdin;
    public Stream? Stdout;
    public Stream? Stderr;
    public bool TTY;
    public string Architecture = "";
    public string CPUProfile = "";
    public string CheckpointDir = "";
    public NetListener? CheckpointListener;
    public NetListener? ControlListener;
    public string ControlToken = "";
    public string ControlPolicy = "";
    public List<string>? ControlDisable;
    public bool DisableHostLockdown;
    public List<IExtension>? Extensions;

    /// <summary>The value copy that Go makes when it passes a Config: lists are copied, elements shared.</summary>
    public Config Clone()
    {
        var c = (Config)MemberwiseClone();
        c.HostDNSServers = Copy(HostDNSServers);
        c.PortForwards = Copy(PortForwards);
        c.UnixForwards = Copy(UnixForwards);
        c.OCILayerTars = Copy(OCILayerTars);
        c.Mounts = Copy(Mounts);
        c.ServeMounts = Copy(ServeMounts);
        c.Argv = Copy(Argv);
        c.Entrypoint = Copy(Entrypoint);
        c.Cmd = Copy(Cmd);
        c.Envv = Copy(Envv);
        c.DynamicPortAddrs = Copy(DynamicPortAddrs);
        c.ControlDisable = Copy(ControlDisable);
        c.Extensions = Copy(Extensions);
        return c;
    }

    private static List<T>? Copy<T>(List<T>? l) => l is null ? null : [.. l];

    /// <summary>The control listener, or the legacy checkpoint listener.</summary>
    internal NetListener? EffectiveControlListener => ControlListener ?? CheckpointListener;

    /// <summary>normalize: applies defaults and rejects contradictory settings.</summary>
    internal void Normalize() => NormalizeWithMode(false);

    /// <summary>normalizeWithMode. Every rejection wraps ErrInvalidConfig.</summary>
    internal void NormalizeWithMode(bool hasManifestLayers) => NormalizeWithMode(hasManifestLayers, HostEnv.Current);

    /// <summary>normalizeWithMode with the host facts that it reads.</summary>
    internal void NormalizeWithMode(bool hasManifestLayers, HostEnv host)
    {
        if (Platform.Length == 0)
        {
            Platform = PlatformType.Auto;
        }
        PullPolicy = GvxSdk.ParsePullPolicy(PullPolicy);
        string[] hostDNS = GvxSdk.ParseHostDNSServers(HostDNSServers);
        HostDNSServers = hostDNS.Length == 0 ? null : [.. hostDNS];
        if (LayerCache is not null)
        {
            if (GoText.TrimSpace(LayerCache.Dir).Length == 0)
            {
                throw Invalid($"{IC}: LayerCache must be constructed via NewLayerCache, NewLayerCacheWithOptions, or oci.NewLayerCacheWithOptions");
            }
            int bs = LayerCache.BlockSize;
            if (bs <= 0 || bs % 4096 != 0)
            {
                throw Invalid($"{IC}: LayerCache block size {bs} must be a positive multiple of Sentry page size 4096");
            }
            if (OCICacheDir.Length != 0)
            {
                throw Invalid($"{IC}: LayerCache cannot be combined with OCICacheDir");
            }
            if (OCIKeepBlobs)
            {
                throw Invalid($"{IC}: LayerCache cannot be combined with OCIKeepBlobs; set oci.CacheOptions.KeepBlobs on the cache instead");
            }
            if (Tuning.HasPrefix("oci."))
            {
                throw Invalid($"{IC}: LayerCache cannot be combined with oci.* tunables in Tuning; pass tuning values to NewLayerCacheWithOptions instead");
            }
        }
        switch (Platform)
        {
            case PlatformType.Auto:
            case PlatformType.WHPX:
            case PlatformType.HVF:
            case PlatformType.Systrap:
            case PlatformType.KVM:
                break;
            default:
                throw Invalid($"{IC}: unsupported platform {GoText.Quote(Platform)}");
        }

        if (Architecture.Length == 0)
        {
            Architecture = host.Goarch;
        }
        GvxSdk.ElfMachine(Architecture);
        if (Architecture != host.Goarch)
        {
            if (host.Goos is "linux" or "android")
            {
                throw Invalid($"{IC}: guest architecture {Architecture} cannot run on a {host.Goarch} Linux host: the upstream kvm and systrap platforms run only the host architecture");
            }
            if (Platform != PlatformType.Systrap)
            {
                throw Invalid($"{IC}: guest architecture {Architecture} needs -platform=systrap on a {host.Goarch} host: the hardware backends run only the host architecture");
            }
        }

        string profile = GvxSdk.ParseCPUProfile(CPUProfile, host.Goarch);
        CPUProfile = profile;
        host.CheckCPUProfile(profile);

        if (NetworkMode.Length == 0)
        {
            NetworkMode = Sdk.NetworkMode.NAT;
        }
        switch (NetworkMode)
        {
            case Sdk.NetworkMode.NAT:
            case Sdk.NetworkMode.WireGuard:
            case Sdk.NetworkMode.None:
            case Sdk.NetworkMode.Link:
                break;
            default:
                throw Invalid($"{IC}: unsupported network mode {GoText.Quote(NetworkMode)}");
        }
        if (NetworkMode == Sdk.NetworkMode.Link)
        {
            if (LinkConn is null)
            {
                throw Invalid($"{IC}: network mode \"link\" requires LinkConn");
            }
            GoError? lerr = PacketLink.ValidatePacketLinkConn(LinkConn);
            if (lerr is not null)
            {
                throw Invalid($"{IC}: {lerr.Message}", GvxErrors.Of(lerr));
            }
            if (LinkMTU != 0 && (LinkMTU < PacketLink.PacketLinkMinMTU || LinkMTU > PacketLink.PacketLinkMaxMTU))
            {
                throw Invalid($"{IC}: LinkMTU {LinkMTU} out of range [{PacketLink.PacketLinkMinMTU}, {PacketLink.PacketLinkMaxMTU}]");
            }
            if (IsolateLAN)
            {
                throw Invalid($"{IC}: IsolateLAN requires network mode \"nat\"");
            }
            if (StreamInterceptor is not null)
            {
                throw Invalid($"{IC}: StreamInterceptor requires network mode \"nat\"");
            }
            if (WireGuardConfig is not null || WireGuardConfigPath.Length != 0)
            {
                throw Invalid($"{IC}: WireGuardConfig requires network mode \"wg\"");
            }
        }
        else
        {
            if (LinkConn is not null)
            {
                throw Invalid($"{IC}: LinkConn requires network mode \"link\"");
            }
            if (LinkMTU != 0)
            {
                throw Invalid($"{IC}: LinkMTU requires network mode \"link\"");
            }
        }
        GoError? berr = NetworkBandwidth.Validate();
        if (berr is not null)
        {
            throw Invalid($"{IC}: {berr.Message}", GvxErrors.Of(berr));
        }
        if (NetworkMode != Sdk.NetworkMode.NAT && NetworkBandwidth != default)
        {
            throw Invalid($"{IC}: network bandwidth limits require -net=nat");
        }
        if (StreamInterceptor is not null && NetworkBandwidth != default)
        {
            throw Invalid($"{IC}: NAT bandwidth limits and a custom stream interceptor cannot be combined");
        }
        if (NetworkPolicy is not null)
        {
            if (NetworkMode != Sdk.NetworkMode.NAT || StreamInterceptor is not null)
            {
                throw Invalid($"{IC}: NAT policy requires NAT without a custom stream interceptor");
            }
            GoError? perr = NatPolicy.CompileNATPolicy(NetworkPolicy, out CompiledNATPolicy? compiled);
            if (perr is not null)
            {
                throw Invalid($"{IC}: NAT policy: {perr.Message}", GvxErrors.Of(perr));
            }
            CompiledNATPolicy = compiled;
        }
        NormalizeHttpProxy();
        bool hasNetPortForward = false;
        foreach (PortForward pf in PortForwards ?? [])
        {
            if (pf.GuestSocket.Length != 0)
            {
                if (pf.GuestPort != 0)
                {
                    throw Invalid($"{IC}: guest Unix socket {pf.GuestSocket} cannot also set GuestPort {pf.GuestPort}");
                }
                if (pf.Protocol.Length != 0 && pf.Protocol != "unix")
                {
                    throw Invalid($"{IC}: guest Unix socket {pf.GuestSocket} requires protocol unix, not {pf.Protocol}");
                }
                GoError? uerr = NB.ValidateGuestUnixSocketPath(pf.GuestSocket);
                if (uerr is not null)
                {
                    throw Invalid($"{IC}: invalid guest Unix socket {GoText.Quote(pf.GuestSocket)}: {uerr.Message}", GvxErrors.Of(uerr));
                }
                continue;
            }
            hasNetPortForward = true;
            if (pf.HostSocket.Length != 0 && pf.Protocol.Length != 0 && pf.Protocol != "tcp")
            {
                throw Invalid($"{IC}: the Unix socket {pf.HostSocket} forwards tcp only, not {pf.Protocol}");
            }
        }
        if (hasNetPortForward && NetworkMode != Sdk.NetworkMode.NAT)
        {
            throw Invalid($"{IC}: port forwards need network mode \"nat\", got {GoText.Quote(NetworkMode)}");
        }
        if (UnixForwards is { Count: > 0 })
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (UnixForward uf in UnixForwards)
            {
                try
                {
                    GvxSdk.ValidateUnixForwardGuestPath(uf.GuestPath);
                }
                catch (GvxException e)
                {
                    throw Invalid($"{IC}: unix forward guest path {GoText.Quote(uf.GuestPath)}: {e.Message}", e);
                }
                if (!seen.Add(uf.GuestPath))
                {
                    throw Invalid($"{IC}: duplicate unix forward guest path {GoText.Quote(uf.GuestPath)}");
                }
                if (uf.Mode > 0x1FF)
                {
                    throw Invalid($"{IC}: unix forward mode {GvxSdk.OctalAlt(uf.Mode)} out of range [0, 0777]");
                }
                if (uf.Dial is null)
                {
                    if (GoText.TrimSpace(uf.HostSocket).Length == 0)
                    {
                        throw Invalid($"{IC}: unix forward {GoText.Quote(uf.GuestPath)} requires HostSocket or Dial");
                    }
                    if (!DisableHostLockdown)
                    {
                        throw Invalid($"{IC}: unix forward {GoText.Quote(uf.GuestPath)} without a pre-lockdown Dial callback is denied under host lockdown; use rungvx --unix-forward, the net.unix_forward control RPC, or DisableHostLockdown");
                    }
                }
            }
        }
        if (NetworkMode == Sdk.NetworkMode.WireGuard && WireGuardConfig is null && WireGuardConfigPath.Length == 0)
        {
            throw Invalid($"{IC}: network mode \"wg\" needs WireGuardConfig or WireGuardConfigPath");
        }

        try
        {
            GvxSdk.SplitUserSpec(User, out _, out _, out _);
        }
        catch (GvxException e)
        {
            throw Invalid($"{IC}: {e.Message}", e);
        }
        if (Umask is uint mask && mask > 0x1FF)
        {
            throw Invalid($"{IC}: Umask {GvxSdk.OctalAlt(mask)} out of range [0, 0777]");
        }
        if (Name.Length != 0 && !GvxSdk.ContainerNamePattern.IsMatch(Name))
        {
            throw Invalid($"{IC}: invalid container name {GoText.Quote(Name)} (want [a-zA-Z0-9][a-zA-Z0-9_.-]+)");
        }
        if (Hostname.Length == 0)
        {
            Hostname = GvxSdk.DefaultHostname;
        }
        if (!GvxSdk.HostnamePattern.IsMatch(Hostname))
        {
            throw Invalid($"{IC}: invalid hostname {GoText.Quote(Hostname)} (want 1 to 64 characters from a-z, A-Z, 0-9, dot, and hyphen)");
        }
        long m = Resources.MemoryBytes;
        if (m < 0 || (m > 0 && m < GvxSdk.MinMemoryLimit))
        {
            throw Invalid($"{IC}: memory limit {m} bytes is invalid: use 0 or at least {GvxSdk.MinMemoryLimit}");
        }
        long q = Resources.CPUMillis;
        if (q < 0 || q > host.NumCPU * 1000L)
        {
            throw Invalid($"{IC}: CPU quota {q} is invalid: use 0 to {host.NumCPU * 1000L} thousandths of a CPU");
        }
        const long maxPidsLimit = 4 * 1024 * 1024;
        long p = Resources.PidsLimit;
        if (p < 0 || p > maxPidsLimit)
        {
            throw Invalid($"{IC}: pids limit {p} out of range [0, {maxPidsLimit}]");
        }
        try
        {
            ControlPolicy = ControlProtocol.ParsePolicy(ControlPolicy);
        }
        catch (RunscException e)
        {
            throw Invalid($"{IC}: {e.Message}", e);
        }
        NetListener? ln = EffectiveControlListener;
        if (ln is not null && ControlToken.Length == 0 && (host.Goos == "windows" || ln.Network != "unix"))
        {
            throw Invalid($"{IC}: this control listener requires a control token");
        }
        try
        {
            ControlProtocol.ValidateDisableList(ControlDisable);
        }
        catch (RunscException e)
        {
            throw Invalid($"{IC}: {e.Message}", e);
        }
        if (AllowPacketSocketWrite && !NetRaw)
        {
            throw Invalid($"{IC}: packet socket writes need NetRaw");
        }
        if (PublishAll && NetworkMode != Sdk.NetworkMode.NAT)
        {
            throw Invalid($"{IC}: publishing the exposed ports needs network mode \"nat\", got {GoText.Quote(NetworkMode)}");
        }
        if (AutoPublishPorts && NetworkMode != Sdk.NetworkMode.NAT)
        {
            throw Invalid($"{IC}: auto-publishing guest ports needs network mode \"nat\", got {GoText.Quote(NetworkMode)}");
        }
        if (AutoPublishAddr.Length != 0)
        {
            if (!AutoPublishPorts)
            {
                throw Invalid($"{IC}: AutoPublishAddr requires AutoPublishPorts");
            }
            if (!GvxSdk.TryParseBareIPAddr(AutoPublishAddr, out GoNetip.Addr addr, out string? aerr))
            {
                throw Invalid($"{IC}: invalid AutoPublishAddr {GoText.Quote(AutoPublishAddr)}: {aerr}", new GvxException(aerr!));
            }
            AutoPublishAddr = addr.ToString();
        }
        if (DynamicPorts && NetworkMode != Sdk.NetworkMode.NAT)
        {
            throw Invalid($"{IC}: dynamic port publishing needs network mode \"nat\", got {GoText.Quote(NetworkMode)}");
        }
        if (DynamicPortAddrs is { Count: > 0 })
        {
            if (NetworkMode != Sdk.NetworkMode.NAT)
            {
                throw Invalid($"{IC}: dynamic port bind addresses need network mode \"nat\", got {GoText.Quote(NetworkMode)}");
            }
            var normalized = new List<string>(DynamicPortAddrs.Count);
            foreach (string raw in DynamicPortAddrs)
            {
                if (!GvxSdk.TryParseBareIPAddr(raw, out GoNetip.Addr addr, out string? derr))
                {
                    throw Invalid($"{IC}: invalid DynamicPortAddrs entry {GoText.Quote(raw)}: {derr}", new GvxException(derr!));
                }
                string s = addr.ToString();
                if (!normalized.Contains(s))
                {
                    normalized.Add(s);
                }
            }
            DynamicPortAddrs = normalized;
        }
        if (HostIdentity)
        {
            if (GoText.TrimSpace(User).Length != 0)
            {
                throw Invalid($"{IC}: HostIdentity excludes User");
            }
            if (host.Goos == "windows")
            {
                throw Invalid($"{IC}: HostIdentity is not supported on Windows hosts");
            }
        }
        ValidateMounts(host);
        ValidateRootVolume(hasManifestLayers, host);

        Stdout ??= Console.OpenStandardOutput();
        Stderr ??= Console.OpenStandardError();
        if (WorkDir.Length == 0)
        {
            WorkDir = WorkspacePath.Length != 0 ? "/workspace" : "/";
        }
    }
}

/// <summary>The host facts that Config normalization reads; tests pin them.</summary>
internal sealed class HostEnv
{
    /// <summary>The running host.</summary>
    public static readonly HostEnv Current = new();

    /// <summary>runtime.GOOS.</summary>
    public string Goos = HostFiles.Goos;

    /// <summary>runtime.GOARCH.</summary>
    public string Goarch = HostFiles.Goarch;

    /// <summary>runtime.NumCPU.</summary>
    public long NumCPU = Environment.ProcessorCount;

    /// <summary>os.Getenv.</summary>
    public Func<string, string> Getenv = static k => Environment.GetEnvironmentVariable(k) ?? "";

    /// <summary>oci.DefaultCacheDir; null when it fails.</summary>
    public Func<string?> DefaultCacheDir = static () =>
    {
        try
        {
            return LayerCache.DefaultCacheDir();
        }
        catch (Exception)
        {
            return null;
        }
    };

    /// <summary>restrictToCPUProfile against the features of the host processor.</summary>
    public Action<string> CheckCPUProfile = static profile => GvxSdk.CheckHostCPUProfile(profile);
}

/// <summary>Package-level functions and constants of pkg/gvx.</summary>
public static partial class GvxSdk
{
    /// <summary>The guest hostname when Config.Hostname is empty.</summary>
    internal const string DefaultHostname = "gvx";

    /// <summary>The longest guest Unix socket path (Linux sun_path minus the NUL).</summary>
    internal const int MaxUnixSocketPathLen = 107;

    internal static readonly Regex ContainerNamePattern = new("^[a-zA-Z0-9][a-zA-Z0-9_.-]+$", RegexOptions.CultureInvariant);

    /// <summary>hostnamePattern accepts what Linux sethostname takes: at most 64 bytes.</summary>
    internal static readonly Regex HostnamePattern = new("^[a-zA-Z0-9.-]{1,64}$", RegexOptions.CultureInvariant);

    /// <summary>Go's %#o.</summary>
    internal static string OctalAlt(ulong v) => v == 0 ? "0" : "0" + Convert.ToString((long)v, 8);

    internal static void ValidateUnixForwardGuestPath(string guestPath)
    {
        ValidateGuestPath(guestPath);
        int n = System.Text.Encoding.UTF8.GetByteCount(guestPath);
        if (n > MaxUnixSocketPathLen)
        {
            throw new GvxException($"guest Unix socket path length {n} exceeds Linux sun_path limit {MaxUnixSocketPathLen}");
        }
    }

    /// <summary>ParseUnixForward parses "GUEST_PATH=HOST_SOCKET[,uid=N][,gid=N][,mode=0600]".</summary>
    public static UnixForward ParseUnixForward(string spec)
    {
        string raw = GoText.TrimSpace(spec);
        int eq = raw.IndexOf('=');
        if (eq < 0)
        {
            throw new GvxException($"gvx: invalid unix forward {GoText.Quote(spec)} (want GUEST_PATH=HOST_SOCKET[,uid=N][,gid=N][,mode=0600])");
        }
        string guestPath = GoText.TrimSpace(raw[..eq]);
        string rhs = raw[(eq + 1)..];
        try
        {
            ValidateUnixForwardGuestPath(guestPath);
        }
        catch (GvxException e)
        {
            throw GvxErrors.Errorf($"gvx: invalid unix forward guest path {GoText.Quote(guestPath)}: {e.Message}", e);
        }
        string[] parts = rhs.Split(',');
        string hostSock = GoText.TrimSpace(parts[0]);
        if (hostSock.Length == 0)
        {
            throw new GvxException($"gvx: invalid unix forward {GoText.Quote(spec)}: empty host socket path");
        }
        if (hostSock.StartsWith("~/", StringComparison.Ordinal))
        {
            string rest = hostSock[2..];
            string? home = HostFiles.UserHomeDir(out string? herr);
            if (home is null)
            {
                throw GvxErrors.Errorf($"gvx: resolve ~ in host socket {GoText.Quote(hostSock)}: {herr}", new GvxException(herr!));
            }
            hostSock = HostFiles.Join(home, rest);
        }
        var uf = new UnixForward { GuestPath = guestPath, HostSocket = hostSock };
        for (int i = 1; i < parts.Length; i++)
        {
            string opt = GoText.TrimSpace(parts[i]);
            if (opt.Length == 0)
            {
                continue;
            }
            int oeq = opt.IndexOf('=');
            if (oeq < 0)
            {
                throw new GvxException($"gvx: invalid unix forward option {GoText.Quote(opt)} in {GoText.Quote(spec)} (want key=value)");
            }
            string k = GoText.TrimSpace(opt[..oeq]).ToLowerInvariant();
            string v = GoText.TrimSpace(opt[(oeq + 1)..]);
            switch (k)
            {
                case "uid":
                    if (!GoText.TryParseUint(v, 10, 32, out ulong uid, out string? uerr))
                    {
                        throw GvxErrors.Errorf($"gvx: invalid unix forward uid {GoText.Quote(v)}: {uerr}", new GvxException(uerr!));
                    }
                    uf.UID = (uint)uid;
                    break;
                case "gid":
                    if (!GoText.TryParseUint(v, 10, 32, out ulong gid, out string? gerr))
                    {
                        throw GvxErrors.Errorf($"gvx: invalid unix forward gid {GoText.Quote(v)}: {gerr}", new GvxException(gerr!));
                    }
                    uf.GID = (uint)gid;
                    break;
                case "mode":
                    if (!GoText.TryParseUint(v, 8, 32, out ulong mode, out _) || mode == 0 || mode > 0x1FF)
                    {
                        throw new GvxException($"gvx: invalid unix forward mode {GoText.Quote(v)} (want octal 0001..0777)");
                    }
                    uf.Mode = (uint)mode;
                    break;
                default:
                    throw new GvxException($"gvx: unknown unix forward option {GoText.Quote(k)} (want uid, gid, or mode)");
            }
        }
        return uf;
    }

    /// <summary>ParsePortForward parses a publish specification that names one forward.</summary>
    public static PortForward ParsePortForward(string spec)
    {
        List<PortForward> forwards = ParsePortForwards(spec);
        if (forwards.Count != 1)
        {
            throw new GvxException($"gvx: publish specification {GoText.Quote(spec)} names {forwards.Count} ports, want one");
        }
        return forwards[0];
    }

    /// <summary>ParsePortForwards parses a Docker publish specification.</summary>
    public static List<PortForward> ParsePortForwards(string spec) => ParsePortForwardsWith(spec, default);

    /// <summary>ParsePortForwardsWith: ParsePortForwards with the tunables of a Config.</summary>
    public static List<PortForward> ParsePortForwardsWith(string spec, TuningValues t)
    {
        GoError? err = NB.ParsePortForwardSpecs(spec, true, true, t, out PortForwardRule[] rules);
        if (err is not null)
        {
            throw GvxErrors.Errorf("gvx: " + err.Message, GvxErrors.Of(err));
        }
        var out_ = new List<PortForward>(rules.Length);
        foreach (PortForwardRule rule in rules)
        {
            var pf = new PortForward
            {
                GuestPort = rule.GuestPort,
                Protocol = rule.Proto,
                HostSocket = rule.HostSocket,
                GuestSocket = rule.GuestSocket,
            };
            if (rule.HostSocket.Length == 0)
            {
                pf = pf with { HostPort = rule.HostPort, BindAddress = rule.HostIP };
            }
            out_.Add(pf);
        }
        return out_;
    }

    /// <summary>
    /// ParseHostDNSServers validates Config.HostDNSServers entries and returns
    /// them as canonical "ip:port" strings. A bad entry wraps ErrInvalidConfig.
    /// </summary>
    public static string[] ParseHostDNSServers(IReadOnlyList<string>? raw)
    {
        GoError? err = WireGuard.ParseDNSServers(raw ?? [], out GoNetip.AddrPort[] servers);
        if (err is not null)
        {
            throw GvxErrors.Errorf($"gvx: invalid configuration: host DNS servers: {err.Message}", GvxErrors.ErrInvalidConfig, GvxErrors.Of(err));
        }
        return Array.ConvertAll(servers, static s => s.ToString());
    }

    /// <summary>parseBareIPAddr: a bare IP literal without port or zone, unmapped.</summary>
    internal static bool TryParseBareIPAddr(string raw, out GoNetip.Addr addr, out string? err)
    {
        err = null;
        string s = GoText.TrimSpace(raw);
        try
        {
            addr = GoNetip.ParseAddr(s);
            if (addr.Zone.Length == 0)
            {
                addr = addr.Unmap();
                return true;
            }
        }
        catch (GoNetipException)
        {
        }
        addr = default;
        err = "want a bare IP literal without port or zone";
        return false;
    }

    /// <summary>ParseUmask parses an octal file mode creation mask in [0000, 0777].</summary>
    public static uint ParseUmask(string spec)
    {
        string s = GoText.TrimSpace(spec);
        if (s.Length == 0)
        {
            throw new GvxException("umask must not be empty");
        }
        foreach (char c in s)
        {
            if (c < '0' || c > '7')
            {
                throw new GvxException($"invalid umask {GoText.Quote(spec)} (want octal 0000..0777)");
            }
        }
        if (!GoText.TryParseUint(s, 8, 32, out ulong v, out _) || v > 0x1FF)
        {
            throw new GvxException($"invalid umask {GoText.Quote(spec)} (want octal 0000..0777)");
        }
        return (uint)v;
    }
}
