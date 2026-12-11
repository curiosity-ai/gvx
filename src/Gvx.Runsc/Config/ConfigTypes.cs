// Port of the flag value types of runsc/config/config.go: the enums and
// small structs that Config fields hold, with Go's Set and String text.

using System.Globalization;
using System.Text.RegularExpressions;

namespace Gvx.Runsc;

/// <summary>An error of runsc/config with Go's message text.</summary>
public sealed class ConfigException(string message) : Exception(message);

/// <summary>How the filesystem is accessed (Go FileAccessType).</summary>
public enum FileAccessType : long
{
    /// <summary>The sandbox has exclusive access; the default for the root volume.</summary>
    Exclusive,

    /// <summary>Volumes that can change externally; the default for other volumes.</summary>
    Shared,
}

/// <summary>Which network stack to use (Go NetworkType).</summary>
public enum NetworkType : long
{
    Sandbox,
    Host,
    None,
    Plugin,
}

/// <summary>The cgroup setup inside the sandbox (Go InSandboxCgroupType).</summary>
public enum InSandboxCgroupType : long
{
    V1,
    V2,
}

/// <summary>The queueing discipline of non-loopback links (Go QueueingDiscipline).</summary>
public enum QueueingDiscipline : long
{
    None,
    FIFO,
    TBF,
}

/// <summary>Access to host Unix-domain sockets, a bit set (Go HostUDS).</summary>
public enum HostUDS : long
{
    None = 0,
    Open = 1,
    Create = 2,
    All = Open | Create,
}

/// <summary>Access to host FIFOs (Go HostFifo).</summary>
public enum HostFifo : long
{
    None = 0,
    Open = 1,
}

/// <summary>How character device files on gofer mounts are handled (Go CharacterDevicePolicy).</summary>
public enum CharacterDevicePolicy : long
{
    EmulatedOnly,
    PreferEmulated,
    Passthrough,
}

/// <summary>How inode numbers on gofer mounts are assigned (Go InodeNumbers).</summary>
public enum InodeNumbers : long
{
    Passthrough,
    Virtual,
}

/// <summary>Whether netstack TCP delays ACKs (Go TCPDelayedACK).</summary>
public enum TCPDelayedACK : long
{
    Enabled,
    Disabled,
}

/// <summary>The resolution of modification times in tar archives (Go TarTimestampResolution).</summary>
public enum TarTimestampResolution : long
{
    Seconds,
    Nanoseconds,
}

/// <summary>How host settings are handled (Go HostSettingsPolicy).</summary>
public enum HostSettingsPolicy : long
{
    Check,
    CheckMandatory,
    Ignore,
    Adjust,
    Enforce,
}

/// <summary>How spec validation is handled during restore (Go RestoreSpecValidationPolicy).</summary>
public enum RestoreSpecValidationPolicy : long
{
    Ignore,
    Warning,
    Enforce,
}

/// <summary>Whether PID namespace init processes are protected from signals (Go SignalUnkillablePolicy).</summary>
public enum SignalUnkillablePolicy : long
{
    None,
    Linux,
}

/// <summary>Whether the Landlock syscalls are available (Go LandlockMode).</summary>
public enum LandlockMode : long
{
    Disabled,
    Enabled,
}

/// <summary>The state engine used to save checkpoints (Go StateEnginePolicy).</summary>
public enum StateEnginePolicy : long
{
    Graph,
    Wire,
}

/// <summary>Whether and how the netgofer UDS proxy is used (Go NetgoferMode).</summary>
public enum NetgoferMode : long
{
    Off,
    Proxy,
    ProxyLoopback,
}

/// <summary>A particular use of XDP (Go XDPMode).</summary>
public enum XDPMode : long
{
    Off,
    NS,
    Redirect,
    Tunnel,
}

/// <summary>The network namespace of gofers: new, host, null, or an absolute path (Go GoferNetworkNamespace).</summary>
public readonly struct GoferNetworkNamespace(string value) : IEquatable<GoferNetworkNamespace>
{
    private readonly string? _value = value;

    /// <summary>The namespace text; the zero value is "".</summary>
    public string Value => _value ?? "";

    public bool Equals(GoferNetworkNamespace other) => Value == other.Value;

    public override bool Equals(object? obj) => obj is GoferNetworkNamespace o && Equals(o);

    public override int GetHashCode() => Value.GetHashCode(StringComparison.Ordinal);

    public static bool operator ==(GoferNetworkNamespace a, GoferNetworkNamespace b) => a.Equals(b);

    public static bool operator !=(GoferNetworkNamespace a, GoferNetworkNamespace b) => !a.Equals(b);

    public static readonly GoferNetworkNamespace New = new("new");
    public static readonly GoferNetworkNamespace Host = new("host");
    public static readonly GoferNetworkNamespace Null = new("null");

    /// <summary>Go String.</summary>
    public string String() => Value;

    /// <inheritdoc/>
    public override string ToString() => String();
}

/// <summary>When sidecar binaries must match runsc's release (Go SidecarReleasePolicy).</summary>
public readonly struct SidecarReleasePolicy(string value) : IEquatable<SidecarReleasePolicy>
{
    private readonly string? _value = value;

    /// <summary>The policy text; the zero value is "".</summary>
    public string Value => _value ?? "";

    public bool Equals(SidecarReleasePolicy other) => Value == other.Value;

    public override bool Equals(object? obj) => obj is SidecarReleasePolicy o && Equals(o);

    public override int GetHashCode() => Value.GetHashCode(StringComparison.Ordinal);

    public static bool operator ==(SidecarReleasePolicy a, SidecarReleasePolicy b) => a.Equals(b);

    public static bool operator !=(SidecarReleasePolicy a, SidecarReleasePolicy b) => !a.Equals(b);

    public static readonly SidecarReleasePolicy Never = new("NEVER");
    public static readonly SidecarReleasePolicy Always = new("ALWAYS");
    public static readonly SidecarReleasePolicy IfReleaseBuild = new("IF_RELEASE_BUILD");

    /// <summary>Go String.</summary>
    public string String() => Value;

    /// <inheritdoc/>
    public override string ToString() => String();

    /// <summary>Reports whether the policy is in effect for this build (Applies).</summary>
    public bool Applies() => this == Always || (this == IfReleaseBuild && Config.IsReleaseVersion(Version.Version.Get()));
}

/// <summary>How the overlay medium is configured (Go OverlayMedium).</summary>
public readonly struct OverlayMedium(string value) : IEquatable<OverlayMedium>
{
    private readonly string? _value = value;

    /// <summary>The medium text; the zero value is "".</summary>
    public string Value => _value ?? "";

    public bool Equals(OverlayMedium other) => Value == other.Value;

    public override bool Equals(object? obj) => obj is OverlayMedium o && Equals(o);

    public override int GetHashCode() => Value.GetHashCode(StringComparison.Ordinal);

    public static bool operator ==(OverlayMedium a, OverlayMedium b) => a.Equals(b);

    public static bool operator !=(OverlayMedium a, OverlayMedium b) => !a.Equals(b);

    public static readonly OverlayMedium NoOverlay = new("");
    public static readonly OverlayMedium Memory = new("memory");
    public static readonly OverlayMedium Self = new("self");

    /// <summary>The prefix of the anonymous overlay medium.</summary>
    public const string AnonOverlayPrefix = "dir=";

    private string V => Value;

    /// <summary>Go String.</summary>
    public string String() => V;

    /// <inheritdoc/>
    public override string ToString() => V;

    /// <summary>Parses a medium; returns null or Go's error text (Set).</summary>
    public static string? TryParse(string v, out OverlayMedium m)
    {
        m = default;
        if (v is not ("" or "memory" or "self"))
        {
            if (!v.StartsWith(AnonOverlayPrefix, StringComparison.Ordinal))
            {
                return $"unexpected medium: {GoText.Quote(v)}";
            }
            string dir = v[AnonOverlayPrefix.Length..];
            if (!dir.StartsWith('/'))
            {
                return $"overlay host file directory should be an absolute path, got {GoText.Quote(dir)}";
            }
        }
        m = new OverlayMedium(v);
        return null;
    }

    /// <summary>Reports whether the medium is a host file in an anonymous directory.</summary>
    public bool IsBackedByAnon() => V.StartsWith(AnonOverlayPrefix, StringComparison.Ordinal);

    /// <summary>The directory of the backing host file. Throws unless IsBackedByAnon.</summary>
    public string HostFileDir()
    {
        if (!IsBackedByAnon())
        {
            throw new InvalidOperationException($"anonymous overlay medium = {GoText.Quote(V)} does not have {AnonOverlayPrefix} prefix");
        }
        return V[AnonOverlayPrefix.Length..];
    }
}

/// <summary>The overlay configuration of container mounts (Go Overlay2).</summary>
public readonly record struct Overlay2
{
    internal bool RootMount { get; init; }

    internal bool SubMounts { get; init; }

    internal OverlayMedium MediumValue { get; init; }

    internal string? Size { get; init; }

    /// <summary>The default: a rootfs overlay backed by a file in the rootfs.</summary>
    public static Overlay2 Default => new() { RootMount = true, MediumValue = OverlayMedium.Self };

    internal static Overlay2 AllMemory => new() { RootMount = true, SubMounts = true, MediumValue = OverlayMedium.Memory };

    private static string FormatErr(string v) => $"expected format is --overlay2={{mount}}:{{medium}}[,size={{size}}], got {GoText.Quote(v)}";

    /// <summary>Parses --overlay2; returns null or Go's error text (Set).</summary>
    public static string? TryParse(string v, out Overlay2 o)
    {
        o = default;
        if (v == "none")
        {
            return null;
        }
        string[] parts = v.Split(',');
        string[] vs = parts[0].Split(':');
        if (vs.Length != 2)
        {
            return FormatErr(v);
        }
        var next = new Overlay2();
        switch (vs[0])
        {
            case "root":
                next = next with { RootMount = true };
                break;
            case "all":
                next = next with { RootMount = true, SubMounts = true };
                break;
            default:
                return $"unexpected mount specifier for --overlay2: {GoText.Quote(vs[0])}";
        }
        if (OverlayMedium.TryParse(vs[1], out OverlayMedium m) is { } err)
        {
            return err;
        }
        next = next with { MediumValue = m };
        if (parts.Length == 2)
        {
            if (!parts[1].StartsWith("size=", StringComparison.Ordinal))
            {
                return FormatErr(v);
            }
            next = next with { Size = parts[1]["size=".Length..] };
        }
        else if (parts.Length > 2)
        {
            return FormatErr(v);
        }
        o = next;
        return null;
    }

    /// <summary>Go String.</summary>
    public string String()
    {
        if (!RootMount && !SubMounts)
        {
            return "none";
        }
        string res = RootMount && SubMounts ? "all"
            : RootMount ? "root"
            : throw new InvalidOperationException("invalid state of subMounts = true and rootMount = false");
        string sizeSuffix = string.IsNullOrEmpty(Size) ? "" : ",size=" + Size;
        return res + ":" + MediumValue.String() + sizeSuffix;
    }

    /// <inheritdoc/>
    public override string ToString() => String();

    /// <summary>Reports whether any mount has an overlay.</summary>
    public bool Enabled() => MediumValue != OverlayMedium.NoOverlay;

    /// <summary>The overlay medium of the root mount.</summary>
    public OverlayMedium RootOverlayMedium() => RootMount ? MediumValue : OverlayMedium.NoOverlay;

    /// <summary>The overlay size of the root mount.</summary>
    public string RootOverlaySize() => RootMount ? Size ?? "" : "";

    /// <summary>The overlay medium of submounts.</summary>
    public OverlayMedium SubMountOverlayMedium() => SubMounts ? MediumValue : OverlayMedium.NoOverlay;

    /// <summary>The overlay size of submounts.</summary>
    public string SubMountOverlaySize() => SubMounts ? Size ?? "" : "";

    /// <summary>The overlay medium.</summary>
    public OverlayMedium Medium() => MediumValue;
}

/// <summary>
/// The CPU limit of the sandbox cgroup while the application is not running
/// (Go SandboxCPUPolicy). The zero value keeps the OCI spec limit.
/// </summary>
public readonly record struct SandboxCPUPolicy
{
    internal bool Uncapped { get; init; }

    internal long MilliCPUs { get; init; }

    internal bool IsImplicit { get; init; }

    internal double Factor { get; init; }

    /// <summary>The default of --sandbox-creation-cpu-policy.</summary>
    public static readonly SandboxCPUPolicy DefaultCreation = new() { Uncapped = true, IsImplicit = true };

    /// <summary>The default of --sandbox-lifecycle-cpu-policy.</summary>
    public static readonly SandboxCPUPolicy DefaultLifecycle = new() { Factor = 4, MilliCPUs = 1000, IsImplicit = true };

    /// <summary>Parses a policy; returns null or Go's error text (Set).</summary>
    public static string? TryParse(string v, out SandboxCPUPolicy p)
    {
        p = default;
        string[] terms = [v];
        if (v.StartsWith("max(", StringComparison.Ordinal))
        {
            string inner = v[4..];
            if (!inner.EndsWith(')') || inner.Length == 1)
            {
                return $"invalid sandbox CPU policy {GoText.Quote(v)}: max(...) must list one or more comma-separated values";
            }
            terms = inner[..^1].Split(',');
        }
        var policy = new SandboxCPUPolicy();
        foreach (string raw in terms)
        {
            string term = GoText.TrimSpace(raw);
            if (term == "uncapped")
            {
                policy = policy with { Uncapped = true };
            }
            else if (term.EndsWith('m'))
            {
                if (!GoText.TryParseInt(System.Text.Encoding.UTF8.GetBytes(term[..^1]), 10, out long milli) || milli <= 0)
                {
                    return $"invalid sandbox CPU policy {GoText.Quote(v)}: CPU count {GoText.Quote(term)} must be a positive integer of milliCPUs (e.g. \"2500m\")";
                }
                policy = policy with { MilliCPUs = Math.Max(policy.MilliCPUs, milli) };
            }
            else if (term.EndsWith('x'))
            {
                bool ok = GoText.TryParseFloat(term[..^1], out double factor, out _);
                if (!ok || !(factor > 0) || double.IsPositiveInfinity(factor))
                {
                    return $"invalid sandbox CPU policy {GoText.Quote(v)}: factor {GoText.Quote(term)} must be a positive number";
                }
                if (factor > 1)
                {
                    policy = policy with { Factor = Math.Max(policy.Factor, factor) };
                }
            }
            else
            {
                return $"invalid sandbox CPU policy {GoText.Quote(v)}: must be \"uncapped\", \"<N>m\" (milliCPUs), \"<X>x\" (multiplier of OCI spec CPU cap), or \"max(<value>,...)\"";
            }
        }
        if (policy.Uncapped)
        {
            policy = new SandboxCPUPolicy { Uncapped = true };
        }
        p = policy;
        return null;
    }

    /// <summary>Go String.</summary>
    public string String()
    {
        string milli = MilliCPUs.ToString(CultureInfo.InvariantCulture) + "m";
        string factor = GoText.FormatFloat(Factor, 'g', 64) + "x";
        if (Uncapped)
        {
            return "uncapped";
        }
        if (MilliCPUs != 0 && Factor != 0)
        {
            return "max(" + factor + "," + milli + ")";
        }
        return MilliCPUs != 0 ? milli : Factor != 0 ? factor : "1x";
    }

    /// <inheritdoc/>
    public override string ToString() => String();

    /// <summary>Reports whether the policy is a flag default rather than chosen.</summary>
    public bool Implicit() => IsImplicit;

    /// <summary>Reports whether the limit may differ from the OCI spec limit.</summary>
    public bool Enabled() => Uncapped || MilliCPUs != 0 || Factor != 0;

    private const double MinCPUQuota = 1000;
    private const double MaxCPUQuota = (1L << 44) - 1;

    /// <summary>
    /// The CFS quota for an application quota of quota per period, in
    /// microseconds; never below quota. -1 means unlimited.
    /// </summary>
    public long Quota(long quota, ulong period)
    {
        if (Uncapped)
        {
            return -1;
        }
        double policyQuota = quota;
        if (Factor != 0)
        {
            policyQuota = Math.Max(policyQuota, quota * Factor);
        }
        if (MilliCPUs != 0)
        {
            policyQuota = Math.Max(policyQuota, MilliCPUs * (double)period / 1000);
        }
        // Go's float64 to int64 conversion of the rounded value; the bounds
        // keep it in range.
        return (long)Math.Round(Math.Min(Math.Max(policyQuota, MinCPUQuota), MaxCPUQuota), MidpointRounding.AwayFromZero);
    }
}

/// <summary>Whether and how XDP is used (Go XDP).</summary>
public readonly record struct XDP(XDPMode Mode, string IfaceName)
{
    /// <summary>The interface name; "" in the zero value, as in Go.</summary>
    public string IfaceName { get => field ?? ""; init => field = value; } = IfaceName;

    /// <summary>Go String.</summary>
    public string String() => Mode switch
    {
        XDPMode.Off => "off",
        XDPMode.NS => "ns",
        XDPMode.Redirect => "redirect:" + IfaceName,
        XDPMode.Tunnel => "tunnel:" + IfaceName,
        _ => throw new InvalidOperationException($"unknown mode {(long)Mode}"),
    };

    /// <inheritdoc/>
    public override string ToString() => String();

    /// <summary>Parses --EXPERIMENTAL-xdp; returns null or Go's error text (Set).</summary>
    public static string? TryParse(string input, ref XDP x)
    {
        string[] parts = input.Split(':');
        if (parts.Length > 2)
        {
            return $"invalid --xdp value: {GoText.Quote(input)}";
        }
        if (input == "off")
        {
            x = new XDP(XDPMode.Off, "");
        }
        else if (input == "ns")
        {
            x = new XDP(XDPMode.NS, "");
        }
        else if (parts.Length == 2 && parts[0] == "redirect" && parts[1].Length > 0)
        {
            x = new XDP(XDPMode.Redirect, parts[1]);
        }
        else if (parts.Length == 2 && parts[0] == "tunnel" && parts[1].Length > 0)
        {
            x = new XDP(XDPMode.Tunnel, parts[1]);
        }
        else
        {
            return $"invalid --xdp value: {GoText.Quote(input)}";
        }
        return null;
    }
}

/// <summary>Go Set and String of the config enums.</summary>
public static partial class ConfigText
{
    private static string Q(string s) => GoText.Quote(s);

    public static string String(this FileAccessType f) => f switch
    {
        FileAccessType.Shared => "shared",
        FileAccessType.Exclusive => "exclusive",
        _ => throw new InvalidOperationException($"Invalid file access type {(long)f}"),
    };

    public static string? Set(string v, ref FileAccessType f)
    {
        switch (v)
        {
            case "shared": f = FileAccessType.Shared; return null;
            case "exclusive": f = FileAccessType.Exclusive; return null;
            default: return $"invalid file access type {Q(v)}";
        }
    }

    public static string String(this NetworkType n) => n switch
    {
        NetworkType.Sandbox => "sandbox",
        NetworkType.Host => "host",
        NetworkType.None => "none",
        NetworkType.Plugin => "plugin",
        _ => throw new InvalidOperationException($"Invalid network type {(long)n}"),
    };

    public static string? Set(string v, ref NetworkType n)
    {
        switch (v)
        {
            case "sandbox": n = NetworkType.Sandbox; return null;
            case "host": n = NetworkType.Host; return null;
            case "none": n = NetworkType.None; return null;
            case "plugin": n = NetworkType.Plugin; return null;
            default: return $"invalid network type {Q(v)}";
        }
    }

    public static string? Set(string v, ref GoferNetworkNamespace n)
    {
        if (v is not ("host" or "new" or "null") && !v.StartsWith('/'))
        {
            return $"invalid gofer network namespace {Q(v)}; must be new, host, null, or an absolute path";
        }
        n = new GoferNetworkNamespace(v);
        return null;
    }

    public static string String(this InSandboxCgroupType c) => c switch
    {
        InSandboxCgroupType.V1 => "v1",
        InSandboxCgroupType.V2 => "v2",
        _ => throw new InvalidOperationException($"Invalid in-sandbox cgroup type {(long)c}"),
    };

    public static string? Set(string v, ref InSandboxCgroupType c)
    {
        switch (v)
        {
            case "v1": c = InSandboxCgroupType.V1; return null;
            case "v2": c = InSandboxCgroupType.V2; return null;
            default: return $"invalid in-sandbox-cgroup {Q(v)}";
        }
    }

    public static string String(this QueueingDiscipline q) => q switch
    {
        QueueingDiscipline.None => "none",
        QueueingDiscipline.FIFO => "fifo",
        QueueingDiscipline.TBF => "tbf",
        _ => throw new InvalidOperationException($"Invalid qdisc {(long)q}"),
    };

    public static string? Set(string v, ref QueueingDiscipline q)
    {
        switch (v)
        {
            case "none": q = QueueingDiscipline.None; return null;
            case "fifo": q = QueueingDiscipline.FIFO; return null;
            case "tbf": q = QueueingDiscipline.TBF; return null;
            default: return $"invalid qdisc {Q(v)}";
        }
    }

    public static string String(this HostUDS g) => g switch
    {
        HostUDS.None => "none",
        HostUDS.Open => "open",
        HostUDS.Create => "create",
        HostUDS.All => "all",
        _ => throw new InvalidOperationException($"Invalid host UDS type {(long)g}"),
    };

    public static string? Set(string v, ref HostUDS g)
    {
        switch (v)
        {
            case "" or "none": g = HostUDS.None; return null;
            case "open": g = HostUDS.Open; return null;
            case "create": g = HostUDS.Create; return null;
            case "all": g = HostUDS.All; return null;
            default: return $"invalid host UDS type {Q(v)}";
        }
    }

    /// <summary>Reports whether host sockets can be opened.</summary>
    public static bool AllowOpen(this HostUDS g) => (g & HostUDS.Open) != 0;

    /// <summary>Reports whether host sockets can be created.</summary>
    public static bool AllowCreate(this HostUDS g) => (g & HostUDS.Create) != 0;

    public static string String(this HostFifo g) => g switch
    {
        HostFifo.None => "none",
        HostFifo.Open => "open",
        _ => throw new InvalidOperationException($"Invalid host fifo type {(long)g}"),
    };

    public static string? Set(string v, ref HostFifo g)
    {
        switch (v)
        {
            case "" or "none": g = HostFifo.None; return null;
            case "open": g = HostFifo.Open; return null;
            default: return $"invalid host fifo type {Q(v)}";
        }
    }

    /// <summary>Reports whether host FIFOs can be opened.</summary>
    public static bool AllowOpen(this HostFifo g) => (g & HostFifo.Open) != 0;

    public static string String(this CharacterDevicePolicy p) => p switch
    {
        CharacterDevicePolicy.EmulatedOnly => "emulated-only",
        CharacterDevicePolicy.PreferEmulated => "prefer-emulated",
        CharacterDevicePolicy.Passthrough => "passthrough",
        _ => throw new InvalidOperationException($"Invalid character device policy {(long)p}"),
    };

    public static string? Set(string v, ref CharacterDevicePolicy p)
    {
        switch (v)
        {
            case "" or "emulated-only": p = CharacterDevicePolicy.EmulatedOnly; return null;
            case "prefer-emulated": p = CharacterDevicePolicy.PreferEmulated; return null;
            case "passthrough": p = CharacterDevicePolicy.Passthrough; return null;
            default: return $"invalid character device policy {Q(v)}";
        }
    }

    /// <summary>Reports whether host character devices can be opened through the gofer.</summary>
    public static bool AllowsPassthrough(this CharacterDevicePolicy p) => p != CharacterDevicePolicy.EmulatedOnly;

    public static string String(this InodeNumbers n) => n switch
    {
        InodeNumbers.Passthrough => "passthrough",
        InodeNumbers.Virtual => "virtual",
        _ => throw new InvalidOperationException($"Invalid inode numbers mode {(long)n}"),
    };

    public static string? Set(string v, ref InodeNumbers n)
    {
        switch (v)
        {
            case "passthrough": n = InodeNumbers.Passthrough; return null;
            case "virtual": n = InodeNumbers.Virtual; return null;
            default: return $"invalid inode numbers mode {Q(v)}";
        }
    }

    public static string String(this TCPDelayedACK d) => d switch
    {
        TCPDelayedACK.Enabled => "enabled",
        TCPDelayedACK.Disabled => "disabled",
        _ => throw new InvalidOperationException($"Invalid TCP delayed ACK mode {(long)d}"),
    };

    public static string? Set(string v, ref TCPDelayedACK d)
    {
        switch (v)
        {
            case "enabled": d = TCPDelayedACK.Enabled; return null;
            case "disabled": d = TCPDelayedACK.Disabled; return null;
            default: return $"invalid TCP delayed ACK mode {Q(v)}";
        }
    }

    public static string String(this TarTimestampResolution r) => r switch
    {
        TarTimestampResolution.Seconds => "seconds",
        TarTimestampResolution.Nanoseconds => "nanoseconds",
        _ => throw new InvalidOperationException($"Invalid tar timestamp resolution {(long)r}"),
    };

    public static string? Set(string v, ref TarTimestampResolution r)
    {
        switch (v)
        {
            case "seconds": r = TarTimestampResolution.Seconds; return null;
            case "nanoseconds": r = TarTimestampResolution.Nanoseconds; return null;
            default: return $"invalid tar timestamp resolution {Q(v)}";
        }
    }

    public static string String(this HostSettingsPolicy p) => p switch
    {
        HostSettingsPolicy.Check => "check",
        HostSettingsPolicy.CheckMandatory => "check_mandatory",
        HostSettingsPolicy.Adjust => "adjust",
        HostSettingsPolicy.Ignore => "ignore",
        HostSettingsPolicy.Enforce => "enforce",
        _ => throw new InvalidOperationException($"Invalid host settings policy {(long)p}"),
    };

    public static string? Set(string v, ref HostSettingsPolicy p)
    {
        switch (v)
        {
            case "check": p = HostSettingsPolicy.Check; return null;
            case "check_mandatory": p = HostSettingsPolicy.CheckMandatory; return null;
            case "ignore": p = HostSettingsPolicy.Ignore; return null;
            case "adjust": p = HostSettingsPolicy.Adjust; return null;
            case "enforce": p = HostSettingsPolicy.Enforce; return null;
            default: return $"invalid host settings policy {Q(v)}";
        }
    }

    public static string? Set(string v, ref SidecarReleasePolicy p)
    {
        var sp = new SidecarReleasePolicy(v.ToUpperInvariant());
        if (sp == SidecarReleasePolicy.Never || sp == SidecarReleasePolicy.Always || sp == SidecarReleasePolicy.IfReleaseBuild)
        {
            p = sp;
            return null;
        }
        return $"invalid value {Q(v)}; must be NEVER, ALWAYS, or IF_RELEASE_BUILD";
    }

    public static string String(this RestoreSpecValidationPolicy p) => p switch
    {
        RestoreSpecValidationPolicy.Ignore => "ignore",
        RestoreSpecValidationPolicy.Warning => "warning",
        RestoreSpecValidationPolicy.Enforce => "enforce",
        _ => throw new InvalidOperationException($"invalid restore spec validation policy {(long)p}"),
    };

    public static string? Set(string v, ref RestoreSpecValidationPolicy p)
    {
        switch (v)
        {
            case "ignore": p = RestoreSpecValidationPolicy.Ignore; return null;
            case "warning": p = RestoreSpecValidationPolicy.Warning; return null;
            case "enforce": p = RestoreSpecValidationPolicy.Enforce; return null;
            default: return $"invalid restore spec validation policy {Q(v)}";
        }
    }

    public static string String(this SignalUnkillablePolicy p) => p switch
    {
        SignalUnkillablePolicy.None => "none",
        SignalUnkillablePolicy.Linux => "linux",
        _ => throw new InvalidOperationException($"invalid signal unkillable policy {(long)p}"),
    };

    public static string? Set(string v, ref SignalUnkillablePolicy p)
    {
        switch (v)
        {
            case "none": p = SignalUnkillablePolicy.None; return null;
            case "linux": p = SignalUnkillablePolicy.Linux; return null;
            default: return $"invalid signal-unkillable policy {Q(v)} (must be one of: linux, none)";
        }
    }

    public static string String(this LandlockMode m) => m switch
    {
        LandlockMode.Disabled => "disabled",
        LandlockMode.Enabled => "enabled",
        _ => throw new InvalidOperationException($"invalid landlock mode {(long)m}"),
    };

    public static string? Set(string v, ref LandlockMode m)
    {
        switch (v)
        {
            case "disabled": m = LandlockMode.Disabled; return null;
            case "enabled": m = LandlockMode.Enabled; return null;
            default: return $"invalid landlock mode {Q(v)} (must be one of: disabled, enabled)";
        }
    }

    public static string String(this StateEnginePolicy p) => p switch
    {
        StateEnginePolicy.Graph => "graph",
        StateEnginePolicy.Wire => "wire",
        _ => throw new InvalidOperationException($"invalid state engine policy {(long)p}"),
    };

    public static string? Set(string v, ref StateEnginePolicy p)
    {
        switch (v)
        {
            case "graph": p = StateEnginePolicy.Graph; return null;
            case "wire": p = StateEnginePolicy.Wire; return null;
            default: return $"invalid state engine policy {Q(v)} (must be one of: graph, wire)";
        }
    }

    public static string String(this NetgoferMode n) => n switch
    {
        NetgoferMode.Off => "off",
        NetgoferMode.Proxy => "proxy",
        NetgoferMode.ProxyLoopback => "proxy-loopback",
        _ => throw new InvalidOperationException($"invalid netgofer mode {(long)n}"),
    };

    public static string? Set(string v, ref NetgoferMode n)
    {
        switch (v)
        {
            case "" or "off": n = NetgoferMode.Off; return null;
            case "proxy": n = NetgoferMode.Proxy; return null;
            case "proxy-loopback": n = NetgoferMode.ProxyLoopback; return null;
            default: return $"invalid netgofer mode {Q(v)} (must be one of: off, proxy, proxy-loopback)";
        }
    }

    /// <summary>Reports whether the UDS proxy is used.</summary>
    public static bool Enabled(this NetgoferMode n) => n != NetgoferMode.Off;

    /// <summary>Reports whether loopback traffic may use the UDS proxy.</summary>
    public static bool AllowLoopback(this NetgoferMode n) => n == NetgoferMode.ProxyLoopback;

    public static string? Set(string v, ref Refs.LeakMode l)
    {
        if (!Refs.Refs.TrySetLeakMode(v, out Refs.LeakMode m))
        {
            return $"invalid ref leak mode {Q(v)}";
        }
        l = m;
        return null;
    }

    public static string? Set(string v, ref Overlay2 o)
    {
        string? err = Overlay2.TryParse(v, out Overlay2 next);
        if (err is null)
        {
            o = next;
        }
        return err;
    }

    public static string? Set(string v, ref SandboxCPUPolicy p)
    {
        string? err = SandboxCPUPolicy.TryParse(v, out SandboxCPUPolicy next);
        if (err is null)
        {
            p = next;
        }
        return err;
    }

    public static string? Set(string v, ref XDP x) => XDP.TryParse(v, ref x);

    [GeneratedRegex(@"^(?:release|g[a-z]*)-\d{8}(?:\.\d+)?$", RegexOptions.CultureInvariant)]
    internal static partial Regex ReleaseVersionRE();
}

/// <summary>A flag value over a config type (the Go types' Set, String, and Get).</summary>
public sealed class ConfigValue<T> : Flag.IGetter, Flag.IZeroString
{
    /// <summary>Parses s into the value; returns null or Go's error text.</summary>
    public delegate string? Setter(string s, ref T value);

    private readonly Setter _set;
    private readonly Func<T, string> _string;

    /// <summary>The current value.</summary>
    public T Value;

    public ConfigValue(T value, Setter set, Func<T, string> str)
    {
        Value = value;
        _set = set;
        _string = str;
    }

    /// <inheritdoc/>
    public string String() => _string(Value);

    /// <inheritdoc/>
    public Exception? Set(string s) => _set(s, ref Value) is { } err ? new ConfigException(err) : null;

    /// <inheritdoc/>
    public object? Get() => Value;

    /// <inheritdoc/>
    public string ZeroString()
    {
        try
        {
            return _string(default!);
        }
        catch (InvalidOperationException)
        {
            return "";
        }
    }
}
