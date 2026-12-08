// Port of pkg/hostlockdown/lockdown.go, bind_other.go, extension_other.go,
// and lockdown_other.go.
//
// Package hostlockdown applies irreversible host OS self-containment to the
// current process after all required host handles are open. Windows uses a
// restricted thread token, an Untrusted primary token, a job object, and no
// win32k. macOS uses a Seatbelt profile and RLIMIT_NPROC=0. Linux uses
// Landlock LSM path rules and a seccomp system-call allowlist. A host mount
// is a directory or one regular file.

using System.Runtime.InteropServices;

namespace Gvx.Hostlockdown;

/// <summary>Why a lockdown call failed, for callers that test Go's sentinel errors.</summary>
public enum LockdownErrorKind
{
    /// <summary>Any other failure.</summary>
    Other,

    /// <summary>ErrUnsupported: the host OS has no lockdown implementation, or lacks a required feature.</summary>
    Unsupported,

    /// <summary>ErrNotLockedDown: BindThread ran before a successful Apply.</summary>
    NotLockedDown,
}

/// <summary>A hostlockdown error with Go's message text.</summary>
public sealed class LockdownException(string message, LockdownErrorKind kind = LockdownErrorKind.Other, Exception? inner = null)
    : Exception(message, inner)
{
    /// <summary>The Go sentinel the error wraps, if any.</summary>
    public LockdownErrorKind Kind { get; } = kind;

    /// <summary>errors.Is(err, ErrUnsupported).</summary>
    public bool IsUnsupported => Kind == LockdownErrorKind.Unsupported;

    /// <summary>errors.Is(err, ErrNotLockedDown).</summary>
    public bool IsNotLockedDown => Kind == LockdownErrorKind.NotLockedDown;
}

/// <summary>
/// One host directory or one host regular file that the locked process may
/// open (Go: HostMount). A directory mount allows every file below the
/// directory. A file mount allows that one file only.
/// </summary>
public sealed record HostMount
{
    /// <summary>The host directory, or the host file when File is true. Apply refuses a file system root.</summary>
    public string Path { get; init; } = "";

    /// <summary>Limits the locked process to read access.</summary>
    public bool ReadOnly { get; init; }

    /// <summary>Marks Path as one regular file; a symbolic link to one is accepted.</summary>
    public bool File { get; init; }
}

/// <summary>Configures the host OS lockdown boundary (Go: Options).</summary>
public sealed class Options
{
    /// <summary>The host directories and files that the locked process may open.</summary>
    public IReadOnlyList<HostMount>? Mounts { get; init; }

    /// <summary>Permits new outbound TCP and UDP connections and accept on pre-bound listeners.</summary>
    public bool AllowOutboundNet { get; init; }

    /// <summary>Initializes host networking libraries before lockdown even when outbound traffic is blocked.</summary>
    public bool PrewarmNetwork { get; init; }

    /// <summary>Counts pre-bound stream listeners that call AcceptListener.</summary>
    public long PreboundListeners { get; init; }

    /// <summary>Permits binding TCP and UDP listeners on host loopback addresses after Apply.</summary>
    public bool AllowLoopbackBind { get; init; }

    /// <summary>Explicit host IP literals that ListenAllowed and ListenPacketAllowed may bind after Apply.</summary>
    public IReadOnlyList<string>? AllowedBindAddrs { get; init; }

    /// <summary>Bounds concurrent dynamic TCP listeners that call AcceptListener.</summary>
    public long DynamicListeners { get; init; }

    /// <summary>Authorizes runtime hostfs bind-mount attachment after Apply.</summary>
    public bool AllowBindAttach { get; init; }

    /// <summary>Remote UDP ports that pre-bound UDP sockets may use.</summary>
    public IReadOnlyList<ushort>? OutboundUDPPorts { get; init; }

    /// <summary>Caps the CPU time of the process, in thousandths of a CPU (Windows only).</summary>
    public long CPUQuotaMillis { get; init; }

    /// <summary>The pre-opened host terminal device node that the locked process configures with ioctl.</summary>
    public string TTYPath { get; init; } = "";

    /// <summary>
    /// Installs the seccomp program of the embedder on every thread (Linux
    /// only; Apply fails there when it is null). It throws on failure.
    /// </summary>
    public Action? InstallSyscallFilter { get; init; }
}

/// <summary>The containment primitives enforced by Apply (Go: Status).</summary>
public sealed record Status
{
    public bool Applied { get; init; }

    /// <summary>The kernel rejects new child processes.</summary>
    public bool SubprocessBlocked { get; init; }

    /// <summary>Opens outside every mount fail.</summary>
    public bool UnboundFileOpenBlocked { get; init; }

    /// <summary>The OS caps the CPU time of the process at Options.CPUQuotaMillis.</summary>
    public bool CPUQuotaEnforced { get; init; }

    /// <summary>The primary token has Untrusted integrity (Windows only).</summary>
    public bool IntegrityDowngraded { get; init; }

    /// <summary>The process mitigation policy blocks win32k system calls (Windows only).</summary>
    public bool Win32kBlocked { get; init; }

    /// <summary>A self-probe observed a rejected outbound TCP connect.</summary>
    public bool NetworkOutboundBlocked { get; init; }

    public string SeatbeltProfile { get; init; } = "";
}

/// <summary>Package-level functions of pkg/hostlockdown.</summary>
public static partial class Hostlockdown
{
    private static readonly Lock s_lockdownMu = new();
    private static volatile bool s_lockedDown;
    private static volatile bool s_loopbackBindAllowed;
    private static volatile NetipAddr[]? s_allowedBindAddrs;
    private static Status s_lastStatus = new();

    /// <summary>
    /// Locks down the current host process using OS-native containment
    /// primitives. Apply is idempotent within a process. After an error the
    /// process can be partly locked and the caller must stop using it.
    /// </summary>
    public static Status Apply(Options opts)
    {
        lock (s_lockdownMu)
        {
            if (s_lockedDown)
            {
                return s_lastStatus;
            }
            foreach (ushort port in opts.OutboundUDPPorts ?? [])
            {
                if (port == 0)
                {
                    throw new LockdownException("hostlockdown: OutboundUDPPorts contains port 0");
                }
            }
            ValidateMounts(opts.Mounts ?? []);
            NetipAddr[]? parsedBindAddrs = ParseAllowedBindAddrs(opts.AllowedBindAddrs);
            // Go pins GOMAXPROCS here so sysmon stops re-reading the CPU
            // count under Seatbelt. .NET reads the count once, so there is
            // nothing to pin.
            Status st = ApplyOSLockdown(opts) with { Applied = true };
            s_lastStatus = st;
            s_loopbackBindAllowed = opts.AllowOutboundNet && opts.AllowLoopbackBind;
            s_allowedBindAddrs = opts.AllowOutboundNet && parsedBindAddrs is { Length: > 0 } ? (NetipAddr[])parsedBindAddrs.Clone() : null;
            s_lockedDown = true;
            return st;
        }
    }

    private static Status ApplyOSLockdown(Options opts)
    {
        if (OperatingSystem.IsLinux())
        {
            return ApplyLinux(opts);
        }
        if (OperatingSystem.IsMacOS())
        {
            return ApplyDarwin(opts);
        }
        if (OperatingSystem.IsWindows())
        {
            return ApplyWindows(opts);
        }
        throw new LockdownException(
            $"hostlockdown: unsupported host OS: {GoOS}/{GoArch}", LockdownErrorKind.Unsupported);
    }

    internal static string GoOS =>
        OperatingSystem.IsLinux() ? "linux" : OperatingSystem.IsMacOS() ? "darwin" : OperatingSystem.IsWindows() ? "windows" :
        OperatingSystem.IsFreeBSD() ? "freebsd" : RuntimeInformation.OSDescription;

    internal static string GoArch => RuntimeInformation.ProcessArchitecture switch
    {
        Architecture.X64 => "amd64",
        Architecture.Arm64 => "arm64",
        Architecture.X86 => "386",
        Architecture.Arm => "arm",
        _ => RuntimeInformation.ProcessArchitecture.ToString().ToLowerInvariant(),
    };

    /// <summary>Parses AllowedBindAddrs into unmapped, duplicate-free addresses (null for an empty list).</summary>
    internal static NetipAddr[]? ParseAllowedBindAddrs(IReadOnlyList<string>? raw)
    {
        if (raw is null || raw.Count == 0)
        {
            return null;
        }
        var outList = new List<NetipAddr>(raw.Count);
        foreach (string entry in raw)
        {
            string s = GoText.TrimSpace(entry);
            if (!NetipAddr.TryParse(s, out NetipAddr addr) || addr.Zone.Length != 0)
            {
                throw new LockdownException(
                    $"hostlockdown: invalid AllowedBindAddrs entry {GoText.Quote(entry)}: want a bare IP literal");
            }
            addr = addr.Unmap();
            if (!outList.Contains(addr))
            {
                outList.Add(addr);
            }
        }
        return [.. outList];
    }

    internal static bool IsBindAddrAllowed(NetipAddr addr)
    {
        if (!IsLockedDown())
        {
            return true;
        }
        addr = addr.Unmap();
        if (addr.IsLoopback && s_loopbackBindAllowed)
        {
            return true;
        }
        NetipAddr[]? allowed = s_allowedBindAddrs;
        return allowed is not null && Array.IndexOf(allowed, addr) >= 0;
    }

    /// <summary>
    /// Refuses an empty path, the root of a file system, and a file mount
    /// whose path is missing or is not a regular file.
    /// </summary>
    internal static void ValidateMounts(IReadOnlyList<HostMount> mounts)
    {
        for (int i = 0; i < mounts.Count; i++)
        {
            HostMount m = mounts[i];
            if (m.Path.Length == 0)
            {
                throw new LockdownException($"hostlockdown: mount {i} has an empty path");
            }
            if (!HostFilepath.TryAbs(m.Path, out string abs, out string? absErr))
            {
                throw new LockdownException($"hostlockdown: resolve mount {GoText.Quote(m.Path)}: {absErr}");
            }
            if (HostFilepath.Dir(abs) == abs)
            {
                throw new LockdownException(
                    $"hostlockdown: mount {GoText.Quote(m.Path)} is the root of a file system and would allow every host file");
            }
            if (!m.File)
            {
                continue;
            }
            if (!HostFilepath.TryStatIsRegular(abs, out bool regular, out string? statErr))
            {
                throw new LockdownException($"hostlockdown: stat file mount {GoText.Quote(m.Path)}: {statErr}");
            }
            if (!regular)
            {
                throw new LockdownException($"hostlockdown: file mount {GoText.Quote(m.Path)} is not a regular file");
            }
        }
    }

    /// <summary>Reports whether Apply has succeeded in the current process.</summary>
    public static bool IsLockedDown() => s_lockedDown;

    /// <summary>
    /// Converts a CPU quota in thousandths of a CPU into the CpuRate of a
    /// Windows job object: hundredths of a percent of the host CPU time,
    /// from 1 to 10000.
    /// </summary>
    internal static uint JobCPURate(long quotaMillis, long hostCPUs)
    {
        hostCPUs = Math.Max(1, hostCPUs);
        long rate = quotaMillis * 10000 / (hostCPUs * 1000);
        return (uint)Math.Min(10000, Math.Max(1, rate));
    }

    /// <summary>Sets the state that a successful Apply leaves, for tests that replay the oracle.</summary>
    internal static void SetStateForTest(bool locked, bool loopback, NetipAddr[]? addrs)
    {
        s_lockedDown = locked;
        s_loopbackBindAllowed = loopback;
        s_allowedBindAddrs = addrs;
    }

    /// <summary>Issues a macOS Seatbelt file extension token for path; "" outside macOS.</summary>
    public static string IssueFileExtension(string path, bool readOnly) =>
        OperatingSystem.IsMacOS() ? IssueFileExtensionDarwin(path, readOnly) : "";

    /// <summary>Activates a macOS Seatbelt file extension token; -1 outside macOS.</summary>
    public static long ConsumeFileExtension(string token) =>
        OperatingSystem.IsMacOS() ? ConsumeFileExtensionDarwin(token) : -1;

    /// <summary>Revokes a consumed macOS Seatbelt file extension handle; a no-op outside macOS.</summary>
    public static void ReleaseFileExtension(long handle)
    {
        if (OperatingSystem.IsMacOS())
        {
            ReleaseFileExtensionDarwin(handle);
        }
    }

    /// <summary>
    /// Attaches the process-lifetime restricted token to the calling OS
    /// thread on Windows; no effect elsewhere. Throws ErrNotLockedDown on
    /// Windows before a successful Apply.
    /// </summary>
    public static void BindThread()
    {
        if (OperatingSystem.IsWindows())
        {
            BindThreadWindows();
        }
    }
}
