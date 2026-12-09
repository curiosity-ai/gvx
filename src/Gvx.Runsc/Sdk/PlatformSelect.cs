// Port of the backend selection of pkg/gvx/sandbox.go (openPlatformAuto,
// openAutoForOSWithHint, platformFailureHint, the Linux systrap hints and
// their AppArmor label parser, readLinuxSystrapContext, and the security
// posture) and restorePlatform of pkg/gvx/restore.go.

using Gvx.Sentry.Platform.Whpx;

namespace Gvx.Sdk;

/// <summary>How the active backend intercepts guest system calls (Go: SyscallIsolationMode).</summary>
public static class SyscallIsolationMode
{
    /// <summary>A hardware hypervisor partition (whpx, hvf, or kvm).</summary>
    public const string Hardware = "hardware";

    /// <summary>The host kernel through seccomp user notification (Linux systrap).</summary>
    public const string Kernel = "kernel";

    /// <summary>User-mode syscall site patching (Windows systrap).</summary>
    public const string UserModePatch = "usermode-patch";
}

/// <summary>The syscall isolation boundary of a Sandbox (Go: SecurityPosture, without Lockdown).</summary>
public sealed record SecurityPosture
{
    public string Platform { get; init; } = "";
    public string SyscallIsolation { get; init; } = "";
    public bool HardwareOrKernelSyscallIsolation { get; init; }
}

/// <summary>A started backend: the platform object, its name, and the error of a fallback.</summary>
internal sealed record OpenedPlatform(object? Plat, string Name, Exception? FallbackFrom);

/// <summary>Starts one execution backend (Go: opener).</summary>
internal delegate Exception? Opener(out object? plat, out string name);

public static partial class GvxSdk
{
    /// <summary>openPlatformAuto: the default backend for PlatformAuto on goos.</summary>
    internal static OpenedPlatform OpenPlatformAuto(string goos, Opener hardware, Opener fallback, bool allowUnconfinedSystrap, Func<string, Exception, string> hintFn)
    {
        if (goos is "linux" or "android")
        {
            Exception? err = fallback(out object? p, out string name);
            if (err is not null)
            {
                string hint = hintFn(goos, err);
                if (hint.Length != 0)
                {
                    throw GvxErrors.Errorf($"{err.Message} ({hint})", err);
                }
                throw GvxErrors.Errorf(err.Message, err);
            }
            return new OpenedPlatform(p, name, null);
        }
        return OpenAutoForOSWithHint(goos, hardware, fallback, allowUnconfinedSystrap, hintFn);
    }

    /// <summary>openAutoForOSWithHint: the hardware backend, then the fallback where allowed.</summary>
    internal static OpenedPlatform OpenAutoForOSWithHint(string goos, Opener hardware, Opener fallback, bool allowUnconfinedSystrap, Func<string, Exception, string> hintFn)
    {
        Exception? hwErr = hardware(out object? p, out string name);
        if (hwErr is null)
        {
            return new OpenedPlatform(p, name, null);
        }
        if (goos == "windows" && !allowUnconfinedSystrap)
        {
            string msg = "gvx: Windows Hypervisor Platform (whpx) is unavailable and Windows systrap lacks hardware or kernel syscall isolation; enable whpx or set Config.AllowUnconfinedSystrap (-allow-unconfined-systrap)";
            string hint = hintFn(goos, hwErr);
            if (hint.Length != 0)
            {
                msg += " (" + hint + ")";
            }
            Exception joined = GvxErrors.Join(GvxErrors.ErrPlatformUnavailable, hwErr)!;
            throw GvxErrors.Errorf($"{msg}: {joined.Message}", joined);
        }
        Exception? fbErr = fallback(out p, out name);
        if (fbErr is null)
        {
            return new OpenedPlatform(p, name, hwErr);
        }
        Exception both = GvxErrors.Join(hwErr, fbErr)!;
        string fbHint = hintFn(goos, fbErr);
        if (fbHint.Length != 0)
        {
            throw GvxErrors.Errorf($"gvx: no execution backend available ({fbHint}): {both.Message}", both);
        }
        throw GvxErrors.Errorf($"gvx: no execution backend available: {both.Message}", both);
    }

    /// <summary>platformFailureHint: the step that fixes a backend failure, or "".</summary>
    internal static string PlatformFailureHint(string goos, Exception? err) =>
        PlatformFailureHint(goos, err, static () => ReadLinuxSystrapContext());

    internal static string PlatformFailureHint(string goos, Exception? err, Func<(string AppArmor, long PtraceScope)> linuxContext)
    {
        if (err is null)
        {
            return "";
        }
        string text = err.Message;
        switch (goos)
        {
            case "windows":
                if (GvxErrors.Is(err, Whpx.ErrUnsupported))
                {
                    return "enable the Windows feature \"Windows Hypervisor Platform\" and restart, or pass -allow-unconfined-systrap or -platform=systrap";
                }
                break;
            case "darwin":
                if (text.Contains("HV_DENIED", StringComparison.Ordinal) || text.Contains("HV_ERROR", StringComparison.Ordinal))
                {
                    return "sign the binary with the hypervisor entitlement: codesign --sign - --entitlements entitlements.plist --force <binary>";
                }
                if (text.Contains("HV_UNSUPPORTED", StringComparison.Ordinal) || text.Contains("HV_NO_DEVICE", StringComparison.Ordinal))
                {
                    return "this host has no hypervisor, which is the case in a virtual machine without nested virtualization";
                }
                break;
            case "linux":
                if (!IsLinuxSystrapPermissionError(err))
                {
                    return "";
                }
                (string apparmor, long scope) = linuxContext();
                return LinuxSystrapFailureHint(err, apparmor, scope);
        }
        return "";
    }

    /// <summary>isLinuxSystrapPermissionError: a systrap start failure from signal or ptrace confinement.</summary>
    internal static bool IsLinuxSystrapPermissionError(Exception? err)
    {
        if (err is null)
        {
            return false;
        }
        string lower = err.Message.ToLowerInvariant();
        if (lower.Contains("gvx: kvm backend", StringComparison.Ordinal) || lower.Contains("/dev/kvm", StringComparison.Ordinal))
        {
            return false;
        }
        if (IsPermissionError(err))
        {
            return true;
        }
        return lower.Contains("ptrace", StringComparison.Ordinal) ||
            lower.Contains("subprocess died", StringComparison.Ordinal) ||
            lower.Contains("operation not permitted", StringComparison.Ordinal) ||
            lower.Contains("permission denied", StringComparison.Ordinal);
    }

    // errors.Is(err, os.ErrPermission): EACCES or EPERM anywhere in the chain.
    private static bool IsPermissionError(Exception? e)
    {
        for (; e is not null; e = e.InnerException)
        {
            switch (e)
            {
                case GoPathException pe when pe.Permission:
                case UnauthorizedAccessException:
                    return true;
                case GvxException g:
                    foreach (Exception w in g.Wrapped)
                    {
                        if (IsPermissionError(w))
                        {
                            return true;
                        }
                    }
                    return false;
            }
        }
        return false;
    }

    /// <summary>linuxSystrapFailureHint: AppArmor and Yama ptrace_scope remediation hints.</summary>
    internal static string LinuxSystrapFailureHint(Exception? err, string apparmorLabel, long ptraceScope)
    {
        if (!IsLinuxSystrapPermissionError(err))
        {
            return "";
        }
        var hints = new List<string>();
        (string profile, bool stackedUnconfined, bool enforcing) = ParseEnforcingAppArmorLabel(apparmorLabel);
        if (enforcing)
        {
            if (stackedUnconfined)
            {
                hints.Add($"stacked AppArmor profile {GoText.Quote(profile)} may deny intra-container signals and ptrace; upgrade containerd (PR #14487) or Docker Engine, or run with AppArmor unconfined");
            }
            else if (profile.Contains("//&", StringComparison.Ordinal))
            {
                hints.Add($"stacked AppArmor profile {GoText.Quote(profile)} may deny systrap signals or ptrace; allow intra-container signal/ptrace or run with AppArmor unconfined");
            }
            else
            {
                hints.Add($"AppArmor profile {GoText.Quote(profile)} may deny systrap signals or ptrace; allow intra-container signal/ptrace or run with AppArmor unconfined");
            }
        }
        if (ptraceScope >= 2)
        {
            hints.Add($"kernel.yama.ptrace_scope={ptraceScope} blocks unprivileged systrap ptrace; set it to 0 or 1");
        }
        return string.Join("; ", hints);
    }

    /// <summary>splitAppArmorMode splits "&lt;name&gt; (&lt;mode&gt;)".</summary>
    internal static (string Name, string Mode, bool Ok) SplitAppArmorMode(string s)
    {
        if (!s.EndsWith(')'))
        {
            return (s, "", false);
        }
        int idx = s.LastIndexOf(" (", StringComparison.Ordinal);
        if (idx <= 0)
        {
            return (s, "", false);
        }
        return (GoText.TrimSpace(s[..idx]), GoText.TrimSpace(s[(idx + 2)..^1]), true);
    }

    private static bool IsNonEnforcingAppArmorMode(string mode) => mode is "complain" or "unconfined";

    // strings.Trim(raw, " \t\r\n\x00").
    private static string TrimLabel(string raw) => raw.Trim(' ', '\t', '\r', '\n', '\0');

    /// <summary>parseEnforcingAppArmorLabel: whether one profile component of a label enforces.</summary>
    internal static (string Profile, bool StackedUnconfined, bool Enforcing) ParseEnforcingAppArmorLabel(string raw)
    {
        string s = TrimLabel(raw);
        if (s.Length == 0 || s == "unconfined")
        {
            return ("", false, false);
        }
        int lastStack = s.LastIndexOf("//&", StringComparison.Ordinal);
        if (s.EndsWith(')'))
        {
            int idx = s.LastIndexOf(" (", StringComparison.Ordinal);
            if (idx > 0 && idx > lastStack)
            {
                string name = GoText.TrimSpace(s[..idx]);
                if (lastStack < 0 || !name.Contains(" (", StringComparison.Ordinal))
                {
                    string mode = GoText.TrimSpace(s[(idx + 2)..^1]);
                    if (name.Length == 0 || name == "unconfined" || IsNonEnforcingAppArmorMode(mode))
                    {
                        return ("", false, false);
                    }
                    return (name, HasStackedUnconfined(name), true);
                }
            }
        }
        if (lastStack < 0)
        {
            return ("", false, false);
        }
        bool enforcing = false;
        var names = new List<string>();
        foreach (string part0 in s.Split("//&"))
        {
            string part = GoText.TrimSpace(part0);
            if (part.Length == 0)
            {
                continue;
            }
            if (part == "unconfined")
            {
                names.Add(part);
                continue;
            }
            (string name, string mode, bool ok) = SplitAppArmorMode(part);
            if (!ok)
            {
                return ("", false, false);
            }
            names.Add(name);
            if (name != "unconfined" && !IsNonEnforcingAppArmorMode(mode))
            {
                enforcing = true;
            }
        }
        if (!enforcing)
        {
            return ("", false, false);
        }
        string joined = string.Join("//&", names);
        return (joined, HasStackedUnconfined(joined), true);
    }

    internal static bool HasStackedUnconfined(string profile)
    {
        if (!profile.Contains("//&", StringComparison.Ordinal))
        {
            return false;
        }
        foreach (string part in profile.Split("//&"))
        {
            if (GoText.TrimSpace(part) == "unconfined")
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>readLinuxSystrapContext: the AppArmor label and Yama ptrace_scope (-1 when unknown).</summary>
    internal static (string AppArmor, long PtraceScope) ReadLinuxSystrapContext()
    {
        long scope = -1;
        string label = "";
        if (HostFiles.Goos != "linux" || Gvx.Hostlockdown.Hostlockdown.IsLockedDown())
        {
            return ("", scope);
        }
        try
        {
            label = TrimLabel(System.Text.Encoding.UTF8.GetString(File.ReadAllBytes("/proc/self/attr/apparmor/current")));
        }
        catch (FileNotFoundException)
        {
            label = ReadLegacyAppArmor();
        }
        catch (DirectoryNotFoundException)
        {
            label = ReadLegacyAppArmor();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
        }
        try
        {
            string raw = TrimLabel(System.Text.Encoding.UTF8.GetString(File.ReadAllBytes("/proc/sys/kernel/yama/ptrace_scope")));
            if (GoText.TryAtoi(raw, out long v, out _))
            {
                scope = v;
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
        }
        return (label, scope);
    }

    private static string ReadLegacyAppArmor()
    {
        try
        {
            string enabled = System.Text.Encoding.UTF8.GetString(File.ReadAllBytes("/sys/module/apparmor/parameters/enabled"));
            if (GoText.TrimSpace(enabled).StartsWith('Y'))
            {
                return TrimLabel(System.Text.Encoding.UTF8.GetString(File.ReadAllBytes("/proc/self/attr/current")));
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
        }
        return "";
    }

    /// <summary>securityPostureFor: the isolation boundary of a backend on goos.</summary>
    internal static SecurityPosture SecurityPostureFor(string goos, string platName) => platName switch
    {
        "whpx" or "hvf" or "kvm" => new SecurityPosture { Platform = platName, SyscallIsolation = SyscallIsolationMode.Hardware, HardwareOrKernelSyscallIsolation = true },
        "systrap" when goos == "windows" => new SecurityPosture { Platform = platName, SyscallIsolation = SyscallIsolationMode.UserModePatch },
        "systrap" => new SecurityPosture { Platform = platName, SyscallIsolation = SyscallIsolationMode.Kernel, HardwareOrKernelSyscallIsolation = true },
        _ => new SecurityPosture { Platform = platName },
    };

    /// <summary>restorePlatform: the backend that restores a bundle.</summary>
    internal static string RestorePlatform(string goos, string requested, string manifestPlatform, bool allowUnconfinedSystrap)
    {
        if (requested.Length != 0 && requested != PlatformType.Auto)
        {
            return requested;
        }
        if (manifestPlatform.Length == 0)
        {
            return requested;
        }
        if (goos == "windows" && manifestPlatform == PlatformType.Systrap && !allowUnconfinedSystrap)
        {
            throw GvxErrors.Errorf($"gvx: the checkpoint bundle names Windows systrap, which lacks hardware or kernel syscall isolation; set Config.Platform to systrap (-platform=systrap) or set Config.AllowUnconfinedSystrap (-allow-unconfined-systrap): {GvxErrors.ErrPlatformUnavailable.Message}", GvxErrors.ErrPlatformUnavailable);
        }
        return manifestPlatform;
    }

    /// <summary>wireGuardPeerPort: the UDP port of a "host:port" peer endpoint; 0 for empty.</summary>
    internal static ushort WireGuardPeerPort(string endpoint)
    {
        if (endpoint.Length == 0)
        {
            return 0;
        }
        if (!NetipAddrHostPort.Split(endpoint, out string portText, out string? err))
        {
            throw GvxErrors.Errorf($"gvx: invalid configuration: WireGuard peer endpoint {GoText.Quote(endpoint)}: {err}", GvxErrors.ErrInvalidConfig, new GvxException(err!));
        }
        if (!GoText.TryParseUint(portText, 10, 16, out ulong port, out _) || port == 0)
        {
            throw GvxErrors.Errorf($"gvx: invalid configuration: WireGuard peer endpoint {GoText.Quote(endpoint)} needs a numeric UDP port in 1..65535", GvxErrors.ErrInvalidConfig);
        }
        return (ushort)port;
    }
}

/// <summary>net.SplitHostPort through the Gvx.Base port.</summary>
internal static class NetipAddrHostPort
{
    public static bool Split(string hostport, out string port, out string? err)
    {
        bool ok = GoNet.SplitHostPort(hostport, out _, out port, out err);
        return ok;
    }
}
