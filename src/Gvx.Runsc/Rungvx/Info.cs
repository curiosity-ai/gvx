// Port of pkg/rungvx/license.go, version.go, completion.go, stub.go, and the
// platform helpers of run_flags.go (parseBackend, parseImagePlatformArch,
// splitPlatform, networkFor), plus the host file helpers the commands share.

using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Runsc;
using Gvx.Sdk;

namespace Gvx.Rungvx;

/// <summary>debug.BuildInfo: the build facts that version prints.</summary>
public sealed class BuildInfo
{
    public string GoVersion = "";
    public string MainVersion = "";
    public List<KeyValuePair<string, string>> Settings = [];
}

/// <summary>BuildInfoOptions.</summary>
public sealed class BuildInfoOptions
{
    public bool Verbose;
    public List<ICLIPlugin>? Plugins;
}

public static partial class Rungvx
{
    // ----------------------------------------------------------- license.go

    private const string ComponentListHeading = "Components (name version SPDX-id):";

    private static string? s_thirdPartyLicenses;

    /// <summary>The embedded licenses/THIRD_PARTY_LICENSES.txt of pkg/rungvx.</summary>
    internal static string ThirdPartyLicenses
    {
        get
        {
            if (s_thirdPartyLicenses is null)
            {
                using System.IO.Stream s = typeof(Rungvx).Assembly.GetManifestResourceStream("THIRD_PARTY_LICENSES.txt")!;
                using var ms = new MemoryStream();
                s.CopyTo(ms);
                s_thirdPartyLicenses = Encoding.UTF8.GetString(ms.ToArray());
            }
            return s_thirdPartyLicenses;
        }
    }

    private static Command LicenseCommand() => new(
        "license",
        [],
        "Print the license texts of rungvx and of its components.\n-list prints one line per component: name version SPDX-id.",
        ["rungvx license [-list]"],
        (_, args, s) => LicenseSubcommand(args, s.Stdout, s.Stderr));

    private static int LicenseSubcommand(string[] args, System.IO.Stream stdout, System.IO.Stream stderr)
    {
        FlagSet fs = NewImageFlagSet("license", stderr);
        BoolValue list = fs.Bool("list", false, "print one line per component: name version SPDX-id");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() != 0)
        {
            return ImageUsageError(stderr, "license", $"unexpected argument {GoText.Quote(fs.Arg(0))}");
        }
        if (!list.Value)
        {
            Fprintf(stdout, ThirdPartyLicenses);
            return 0;
        }
        (List<string> lines, bool ok) = ComponentIndex(ThirdPartyLicenses);
        if (!ok)
        {
            return ImageFail(stderr, "license", "the embedded notice file has no component index");
        }
        var sb = new StringBuilder();
        foreach (string line in lines)
        {
            sb.Append(line).Append('\n');
        }
        Fprintf(stdout, sb.ToString());
        return 0;
    }

    internal static (List<string> Lines, bool Ok) ComponentIndex(string text)
    {
        var lines = new List<string>();
        bool @in = false;
        text = text.Replace("\r\n", "\n", StringComparison.Ordinal);
        foreach (string line in text.Split('\n'))
        {
            if (!@in && line == ComponentListHeading)
            {
                @in = true;
            }
            else if (@in && line.Length == 0)
            {
                return (lines, true);
            }
            else if (@in)
            {
                lines.Add(line);
            }
        }
        return (lines, @in);
    }

    // ----------------------------------------------------------- version.go

    private static Command VersionCommand() => new(
        "version",
        [],
        "Print the version, commit, Go toolchain, and compile-time build options.",
        ["rungvx version [-V]", "rungvx --version", "rungvx -V"],
        (_, args, s) => VersionSubcommand(args, s.Stdout, s.Stderr, s.Plugins));

    private static int VersionSubcommand(string[] args, System.IO.Stream stdout, System.IO.Stream stderr, List<ICLIPlugin> plugins)
    {
        FlagSet fs = NewImageFlagSet("version", stderr);
        BoolValue verbose = fs.Bool("V", false, "print verbose compiler, buildmode, SPI, and extension details");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() != 0)
        {
            return ImageUsageError(stderr, "version", $"unexpected argument {GoText.Quote(fs.Arg(0))}");
        }
        Fprintf(stdout, FormatVersion(ReadBuildInfo(), new BuildInfoOptions { Verbose = verbose.Value, Plugins = plugins }));
        return 0;
    }

    /// <summary>
    /// debug.ReadBuildInfo for the .NET binary: the informational version of
    /// the assembly, the .NET runtime in place of the Go toolchain, and the
    /// host OS and architecture in Go's names.
    /// </summary>
    internal static BuildInfo ReadBuildInfo()
    {
        string ver = typeof(Rungvx).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "";
        return new BuildInfo
        {
            GoVersion = RuntimeInformation.FrameworkDescription,
            MainVersion = ver.Length == 0 ? "(devel)" : ver,
            Settings =
            [
                new("-compiler", RuntimeFeature.IsDynamicCodeSupported ? "ryujit" : "ilc"),
                new("CGO_ENABLED", "0"),
                new("GOARCH", HostGoarch()),
                new("GOOS", HostGoos()),
            ],
        };
    }

    private static class RuntimeFeature
    {
        public static bool IsDynamicCodeSupported => System.Runtime.CompilerServices.RuntimeFeature.IsDynamicCodeSupported;
    }

    /// <summary>runtime.GOARCH.</summary>
    internal static string HostGoarch() => RuntimeInformation.ProcessArchitecture switch
    {
        Architecture.X64 => "amd64",
        Architecture.Arm64 => "arm64",
        Architecture.X86 => "386",
        Architecture.Arm => "arm",
        _ => RuntimeInformation.ProcessArchitecture.ToString().ToLowerInvariant(),
    };

    /// <summary>runtime.GOOS.</summary>
    internal static string HostGoos() =>
        OperatingSystem.IsWindows() ? "windows" : OperatingSystem.IsMacOS() ? "darwin" : OperatingSystem.IsLinux() ? "linux" : "unknown";

    /// <summary>FormatVersion renders the version text of a build.</summary>
    public static string FormatVersion(BuildInfo? info, BuildInfoOptions opts)
    {
        info ??= new BuildInfo { GoVersion = RuntimeInformation.FrameworkDescription, MainVersion = "(unknown)" };
        var settings = new Dictionary<string, string>();
        foreach ((string k, string v) in info.Settings)
        {
            settings[k] = v;
        }
        var b = new StringBuilder();
        string ver = info.MainVersion.Length == 0 ? "(unknown)" : info.MainVersion;
        b.Append("rungvx ").Append(ver).Append('\n');
        if (settings.TryGetValue("vcs.revision", out string? rev))
        {
            b.Append("commit ").Append(rev);
            if (settings.TryGetValue("vcs.time", out string? t))
            {
                b.Append(" (").Append(t).Append(')');
            }
            if (settings.GetValueOrDefault("vcs.modified") == "true")
            {
                b.Append(" modified");
            }
            b.Append('\n');
        }
        string goos = settings.GetValueOrDefault("GOOS", "");
        if (goos.Length == 0)
        {
            goos = HostGoos();
        }
        string goarch = settings.GetValueOrDefault("GOARCH", "");
        if (goarch.Length == 0)
        {
            goarch = HostGoarch();
        }
        string goVer = info.GoVersion.Length == 0 ? RuntimeInformation.FrameworkDescription : info.GoVersion;
        b.Append("go ").Append(goVer).Append(' ').Append(goos).Append('/').Append(goarch);
        string level = ArchLevel(goarch, settings);
        if (level.Length != 0)
        {
            b.Append(' ').Append(level);
        }
        b.Append('\n');
        string cgoVal = settings.GetValueOrDefault("CGO_ENABLED") == "1" ? "1" : "0";
        string tagsVal = FormatBuildTags(settings.GetValueOrDefault("-tags", ""));
        (List<string> extNames, List<(string Name, string Summary)> sorted) = SortedPluginMetadata(opts.Plugins);
        string extsVal = extNames.Count > 0 ? string.Join(",", extNames) : "none";
        b.Append("build options: cgo=").Append(cgoVal).Append(" tags=").Append(tagsVal).Append(" extensions=").Append(extsVal).Append('\n');
        if (opts.Verbose)
        {
            string compiler = settings.GetValueOrDefault("-compiler", "");
            if (compiler.Length == 0)
            {
                compiler = "gc";
            }
            string buildmode = settings.GetValueOrDefault("-buildmode", "");
            if (buildmode.Length == 0)
            {
                buildmode = "exe";
            }
            string trimpath = settings.GetValueOrDefault("-trimpath") == "true" ? "true" : "false";
            b.Append("compiler: ").Append(compiler).Append('\n');
            b.Append("buildmode: ").Append(buildmode).Append('\n');
            b.Append("trimpath: ").Append(trimpath).Append('\n');
            b.Append("spi: ").Append(GvxSdk.SPIVersion.ToString(CultureInfo.InvariantCulture)).Append('\n');
            foreach ((string name, string summary0) in sorted)
            {
                string summary = GoText.TrimSpace(summary0);
                if (summary.Length == 0)
                {
                    summary = "enabled";
                }
                b.Append("extension ").Append(name).Append(": ").Append(summary).Append('\n');
            }
        }
        return b.ToString();
    }

    internal static string FormatBuildTags(string raw)
    {
        if (GoText.TrimSpace(raw).Length == 0)
        {
            return "none";
        }
        var tags = new List<string>();
        foreach (string part in raw.Split(','))
        {
            string t = GoText.TrimSpace(part);
            if (t.Length != 0)
            {
                tags.Add(t);
            }
        }
        if (tags.Count == 0)
        {
            return "none";
        }
        tags.Sort(string.CompareOrdinal);
        var compact = new List<string>();
        foreach (string t in tags)
        {
            if (compact.Count == 0 || compact[^1] != t)
            {
                compact.Add(t);
            }
        }
        return string.Join(",", compact);
    }

    private static (List<string> Names, List<(string Name, string Summary)> Infos) SortedPluginMetadata(List<ICLIPlugin>? plugins)
    {
        var infos = new List<(string Name, string Summary)>();
        foreach (ICLIPlugin? p in plugins ?? [])
        {
            if (p is null)
            {
                continue;
            }
            string name = GoText.TrimSpace(p.Name());
            if (name.Length == 0)
            {
                continue;
            }
            infos.Add((name, GoText.TrimSpace(p.BuildSummary())));
        }
        // slices.SortFunc is not stable; plugins with one name keep the first after sorting.
        infos = [.. infos.OrderBy(i => i.Name, StringComparer.Ordinal)];
        var names = new List<string>();
        var dedup = new List<(string, string)>();
        foreach ((string name, string summary) in infos)
        {
            if (dedup.Count > 0 && dedup[^1].Item1 == name)
            {
                continue;
            }
            dedup.Add((name, summary));
            names.Add(name);
        }
        return (names, dedup);
    }

    internal static string ArchLevel(string goarch, Dictionary<string, string> settings)
    {
        string key = goarch switch
        {
            "amd64" => "GOAMD64",
            "arm64" => "GOARM64",
            "arm" => "GOARM",
            "386" => "GO386",
            _ => "",
        };
        if (key.Length == 0)
        {
            return "";
        }
        string val = settings.GetValueOrDefault(key, "");
        return val.Length == 0 ? "" : key + "=" + val;
    }

    // -------------------------------------------------------- completion.go

    private static Command CompletionCommand() => new(
        "completion",
        [],
        "Print shell completion scripts for bash, zsh, fish, or powershell.",
        ["rungvx completion <bash|zsh|fish|powershell>"],
        (_, args, s) => CompletionSubcommand(args, s.Stdout, s.Stderr));

    private static int CompletionSubcommand(string[] args, System.IO.Stream stdout, System.IO.Stream stderr)
    {
        FlagSet fs = NewImageFlagSet("completion", stderr);
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() != 1)
        {
            return ImageUsageError(stderr, "completion", "want one shell argument (bash, zsh, fish, or powershell)");
        }
        string script;
        switch (GoText.TrimSpace(fs.Arg(0)).ToLowerInvariant())
        {
            case "bash":
                script = CompletionScripts.Bash;
                break;
            case "zsh":
                script = CompletionScripts.Zsh;
                break;
            case "fish":
                script = CompletionScripts.Fish;
                break;
            case "powershell" or "pwsh":
                script = CompletionScripts.PowerShell;
                break;
            default:
                return ImageUsageError(stderr, "completion", $"unsupported shell {GoText.Quote(fs.Arg(0))} (want bash, zsh, fish, or powershell)");
        }
        Fprintf(stdout, script);
        return 0;
    }

    // -------------------------------------------------------------- stub.go

    private static Command StubCommand() => new(
        "stub",
        [],
        "Start the systrap stub, print its handshake data, and stop it.\nExit code 1 and the engine error mean systrap cannot run on this host.",
        ["rungvx stub"],
        (ctx, args, s) => StubSubcommand(ctx, args, s.Stdout, s.Stderr));

    private static int StubSubcommand(CancellationToken ctx, string[] args, System.IO.Stream stdout, System.IO.Stream stderr)
    {
        FlagSet fs = NewImageFlagSet("stub", stderr);
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() != 0)
        {
            return ImageUsageError(stderr, "stub", $"unexpected argument {GoText.Quote(fs.Arg(0))}");
        }
        StubInfo info;
        try
        {
            info = GvxSdk.ProbeStub(ctx);
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ImageFail(stderr, "stub", e);
        }
        var sb = new StringBuilder();
        sb.Append("systrap stub ok\n");
        sb.Append("architecture: ").Append(info.Arch).Append('\n');
        sb.Append("host page size: ").Append(info.HostPageSize.ToString(CultureInfo.InvariantCulture)).Append('\n');
        sb.Append("stub pid: ").Append(info.PID.ToString(CultureInfo.InvariantCulture)).Append('\n');
        sb.Append("protocol version: ").Append(info.ProtocolVersion.ToString(CultureInfo.InvariantCulture)).Append('\n');
        sb.Append("syscall round trip: ").Append(DurationString(info.RoundTrip)).Append('\n');
        if (info.UserMax != 0)
        {
            sb.Append("guest address range: 0x").Append(info.UserMin.ToString("x", CultureInfo.InvariantCulture))
                .Append("-0x").Append(info.UserMax.ToString("x", CultureInfo.InvariantCulture)).Append('\n');
        }
        Fprintf(stdout, sb.ToString());
        return 0;
    }

    // ------------------------------------------- run_flags.go platform helpers

    internal static string ParseBackend(string v)
    {
        string b = GoText.TrimSpace(v).ToLowerInvariant();
        if (b is PlatformType.Auto or PlatformType.WHPX or PlatformType.HVF or PlatformType.Systrap or PlatformType.KVM)
        {
            return b;
        }
        throw new RungvxException($"unsupported execution backend {GoText.Quote(v)} (want auto, whpx, hvf, kvm, or systrap)");
    }

    internal static string ParseImagePlatformArch(string v)
    {
        v = GoText.TrimSpace(v).ToLowerInvariant();
        string[] parts = v.Split('/');
        if (parts.Length is < 2 or > 3 || parts[0] != "linux" || (parts[1] != "amd64" && parts[1] != "arm64"))
        {
            throw new RungvxException($"unsupported image platform {GoText.Quote(v)} (want linux/amd64 or linux/arm64)");
        }
        return parts[1];
    }

    internal static (string Backend, string Arch) SplitPlatform(string v)
    {
        v = GoText.TrimSpace(v).ToLowerInvariant();
        if (!v.Contains('/'))
        {
            return (ParseBackend(v), "");
        }
        return (PlatformType.Auto, ParseImagePlatformArch(v));
    }

    internal static string NetworkFor(string v)
    {
        v = GoText.TrimSpace(v).ToLowerInvariant();
        switch (v)
        {
            case "bridge" or "default":
                return NetworkMode.NAT;
            case "host" or "container":
                throw new RungvxException($"network {GoText.Quote(v)} is not available: the guest has its own network stack");
        }
        return v;
    }

    // ------------------------------------------------------ host file helpers

    /// <summary>os.ReadFile with Go's error text.</summary>
    internal static byte[] ReadHostFile(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            try
            {
                return GoOs.ReadFile(path);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                throw new RungvxException(e.Message, e);
            }
        }
        try
        {
            return File.ReadAllBytes(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new RungvxException(Gvx.Oci.OciErrors.PathError("open", path, e).Message, e);
        }
    }

    /// <summary>Whether os.Stat(path) succeeds (Go treats every error but ErrNotExist as existing).</summary>
    internal static bool PathExists(string path) => File.Exists(path) || Directory.Exists(path);
}
