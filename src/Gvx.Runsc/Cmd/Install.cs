// Port of runsc/cmd/install.go and install_sidecars.go: the "install" and
// "uninstall" commands, which edit the Docker daemon configuration.

using System.Globalization;
using System.Text;
using System.Text.Json;
using Gvx.Errors;
using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Subcommands;
using Gvx.Sentry.Platform.Platformdesc;
using GvisorbinariesPkg = Gvx.Runsc.Gvisorbinaries.Gvisorbinaries;
using OciSpec = Gvx.Specs.Spec;

namespace Gvx.Runsc.Cmd;

/// <summary>Implements the "install" command (Go: cmd.Install).</summary>
public sealed partial class Install : ISubCommand
{
    private readonly StringValue _configFile = new();
    private readonly StringValue _runtime = new();
    private readonly BoolValue _experimental = new();
    private readonly BoolValue _clobber = new();
    private readonly StringValue _cgroupDriver = new();
    private readonly ConfigValue<SidecarReleasePolicy> _downloadSidecars = new(default, ConfigText.Set, static p => p.String());
    private readonly StringValue _sidecarURL = new();
    private readonly ConfigValue<SidecarReleasePolicy> _requireSidecars = new(default, ConfigText.Set, static p => p.String());
    private string _executablePath = "";
    private string[] _runtimeArgs = [];

    public string Name() => "install";

    public string Synopsis() => "adds a runtime to docker daemon configuration";

    public string Usage() => "install [--runtime=<name>] [flags] [-- [args...]] -- if provided, args are passed to the runtime\n";

    public void SetFlags(FlagSet fs)
    {
        fs.StringVar(_configFile, "config_file", "/etc/docker/daemon.json", "path to Docker daemon config file");
        fs.StringVar(_runtime, "runtime", "runsc", "runtime name");
        fs.BoolVar(_experimental, "experimental", false, "enable/disable experimental features");
        fs.BoolVar(_clobber, "clobber", true, "clobber existing runtime configuration");
        fs.StringVar(_cgroupDriver, "cgroupdriver", "", "docker cgroup driver");
        _downloadSidecars.Value = SidecarReleasePolicy.IfReleaseBuild;
        _requireSidecars.Value = SidecarReleasePolicy.IfReleaseBuild;
        fs.Var(_downloadSidecars, "download-sidecars", "when to download missing sidecar binaries into gvisor-bin/ next to runsc: NEVER, ALWAYS, or IF_RELEASE_BUILD. This flag will go away in a few weeks! See gvisor.dev/issue/13718");
        fs.Var(_requireSidecars, "require-sidecars", "when missing sidecar binaries that cannot be installed are fatal: NEVER, ALWAYS, or IF_RELEASE_BUILD. This flag will go away in a few weeks! See gvisor.dev/issue/13718");
        fs.StringVar(_sidecarURL, "sidecar-url", "", "download sidecar binaries from this gvisor.tar.bz2 URL instead of the release URL derived from the runsc version. This flag will go away in a few weeks! See gvisor.dev/issue/13718");
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => ("", null);

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        _runtimeArgs = f.Args();
        var conf = (Config)args[0]!;
        Desc p = default;
        try
        {
            p = Platformdesc.Lookup(conf.Platform);
        }
        catch (KeyNotFoundException e)
        {
            GoStdLog.Fatalf($"invalid platform: {e.Message}");
        }
        try
        {
            p.OpenDevice(conf.PlatformDeviceFor(conf.Platform))?.Close();
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            GoStdLog.Printf($"WARNING: unable to open platform, runsc may fail to start: {e.Message}");
        }
        _executablePath = Environment.ProcessPath ?? "";
        try
        {
            DoInstallConfig(new ConfigReaderWriter(DefaultReadConfig, DefaultWriteConfig));
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            GoStdLog.Fatalf($"Install failed: {e.Message}");
        }
        try
        {
            InstallSidecars();
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            if (_requireSidecars.Value.Applies())
            {
                GoStdLog.Fatalf($"Cannot install sidecar binaries: {e.Message}");
            }
            GoStdLog.Printf($"WARNING: cannot install sidecar binaries; sandboxes cannot start without the Sentry sidecar, and sidecar-dependent features (metric server, GCS checkpoints) may be unavailable: {e.Message}");
        }
        GoStdLog.Printf("Successfully updated config.");
        return ExitStatus.ExitSuccess;
    }

    internal void DoInstallConfig(ConfigReaderWriter rw)
    {
        byte[] configBytes;
        try
        {
            configBytes = rw.Read(_configFile.Value);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw new RunscException($"error reading config file {GoText.Quote(_configFile.Value)}: {e.Message}", e);
        }
        Dictionary<string, object?> c = GoAnyJson.UnmarshalObject(configBytes);
        Dictionary<string, object?> rts;
        if (c.TryGetValue("runtimes", out object? i))
        {
            rts = (Dictionary<string, object?>)i!;
        }
        else
        {
            rts = [];
            c["runtimes"] = rts;
        }
        void UpdateRuntime()
        {
            var entry = new GoAnyJson.Struct();
            if (_executablePath.Length != 0)
            {
                entry.Fields.Add(("path", _executablePath));
            }
            if (_runtimeArgs.Length != 0)
            {
                entry.Fields.Add(("runtimeArgs", _runtimeArgs.Cast<object?>().ToList()));
            }
            rts[_runtime.Value] = entry;
        }
        if (!rts.ContainsKey(_runtime.Value))
        {
            GoStdLog.Printf($"Runtime {_runtime.Value} not found: adding\n");
            UpdateRuntime();
        }
        else if (_clobber.Value)
        {
            GoStdLog.Printf($"Clobber is set. Overwriting runtime {_runtime.Value} not found: adding\n");
            UpdateRuntime();
        }
        else
        {
            GoStdLog.Printf($"Not overwriting runtime {_runtime.Value}\n");
        }
        if (_experimental.Value)
        {
            c["experimental"] = true;
        }
        if (_cgroupDriver.Value.Length != 0)
        {
            string opt = $"native.cgroupdriver={_cgroupDriver.Value}";
            if (!c.TryGetValue("exec-opts", out object? v))
            {
                c["exec-opts"] = new List<object?> { opt };
            }
            else
            {
                var opts = (List<object?>)v!;
                List<object?>? newOpts = null;
                foreach (object? o in opts)
                {
                    if (!_clobber.Value)
                    {
                        newOpts = opts;
                        break;
                    }
                    if (o is not string s)
                    {
                        continue;
                    }
                    if (!CgroupDriverRE().IsMatch(s))
                    {
                        (newOpts ??= []).Add(s);
                    }
                }
                List<object?> result = newOpts is null ? [] : [.. newOpts];
                result.Add(opt);
                c["exec-opts"] = result;
            }
        }
        try
        {
            rw.Write(c, _configFile.Value);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw new RunscException($"error writing config file {GoText.Quote(_configFile.Value)}: {e.Message}", e);
        }
    }

    // Installs missing sidecar binaries from the release tarball (Go: installSidecars).
    private void InstallSidecars()
    {
        var missing = new List<string>();
        foreach (Gvisorbinaries.Binary b in GvisorbinariesPkg.All)
        {
            try
            {
                b.Path();
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                missing.Add(b.Name);
            }
        }
        if (missing.Count == 0)
        {
            return;
        }
        string dir = GvisorbinariesPkg.Dir();
        if (!_downloadSidecars.Value.Applies())
        {
            string rel = Config.IsReleaseVersion(Version.Version.Get()) ? "true" : "false";
            throw new RunscException($"sidecar binaries [{string.Join(' ', missing)}] missing (expected under {GoText.Quote(dir)}); not downloading them (--download-sidecars={_downloadSidecars.Value.String()}, release build: {rel})");
        }
        string url = _sidecarURL.Value;
        if (url.Length == 0)
        {
            try
            {
                url = InstallSidecarsFuncs.ReleaseTarballURL(Version.Version.Get(), InstallSidecarsFuncs.GoArch);
            }
            catch (RunscException e)
            {
                throw new RunscException($"missing sidecar binaries [{string.Join(' ', missing)}] (expected under {GoText.Quote(dir)}): {e.Message}", e);
            }
        }
        InstallSidecarsFuncs.Download(url, dir);
    }

    [System.Text.RegularExpressions.GeneratedRegex("^native.cgroupdriver=")]
    private static partial System.Text.RegularExpressions.Regex CgroupDriverRE();

    internal static byte[] DefaultReadConfig(string path)
    {
        try
        {
            return GoOs.ReadFile(path);
        }
        catch (Exception e) when (GoOs.IsNotExist(e))
        {
            return [];
        }
    }

    internal static void DefaultWriteConfig(Dictionary<string, object?> c, string filename)
    {
        byte[] b = GoAnyJson.MarshalIndent(c, "    ");
        byte[]? old = null;
        try
        {
            old = GoOs.ReadFile(filename);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            if (!GoOs.IsNotExist(e))
            {
                throw new RunscException($"error reading config file {GoText.Quote(filename)}: {e.Message}", e);
            }
        }
        if (old is not null)
        {
            uint perm = 0x1a4;
            if (GoOs.TryStat(filename, out GoFileInfo info) == Errno.NOERRNO)
            {
                perm = info.Mode & 0x1ff;
            }
            try
            {
                WriteFileWithExplicitMode(filename + "~", old, perm);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                throw new RunscException($"error backing up config file {GoText.Quote(filename)}: {e.Message}", e);
            }
        }
        try
        {
            GoOs.MkdirAll(GoPath.Dir(filename), 0x1ed);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw new RunscException($"error creating config directory for {GoText.Quote(filename)}: {e.Message}", e);
        }
        try
        {
            GoOs.WriteFile(filename, b, 0x1a4);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw new RunscException($"error writing config file {GoText.Quote(filename)}: {e.Message}", e);
        }
    }

    private static void WriteFileWithExplicitMode(string filename, byte[] data, uint perm)
    {
        if (File.Exists(filename))
        {
            File.Delete(filename);
        }
        using GoFile f = GoOs.OpenFile(filename, Gvx.Abi.Linux.O_WRONLY | Gvx.Abi.Linux.O_CREAT | Gvx.Abi.Linux.O_TRUNC, perm);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(filename, (UnixFileMode)perm);
        }
        f.Write(data);
    }
}

/// <summary>Implements the "uninstall" command (Go: cmd.Uninstall).</summary>
public sealed class Uninstall : ISubCommand
{
    private readonly StringValue _configFile = new();
    private readonly StringValue _runtime = new();

    public string Name() => "uninstall";

    public string Synopsis() => "removes a runtime from docker daemon configuration";

    public string Usage() => "uninstall [flags] <name>\n";

    public void SetFlags(FlagSet fs)
    {
        fs.StringVar(_configFile, "config_file", "/etc/docker/daemon.json", "path to Docker daemon config file");
        fs.StringVar(_runtime, "runtime", "runsc", "runtime name");
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => ("", null);

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        GoStdLog.Printf($"Removing runtime {GoText.Quote(_runtime.Value)} from {GoText.Quote(_configFile.Value)}.");
        try
        {
            DoUninstallConfig(new ConfigReaderWriter(Install.DefaultReadConfig, Install.DefaultWriteConfig));
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            GoStdLog.Fatalf($"Uninstall failed: {e.Message}");
        }
        return ExitStatus.ExitSuccess;
    }

    internal void DoUninstallConfig(ConfigReaderWriter rw)
    {
        byte[] configBytes;
        try
        {
            configBytes = rw.Read(_configFile.Value);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw new RunscException($"error reading config file {GoText.Quote(_configFile.Value)}: {e.Message}", e);
        }
        Dictionary<string, object?> c = GoAnyJson.UnmarshalObject(configBytes);
        if (!c.TryGetValue("runtimes", out object? i) || !((Dictionary<string, object?>)i!).ContainsKey(_runtime.Value))
        {
            throw new RunscException($"runtime {GoText.Quote(_runtime.Value)} not found");
        }
        ((Dictionary<string, object?>)i).Remove(_runtime.Value);
        try
        {
            rw.Write(c, _configFile.Value);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw new RunscException($"error writing config file {GoText.Quote(_configFile.Value)}: {e.Message}", e);
        }
    }
}

/// <summary>Reads and writes the Docker configuration (Go: configReaderWriter).</summary>
internal sealed record ConfigReaderWriter(Func<string, byte[]> Read, Action<Dictionary<string, object?>, string> Write);

/// <summary>Go's standard log package with its default flags: "2006/01/02 15:04:05 msg" on stderr.</summary>
internal static class GoStdLog
{
    public static void Printf(string msg)
    {
        DateTime now = DateTime.Now;
        string line = now.ToString("yyyy/MM/dd HH:mm:ss ", CultureInfo.InvariantCulture) + msg;
        if (!line.EndsWith('\n'))
        {
            line += "\n";
        }
        GoProcess.Stderr.Write(line);
        GoProcess.Stderr.Flush();
    }

    public static void Fatalf(string msg)
    {
        Printf(msg);
        GoProcess.Exit(1);
    }
}

/// <summary>
/// encoding/json for values decoded into any: objects become dictionaries,
/// arrays lists, numbers doubles. Marshal sorts object keys as Go does.
/// </summary>
internal static class GoAnyJson
{
    /// <summary>A Go struct value: its fields in declaration order.</summary>
    public sealed class Struct
    {
        public List<(string Name, object? Value)> Fields { get; } = [];
    }

    /// <summary>json.Unmarshal into map[string]any; empty input gives an empty map.</summary>
    public static Dictionary<string, object?> UnmarshalObject(byte[] data)
    {
        if (data.Length == 0)
        {
            return [];
        }
        if (GoJsonSyntax.Validate(data) is { } err)
        {
            throw new RunscException(err);
        }
        using JsonDocument doc = JsonDocument.Parse(data, new JsonDocumentOptions { AllowDuplicateProperties = true });
        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            string kind = doc.RootElement.ValueKind switch
            {
                JsonValueKind.Array => "array",
                JsonValueKind.String => "string",
                JsonValueKind.Number => "number",
                JsonValueKind.True or JsonValueKind.False => "bool",
                _ => "",
            };
            if (doc.RootElement.ValueKind == JsonValueKind.Null)
            {
                return [];
            }
            throw new RunscException($"json: cannot unmarshal {kind} into Go value of type map[string]interface {{}}");
        }
        return (Dictionary<string, object?>)Decode(doc.RootElement)!;
    }

    private static object? Decode(JsonElement e) => e.ValueKind switch
    {
        JsonValueKind.Object => e.EnumerateObject().Aggregate(new Dictionary<string, object?>(StringComparer.Ordinal), (d, p) =>
        {
            d[p.Name] = Decode(p.Value);
            return d;
        }),
        JsonValueKind.Array => e.EnumerateArray().Select(Decode).ToList(),
        JsonValueKind.String => e.GetString(),
        JsonValueKind.Number => e.GetDouble(),
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        _ => null,
    };

    /// <summary>json.MarshalIndent(v, "", indent).</summary>
    public static byte[] MarshalIndent(object? v, string indent)
    {
        var sb = new StringBuilder();
        Append(sb, v, indent, 0);
        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    private static void Newline(StringBuilder sb, string indent, int depth)
    {
        sb.Append('\n');
        for (int i = 0; i < depth; i++)
        {
            sb.Append(indent);
        }
    }

    private static void Append(StringBuilder sb, object? v, string indent, int depth)
    {
        switch (v)
        {
            case null:
                sb.Append("null");
                break;
            case bool b:
                sb.Append(b ? "true" : "false");
                break;
            case string s:
                GoText.AppendJsonString(sb, s);
                break;
            case double d:
                sb.Append(FormatFloat(d));
                break;
            case List<object?> list:
                if (list.Count == 0)
                {
                    sb.Append("[]");
                    break;
                }
                sb.Append('[');
                for (int i = 0; i < list.Count; i++)
                {
                    if (i > 0)
                    {
                        sb.Append(',');
                    }
                    Newline(sb, indent, depth + 1);
                    Append(sb, list[i], indent, depth + 1);
                }
                Newline(sb, indent, depth);
                sb.Append(']');
                break;
            case Dictionary<string, object?> map:
            {
                var keys = new List<string>(map.Keys);
                keys.Sort(GoText.CompareUtf8);
                AppendObject(sb, keys.Select(k => (k, map[k])).ToList(), indent, depth);
                break;
            }
            case Struct st:
                AppendObject(sb, st.Fields, indent, depth);
                break;
            default:
                throw new ArgumentException($"not a JSON value: {v.GetType()}", nameof(v));
        }
    }

    private static void AppendObject(StringBuilder sb, List<(string Name, object? Value)> fields, string indent, int depth)
    {
        if (fields.Count == 0)
        {
            sb.Append("{}");
            return;
        }
        sb.Append('{');
        for (int i = 0; i < fields.Count; i++)
        {
            if (i > 0)
            {
                sb.Append(',');
            }
            Newline(sb, indent, depth + 1);
            GoText.AppendJsonString(sb, fields[i].Name);
            sb.Append(": ");
            Append(sb, fields[i].Value, indent, depth + 1);
        }
        Newline(sb, indent, depth);
        sb.Append('}');
    }

    // encoding/json's float64 format: 'f', or 'e' with a short exponent for
    // very small or large magnitudes.
    private static string FormatFloat(double f)
    {
        double abs = Math.Abs(f);
        char fmt = 'f';
        if (abs != 0 && (abs < 1e-6 || abs >= 1e21))
        {
            fmt = 'e';
        }
        string s = GoText.FormatFloat(f, fmt, 64);
        if (fmt == 'e')
        {
            int n = s.Length;
            if (n >= 4 && s[n - 4] == 'e' && s[n - 3] == '-' && s[n - 2] == '0')
            {
                s = s[..(n - 2)] + s[(n - 1)..];
            }
        }
        return s;
    }
}
