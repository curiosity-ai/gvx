// Port of pkg/shim/v1/runsc/options.go and state.go, with the subset of
// github.com/BurntSushi/toml that decodes the shim's config.toml.
//
// The TOML reader handles what the shim's options use: top-level keys with
// string, integer, and boolean values, and the runsc_config table of
// strings. Other tables and keys are ignored, as BurntSushi ignores
// undecoded keys. Type mismatches give BurntSushi's text; syntax errors give
// a shorter message of the same "toml: line N" form.

using System.Globalization;
using System.Text;
using Gvx.Errors;
using Gvx.Runsc;
using Gvx.Specs;

namespace Gvx.Shim.V1.Runsc;

/// <summary>The shim options from config.toml (Go: Options).</summary>
[GoName("runsc.Options")]
public sealed class Options : GoStruct
{
    /// <summary>The cgroup the shim should be in.</summary>
    [Json("shimCgroup")] public string ShimCgroup = "";

    /// <summary>The I/O pipes' uid.</summary>
    [Json("ioUid")] public uint IoUID;

    /// <summary>The I/O pipes' gid.</summary>
    [Json("ioGid")] public uint IoGID;

    /// <summary>The runsc binary name.</summary>
    [Json("binaryName")] public string BinaryName = "";

    /// <summary>The runsc root directory.</summary>
    [Json("root")] public string Root = "";

    /// <summary>The logging level.</summary>
    [Json("logLevel")] public string LogLevel = "";

    /// <summary>The log path; %ID% becomes the container id.</summary>
    [Json("logPath")] public string LogPath = "";

    /// <summary>Whether shim grouping is enabled.</summary>
    [Json("grouping")] public bool Grouping;

    /// <summary>Whether the hibernate server should start.</summary>
    [Json("enableHibernateServer")] public bool EnableHibernateServer;

    /// <summary>Every runsc flag, by name.</summary>
    [Json("runscConfig")] public Dictionary<string, string>? RunscConfig;

    /// <summary>Go's %+v of the options, as the shim logs them.</summary>
    public string PlusV()
    {
        var sb = new StringBuilder("{");
        sb.Append($"ShimCgroup:{ShimCgroup} IoUID:{IoUID} IoGID:{IoGID} BinaryName:{BinaryName} Root:{Root} LogLevel:{LogLevel} LogPath:{LogPath} Grouping:{(Grouping ? "true" : "false")} EnableHibernateServer:{(EnableHibernateServer ? "true" : "false")} RunscConfig:map[");
        if (RunscConfig is not null)
        {
            bool first = true;
            foreach (KeyValuePair<string, string> kv in RunscConfig.OrderBy(k => k.Key, StringComparer.Ordinal))
            {
                sb.Append(first ? "" : " ").Append(kv.Key).Append(':').Append(kv.Value);
                first = false;
            }
        }
        return sb.Append("]}").ToString();
    }

    /// <summary>The runtime options type (Go: optionsType).</summary>
    public const string OptionsType = "io.containerd.runsc.v1.options";

    /// <summary>The config files GetRuntimeOptions tries, in order.</summary>
    internal static string[] ShimConfigPaths = ["/run/containerd/runsc/config.toml", "/etc/containerd/runsc/config.toml", "config.toml"];

    /// <summary>
    /// Reads the first config.toml that exists; empty options when none does
    /// or it does not decode (Go: GetRuntimeOptions).
    /// </summary>
    public static Options GetRuntimeOptions()
    {
        var opts = new Options();
        string tomlPath = "";
        foreach (string path in ShimConfigPaths)
        {
            if (GoOs.TryStat(path, out _) == Errno.NOERRNO)
            {
                Gvx.Log.Debugf($"Found shim config file {GoText.Quote(path)}");
                tomlPath = path;
                break;
            }
        }
        if (tomlPath.Length == 0)
        {
            Gvx.Log.Debugf($"Failed to find shim config file");
            return opts;
        }
        try
        {
            DecodeFile(tomlPath, opts);
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            Gvx.Log.Debugf($"Failed to decode shim config file {GoText.Quote(tomlPath)}: {e.Message}");
        }
        return opts;
    }

    /// <summary>Decodes a TOML file into opts (Go: toml.DecodeFile). Throws Go's errors.</summary>
    public static void DecodeFile(string path, Options opts) => Decode(Encoding.UTF8.GetString(GoOs.ReadFile(path)), opts);

    /// <summary>Decodes TOML text into opts. Throws "toml: ..." errors.</summary>
    public static void Decode(string text, Options opts)
    {
        string table = "";
        string[] lines = text.Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            int lineNo = i + 1;
            string line = StripComment(lines[i]).Trim();
            if (line.Length == 0)
            {
                continue;
            }
            if (line.StartsWith('['))
            {
                if (!line.EndsWith(']') || line.StartsWith("[[", StringComparison.Ordinal))
                {
                    throw new RunscException($"toml: line {lineNo}: invalid table header {GoText.Quote(line)}");
                }
                table = UnquoteKey(line[1..^1].Trim());
                continue;
            }
            int eq = line.IndexOf('=');
            if (eq <= 0)
            {
                throw new RunscException($"toml: line {lineNo}: expected '=' after key {GoText.Quote(line)}");
            }
            string key = UnquoteKey(line[..eq].Trim());
            object value = ParseValue(line[(eq + 1)..].Trim(), lineNo);
            string full = table.Length == 0 ? key : table + "." + key;
            Assign(opts, table, key, value, full, lineNo);
        }
    }

    private static string StripComment(string line)
    {
        bool inStr = false;
        char q = '\0';
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (inStr)
            {
                if (c == '\\' && q == '"')
                {
                    i++;
                }
                else if (c == q)
                {
                    inStr = false;
                }
            }
            else if (c is '"' or '\'')
            {
                inStr = true;
                q = c;
            }
            else if (c == '#')
            {
                return line[..i];
            }
        }
        return line;
    }

    private static string UnquoteKey(string k) =>
        k.Length >= 2 && ((k[0] == '"' && k[^1] == '"') || (k[0] == '\'' && k[^1] == '\'')) ? k[1..^1] : k;

    private static object ParseValue(string v, int lineNo)
    {
        if (v.Length >= 2 && v[0] == '"' && v[^1] == '"')
        {
            var sb = new StringBuilder();
            for (int i = 1; i < v.Length - 1; i++)
            {
                char c = v[i];
                if (c != '\\')
                {
                    sb.Append(c);
                    continue;
                }
                i++;
                if (i >= v.Length - 1)
                {
                    throw new RunscException($"toml: line {lineNo}: invalid escape in string");
                }
                switch (v[i])
                {
                    case 'n': sb.Append('\n'); break;
                    case 't': sb.Append('\t'); break;
                    case 'r': sb.Append('\r'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case '"': sb.Append('"'); break;
                    case '\\': sb.Append('\\'); break;
                    case 'u' when i + 4 < v.Length:
                        sb.Append((char)int.Parse(v.AsSpan(i + 1, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                        i += 4;
                        break;
                    default:
                        throw new RunscException($"toml: line {lineNo}: invalid escape in string '\\{v[i]}'");
                }
            }
            return sb.ToString();
        }
        if (v.Length >= 2 && v[0] == '\'' && v[^1] == '\'')
        {
            return v[1..^1];
        }
        if (v is "true" or "false")
        {
            return v == "true";
        }
        if (long.TryParse(v.Replace("_", "", StringComparison.Ordinal), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long n))
        {
            return n;
        }
        if (double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out double d))
        {
            return d;
        }
        throw new RunscException($"toml: line {lineNo}: invalid value {GoText.Quote(v)}");
    }

    private static string TomlType(object v) => v switch
    {
        string => "string",
        bool => "bool",
        long => "integer",
        double => "float",
        _ => "unknown",
    };

    private static Exception Incompatible(int lineNo, string key, object v, string dest) =>
        new RunscException($"toml: line {lineNo} (last key {GoText.Quote(key)}): incompatible types: TOML value has type {TomlType(v)}; destination has type {dest}");

    private static void Assign(Options o, string table, string key, object v, string full, int lineNo)
    {
        if (table == "runsc_config")
        {
            if (v is not string s)
            {
                throw Incompatible(lineNo, full, v, "string");
            }
            o.RunscConfig ??= [];
            o.RunscConfig[key] = s;
            return;
        }
        if (table.Length != 0)
        {
            return;
        }
        switch (key)
        {
            case "shim_cgroup": o.ShimCgroup = Str(); break;
            case "binary_name": o.BinaryName = Str(); break;
            case "root": o.Root = Str(); break;
            case "log_level": o.LogLevel = Str(); break;
            case "log_path": o.LogPath = Str(); break;
            case "io_uid": o.IoUID = U32(); break;
            case "io_gid": o.IoGID = U32(); break;
            case "grouping": o.Grouping = Bool(); break;
            case "enable_hibernate_server": o.EnableHibernateServer = Bool(); break;
            case "runsc_config":
                throw Incompatible(lineNo, full, v, "map");
        }

        string Str() => v as string ?? throw Incompatible(lineNo, full, v, "string");

        bool Bool() => v is bool b ? b : throw Incompatible(lineNo, full, v, "bool");

        uint U32()
        {
            if (v is not long n)
            {
                throw Incompatible(lineNo, full, v, "integer");
            }
            if (n < 0 || n > uint.MaxValue)
            {
                throw new RunscException($"toml: line {lineNo} (last key {GoText.Quote(full)}): {n} is out of range for uint32");
            }
            return (uint)n;
        }
    }
}

/// <summary>The shim state saved in the bundle (Go: State).</summary>
[GoName("runsc.State")]
public sealed class State : GoStruct
{
    private const string Filename = "state.json";

    /// <summary>The full path of the mounted rootfs.</summary>
    [Json("rootfs")] public string Rootfs = "";

    /// <summary>The options loaded from config.toml.</summary>
    [Json("options")] public Options Options = new();

    /// <summary>Reads path/state.json (Go: Load). Throws Go's errors.</summary>
    public void Load(string path)
    {
        byte[] data = GoOs.ReadFile(GoPath.Join(path, Filename));
        if (SpecJson.Unmarshal(data, this) is { } err)
        {
            throw new RunscException(err);
        }
    }

    /// <summary>Writes path/state.json (Go: Save). Throws Go's errors.</summary>
    public void Save(string path) => GoOs.WriteFile(GoPath.Join(path, Filename), SpecJson.Marshal(this), 0x1A4 /* 0644 */);
}
