using System.Globalization;
using System.Text.Json;
using Gvx.Refs;
using Gvx.Runsc;

namespace Gvx.Tests;

/// <summary>Differential tests for runsc/config (oracle/golden_runscconfig.go).</summary>
public class RunscConfigGoldenTests
{
    // The oracle runs with this XDG_RUNTIME_DIR, which DefaultRootDir reads.
    private const string XdgRuntimeDir = "/run/user/4242";

    public RunscConfigGoldenTests() => Environment.SetEnvironmentVariable("XDG_RUNTIME_DIR", XdgRuntimeDir);

    private static IEnumerable<JsonElement> Cases(string file)
    {
        foreach (string line in Golden.Lines("runscconfig", file))
        {
            yield return JsonDocument.Parse(line).RootElement;
        }
    }

    private static string Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";

    private static string[] StrArray(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.Array
            ? [.. v.EnumerateArray().Select(x => x.GetString()!)]
            : [];

    private static FlagSet NewFlagSet()
    {
        var fs = new FlagSet("runsc", ErrorHandling.ContinueOnError);
        fs.SetOutput(TextWriter.Null);
        Config.RegisterFlags(fs);
        return fs;
    }

    private static string B(bool b) => b ? "true" : "false";

    private static string Panic(Func<string> f)
    {
        try
        {
            return f();
        }
        catch (InvalidOperationException e)
        {
            return "panic: " + e.Message;
        }
    }

    private static string[] SortedFlags(Config c)
    {
        string[] f = c.ToFlags();
        Array.Sort(f, StringComparer.Ordinal);
        return f;
    }

    private static Dictionary<string, string> Derived(Config c)
    {
        var m = new Dictionary<string, string>
        {
            ["SharedRoot"] = c.SharedRoot(),
            ["UseNetworkProxy"] = B(c.UseNetworkProxy()),
            ["DeviceKVM"] = c.PlatformDeviceFor("kvm"),
            ["DeviceSystrap"] = c.PlatformDeviceFor("systrap"),
            ["HostUDS.Open"] = B(c.HostUDS.AllowOpen()),
            ["HostUDS.Create"] = B(c.HostUDS.AllowCreate()),
            ["CreationImplicit"] = B(c.SandboxCreationCPUPolicy.Implicit()),
            ["GetHostUDS"] = Panic(() => c.GetHostUDS().String()),
            ["GetOverlay2"] = Panic(() => c.GetOverlay2().String()),
        };
        (StateEnginePolicy se, bool ok) = c.CLIStateEngine();
        if (ok)
        {
            m["CLIStateEngine"] = se.String();
        }
        foreach (string n in new[] { "debug", "root", "state-engine", "network" })
        {
            m["Explicit." + n] = B(c.IsFlagExplicitlySet(n));
        }
        return m;
    }

    private static void CheckConfig(JsonElement want, Config c, string label)
    {
        Assert.Equal(StrArray(want, "dump"), c.Dump());
        Assert.Equal(StrArray(want, "to_flags"), SortedFlags(c));
        if (want.TryGetProperty("derived", out JsonElement d))
        {
            var exp = d.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!);
            Assert.True(exp.OrderBy(kv => kv.Key, StringComparer.Ordinal).SequenceEqual(Derived(c).OrderBy(kv => kv.Key, StringComparer.Ordinal)), label);
        }
    }

    private static (Config? Conf, FlagSet Fs, string ParseError, string ConfigError) Parse(string[] args)
    {
        FlagSet fs = NewFlagSet();
        if (fs.Parse(args) is { } perr)
        {
            return (null, fs, perr.Message, "");
        }
        try
        {
            return (Config.NewFromFlags(fs), fs, "", "");
        }
        catch (ConfigException e)
        {
            return (null, fs, "", e.Message);
        }
    }

    [Fact]
    public void ParseMatchesGo()
    {
        int n = 0;
        foreach (JsonElement want in Cases("parse.txt"))
        {
            string[] args = StrArray(want, "args");
            string label = string.Join(' ', args);
            (Config? conf, _, string perr, string cerr) = Parse(args);
            Assert.True(Str(want, "parse_error") == perr, $"{label}: parse error {perr}");
            Assert.True(Str(want, "config_error") == cerr, $"{label}: config error {cerr}");
            if (conf is not null)
            {
                CheckConfig(want, conf, label);
            }
            n++;
        }
        Assert.True(n > 100);
    }

    [Fact]
    public void LiteralConfigsMatchGo()
    {
        Config[] configs =
        [
            new Config(),
            new Config { RootDir = "/lit", Debug = true, NumNetworkChannels = 1, Platform = "systrap", HostUDS = HostUDS.Create },
        ];
        int i = 0;
        foreach (JsonElement want in Cases("literal.txt"))
        {
            Config c = configs[i++];
            CheckConfig(want, c, "literal " + i);
            string err = "";
            try
            {
                c.Validate();
            }
            catch (ConfigException e)
            {
                err = e.Message;
            }
            Assert.Equal(Str(want, "config_error"), err);
        }
        Assert.Equal(2, i);
    }

    [Fact]
    public void OverridesMatchGo()
    {
        foreach (JsonElement want in Cases("override.txt"))
        {
            (Config? conf, FlagSet fs, _, _) = Parse(StrArray(want, "args"));
            Assert.NotNull(conf);
            foreach (JsonElement step in want.GetProperty("steps").EnumerateArray())
            {
                string err = "";
                try
                {
                    conf.Override(fs, Str(step, "name"), Str(step, "value"), step.GetProperty("force").GetBoolean());
                }
                catch (ConfigException e)
                {
                    err = e.Message;
                }
                Assert.Equal(Str(step, "error"), err);
            }
            string verr = "";
            try
            {
                conf.Validate();
            }
            catch (ConfigException e)
            {
                verr = e.Message;
            }
            Assert.Equal(Str(want, "validate"), verr);
            CheckConfig(want, conf, "override");
        }
    }

    [Fact]
    public void BundlesMatchGo()
    {
        foreach (JsonElement want in Cases("bundles.txt"))
        {
            string[] bundles = StrArray(want, "bundles");
            if (bundles.Length == 1 && bundles[0].StartsWith("validate:", StringComparison.Ordinal))
            {
                string kv = bundles[0]["validate:".Length..];
                int eq = kv.IndexOf('=');
                var b = new Bundle { [kv[..eq]] = kv[(eq + 1)..] };
                string berr = "";
                try
                {
                    b.Validate();
                }
                catch (ConfigException e)
                {
                    berr = e.Message;
                }
                Assert.Equal(Str(want, "error"), berr);
                continue;
            }
            (Config? conf, FlagSet fs, _, _) = Parse(StrArray(want, "args"));
            Assert.NotNull(conf);
            string err = "";
            try
            {
                conf.ApplyBundles(fs, bundles);
            }
            catch (ConfigException e)
            {
                err = e.Message;
            }
            Assert.Equal(Str(want, "error"), err);
            string verr = "";
            try
            {
                conf.Validate();
            }
            catch (ConfigException e)
            {
                verr = e.Message;
            }
            Assert.Equal(Str(want, "validate"), verr);
            CheckConfig(want, conf, "bundle");
        }
    }

    [Fact]
    public void DeprecatedWarningsMatchGo()
    {
        foreach (JsonElement want in Cases("deprecated.txt"))
        {
            FlagSet fs = NewFlagSet();
            Assert.Null(fs.Parse(StrArray(want, "args")));
            var w = new StringWriter { NewLine = "\n" };
            Config.WarnOnDeprecatedFlagUsage(fs, w);
            Assert.Equal(StrArray(want, "dump")[0], w.ToString());
        }
    }

    [Fact]
    public void FlagsMatchGo()
    {
        var got = new List<string>();
        NewFlagSet().VisitAll(f => got.Add(JsonSerializer.Serialize(new[] { f.Name, f.DefValue, f.Usage, B(Config.IsFlagSafeToOverride(f.Name)) })));
        string[] want = Golden.Lines("runscconfig", "flags.txt");
        Assert.Equal(want.Length, got.Count);
        for (int i = 0; i < want.Length; i++)
        {
            string[] w = JsonSerializer.Deserialize<string[]>(want[i])!;
            string[] g = JsonSerializer.Deserialize<string[]>(got[i])!;
            Assert.Equal(w, g);
        }
    }

    private static string Q(string? s) => GoText.Quote(s ?? "");

    private static string Value(string type, string input, out string error, out string extra)
    {
        error = "";
        extra = "";
        string? err;
        switch (type)
        {
            case "SandboxCPUPolicy":
            {
                SandboxCPUPolicy p = default;
                err = ConfigText.Set(input, ref p);
                extra = string.Create(CultureInfo.InvariantCulture,
                    $"enabled={B(p.Enabled())} implicit={B(p.Implicit())} q={p.Quota(100000, 100000)},{p.Quota(50000, 100000)},{p.Quota(0, 100000)},{p.Quota(1L << 50, 1000)},{p.Quota(250, 333)}");
                error = err ?? "";
                return p.String();
            }
            case "Overlay2":
            {
                Overlay2 o = default;
                err = ConfigText.Set(input, ref o);
                error = err ?? "";
                extra = $"enabled={B(o.Enabled())} root={Q(o.RootOverlayMedium().String())}/{Q(o.RootOverlaySize())} sub={Q(o.SubMountOverlayMedium().String())}/{Q(o.SubMountOverlaySize())} medium={Q(o.Medium().String())}";
                if (o.Medium().IsBackedByAnon())
                {
                    extra += " dir=" + o.Medium().HostFileDir();
                }
                return Panic(o.String);
            }
            case "XDP":
            {
                XDP x = default;
                error = ConfigText.Set(input, ref x) ?? "";
                extra = $"mode={(long)x.Mode} iface={Q(x.IfaceName)}";
                return x.String();
            }
            case "OverlayMedium":
            {
                error = OverlayMedium.TryParse(input, out OverlayMedium m) ?? "";
                extra = B(m.IsBackedByAnon());
                return m.String();
            }
            case "HostUDS":
            {
                HostUDS h = default;
                error = ConfigText.Set(input, ref h) ?? "";
                extra = $"{B(h.AllowOpen())},{B(h.AllowCreate())}";
                return h.String();
            }
            case "HostFifo":
            {
                HostFifo h = default;
                error = ConfigText.Set(input, ref h) ?? "";
                extra = B(h.AllowOpen());
                return h.String();
            }
            case "CharacterDevicePolicy":
            {
                CharacterDevicePolicy p = default;
                error = ConfigText.Set(input, ref p) ?? "";
                extra = B(p.AllowsPassthrough());
                return p.String();
            }
            case "NetgoferMode":
            {
                NetgoferMode n = default;
                error = ConfigText.Set(input, ref n) ?? "";
                extra = $"{B(n.Enabled())},{B(n.AllowLoopback())}";
                return n.String();
            }
            case "SidecarReleasePolicy":
            {
                SidecarReleasePolicy p = default;
                error = ConfigText.Set(input, ref p) ?? "";
                return p.String();
            }
            case "NetworkType":
            {
                NetworkType n = default;
                error = ConfigText.Set(input, ref n) ?? "";
                return n.String();
            }
            case "LeakMode":
            {
                LeakMode l = default;
                error = ConfigText.Set(input, ref l) ?? "";
                return l.String();
            }
            default:
                throw new InvalidOperationException(type);
        }
    }

    [Fact]
    public void ValueTypesMatchGo()
    {
        SandboxCPUPolicy[] defaults = [SandboxCPUPolicy.DefaultCreation, SandboxCPUPolicy.DefaultLifecycle, default];
        int di = 0;
        int n = 0;
        foreach (JsonElement want in Cases("values.txt"))
        {
            string type = Str(want, "type");
            string input = Str(want, "input");
            string label = type + " " + input;
            switch (type)
            {
                case "SandboxCPUPolicyDefault":
                {
                    SandboxCPUPolicy p = defaults[di++];
                    Assert.Equal(Str(want, "string"), p.String());
                    Assert.Equal(Str(want, "extra"), string.Create(CultureInfo.InvariantCulture,
                        $"enabled={B(p.Enabled())} implicit={B(p.Implicit())} q={p.Quota(100000, 100000)},{p.Quota(-5, 100000)},{p.Quota(long.MaxValue / 2, 1)}"));
                    break;
                }
                case "IsReleaseVersion":
                    Assert.True(Str(want, "string") == B(Config.IsReleaseVersion(input)), label);
                    break;
                default:
                {
                    string s = Value(type, input, out string error, out string extra);
                    Assert.True(Str(want, "error") == error, $"{label}: error {error}");
                    Assert.True(Str(want, "string") == s, $"{label}: string {s}");
                    Assert.True(Str(want, "extra") == extra, $"{label}: extra {extra}");
                    break;
                }
            }
            n++;
        }
        Assert.Equal(3, di);
        Assert.True(n > 80);
    }

    [Fact]
    public void MetricMetadataHasEveryKey()
    {
        var c = new Config { Platform = "systrap", Overlay2 = Overlay2.Default, DirectFS = true };
        Dictionary<string, string> m = c.MetricMetadata();
        Assert.Equal(Config.MetricMetadataKeys.Order(StringComparer.Ordinal), m.Keys.Order(StringComparer.Ordinal));
        Assert.Equal("directfs", m["fsmode"]);
        Assert.Equal("root:self", m["overlay"]);
        Assert.Equal("sandbox", m["network"]);
    }

    [Fact]
    public void GoPathMatchesGo()
    {
        Assert.Equal("/run/user/4242/runsc", GoPath.Join("/run/user/4242/", "runsc"));
        Assert.Equal("a/c", GoPath.Clean("a/b/../c/."));
        Assert.Equal("/", GoPath.Clean("/../.."));
        Assert.Equal("../..", GoPath.Clean("../../"));
        Assert.Equal(".", GoPath.Clean(""));
        Assert.Equal("", GoPath.Join("", ""));
        Assert.Equal("b", GoPath.Join("", "b"));
    }
}
