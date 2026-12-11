using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Gvx.Runsc;
using Gvx.Runsc.Specutils;
using Gvx.Sentry.Devices.Nvproxy.Nvconf;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Specs;
using SpecProcess = Gvx.Specs.Process;
using UverbsSpec = Gvx.Rdma.UverbsSpec;

namespace Gvx.Tests;

/// <summary>Differential tests for runsc/specutils and the spec types (oracle/golden_specutils.go).</summary>
public partial class SpecutilsGoldenTests
{
    // The oracle runs with this XDG_RUNTIME_DIR, which the default --root reads.
    public SpecutilsGoldenTests() => Environment.SetEnvironmentVariable("XDG_RUNTIME_DIR", "/run/user/4242");

    [GeneratedRegex(@"\)\(0x[0-9a-f]+\)")]
    private static partial Regex SharpAddr();

    [GeneratedRegex("0x[0-9a-f]+")]
    private static partial Regex PlusAddr();

    // Pointer addresses of %#v text, as the oracle replaces them.
    private static string Norm(string s) => SharpAddr().Replace(s, ")(0xADDR)");

    // Pointer addresses of %v and %+v text, where no other hex numbers appear.
    private static string NormPlus(string s) => PlusAddr().Replace(s, "0xADDR");

    private static IEnumerable<JsonElement> Cases(string file)
    {
        foreach (string line in Golden.Lines("specutils", file))
        {
            yield return JsonDocument.Parse(line).RootElement;
        }
    }

    private static string Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";

    private static bool Bool(JsonElement e, string name) => e.GetProperty(name).GetBoolean();

    private static List<string>? StrList(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.Array ? [.. v.EnumerateArray().Select(x => x.GetString()!)] : null;

    private static string Utf8(byte[] b) => Encoding.UTF8.GetString(b);

    private static Spec ParseSpec(string js)
    {
        var s = new Spec();
        Assert.Null(SpecJson.Unmarshal(Encoding.UTF8.GetBytes(js), s));
        return s;
    }

    private static T Parse<T>(string js)
        where T : GoStruct, new()
    {
        var v = new T();
        Assert.Null(SpecJson.Unmarshal(Encoding.UTF8.GetBytes(js), v));
        return v;
    }

    internal static Config NewConf(List<string>? args)
    {
        var fs = new FlagSet("runsc", ErrorHandling.ContinueOnError);
        fs.SetOutput(TextWriter.Null);
        Config.RegisterFlags(fs);
        Assert.Null(fs.Parse([.. args ?? []]));
        return Config.NewFromFlags(fs);
    }

    private static string Err(Action a)
    {
        try
        {
            a();
            return "";
        }
        catch (RunscException e)
        {
            return Norm(e.Message);
        }
    }

    private static string B(bool b) => b ? "true" : "false";

    private static string Json(GoStruct? v) => Utf8(SpecJson.Marshal(v));

    private static string JsonStrings(List<string>? l)
    {
        if (l is null)
        {
            return "null";
        }
        var sb = new StringBuilder("[");
        for (int i = 0; i < l.Count; i++)
        {
            if (i > 0)
            {
                sb.Append(',');
            }
            GoText.AppendJsonString(sb, l[i]);
        }
        return sb.Append(']').ToString();
    }

    private static List<string>? Sorted(List<string>? l)
    {
        if (l is null)
        {
            return null;
        }
        List<string> c = [.. l];
        c.Sort(StringComparer.Ordinal);
        return c;
    }

    [Fact]
    public void SpecJsonMatchesGo()
    {
        foreach (JsonElement c in Cases("json.txt"))
        {
            string input = Str(c, "in");
            byte[] data = Encoding.UTF8.GetBytes(input);
            var s = new Spec();
            Assert.Equal(Str(c, "err"), Norm(SpecJson.Unmarshal(data, s) ?? ""));
            Assert.Equal(Str(c, "out"), Json(s));
            Assert.Equal(Str(c, "indent"), Utf8(SpecJson.MarshalIndent(s, "", "  ")));
            var s2 = new Spec();
            Assert.Equal(Str(c, "strict_err"), Norm(SpecJson.DecodeStrict(data, s2) ?? ""));
            Assert.Equal(Str(c, "strict_out"), Json(s2));
            Assert.Equal(Str(c, "sharp_v"), Norm(GoSyntax.Of(s)));
            Assert.Equal(Str(c, "plus_v"), NormPlus(GoSyntax.PlusVPtr(s)));
            Assert.Equal(Str(c, "process_v"), s.Process is null ? "" : NormPlus(GoSyntax.VPtr(s.Process)));
            var again = new Spec();
            SpecJson.Unmarshal(SpecJson.Marshal(s), again);
            Assert.Equal(Bool(c, "deep_eq_copy"), s.DeepEquals(again));
            Assert.Equal(Bool(c, "deep_eq_empty"), s.DeepEquals(new Spec()));
            Assert.Equal(Json(s), Json(s.DeepCopy<Spec>()));
        }
    }

    [Fact]
    public void FuncsMatchGo()
    {
        foreach (JsonElement c in Cases("funcs.txt"))
        {
            string fn = Str(c, "fn");
            List<string>? args = StrList(c, "args");
            string spec = Str(c, "spec");
            List<string>? conf = StrList(c, "conf");
            string want = Str(c, "out");
            string wantErr = Str(c, "err");
            string got = "", gotErr = "";
            switch (fn)
            {
                case "OptionsToFlags":
                    got = Specutils.OptionsToFlags(args).ToString(System.Globalization.CultureInfo.InvariantCulture);
                    break;
                case "PropOptionsToFlags":
                    got = Specutils.PropOptionsToFlags(args).ToString(System.Globalization.CultureInfo.InvariantCulture);
                    break;
                case "IsReadonlyMount":
                    got = B(Specutils.IsReadonlyMount(args));
                    break;
                case "FilterMountOptions":
                    got = JsonStrings(Specutils.FilterMountOptions(args));
                    break;
                case "ValidateMountOptions":
                    gotErr = Err(() => Specutils.ValidateMountOptions(args));
                    break;
                case "KnownMountOptions":
                    got = JsonStrings(Specutils.KnownMountOptions());
                    break;
                case "KnownNamespaces":
                    got = JsonStrings(Specutils.KnownNamespaces());
                    break;
                case "Features":
                {
                    Features feat = Specutils.Features().Copy<Features>();
                    LinuxFeatures linux = feat.Linux!.Copy<LinuxFeatures>();
                    linux.Capabilities = Sorted(linux.Capabilities);
                    feat.Linux = linux;
                    got = Utf8(SpecJson.MarshalIndent(feat, "", "  "));
                    break;
                }
                case "GoferMountConf.Set":
                {
                    var g = new GoferMountConf();
                    string? err = g.Set(args![0]);
                    gotErr = err ?? "";
                    if (err is null)
                    {
                        string js = JsonSerializer.Serialize(g);
                        got = $"{g} {js} {B(g.IsFilestorePresent())} {B(g.IsSelfBacked())} {B(g.ShouldUseOverlayfs())} {B(g.ShouldUseTmpfs())} {B(g.ShouldUseLisafs())} {B(g.ShouldUseErofs())}";
                    }
                    break;
                }
                case "GoferMountConfFlags.Set":
                {
                    var g = new GoferMountConfFlags();
                    gotErr = g.Set(args![0])?.Message ?? "";
                    got = g.String();
                    break;
                }
                case "MountPredicates":
                {
                    Mount m = Parse<Mount>(spec);
                    got = $"{B(Specutils.IsGoferMount(m))} {B(Specutils.IsErofsMount(m))} {B(Specutils.HasMountConfig(m))} {B(Specutils.IsIDMappedMount(m))}";
                    break;
                }
                case "ChangeMountType":
                {
                    Mount m = Parse<Mount>(spec);
                    bool changed = Specutils.ChangeMountType(m, args![0]);
                    got = $"{B(changed)} {Json(m)}";
                    break;
                }
                case "MaybeConvertToBindMount":
                {
                    Mount m = Parse<Mount>(spec);
                    Specutils.MaybeConvertToBindMount(m);
                    got = Json(m);
                    break;
                }
                case "Capabilities":
                {
                    LinuxCapabilities? lc = spec == "null" ? null : Parse<LinuxCapabilities>(spec);
                    try
                    {
                        TaskCapabilities tc = Specutils.Capabilities(args![0] == "true", lc);
                        got = $"{tc.BoundingCaps.Value} {tc.EffectiveCaps.Value} {tc.InheritableCaps.Value} {tc.PermittedCaps.Value} {tc.AmbientCaps.Value}";
                    }
                    catch (RunscException e)
                    {
                        gotErr = e.Message;
                    }
                    break;
                }
                case "AllCapabilities":
                    got = JsonStrings(Sorted(Specutils.AllCapabilities().Bounding));
                    break;
                case "AllCapabilitiesSet":
                    got = Specutils.AllCapabilitiesSet().Value.ToString(System.Globalization.CultureInfo.InvariantCulture);
                    break;
                case "MergeCapabilities":
                {
                    var a = new LinuxCapabilities { Bounding = ["A", "B"], Effective = ["A"], Ambient = ["X", "X"] };
                    var b = new LinuxCapabilities { Bounding = ["B", "C"], Inheritable = ["I"], Ambient = ["X"] };
                    LinuxCapabilities m = Specutils.MergeCapabilities(a, b);
                    m.Bounding = Sorted(m.Bounding);
                    m.Effective = Sorted(m.Effective);
                    m.Inheritable = Sorted(m.Inheritable);
                    m.Permitted = Sorted(m.Permitted);
                    m.Ambient = Sorted(m.Ambient);
                    got = Json(m);
                    break;
                }
                case "DropCapability":
                {
                    var d = new LinuxCapabilities { Bounding = ["A", "B", "A"], Effective = ["A"], Inheritable = ["B"] };
                    Specutils.DropCapability(d, "A");
                    got = GoSyntax.Of(d);
                    break;
                }
                case "EnvVar":
                {
                    List<string>? env = args!.Count > 1 ? args.Skip(1).ToList() : null;
                    bool ok = Specutils.EnvVar(env, args[0], out string v);
                    got = $"{GoText.Quote(v)} {B(ok)}";
                    break;
                }
                case "ResolveEnvs":
                    try
                    {
                        got = JsonStrings(Sorted(Specutils.ResolveEnvs(args, ["Z=9"])));
                    }
                    catch (RunscException e)
                    {
                        got = "null";
                        gotErr = e.Message;
                    }
                    break;
                case "FaqErrorMsg":
                    got = Specutils.FaqErrorMsg("anchor", "msg");
                    break;
                case "Annotations":
                {
                    Spec s = ParseSpec(spec);
                    bool ok = Specutils.SandboxID(s, out string id);
                    string pn = "";
                    gotErr = Err(() => pn = Specutils.ProductName(s));
                    got = $"{(int)Specutils.SpecContainerType(s)} {B(Specutils.IsRootContainer(s))} {GoText.Quote(id)} {B(ok)} {GoText.Quote(Specutils.ContainerName(s))} {GoText.Quote(Specutils.RootfsTarUpperPath(s))} {GoText.Quote(pn)} {B(Specutils.AnnotationToBool(s, Specutils.AnnotationTPU))} {B(Specutils.AnnotationToBool(s, Specutils.AnnotationNVProxy))}";
                    break;
                }
                case "IsProcFDPath":
                    got = B(Specutils.IsProcFDPath(args![0]));
                    break;
                case "IsDebugCommand":
                {
                    Config cf = NewConf(conf);
                    got = string.Join(' ', new[] { "boot", "create", "start", "events", "gofer" }.Select(cmd => B(Specutils.IsDebugCommand(cf, cmd))));
                    break;
                }
                case "Devices":
                {
                    Spec s = ParseSpec(spec);
                    Config cf = NewConf(conf);
                    string nvd = "", nvdErr = "", capsErr = "";
                    DriverCaps caps = default;
                    nvdErr = Err(() => nvd = Specutils.ParseNvidiaVisibleDevices(s, cf));
                    capsErr = Err(() => caps = Specutils.NVProxyDriverCapsFromEnv(s, cf));
                    got = $"{B(Specutils.NVProxyEnabled(s, cf))} {B(Specutils.GPUFunctionalityRequested(s, cf))} {B(Specutils.GPUFunctionalityRequestedViaHook(s, cf))} {B(Specutils.TPUProxyEnabled(s, cf))} {B(Specutils.TPUFunctionalityRequested(s, cf))} {B(Specutils.RDMAEnabled(s, cf))} {GoText.Quote(nvd)} {caps.Value} {B(Specutils.IsLegacyCudaImage(s))}";
                    gotErr = nvdErr + "|" + capsErr;
                    break;
                }
                case "UverbsDevicesInSpec":
                {
                    List<UverbsSpec>? u = Specutils.UverbsDevicesInSpec(ParseSpec(spec));
                    got = u is null ? "null" : "[" + string.Join(',', u.Select(x => $"{{\"Name\":{JsonStrings([x.Name])[1..^1]},\"Major\":{x.Major},\"Minor\":{x.Minor}}}")) + "]";
                    break;
                }
                case "NVProxyDriverCapsAllowed":
                {
                    DriverCaps caps = default;
                    gotErr = Err(() => caps = Specutils.NVProxyDriverCapsAllowed(NewConf(conf)));
                    got = $"{caps.Value} {caps}";
                    break;
                }
                case "DevicePredicates":
                {
                    var d = new LinuxDevice { Path = args![0] };
                    got = $"{B(Specutils.VFIOFunctionalityRequested(d))} {B(Specutils.AcceleratorFunctionalityRequested(d))}";
                    break;
                }
                case "TestName":
                    got = Specutils.TestName(NewConf(conf), ParseSpec("""{"process":{"env":["TEST_NAME=mytest","X=1"]}}"""));
                    break;
                case "LogFileOpts.Build":
                {
                    var opts = new LogFileOpts { SandboxID = "sb", CID = "cid", Command = "boot", Test = "t1", Timestamp = new DateTime(2024, 3, 5, 7, 8, 9, DateTimeKind.Utc).AddTicks(1234567) };
                    got = opts.Build(args![0]);
                    break;
                }
                case "GetNS":
                {
                    Spec s = ParseSpec("""{"linux":{"namespaces":[{"type":"pid"},{"type":"uts","path":"/proc/1/ns/uts"}]}}""");
                    bool ok = Specutils.GetNS(args![0], s, out LinuxNamespace ns);
                    got = $"{B(ok)} {Json(ns)}";
                    break;
                }
                default:
                    Assert.Fail("unknown fn " + fn);
                    break;
            }
            Assert.True(want == got, $"{fn} {spec} {string.Join(' ', args ?? [])} {string.Join(' ', conf ?? [])}\nwant {want}\ngot  {got}");
            Assert.True(wantErr == gotErr, $"{fn} {spec} {string.Join(' ', args ?? [])}\nwant err {wantErr}\ngot  err {gotErr}");
        }
    }

    [Fact]
    public void ValidateSpecMatchesGo()
    {
        foreach (JsonElement c in Cases("validate.txt"))
        {
            Spec s = ParseSpec(Str(c, "spec"));
            Config conf = NewConf(StrList(c, "conf"));
            bool noRoot = StrList(c, "args")![0] == "true";
            Assert.Equal(Str(c, "err"), NormPlus(Err(() => Specutils.ValidateSpec(s, conf, noRoot))));
        }
    }

    [Fact]
    public void ReadSpecFromFileMatchesGo()
    {
        string dir = Directory.CreateTempSubdirectory("gvx-specutils-").FullName;
        try
        {
            int i = 0;
            foreach (JsonElement c in Cases("readspec.txt"))
            {
                string p = Path.Combine(dir, $"config{i++}.json");
                File.WriteAllText(p, Str(c, "spec"));
                using var f = new FileStream(p, FileMode.Open, FileAccess.Read);
                f.Seek(3, SeekOrigin.Begin);
                string got = "";
                string err = Err(() => got = Json(Specutils.ReadSpecFromFile("/bundle/dir", f, "config.json", new SpecOpts { Conf = NewConf(null) })));
                Assert.Equal(Str(c, "out"), got + " " + f.Position.ToString(System.Globalization.CultureInfo.InvariantCulture));
                Assert.Equal(Str(c, "err"), NormPlus(err));
            }
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void FixConfigMatchesGo()
    {
        lock (CommandLineLock.Instance)
        {
            RegisterCommandLine();
            foreach (JsonElement c in Cases("fixconfig.txt"))
            {
                ResetCommandLine();
                Config conf = NewConf(StrList(c, "conf"));
                var ann = JsonSerializer.Deserialize<Dictionary<string, string>>(Str(c, "spec"));
                var spec = new Spec { Annotations = ann };
                string err = Err(() => Specutils.FixConfig(conf, spec));
                string got = "";
                if (err.Length == 0)
                {
                    string[] f = conf.ToFlags();
                    Array.Sort(f, StringComparer.Ordinal);
                    got = string.Join(' ', f);
                }
                Assert.Equal(Str(c, "out"), got);
                Assert.Equal(Str(c, "err"), err);
            }
            ResetCommandLine();
        }
    }

    private static bool s_registered;

    private static void RegisterCommandLine()
    {
        if (!s_registered)
        {
            Config.RegisterFlags(Flag.CommandLine);
            s_registered = true;
        }
    }

    private static void ResetCommandLine() =>
        Flag.CommandLine.VisitAll(f => Assert.Null(f.Value.Set(f.DefValue)));

    [Fact]
    public void RestoreMatchesGo()
    {
        foreach (JsonElement c in Cases("restore.txt"))
        {
            if (c.TryGetProperty("fn", out JsonElement fnEl))
            {
                string fn = fnEl.GetString()!;
                if (fn == "ConvertSpecsToString")
                {
                    Spec b = ParseSpec(Cases("restore.txt").First().GetProperty("old").GetString()!);
                    var m = new Dictionary<string, Spec?> { ["b"] = b, ["a"] = null, ["c"] = new Spec { Version = "x" } };
                    Assert.Equal(Str(c, "out"), Specutils.ConvertSpecsToString(m));
                }
                else
                {
                    string input = StrList(c, "args")![0];
                    string got = "";
                    string err = Err(() =>
                    {
                        Dictionary<string, Spec?>? m = Specutils.GetSpecsFromString(input);
                        got = m is null ? "null" : Specutils.ConvertSpecsToString(m);
                    });
                    Assert.Equal(Str(c, "err"), err);
                    Assert.Equal(Str(c, "out"), err.Length == 0 ? got : "");
                }
                continue;
            }
            string policy = Str(c, "policy");
            Spec oldSpec = ParseSpec(Str(c, "old"));
            Spec newSpec = ParseSpec(Str(c, "new"));
            if (policy == "enforce-missing")
            {
                string merr = Err(() => Specutils.RestoreValidateSpec(
                    new Dictionary<string, Spec?> { ["a"] = oldSpec }, new Dictionary<string, Spec?> { ["b"] = newSpec }, NewConf(null)));
                Assert.Equal(Str(c, "err"), merr);
                continue;
            }
            Config conf = NewConf(["--restore-spec-validation=" + policy]);
            string e = Err(() => Specutils.RestoreValidateSpec(
                new Dictionary<string, Spec?> { ["c"] = oldSpec }, new Dictionary<string, Spec?> { ["c"] = newSpec }, conf));
            Assert.True(Str(c, "err") == e, $"{policy} {Str(c, "new")}\nwant {Str(c, "err")}\ngot  {e}");
            // Validation edits the Root of the checkpointed spec, as in Go.
            Assert.Equal(Str(c, "old_out"), Json(oldSpec));
        }
    }

    [Fact]
    public void MountsMatchGo()
    {
        foreach (JsonElement c in Cases("mounts.txt"))
        {
            string fn = Str(c, "fn");
            List<string> args = StrList(c, "args")!;
            List<ResolvedMount>? mounts = null;
            string err = Err(() => mounts = Specutils.ReadMounts(new MemoryStream(Encoding.UTF8.GetBytes(args[0]))));
            if (fn == "ReadMounts")
            {
                Assert.Equal(Str(c, "err"), err);
                Assert.Equal(Str(c, "out"), err.Length == 0 ? Utf8(SpecJson.MarshalList(mounts)) : "");
                continue;
            }
            int n = int.Parse(args[1], System.Globalization.CultureInfo.InvariantCulture);
            var confs = Enumerable.Range(0, n).Select(_ => new GoferMountConf { Lower = GoferMountConfLowerType.Lisafs, Upper = GoferMountConfUpperType.SelfOverlay }).ToList();
            var spec = new Spec { Mounts = [new Mount { Destination = "/old" }] };
            string aerr = Err(() => Specutils.ApplyResolvedMounts(spec, confs, mounts));
            Assert.Equal(Str(c, "err"), aerr);
            Assert.Equal(Str(c, "out"), Json(spec) + " " + JsonSerializer.Serialize(confs));
        }
    }

    [Fact]
    public void HooksMatchGo()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "the hook fixtures run /bin/sh and use POSIX absolute paths");
        var state = new SpecState
        {
            Version = "1.2.1",
            ID = "cid",
            Status = SpecsGo.StateCreated,
            Pid = 42,
            Bundle = "/b<&>",
            Annotations = new() { ["z"] = "1", ["a"] = "2" },
        };
        foreach (JsonElement c in Cases("hooks.txt"))
        {
            Hook h = Parse<Hook>(Str(c, "spec"));
            Assert.Equal(Str(c, "err"), Err(() => Specutils.ExecuteHooks([h], state)));
        }
    }

    [Fact]
    public void MarshalSharesNothingWithDeepCopy()
    {
        Spec s = ParseSpec("""{"process":{"args":["a"]},"annotations":{"k":"v"}}""");
        Spec c = s.DeepCopy<Spec>();
        c.Process!.Args![0] = "b";
        c.Annotations!["k"] = "w";
        Assert.Equal("a", s.Process!.Args![0]);
        Assert.Equal("v", s.Annotations!["k"]);
        Spec shallow = s.Copy<Spec>();
        Assert.Same(s.Process, shallow.Process);
        SpecProcess p = s.Process.Copy<SpecProcess>();
        Assert.NotSame(s.Process.User, p.User);
    }
}

/// <summary>Serializes tests that change runsc's global command line.</summary>
internal sealed class CommandLineLock
{
    public static readonly object Instance = new();
}
