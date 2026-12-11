using System.Globalization;
using System.Text;
using System.Text.Json;
using Gvx.Runsc;
using Gvx.Runsc.Cgroup;
using Gvx.Specs;
using CgroupPkg = Gvx.Runsc.Cgroup.Cgroup;

namespace Gvx.Tests;

/// <summary>
/// Differential tests for runsc/cgroup (oracle/golden_cgroup.go). File
/// system cases run against a fixture tree in a temporary directory, never
/// the host's cgroups.
/// </summary>
public class CgroupGoldenTests
{
    private static IEnumerable<JsonElement> Cases(string op)
    {
        foreach (string line in Golden.Lines("cgroup", "cgroup.txt"))
        {
            JsonElement e = JsonDocument.Parse(line).RootElement;
            if (e.GetProperty("op").GetString() == op)
            {
                yield return e;
            }
        }
    }

    private static string Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";

    private static string[] Args(JsonElement e) =>
        e.TryGetProperty("args", out JsonElement v) ? [.. v.EnumerateArray().Select(x => x.GetString()!)] : [];

    private static string[]? Errs(JsonElement e) =>
        e.TryGetProperty("errs", out JsonElement v) ? [.. v.EnumerateArray().Select(x => x.GetString()!)] : null;

    private static string B(bool b) => b ? "true" : "false";

    private static string I(long v) => v.ToString(CultureInfo.InvariantCulture);

    private static string Err(Action a, string root = "")
    {
        try
        {
            a();
            return "";
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return root.Length == 0 ? e.Message : e.Message.Replace(root, "$ROOT", StringComparison.Ordinal);
        }
    }

    private static void CheckErr(JsonElement c, string got)
    {
        if (Errs(c) is { } errs)
        {
            Assert.Contains(got, errs);
            return;
        }
        Assert.Equal(Str(c, "err"), got);
    }

    private static LinuxResources? Res(string js)
    {
        if (js == "null")
        {
            return null;
        }
        var r = new LinuxResources();
        Assert.Null(SpecJson.Unmarshal(Encoding.UTF8.GetBytes(js), r));
        return r;
    }

    private static string SortedMap(Dictionary<string, string>? m) =>
        m is null ? "nil" : string.Join(' ', m.Keys.Order(StringComparer.Ordinal).Select(k => k + "=" + m[k]));

    [Fact]
    public void ParseCgroupRootMatchesGo()
    {
        foreach (JsonElement c in Cases("parseCgroupRoot"))
        {
            CgroupRootInfo info = CgroupPkg.ParseCgroupRoot(Args(c)[0]);
            Assert.Equal(Str(c, "out"), $"{info.Path} {B(info.NSDelegate)}");
        }
    }

    [Fact]
    public void LoadPathsHelperMatchesGo()
    {
        foreach (JsonElement c in Cases("loadPathsHelper"))
        {
            string[] a = Args(c);
            Dictionary<string, string>? paths = null;
            string err = Err(() => paths = CgroupPkg.LoadPathsHelper(a[0], a[1], a[2] == "true"));
            Assert.Equal(Str(c, "err"), err);
            Assert.Equal(Str(c, "out"), SortedMap(paths));
        }
    }

    [Fact]
    public void ParsersMatchGo()
    {
        foreach (string op in new[] { "countCpuset", "ParseCPUMax", "RangeToBits", "convertCPUShares", "convertMemorySwap", "convertBlkIO", "numToStr", "parseKeyValue", "LikelySystemdPath", "TransformSystemdPath", "expandSlice" })
        {
            foreach (JsonElement c in Cases(op))
            {
                string[] a = Args(c);
                string got = "", err = "";
                switch (op)
                {
                    case "countCpuset":
                    {
                        long n = 0;
                        err = Err(() => n = CgroupPkg.CountCpuset(a[0]));
                        got = I(n);
                        break;
                    }
                    case "ParseCPUMax":
                    {
                        (long q, long p) = (-1, -1);
                        err = Err(() => (q, p) = CgroupPkg.ParseCPUMax(a[0]));
                        got = $"{q} {p}";
                        break;
                    }
                    case "RangeToBits":
                    {
                        byte[] b = [];
                        err = Err(() => b = CgroupPkg.RangeToBits(a[0]));
                        got = Convert.ToHexStringLower(b);
                        break;
                    }
                    case "convertCPUShares":
                        got = CgroupPkg.ConvertCPUSharesToCgroupV2Value(ulong.Parse(a[0], CultureInfo.InvariantCulture)).ToString(CultureInfo.InvariantCulture);
                        break;
                    case "convertMemorySwap":
                    {
                        long r = 0;
                        err = Err(() => r = CgroupPkg.ConvertMemorySwapToCgroupV2Value(long.Parse(a[0], CultureInfo.InvariantCulture), long.Parse(a[1], CultureInfo.InvariantCulture)));
                        got = I(r);
                        break;
                    }
                    case "convertBlkIO":
                        got = CgroupPkg.ConvertBlkIOToIOWeightValue(ushort.Parse(a[0], CultureInfo.InvariantCulture)).ToString(CultureInfo.InvariantCulture);
                        break;
                    case "numToStr":
                        got = CgroupPkg.NumToStr(long.Parse(a[0], CultureInfo.InvariantCulture));
                        break;
                    case "parseKeyValue":
                    {
                        (string k, ulong v) = ("", 0);
                        err = Err(() => (k, v) = CgroupPkg.ParseKeyValue(a[0]));
                        got = $"{GoText.Quote(k)} {v}";
                        break;
                    }
                    case "LikelySystemdPath":
                        got = B(CgroupPkg.LikelySystemdPath(a[0]));
                        break;
                    case "TransformSystemdPath":
                        err = Err(() => got = CgroupPkg.TransformSystemdPath(a[0], "cid", a[1] == "true"));
                        break;
                    case "expandSlice":
                        got = CgroupSystemd.ExpandSlice(a[0]);
                        err = CgroupSystemd.ValidSlice(a[0])?.Message ?? "";
                        break;
                }
                Assert.True(Str(c, "out") == got, $"{op} {string.Join('|', a)}: want {Str(c, "out")} got {got}");
                Assert.True(Str(c, "err") == err, $"{op} {string.Join('|', a)}: want err {Str(c, "err")} got {err}");
            }
        }
    }

    private static List<DeviceRule>? Rules(string js)
    {
        Assert.Null(SpecJson.UnmarshalList(Encoding.UTF8.GetBytes(js), out List<DeviceRule>? rules));
        return rules;
    }

    [Fact]
    public void DevicesMatchGo()
    {
        foreach (JsonElement c in Cases("deviceFilter"))
        {
            List<DeviceRule>? rules = Rules(Args(c)[0]);
            string strs = string.Join('|', (rules ?? []).Select(r => r.ToString()));
            List<Insn> insns = [];
            string err = Err(() => insns = Devices.DeviceFilter(rules));
            string got = strs + " " + string.Join(' ', insns.Select(i => $"{i.Op},{i.Reg},{i.Off},{i.Imm}"));
            Assert.Equal(Str(c, "out"), got);
            Assert.Equal(Str(c, "err"), err);
        }
        var a = new List<DeviceRule> { new() { Type = "c", Major = 1, Minor = 3, Access = "rwm" }, new() { Type = "b", Major = 8, Minor = 0, Access = "r" } };
        var b = new List<DeviceRule>
        {
            new() { Type = "c", Major = 1, Minor = 3, Access = "rwm" },
            new() { Type = "c", Major = 1, Minor = 3, Access = "rw" },
            new() { Type = "b", Major = 8, Minor = 0, Access = "r" },
            new() { Type = "c", Major = 5, Minor = 1, Access = "m" },
        };
        string missing = string.Join(' ', new[] { Devices.MissingDeviceRules(a, b), Devices.MissingDeviceRules(null, a), Devices.MissingDeviceRules(a, null) }
            .Select(l => Encoding.UTF8.GetString(SpecJson.MarshalList(l))));
        Assert.Equal(Str(Cases("missingDeviceRules").Single(), "out"), missing);
        string state = Encoding.UTF8.GetString(SpecJson.Marshal(new DeviceState { Rules = a, Filter = 42 })) + " " + Encoding.UTF8.GetString(SpecJson.Marshal(new DeviceState()));
        Assert.Equal(Str(Cases("deviceState").Single(), "out"), state);
    }

    private static string PropsString(List<DbusProperty>? props)
    {
        if (props is null)
        {
            return "nil";
        }
        static string Value(object v) => v switch
        {
            ulong u => "uint64:" + u.ToString(CultureInfo.InvariantCulture),
            byte[] bytes => "[]uint8:[" + string.Join(' ', bytes) + "]",
            bool x => "bool:" + B(x),
            string s => "string:" + s,
            _ => throw new InvalidOperationException(v.GetType().Name),
        };
        return "[" + string.Join(' ', props.Select(p => p.Name + "=" + Value(p.Value))) + "]";
    }

    [Fact]
    public void SystemdPropertiesMatchGo()
    {
        foreach (JsonElement c in Cases("generateProperties"))
        {
            string[] a = Args(c);
            List<DbusProperty>? props = null;
            string err = Err(() => props = CgroupSystemd.GenerateProperties(a[0], Res(a[1])));
            Assert.Equal(Str(c, "out"), PropsString(props));
            Assert.Equal(Str(c, "err"), err);
        }
        foreach (JsonElement c in Cases("resourceProps"))
        {
            string[] a = Args(c);
            var cg = new CgroupSystemd { CgroupV2 = new CgroupV2 { Path = "/p", Controllers = a[0].Length == 0 ? null : [.. a[0].Split(',')] } };
            string got = "";
            string err = Err(() => got = cg.ResourceProps(Res(a[1])).Count.ToString(CultureInfo.InvariantCulture));
            Assert.Equal(Str(c, "out"), err.Length == 0 ? got : "");
            CheckErr(c, err);
        }
    }

    [Fact]
    public void PathsAndJsonMatchGo()
    {
        CgroupSystemd mock = CgroupSystemd.CreateMock();
        Assert.Equal(Str(Cases("mockSystemd").Single(), "out"),
            $"{mock.UnitName()} {mock.MakePath("cpu")} {mock.CgroupV2.MakePath("")} {B(CgroupPkg.OwnsCPULimit(mock))}");
        foreach (JsonElement c in Cases("systemdPaths"))
        {
            string[] parts = Args(c)[0].Split(':');
            var cg = new CgroupSystemd { Parent = parts[0], ScopePrefix = parts[1], Name = parts[2], CgroupV2 = new CgroupV2 { Mountpoint = "/sys/fs/cgroup" } };
            cg.Path = GoPath.Join(CgroupSystemd.ExpandSlice(cg.Parent), cg.UnitName());
            Assert.Equal(Str(c, "out"), $"{cg.UnitName()} {cg.MakePath("")} {cg.Path}");
            Assert.Equal(cg.Path, CgroupSystemd.Parse(new CgroupV2 { Path = Args(c)[0] }).Path);
        }
        foreach (JsonElement c in Cases("newSelf"))
        {
            string[] a = Args(c);
            var parents = new Dictionary<string, string>(StringComparer.Ordinal);
            if (a[1].Length != 0)
            {
                foreach (string kv in a[1].Split(' '))
                {
                    parents[kv[..kv.IndexOf('=')]] = kv[(kv.IndexOf('=') + 1)..];
                }
            }
            string got = "";
            string err = Err(() =>
            {
                ICgroup cg = CgroupPkg.NewSelf(parents, a[0] == "true", "/sys/fs/cgroup");
                got = Encoding.UTF8.GetString(new CgroupJSON { Cgroup = cg }.MarshalJSON()) + " " + B(CgroupPkg.OwnsCPULimit(cg));
            });
            Assert.Equal(Str(c, "out"), got);
            Assert.Equal(Str(c, "err"), err);
        }
        foreach (JsonElement c in Cases("CgroupJSON"))
        {
            var j = new CgroupJSON();
            string err = j.UnmarshalJSON(Encoding.UTF8.GetBytes(Args(c)[0])) ?? "";
            Assert.Equal(Str(c, "err"), err);
            Assert.Equal(Str(c, "out"), err.Length == 0 ? Encoding.UTF8.GetString(j.MarshalJSON()) : "");
        }
        Assert.Equal(Str(Cases("CgroupJSON.nil").Single(), "out"), Encoding.UTF8.GetString(new CgroupJSON().MarshalJSON()));
        var v2 = new CgroupV2 { Mountpoint = "/sys/fs/cgroup", Path = "/a/b", Own = ["/sys/fs/cgroup/a/b"] };
        Assert.Equal(Str(Cases("v2MakePath").Single(), "out"),
            $"{v2.MakePath("x")} {B(CgroupPkg.OwnsCPULimit(v2))} {B(CgroupPkg.OwnsCPULimit(new CgroupV2 { Mountpoint = "/m", Path = "p" }))}");
        Assert.Equal(Str(Cases("CloneIntoCgroup").Single(), "out"),
            Err(() => new CgroupV1().CloneIntoCgroup()) + "|" + Err(() => mock.CloneIntoCgroup()));
    }

    private static void ApplyFixture(string root, JsonElement setup)
    {
        foreach (string e in Directory.EnumerateFileSystemEntries(root))
        {
            if (Directory.Exists(e))
            {
                Directory.Delete(e, recursive: true);
            }
            else
            {
                File.Delete(e);
            }
        }
        if (setup.ValueKind != JsonValueKind.Array)
        {
            return;
        }
        foreach (JsonElement ent in setup.EnumerateArray())
        {
            string kind = ent[0].GetString()!;
            string p = Path.Combine(root, ent[1].GetString()!);
            if (kind == "d")
            {
                Directory.CreateDirectory(p);
            }
            else
            {
                Directory.CreateDirectory(Path.GetDirectoryName(p)!);
                File.WriteAllText(p, ent[2].GetString());
            }
        }
    }

    private static List<string[]> DumpTree(string root)
    {
        var t = new List<string[]>();
        void Walk(string dir, string rel)
        {
            foreach (string name in Directory.EnumerateFileSystemEntries(dir).Select(Path.GetFileName).Order(StringComparer.Ordinal)!)
            {
                string p = Path.Combine(dir, name!);
                string r = rel.Length == 0 ? name! : rel + "/" + name;
                if (Directory.Exists(p))
                {
                    t.Add(["d", r]);
                    Walk(p, r);
                }
                else
                {
                    t.Add(["f", r, File.ReadAllText(p)]);
                }
            }
        }
        Walk(root, "");
        return t;
    }

    private static string ReadAll(ICgroup cg, string root)
    {
        long q = 0, p = 0, n = 0;
        ulong u = 0, m = 0;
        string eq = Err(() => q = cg.CPUQuota(), root);
        if (eq.Length != 0)
        {
            q = -1;
        }
        string ep = Err(() => p = cg.CPUPeriod(), root);
        if (ep.Length != 0)
        {
            p = -1;
        }
        string eu = Err(() => u = cg.CPUUsage(), root);
        string en = Err(() => n = cg.NumCPU(), root);
        string em = Err(() => m = cg.MemoryLimit(), root);
        return $"quota={q}/{eq} period={p}/{ep} usage={u}/{eu} ncpu={n}/{en} mem={m}/{em}";
    }

    private static string OwnJson(Dictionary<string, bool>? own) =>
        own is null ? "null" : "{" + string.Join(',', own.Keys.Order(StringComparer.Ordinal).Select(k => $"\"{k}\":{B(own[k])}")) + "}";

    private static string StrListJson(List<string>? l, string root) =>
        l is null ? "null" : "[" + string.Join(',', l.Select(s => "\"" + s.Replace(root, "$ROOT", StringComparison.Ordinal) + "\"")) + "]";

    [Fact]
    public void FileSystemCasesMatchGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "cgroup file systems are Linux only");
        string root = Directory.CreateTempSubdirectory("gvx-cgroup-").FullName;
        try
        {
            CgroupPkg.SetRootForTesting(new CgroupRootInfo(root, false), onlyV2: false);
            var v1 = new CgroupV1
            {
                Name = "/n",
                Parents = new() { ["cpu"] = "/p", ["memory"] = "rel" },
                Own = new() { ["cpu"] = true },
            };
            Assert.Equal(Str(Cases("v1MakePath").Single(), "out"),
                string.Join(' ', new[] { "cpu", "memory", "pids", "" }.Select(c => v1.MakePath(c).Replace(root, "$ROOT", StringComparison.Ordinal))) + " " + B(CgroupPkg.OwnsCPULimit(v1)));
            foreach (JsonElement c in Cases("fs"))
            {
                string name = Str(c, "name");
                string call = Str(c, "call");
                string arg = Str(c, "arg");
                ApplyFixture(root, c.GetProperty("setup"));
                LinuxResources? res = Res(Str(c, "res"));
                string o = "", err = "";
                switch (call)
                {
                    case "v1.update":
                    case "v1.install":
                    case "v1.uninstall":
                    case "v1.read":
                    case "v1.devices":
                    {
                        var cg = new CgroupV1 { Name = "n", Own = new Dictionary<string, bool>(StringComparer.Ordinal) };
                        if (arg.Length != 0 && call != "v1.devices")
                        {
                            foreach ((string k, bool v) in JsonSerializer.Deserialize<Dictionary<string, bool>>(arg)!)
                            {
                                cg.Own[k] = v;
                            }
                        }
                        switch (call)
                        {
                            case "v1.update":
                                err = Err(() => cg.Update(res), root);
                                break;
                            case "v1.install":
                                err = Err(() => cg.Install(res), root);
                                o = err.Length == 0 ? OwnJson(cg.Own) : "";
                                break;
                            case "v1.uninstall":
                                err = Err(cg.Uninstall, root);
                                break;
                            case "v1.read":
                                o = ReadAll(cg, root);
                                break;
                            case "v1.devices":
                                err = Err(() => cg.AllowDevices(Rules(arg) ?? []), root);
                                break;
                        }
                        break;
                    }
                    case "createController":
                    {
                        var cg = new CgroupV1 { Name = "n", Own = [] };
                        bool skip = CgroupPkg.CreateController(cg, arg, out Exception? e);
                        o = B(skip);
                        err = e?.Message.Replace(root, "$ROOT", StringComparison.Ordinal) ?? "";
                        break;
                    }
                    case "fillFromAncestor":
                        err = Err(() => o = CgroupPkg.FillFromAncestor(Path.Combine(root, arg)), root);
                        break;
                    case "v2.update":
                    case "v2.install":
                    case "v2.uninstall":
                    case "v2.read":
                    {
                        var cg = new CgroupV2 { Mountpoint = root, Path = "/g" };
                        if (call == "v2.uninstall")
                        {
                            cg.Own = JsonSerializer.Deserialize<List<string>>(arg.Replace("$ROOT", root, StringComparison.Ordinal));
                        }
                        else if (arg.Length != 0)
                        {
                            cg.Controllers = JsonSerializer.Deserialize<List<string>>(arg);
                        }
                        switch (call)
                        {
                            case "v2.update":
                                err = Err(() => cg.Update(res), root);
                                break;
                            case "v2.install":
                                err = Err(() => cg.Install(res), root);
                                o = StrListJson(cg.Own, root);
                                break;
                            case "v2.uninstall":
                                err = Err(cg.Uninstall, root);
                                break;
                            case "v2.read":
                                o = ReadAll(cg, root);
                                break;
                        }
                        break;
                    }
                    case "v2.new":
                        err = Err(() => o = Encoding.UTF8.GetString(SpecJson.Marshal((CgroupV2)CgroupPkg.NewCgroupV2(root, arg, false))).Replace(root, "$ROOT", StringComparison.Ordinal), root);
                        break;
                    case "compat":
                    {
                        var cg = new CgroupSystemd { Name = "n", ScopePrefix = "runsc", Parent = "system.slice", CgroupV2 = new CgroupV2 { Mountpoint = root, Path = "/system.slice/runsc-n.scope" } };
                        err = Err(() => CgroupPkg.InstallSubcontainerCompatDir(cg, res), root);
                        o = StrListJson(cg.Own, root);
                        if (err.Length == 0)
                        {
                            err = Err(() => CgroupPkg.InstallSubcontainerCompatDir(cg, null), root);
                            o += " " + StrListJson(cg.Own, root);
                        }
                        break;
                    }
                    default:
                        Assert.Fail(call);
                        break;
                }
                Assert.True(Str(c, "out") == o, $"{name}: want {Str(c, "out")}\ngot  {o}");
                if (Errs(c) is { } errs)
                {
                    Assert.Contains(err, errs);
                }
                else
                {
                    Assert.True(Str(c, "err") == err, $"{name}: want err {Str(c, "err")}\ngot  err {err}");
                }
                JsonElement tree = c.GetProperty("tree");
                List<string[]> want = tree.ValueKind == JsonValueKind.Null ? [] : [.. tree.EnumerateArray().Select(e => e.EnumerateArray().Select(x => x.GetString()!).ToArray())];
                List<string[]> got = DumpTree(root);
                Assert.True(want.Count == got.Count && want.Zip(got).All(p => p.First.SequenceEqual(p.Second)),
                    $"{name}: tree\nwant {string.Join(" ; ", want.Select(x => string.Join(':', x)))}\ngot  {string.Join(" ; ", got.Select(x => string.Join(':', x)))}");
            }
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}
