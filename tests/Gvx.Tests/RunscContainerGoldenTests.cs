using System.Globalization;
using System.Text;
using System.Text.Json;
using Gvx.Runsc;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Runsc.Container;
using Gvx.Runsc.Sandbox;
using Gvx.Specs;
using RunscContainer = Gvx.Runsc.Container.Container;
using SB = Gvx.Runsc.Sandbox.Sandbox;

namespace Gvx.Tests;

/// <summary>
/// Differential tests for runsc/container state files, the sandbox state
/// they hold, runsc/boot/sentryapi mount hints, and runsc/sandbox helpers
/// (oracle/containershadow and oracle/sandboxshadow).
/// </summary>
public sealed class RunscContainerGoldenTests
{
    private static IEnumerable<JsonElement> Cases(string file, string op)
    {
        foreach (string line in Golden.Lines("runschostcontainer", file))
        {
            JsonElement e = JsonDocument.Parse(line).RootElement;
            if (e.GetProperty("op").GetString() == op)
            {
                yield return e;
            }
        }
    }

    private static string Str(JsonElement e, string n) => RunscHostGoldenTests.Str(e, n);

    private static string[] Args(JsonElement e) => RunscHostGoldenTests.Arr(e, "args");

    private static string ErrOrNil(Action a)
    {
        try
        {
            a();
            return "<nil>";
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            return e.Message;
        }
    }

    // The sentryapi hint parsers throw InvalidOperationException with Go's text.
    private static string HintErrOrNil(Action a)
    {
        try
        {
            a();
            return "<nil>";
        }
        catch (InvalidOperationException e)
        {
            return e.Message;
        }
    }

    private static string B(bool b) => b ? "true" : "false";

    private static string TempDir(string prefix) => GoOs.EvalSymlinks(Directory.CreateTempSubdirectory(prefix).FullName);

    private static void SaveNew(RunscContainer c)
    {
        c.Saver.LockForNew();
        c.Saver.SaveLocked(c.MarshalJSON());
        c.Saver.UnlockOrDie();
    }

    [Fact]
    public void StateFilesRoundTripAsGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Linux state files");
        string tmp = TempDir("gvx-containerstate-");
        try
        {
            string Rel(string s) => s.Replace(tmp, "$T", StringComparison.Ordinal);
            var marshals = Cases("state.txt", "Marshal").ToList();
            var loads = Cases("state.txt", "Load").ToList();
            var exists = Cases("state.txt", "LockForNew.exists").ToList();
            Assert.Equal(2, marshals.Count);
            for (int i = 0; i < marshals.Count; i++)
            {
                string goJson = Str(marshals[i], "out");
                var c = new RunscContainer();
                c.UnmarshalJSON(Encoding.UTF8.GetBytes(goJson.Replace("$T", tmp, StringComparison.Ordinal)));
                Assert.Equal(goJson, Rel(Encoding.UTF8.GetString(c.MarshalJSON())));
                SaveNew(c);
                Assert.Equal(Str(exists[i], "err"), ErrOrNil(c.Saver.LockForNew));
                RunscContainer loaded = RunscContainer.Load(tmp, c.Saver.ID, new LoadOpts { Exact = true, SkipCheck = true });
                Assert.Equal(Str(loads[i], "out"), Rel(Encoding.UTF8.GetString(loaded.MarshalJSON())));
                Assert.Equal(Str(loads[i], "err"), Encoding.UTF8.GetString(SpecJson.Marshal(loaded.State())));
            }
        }
        finally
        {
            Directory.Delete(tmp, recursive: true);
        }
    }

    [Fact]
    public void StateFileLookupsMatchGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Linux state files");
        string look = TempDir("gvx-containerlook-");
        try
        {
            string Rel(string s) => s.Replace(look, "$L", StringComparison.Ordinal);
            string baseJson = Str(Cases("state.txt", "Marshal").ElementAt(1), "out");
            foreach ((string sb, string cid) in (ReadOnlySpan<(string, string)>)[("sb1", "sb1"), ("sb1", "c1"), ("sb1", "c12"), ("sb2", "sb2"), ("sb2", "abc"), ("sb3", "ab")])
            {
                var c = new RunscContainer();
                c.UnmarshalJSON(Encoding.UTF8.GetBytes(baseJson));
                c.ID = cid;
                c.Sandbox!.ID = sb;
                c.Saver = new StateFile { RootDir = look, ID = new FullID { SandboxID = sb, ContainerID = cid } };
                SaveNew(c);
            }
            foreach (string junk in (ReadOnlySpan<string>)["x_sandbox:y.lock", "bad id_sandbox:sb9.state", "a,b_sandbox:c.state", "nounderscore.state", "q_sandbox:r.state.tmp"])
            {
                File.WriteAllText(Path.Combine(look, junk), "{}");
            }
            string Ids(IEnumerable<FullID> ids) => "[" + string.Join(' ', ids.Select(i => i.V())) + "]";
            List<FullID> list = [];
            string err = ErrOrNil(() => list = RunscContainer.List(look));
            JsonElement lc = Cases("state.txt", "List").Single();
            Assert.Equal(Str(lc, "out"), Ids(list));
            Assert.Equal(Str(lc, "err"), Rel(err));
            Assert.Equal(Str(Cases("state.txt", "ListSandboxes").Single(), "out"), string.Join(' ', RunscContainer.ListSandboxes(look).Select(s => s.ToString()).Order(StringComparer.Ordinal)));
            foreach (JsonElement c in Cases("state.txt", "LoadSandbox"))
            {
                List<RunscContainer> cs = [];
                string e = ErrOrNil(() => cs = RunscContainer.LoadSandbox(look, Args(c)[0], default));
                Assert.Equal(Str(c, "out"), string.Join(' ', cs.Select(x => x.Saver.ID + "=" + x.ID)));
                Assert.Equal(Str(c, "err"), Rel(e));
            }
            foreach (JsonElement c in Cases("state.txt", "Load.partial"))
            {
                string got = "";
                string partial = Args(c).Length == 0 ? "" : Args(c)[0];
                string e = ErrOrNil(() => got = RunscContainer.Load(look, new FullID { ContainerID = partial }, new LoadOpts { SkipCheck = true, ReadOnly = true }).Saver.ID.ToString());
                Assert.Equal(Str(c, "out"), got);
                Assert.Equal(Str(c, "err"), Rel(e));
            }
            foreach (JsonElement c in Cases("state.txt", "Load.exact"))
            {
                string[] a = Args(c);
                string got = "";
                string e = ErrOrNil(() => got = RunscContainer.Load(look, new FullID { SandboxID = a[0], ContainerID = a[1] }, new LoadOpts { Exact = true, SkipCheck = true, RootContainer = true }).ID);
                Assert.Equal(Str(c, "out"), got);
                Assert.Equal(Str(c, "err"), Rel(e));
            }
            var client = Gvx.Runsc.Client.Client.NewFromRootDir(look);
            Assert.Equal(look, client.RootDir());
            CancellationToken ct = TestContext.Current.CancellationToken;
            Assert.Equal(Ids(RunscContainer.List(look)), Ids(client.List(ct)));
            Assert.Equal("abc", client.State("abc", ct).ID);
            Assert.Equal("1.0.2", client.Spec("abc", ct)!.Version);
            Assert.Equal("loading container \"zzz\": file does not exist", ErrOrNil(() => client.State("zzz", ct)));
            Assert.Throws<OperationCanceledException>(() => client.List(new CancellationToken(canceled: true)));
            RunscContainer d = RunscContainer.Load(look, new FullID { SandboxID = "sb2", ContainerID = "abc" }, new LoadOpts { Exact = true, SkipCheck = true });
            string de = ErrOrNil(d.Saver.Destroy);
            JsonElement dc = Cases("state.txt", "Destroy").Single();
            Assert.Equal(Str(dc, "out"), Ids(RunscContainer.List(look)));
            Assert.Equal(Str(dc, "err"), de);
        }
        finally
        {
            Directory.Delete(look, recursive: true);
        }
    }

    [Fact]
    public void MountHintsMatchGo()
    {
        foreach (JsonElement c in Cases("hints.txt", "NewPodMountHints"))
        {
            var ann = Args(c).ToDictionary(kv => kv[..kv.IndexOf('=')], kv => kv[(kv.IndexOf('=') + 1)..]);
            var spec = new Spec { Annotations = ann.Count == 0 ? null : ann };
            PodMountHints? h = null;
            string err = HintErrOrNil(() => h = PodMountHints.NewPodMountHints(spec));
            string desc = h is null ? "" : string.Join(' ', h.Mounts!.Select(kv => $"{kv.Key}:{B(kv.Value!.ShouldShareMount())}:{B(kv.Value.IsSandboxLocal())}:{kv.Value.FileAccessType().String()}").Order(StringComparer.Ordinal));
            string json = "null";
            if (h is not null)
            {
                var buf = new Gvx.Urpc.GoJsonBuffer();
                Gvx.Urpc.Urpc.WriteValue(buf, h, SentryapiJson.Default.PodMountHints);
                json = Encoding.UTF8.GetString(buf.WrittenSpan);
            }
            Assert.Equal(Str(c, "out"), json + " " + desc);
            Assert.Equal(Str(c, "err"), err);
        }
        foreach (JsonElement c in Cases("hints.txt", "NewRootfsHint"))
        {
            var ann = Args(c).ToDictionary(kv => kv[..kv.IndexOf('=')], kv => kv[(kv.IndexOf('=') + 1)..]);
            RootfsHint? h = null;
            string err = HintErrOrNil(() => h = RootfsHint.NewRootfsHint(new Spec { Annotations = ann.Count == 0 ? null : ann }));
            Assert.Equal(Str(c, "out"), h is null ? "<nil>" : GoSyntax.PlusV(h));
            Assert.Equal(Str(c, "err"), err);
        }
    }

    private static readonly LinuxResources?[] s_resources =
    [
        null,
        new(),
        new() { CPU = new LinuxCPU { Quota = 50000 } },
        new() { CPU = new LinuxCPU { Quota = 250000, Period = 100000, Shares = 7 } },
        new() { CPU = new LinuxCPU { Quota = -1, Period = 100000 } },
        new() { CPU = new LinuxCPU { Quota = 100, Period = 0 }, Unified = new() { ["cpu.max"] = "300000 200000", ["memory.max"] = "1G" } },
        new() { Unified = new() { ["cpu.max"] = "max 100000" } },
        new() { Unified = new() { ["cpu.max"] = "bogus" } },
        new() { CPU = new LinuxCPU { Quota = 1000, Period = 1000000 } },
    ];

    private static SandboxCPUPolicy Policy(string s)
    {
        Assert.Null(SandboxCPUPolicy.TryParse(s, out SandboxCPUPolicy p));
        return p;
    }

    private static string J(GoStruct? v) => Encoding.UTF8.GetString(SpecJson.Marshal(v));

    [Fact]
    public void SandboxHelpersMatchGo()
    {
        foreach (JsonElement c in Cases("sandbox.txt", "NewCPULimits"))
        {
            string[] a = Args(c);
            LinuxResources? res = s_resources[int.Parse(a[0], CultureInfo.InvariantCulture)]?.DeepCopy<LinuxResources>();
            (SandboxCPUPolicy creation, SandboxCPUPolicy lifecycle) = a[1] == "1x" && a[2] == "1x" ? (default, default) : (Policy(a[1]), Policy(a[2]));
            CPULimits? l = CPULimits.New(creation, lifecycle, res);
            string got = J(l);
            if (l is not null && res is not null)
            {
                got += " " + J(l.CreationResources(res));
                long[] ns = [1, 2, 3, 8, 64];
                got += " " + string.Join(',', ns.Select(l.LifecycleCPUNum));
                var cpus = new List<string>();
                foreach (long n in ns)
                {
                    (long cn, long q, long p) = SB.CalculateCPUNum(null, n, l, true);
                    cpus.Add($"{cn}/{q}/{p}/<nil>");
                    cpus.Add(SB.CalculateCPUNum(null, n, l, false).CpuNum.ToString(CultureInfo.InvariantCulture));
                }
                got += " " + string.Join(',', cpus);
            }
            Assert.Equal(Str(c, "out"), got);
        }
        foreach (JsonElement c in Cases("sandbox.txt", "cpuPhase"))
        {
            Assert.Equal(Str(c, "out"), SB.PhaseString((CpuPhase)int.Parse(Args(c)[0], CultureInfo.InvariantCulture)));
        }
        foreach (JsonElement c in Cases("sandbox.txt", "calculateCPUNum"))
        {
            var app = new LinuxCPU();
            Assert.Null(SpecJson.Unmarshal(Encoding.UTF8.GetBytes(Args(c)[0]), app));
            var outs = new List<string>();
            foreach (long n in (long[])[1, 4, 16])
            {
                (long cn, long q, long p) = SB.CalculateCPUNum(null, n, new CPULimits { App = app }, true);
                outs.Add($"{cn}/{q}/{p}/<nil>");
            }
            Assert.Equal(Str(c, "out"), string.Join(',', outs));
        }
        foreach (JsonElement c in Cases("sandbox.txt", "DirectIO"))
        {
            var d = new DirectIOValue { Value = DirectIO.Off };
            Exception? err = d.Set(Args(c)[0]);
            Assert.Equal(Str(c, "out"), d.String());
            Assert.Equal(Str(c, "err"), err?.Message ?? "<nil>");
        }
        foreach (JsonElement c in Cases("sandbox.txt", "sandboxProcessEnv"))
        {
            string[] a = Args(c);
            Assert.Equal(Str(c, "out"), RunscHostGoldenTests.JsonStrings(SB.SandboxProcessEnv(new Config(), a[1] == "true", [], a[0])));
        }
        var godebug = Cases("sandbox.txt", "sentryGODEBUG").ToList();
        var binaries = Cases("sandbox.txt", "sentryBinary").ToList();
        for (int i = 0; i < godebug.Count; i++)
        {
            string[] a = Args(godebug[i]);
            Assert.Null(NetworkTypeText(a[1], out NetworkType net));
            var conf = new Config { Platform = a[0], Network = net, ProfileEnable = a[2] == "true", ProfileHeapRate = long.Parse(a[3], CultureInfo.InvariantCulture) };
            Assert.Equal(Str(godebug[i], "out"), string.Join(',', SB.SentryGODEBUG(conf)));
            Assert.Equal(Str(binaries[i], "out"), SB.SentryBinary(conf).Name);
        }
        foreach (JsonElement c in Cases("sandbox.txt", "controlSocketName"))
        {
            Assert.Equal(Str(c, "out"), SB.ControlSocketName(Args(c).Length == 0 ? "" : Args(c)[0]));
        }
        foreach (JsonElement c in Cases("sandbox.txt", "SandboxUserGroupIDs"))
        {
            var spec = new Spec();
            Assert.Null(SpecJson.Unmarshal(Encoding.UTF8.GetBytes(Args(c)[0]), spec));
            (uint uid, uint gid) = SB.SandboxUserGroupIDs(spec);
            Assert.Equal(Str(c, "out"), $"{uid} {gid}");
        }
        foreach (JsonElement c in Cases("sandbox.txt", "rootfsUpperTarFlags"))
        {
            // The golden holds linux/amd64 open flags; translate O_NOFOLLOW for arm64 hosts.
            int want = int.Parse(Str(c, "out"), CultureInfo.InvariantCulture);
            if ((want & Gvx.Abi.Linux.Amd64.O_NOFOLLOW) != 0)
            {
                want = (want & ~Gvx.Abi.Linux.Amd64.O_NOFOLLOW) | Gvx.Abi.Linux.O_NOFOLLOW;
            }
            Assert.Equal(want, SB.RootfsUpperTarFlags(Args(c).Length == 0 ? "" : Args(c)[0]));
        }
    }

    private static string? NetworkTypeText(string s, out NetworkType n)
    {
        n = default;
        return ConfigText.Set(s, ref n);
    }
}
