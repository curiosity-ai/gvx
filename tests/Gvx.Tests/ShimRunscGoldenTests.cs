// Replays tests/golden/shimrunsc, written by oracle/shimrunscshadow/emit.go:
// the pkg/shim/v1/runsc task service driven through scripted scenarios
// against fake-runsc.sh, with events through a recording publisher, and the
// cgroup v2 OOM watcher with a fake counter.

using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Channels;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Gvx.Containerd;
using Gvx.Containerd.Events.Proto;
using Gvx.Containerd.Runtime.Task.V3.Proto;
using Gvx.Internal.Gvxshim;
using Gvx.Proto;
using Gvx.Runsc;
using Gvx.Shim.V1.Runsc;
using Gvx.Shim.V1.Runsccmd;
using ProcExit = Gvx.Shim.V1.Proc.Exit;
using TsPb = Gvx.Shim.V1.Taskserver.Proto;

namespace Gvx.Tests;

[Collection(ShimProcessHooksCollection.Name)]
public sealed class ShimRunscGoldenTests
{
    private const long ZeroSeconds = -62135596800;

    private sealed class RecPub : IPublisher
    {
        private readonly Lock _mu = new();
        private List<string> _events = [];
        public readonly SemaphoreSlim Sentinel = new(0);
        public volatile bool Closed;

        public void Publish(ShimContext ctx, string topic, IMessage evt)
        {
            if (evt is TaskCheckpointed { ContainerId: "sentinel" })
            {
                Sentinel.Release();
                return;
            }
            lock (_mu)
            {
                _events.Add($"{topic} {ctx.Namespace ?? ""} {Text(evt)}");
            }
        }

        public void Close() => Closed = true;

        public List<string> Take()
        {
            lock (_mu)
            {
                List<string> e = _events;
                _events = [];
                return e;
            }
        }

        public bool Has(string prefix)
        {
            lock (_mu)
            {
                return _events.Any(e => e.StartsWith(prefix, StringComparison.Ordinal));
            }
        }
    }

    // Go: text. Non-zero exit times print as one second.
    private static string Text(IMessage m)
    {
        m = m.Descriptor.Parser.ParseFrom(m.ToByteString());
        var fd = m.Descriptor.FindFieldByName("exited_at");
        if (fd is not null && fd.Accessor.GetValue(m) is Timestamp ts && (ts.Seconds != ZeroSeconds || ts.Nanos != 0))
        {
            fd.Accessor.SetValue(m, new Timestamp { Seconds = 1 });
        }
        return ProtoText.Marshal(m);
    }

    private sealed class Runner(string d)
    {
        public RunscService? S;
        public GvisorTaskServer? Gts;
        public RecPub Pub = new();
        public ShutdownService? Sd;
        public ShimContext Ctx = ShimContext.Background;
        public int Calls;
        public WatcherV2? W;
        public readonly Dictionary<string, string> Stats = new(StringComparer.Ordinal);
        public string Mount = "";

        public string Sub(string s) => s.Replace("$DIR", d, StringComparison.Ordinal);

        public void Sync()
        {
            if (S is null)
            {
                return;
            }
            S.SendForTest(new TaskCheckpointed { ContainerId = "sentinel" });
            Assert.True(Pub.Sentinel.Wait(TimeSpan.FromSeconds(20)), "no sentinel");
        }

        public Any OptionsAny()
        {
            string p = Path.Combine(d, "runsc.toml");
            byte[] v = [0x12, (byte)p.Length, .. Encoding.UTF8.GetBytes(p)];
            return new Any { TypeUrl = "runtimeoptions.v1.Options", Value = Google.Protobuf.ByteString.CopyFrom(v) };
        }

        public ulong StatPath(string p)
        {
            if (!Stats.TryGetValue(p, out string? v) || v == "gone")
            {
                throw new GoPathError("open", p, Gvx.Errors.Errno.ENOENT);
            }
            return v switch
            {
                "nodev" => throw new GoPathError("read", p, Gvx.Errors.Errno.ENODEV),
                "bad" => throw new RunscException("bad count"),
                _ => ulong.Parse(v, CultureInfo.InvariantCulture),
            };
        }
    }

    private static string Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";

    private static bool Bool(JsonElement e, string name) => e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.True;

    private static long Int(JsonElement e, string name) => e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.Number ? v.GetInt64() : 0;

    private static ulong UInt(JsonElement e, string name) => e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.Number ? v.GetUInt64() : 0;

    [Fact]
    public void Scenarios()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        Assert.SkipUnless(Gvx.Interop.Posix.Geteuid() == 0, "the golden data was recorded as root: the shim mounts and unmounts the rootfs");
        string script = File.ReadAllText(Golden.PathOf("shimrunsc", "fake-runsc.sh"));
        string work = Directory.CreateTempSubdirectory("gvx-shimrunsc-").FullName;
        var prevExit = Gvx.Shim.V1.Proc.Proc.ExitCh;
        IProcessMonitorSave prev = new(Runsccmd.Monitor);
        try
        {
            int i = 0;
            var failures = new List<string>();
            foreach (string line in File.ReadLines(Golden.PathOf("shimrunsc", "scenarios.jsonl")))
            {
                using JsonDocument doc = JsonDocument.Parse(line);
                RunScenario(doc.RootElement, Path.Combine(work, $"s{i++}"), script, failures);
            }
            Assert.True(failures.Count == 0, string.Join("\n", failures));
        }
        finally
        {
            Runsccmd.Monitor = prev.Monitor;
            Gvx.Shim.V1.Proc.Proc.ExitCh = prevExit;
            Runsccmd.RuntimeDirForTest = null;
            Directory.Delete(work, recursive: true);
        }
    }

    private sealed record IProcessMonitorSave(Gvx.Shim.GoRunc.IProcessMonitor Monitor);

    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    private static void RunScenario(JsonElement sc, string d, string script, List<string> failures)
    {
        string name = Str(sc, "name");
        Directory.CreateDirectory(Path.Combine(d, "r"));
        Directory.CreateDirectory(Path.Combine(d, "xdg"));
        File.WriteAllText(Path.Combine(d, "runsc"), script);
        File.SetUnixFileMode(Path.Combine(d, "runsc"), (UnixFileMode)0x1ED);
        Runsccmd.RuntimeDirForTest = Path.Combine(d, "xdg");
        var r = new Runner(d);
        int j = 0;
        try
        {
            foreach (JsonElement st in sc.GetProperty("steps").EnumerateArray())
            {
                Step(r, d, st, name, j++, failures);
            }
        }
        finally
        {
            File.WriteAllBytes(Path.Combine(d, "exit"), []);
            if (r.Mount.Length != 0)
            {
                Directory.Delete(r.Mount, recursive: true);
            }
        }
    }

    private static IMessage NewReq(string method, bool gvisor) => (gvisor, method) switch
    {
        (true, "State") => new TsPb.StateRequest(),
        (true, "Checkpoint") => new TsPb.CheckpointRequest(),
        (true, "Wait") => new TsPb.WaitRequest(),
        (true, "Version") => new TsPb.VersionRequest(),
        (_, "Create") => new CreateTaskRequest(),
        (_, "State") => new StateRequest(),
        (_, "Start") => new StartRequest(),
        (_, "Delete") => new DeleteRequest(),
        (_, "Pids") => new PidsRequest(),
        (_, "Pause") => new PauseRequest(),
        (_, "Resume") => new ResumeRequest(),
        (_, "Checkpoint") => new CheckpointTaskRequest(),
        (_, "Kill") => new KillRequest(),
        (_, "Exec") => new ExecProcessRequest(),
        (_, "ResizePty") => new ResizePtyRequest(),
        (_, "CloseIO") => new CloseIORequest(),
        (_, "Update") => new UpdateTaskRequest(),
        (_, "Wait") => new WaitRequest(),
        (_, "Stats") => new StatsRequest(),
        (_, "Connect") => new ConnectRequest(),
        (_, "Shutdown") => new ShutdownRequest(),
        _ => throw new InvalidOperationException("unknown method " + method),
    };

    private static IMessage Call(Runner r, JsonElement st)
    {
        bool gvisor = Str(st, "op") == "gvisor";
        ShimContext ctx = Bool(st, "nons") ? ShimContext.Background : r.Ctx;
        IMessage req = NewReq(Str(st, "method"), gvisor);
        string? perr = ProtoTextDecoder.Unmarshal(Encoding.UTF8.GetBytes(r.Sub(Str(st, "req"))), req);
        Assert.Null(perr);
        if (Bool(st, "opts"))
        {
            ((CreateTaskRequest)req).Options = r.OptionsAny();
        }
        if (gvisor)
        {
            GvisorTaskServer g = r.Gts!;
            return req switch
            {
                TsPb.StateRequest q => g.State(ctx, q),
                TsPb.CheckpointRequest q => g.Checkpoint(ctx, q),
                TsPb.WaitRequest q => g.Wait(ctx, q),
                TsPb.VersionRequest q => g.Version(ctx, q),
                _ => throw new InvalidOperationException(),
            };
        }
        RunscService s = r.S!;
        return req switch
        {
            CreateTaskRequest q => s.Create(ctx, q),
            StateRequest q => s.State(ctx, q),
            StartRequest q => s.Start(ctx, q),
            DeleteRequest q => s.Delete(ctx, q),
            PidsRequest q => s.Pids(ctx, q),
            PauseRequest q => s.Pause(ctx, q),
            ResumeRequest q => s.Resume(ctx, q),
            CheckpointTaskRequest q => s.Checkpoint(ctx, q),
            KillRequest q => s.Kill(ctx, q),
            ExecProcessRequest q => s.Exec(ctx, q),
            ResizePtyRequest q => s.ResizePty(ctx, q),
            CloseIORequest q => s.CloseIO(ctx, q),
            UpdateTaskRequest q => s.Update(ctx, q),
            WaitRequest q => s.Wait(ctx, q),
            StatsRequest q => s.Stats(ctx, q),
            ConnectRequest q => s.Connect(ctx, q),
            ShutdownRequest q => s.Shutdown(ctx, q),
            _ => throw new InvalidOperationException(),
        };
    }

    private static List<List<string>> ParseCalls(string text)
    {
        string[] lines = text.Split('\n');
        var calls = new List<List<string>>();
        for (int i = 0; i < lines.Length && lines[i].Length != 0;)
        {
            int n = int.Parse(lines[i], CultureInfo.InvariantCulture);
            calls.Add([.. lines.AsSpan(i + 1, n)]);
            i += 1 + n;
        }
        return calls;
    }

    private static string Norm(string s, string d)
    {
        s = s.Replace(d, "$DIR", StringComparison.Ordinal);
        s = Regex.Replace(s, "runsc-process[0-9]+", "runsc-process*");
        return Regex.Replace(s, $@"\b{Environment.ProcessId}\b", "SELF");
    }

    private static string OomName(OomStatus s) => s switch
    {
        OomStatus.NotKilled => "not-killed",
        OomStatus.KilledPublished => "killed-published",
        _ => "killed-unpublished",
    };

    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    private static void Step(Runner r, string d, JsonElement st, string scenario, int index, List<string> failures)
    {
        string res = "";
        string err = "";
        bool sync = true;
        string op = Str(st, "op");
        try
        {
            switch (op)
            {
                case "new":
                {
                    r.Pub = new RecPub();
                    r.Sd = new ShutdownService(ShimContext.Background, out ShimContext ctx);
                    r.Ctx = ShimContext.WithNamespace(ctx, "default");
                    // Each service reads ExitCh forever; give each scenario its own.
                    Gvx.Shim.V1.Proc.Proc.ExitCh = Channel.CreateBounded<ProcExit>(32);
                    r.S = RunscService.NewTaskService(r.Ctx, r.Pub, r.Sd);
                    r.Gts = GvisorTaskServer.New(r.S);
                    break;
                }
                case "spec":
                    File.WriteAllText(Path.Combine(d, "config.json"), r.Sub(Str(st, "data")));
                    sync = false;
                    break;
                case "toml":
                    File.WriteAllText(Path.Combine(d, "runsc.toml"), r.Sub(Str(st, "data")));
                    sync = false;
                    break;
                case "resp":
                {
                    string b = Path.Combine(d, "r", Str(st, "sub"));
                    if (Int(st, "n") != 0)
                    {
                        b += "." + Int(st, "n").ToString(CultureInfo.InvariantCulture);
                    }
                    File.WriteAllText(b + ".code", Int(st, "code").ToString(CultureInfo.InvariantCulture));
                    foreach ((string ext, string key) in (ReadOnlySpan<(string, string)>)[(".out", "out"), (".err", "err"), (".pid", "pid"), (".ipid", "ipid")])
                    {
                        if (Str(st, key) is { Length: > 0 } v)
                        {
                            File.WriteAllText(b + ext, v);
                        }
                    }
                    sync = false;
                    break;
                }
                case "readfile":
                    res = File.Exists(Path.Combine(d, Str(st, "name"))) ? File.ReadAllText(Path.Combine(d, Str(st, "name"))) : "missing";
                    sync = false;
                    break;
                case "rpc":
                case "gvisor":
                    res = Text(Call(r, st));
                    break;
                case "exit":
                {
                    if (Str(st, "out") is { Length: > 0 } o)
                    {
                        File.WriteAllText(Path.Combine(d, "r", "wait.out"), o);
                    }
                    File.WriteAllBytes(Path.Combine(d, "exit"), []);
                    long deadline = Environment.TickCount64 + 20000;
                    while (!r.Pub.Has("/tasks/exit ") && Environment.TickCount64 < deadline)
                    {
                        Thread.Sleep(10);
                    }
                    break;
                }
                case "shutdown":
                {
                    r.Sd!.Shutdown();
                    r.Sd.Done.WaitHandle.WaitOne();
                    long deadline = Environment.TickCount64 + 20000;
                    while (!r.Pub.Closed && Environment.TickCount64 < deadline)
                    {
                        Thread.Sleep(10);
                    }
                    res = r.Pub.Closed ? "true" : "false";
                    r.S = null;
                    sync = false;
                    break;
                }
                case "oomnew":
                    r.Pub = new RecPub();
                    r.W = new WatcherV2(r.Pub) { StatPath = r.StatPath };
                    r.Mount = Directory.CreateTempSubdirectory("gvx-shimrunsc-cg-").FullName;
                    sync = false;
                    break;
                case "parseoom":
                    res = WatcherV2.ParseOOMKill(Str(st, "data"), "memory.events").ToString(CultureInfo.InvariantCulture);
                    sync = false;
                    break;
                case "oomstat":
                    r.Stats[Str(st, "name")] = Str(st, "data");
                    sync = false;
                    break;
                case "oomadd":
                {
                    string group = Str(st, "name");
                    string dir = r.Mount + group;
                    Directory.CreateDirectory(dir);
                    File.WriteAllText(Path.Combine(dir, "memory.events"), "oom_kill 0\n");
                    File.WriteAllText(Path.Combine(dir, "cgroup.events"), "populated 1\n");
                    sync = false;
                    r.W!.Add(Str(st, "id"), new CgroupV2(Cgroup2Manager.LoadAt(r.Mount, group), group, Bool(st, "pod")));
                    break;
                }
                case "oomevent":
                {
                    Exception? e = Str(st, "data") is { Length: > 0 } m ? new RunscException(m) : null;
                    r.W!.Handle(ShimContext.Background, Str(st, "id"), new Cgroup2Event(0, 0, 0, 0, UInt(st, "kill")), e);
                    sync = false;
                    break;
                }
                case "oomcheck":
                    res = OomName(r.W!.IsOOM(Str(st, "id")));
                    sync = false;
                    break;
                default:
                    throw new InvalidOperationException("unknown op " + op);
            }
        }
        catch (Exception e) when (Gvx.Shim.V1.Proc.Init.IsErr(e))
        {
            err = Errgrpc.GoText(e);
        }
        if (sync)
        {
            r.Sync();
        }
        List<List<string>> all = ParseCalls(File.Exists(Path.Combine(d, "calls")) ? File.ReadAllText(Path.Combine(d, "calls")) : "");
        List<List<string>> calls = all[r.Calls..];
        r.Calls = all.Count;
        List<string> events = r.Pub.Take();
        events.Sort(StringComparer.Ordinal);

        string where = $"{scenario} step {index} ({op} {Str(st, "method")})";
        void Check(string what, string want, string got)
        {
            if (want != got)
            {
                failures.Add($"{where} {what}: want {GoText.Quote(want)}, got {GoText.Quote(got)}");
            }
        }
        Check("res", Str(st, "res"), Norm(res, d));
        Check("err", Str(st, "e"), Norm(err, d));
        string wantCalls = st.GetProperty("calls").ValueKind == JsonValueKind.Null ? "[]" : st.GetProperty("calls").GetRawText();
        Check("calls", NormJson(wantCalls), NormJson(JsonSerializer.Serialize(calls.Select(c => c.Select(a => Norm(a, d)).ToList()).ToList())));
        string wantEvents = st.GetProperty("events").ValueKind == JsonValueKind.Null ? "[]" : st.GetProperty("events").GetRawText();
        Check("events", NormJson(wantEvents), NormJson(JsonSerializer.Serialize(events.Select(e => Norm(e, d)).ToList())));
    }

    private static string NormJson(string s)
    {
        using JsonDocument doc = JsonDocument.Parse(s);
        return JsonSerializer.Serialize(doc.RootElement);
    }
}
