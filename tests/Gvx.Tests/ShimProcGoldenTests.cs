// Replays tests/golden/shimproc, written by oracle/shimprocshadow/emit.go:
// scripted scenarios that drive pkg/shim/v1/proc's Init and exec processes
// against fake-runsc.sh, comparing each step's result, error, runsc calls,
// and platform calls.

using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Gvx.Containerd;
using Gvx.Internal.Gvxshim;
using Gvx.Runsc;
using Gvx.Shim.GoRunc;
using Gvx.Shim.V1.Extension;
using Gvx.Shim.V1.Proc;
using Gvx.Shim.V1.Runsccmd;
using Gvx.Specs;
using ProcExit = Gvx.Shim.V1.Proc.Exit;
using RuncExit = Gvx.Shim.GoRunc.Exit;

namespace Gvx.Tests;

/// <summary>Tests that set Runsccmd.RuntimeDirForTest or other shim process-wide hooks.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class ShimProcessHooksCollection
{
    public const string Name = "ShimProcessHooks";
}

[Collection(ShimProcessHooksCollection.Name)]
public sealed class ShimProcGoldenTests
{
    private sealed class FakePlatform : IPlatform
    {
        private readonly Lock _mu = new();
        private List<string> _log = [];

        public Gvx.Containerd.Console? Console { get; private set; }

        private void Add(string s)
        {
            lock (_mu)
            {
                _log.Add(s);
            }
        }

        public List<string> Take()
        {
            lock (_mu)
            {
                List<string> l = _log;
                _log = [];
                return l;
            }
        }

        public Gvx.Containerd.Console CopyConsole(ShimContext ctx, Gvx.Containerd.Console console, string id, string stdin, string stdout, string stderr, WaitGroup wg)
        {
            Add($"copy {id} {GoText.Quote(stdin)} {GoText.Quote(stdout)} {GoText.Quote(stderr)} {console.Name}");
            lock (_mu)
            {
                Console = console;
            }
            return console;
        }

        public void ShutdownConsole(ShimContext ctx, Gvx.Containerd.Console? console) =>
            Add(console is null ? "shutdown nil" : "shutdown " + console.Name);

        public void Close()
        {
        }
    }

    private sealed class FakeMonitor : Gvx.Shim.V1.Proc.IProcessMonitor
    {
        private readonly Lock _mu = new();
        private readonly HashSet<Channel<RuncExit>> _subs = [];

        public Channel<RuncExit> Subscribe()
        {
            var c = Channel.CreateBounded<RuncExit>(8);
            lock (_mu)
            {
                _subs.Add(c);
            }
            return c;
        }

        public void Unsubscribe(Channel<RuncExit> c)
        {
            lock (_mu)
            {
                if (_subs.Remove(c))
                {
                    c.Writer.Complete();
                }
            }
        }

        public void Send(RuncExit e)
        {
            lock (_mu)
            {
                foreach (Channel<RuncExit> c in _subs)
                {
                    c.Writer.TryWrite(e);
                }
            }
        }
    }

    private sealed class Runner(string d)
    {
        public Init? P;
        public readonly Dictionary<string, IProcess> Execs = [];
        public readonly FakePlatform Plat = new();
        public readonly FakeMonitor Mon = new();
        public readonly Dictionary<string, GoFile> Fifos = [];
        public int Calls;

        public string Path(string name) => name.Length == 0 ? "" : System.IO.Path.Combine(d, name);

        public void Resp(JsonElement st)
        {
            string b = System.IO.Path.Combine(d, "r", Str(st, "sub"));
            if (Int(st, "n") != 0)
            {
                b += "." + Int(st, "n").ToString(CultureInfo.InvariantCulture);
            }
            File.WriteAllText(b + ".code", Int(st, "code").ToString(CultureInfo.InvariantCulture));
            foreach ((string ext, string key) in (ReadOnlySpan<(string, string)>)[(".out", "out"), (".err", "err"), (".pid", "pid"), (".ipid", "ipid"), (".log", "log")])
            {
                if (Str(st, key) is { Length: > 0 } v)
                {
                    File.WriteAllText(b + ext, v);
                }
            }
            if (Bool(st, "readIn"))
            {
                File.WriteAllBytes(b + ".stdin", []);
            }
        }

        public string Receive(Action<ProcExit> set)
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            try
            {
                ProcExit e = Proc.ExitCh.Reader.ReadAsync(cts.Token).AsTask().GetAwaiter().GetResult();
                set(e);
                return $"{e.ID} {e.Status} {(e.Timestamp.IsZero() ? "true" : "false")}";
            }
            catch (OperationCanceledException)
            {
                return "timeout";
            }
        }

        public string Exit(JsonElement st)
        {
            if (Str(st, "out") is { Length: > 0 } o)
            {
                File.WriteAllText(System.IO.Path.Combine(d, "r", "wait.out"), o);
            }
            File.WriteAllBytes(System.IO.Path.Combine(d, "exit"), []);
            return Receive(e => P!.SetExited(e.Status));
        }
    }

    private static string Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";

    private static bool Bool(JsonElement e, string name) => e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.True;

    private static long Int(JsonElement e, string name) => e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.Number ? v.GetInt64() : 0;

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

    [Fact]
    public void Scenarios()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        string script = File.ReadAllText(Golden.PathOf("shimproc", "fake-runsc.sh"));
        string sendPty = File.ReadAllText(Golden.PathOf("shimproc", "sendpty.py"));
        string work = Directory.CreateTempSubdirectory("gvx-shimproc-").FullName;
        try
        {
            int i = 0;
            var failures = new List<string>();
            foreach (string line in File.ReadLines(Golden.PathOf("shimproc", "scenarios.jsonl")))
            {
                using JsonDocument doc = JsonDocument.Parse(line);
                RunScenario(doc.RootElement, Path.Combine(work, $"s{i++}"), script, sendPty, failures);
            }
            Assert.True(failures.Count == 0, string.Join("\n", failures));
        }
        finally
        {
            Runsccmd.RuntimeDirForTest = null;
            ConsoleSocket.RuntimeDirForTest = null;
            Directory.Delete(work, recursive: true);
        }
    }

    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    private static void RunScenario(JsonElement sc, string d, string script, string sendPty, List<string> failures)
    {
        string name = Str(sc, "name");
        Directory.CreateDirectory(Path.Combine(d, "r"));
        Directory.CreateDirectory(Path.Combine(d, "xdg"));
        File.WriteAllText(Path.Combine(d, "runsc"), script);
        File.SetUnixFileMode(Path.Combine(d, "runsc"), (UnixFileMode)0x1ED);
        File.WriteAllText(Path.Combine(d, "sendpty.py"), sendPty);
        Runsccmd.RuntimeDirForTest = Path.Combine(d, "xdg");
        ConsoleSocket.RuntimeDirForTest = Path.Combine(d, "xdg");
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
            foreach (GoFile f in r.Fifos.Values)
            {
                f.Dispose();
            }
        }
    }

    private static string Norm(string s, string d)
    {
        s = s.Replace(d, "$DIR", StringComparison.Ordinal);
        s = System.Text.RegularExpressions.Regex.Replace(s, "runsc-process[0-9]+", "runsc-process*");
        return System.Text.RegularExpressions.Regex.Replace(s, "/pty[0-9]+/", "/pty*/");
    }

    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    private static void Step(Runner r, string d, JsonElement st, string scenario, int index, List<string> failures)
    {
        ShimContext ctx = ShimContext.Background;
        string res = "";
        string err = "";
        string op = Str(st, "op");
        r.Execs.TryGetValue(Str(st, "id"), out IProcess? ep);
        try
        {
            switch (op)
            {
                case "new":
                {
                    Gvx.Shim.V1.Runsccmd.Runsc runtime = Init.NewRunsc(Path.Combine(d, "root"), d, "ns", Path.Combine(d, "runsc"), null, null);
                    r.P = Init.New("c1", runtime, new Stdio(r.Path(Str(st, "stdin")), r.Path(Str(st, "stdout")), r.Path(Str(st, "stderr")), Bool(st, "terminal")));
                    r.P.Bundle = d;
                    r.P.Platform = r.Plat;
                    r.P.Monitor = r.Mon;
                    r.P.Rootfs = Path.Combine(d, "rootfs-missing");
                    r.P.WorkDir = Path.Combine(d, "work");
                    r.P.Sandbox = Bool(st, "sandbox");
                    r.P.FuseAbort = Bool(st, "fuse");
                    r.P.IoUID = -1;
                    r.P.IoGID = -1;
                    break;
                }
                case "resp":
                    r.Resp(st);
                    break;
                case "touch":
                    File.WriteAllBytes(r.Path(Str(st, "name")), []);
                    break;
                case "mkfifo":
                {
                    string p = r.Path(Str(st, "name"));
                    Assert.Equal(0, Gvx.Interop.Posix.Mknodat(-100, GoOs.CString(p), 0x1000 | 0x180, 0));
                    if (Str(st, "name") != "in")
                    {
                        r.Fifos[Str(st, "name")] = GoOs.OpenFile(p, 0x800 /* O_RDONLY|O_NONBLOCK */, 0);
                    }
                    break;
                }
                case "writefifo":
                {
                    // The shim opens the reader in the background; wait for it
                    // without blocking in open, which fails with ENXIO until a
                    // reader exists.
                    int fd = -1;
                    for (int i = 0; i < 1000 && fd < 0; i++)
                    {
                        fd = Gvx.Interop.Posix.Open(GoOs.CString(r.Path(Str(st, "name"))), 0x1 | 0x800 | 0x80000, 0);
                        if (fd < 0)
                        {
                            Thread.Sleep(10);
                        }
                    }
                    if (fd < 0)
                    {
                        res = "no reader";
                        break;
                    }
                    Assert.True(Gvx.Interop.Posix.Write(fd, Encoding.UTF8.GetBytes(Str(st, "data"))) > 0);
                    Gvx.Interop.Posix.Close(fd);
                    break;
                }
                case "readfifo":
                {
                    GoFile f = r.Fifos[Str(st, "name")];
                    var sb = new StringBuilder();
                    byte[] buf = new byte[4096];
                    while (true)
                    {
                        long n = Gvx.Interop.Posix.Read(f.Fd, buf);
                        if (n <= 0)
                        {
                            if (n < 0)
                            {
                                sb.Append(" err");
                            }
                            break;
                        }
                        sb.Append(Encoding.UTF8.GetString(buf, 0, (int)n));
                    }
                    res = sb.ToString();
                    break;
                }
                case "readfile":
                    res = File.Exists(r.Path(Str(st, "name"))) ? File.ReadAllText(r.Path(Str(st, "name"))) : "missing";
                    break;
                case "create":
                {
                    Stdio sp = r.P!.Stdio;
                    r.P.Create(ctx, new CreateConfig { ID = "c1", Bundle = d, Terminal = sp.Terminal, Stdin = sp.Stdin, Stdout = sp.Stdout, Stderr = sp.Stderr });
                    break;
                }
                case "pid":
                    res = r.P!.Pid.ToString(CultureInfo.InvariantCulture);
                    break;
                case "status":
                    if (Str(st, "name") == "canceled")
                    {
                        ctx = ShimContext.WithCancel(ctx);
                        ctx.Cancel();
                    }
                    res = r.P!.Status(ctx);
                    break;
                case "start":
                    r.P!.Start(ctx);
                    break;
                case "restore":
                    r.P!.Restore(ctx, new RestoreConfig(Str(st, "name"), true, Str(st, "name") == "/img2"));
                    break;
                case "exit":
                    res = r.Exit(st);
                    break;
                case "setexited":
                    r.P!.SetExited(Int(st, "status"));
                    break;
                case "exitstatus":
                    res = r.P!.ExitStatus.ToString(CultureInfo.InvariantCulture);
                    break;
                case "exitedat":
                    res = r.P!.ExitedAt.IsZero() ? "true" : "false";
                    break;
                case "kill":
                    r.P!.Kill(ctx, (uint)Int(st, "sig"), Bool(st, "all"));
                    break;
                case "killall":
                    r.P!.KillAll(ctx);
                    break;
                case "delete":
                    r.P!.Delete(ctx);
                    break;
                case "stats":
                    res = Encoding.UTF8.GetString(SpecJson.Marshal(r.P!.Stats(ctx, "c1")));
                    break;
                case "checkpoint":
                    r.P!.CheckpointSandbox(ctx, new CheckpointOpts { ImagePath = "/ckpt" });
                    break;
                case "runtimecall":
                    r.P!.RuntimeCall(ctx, (c, rt) => rt.Pause(c.Token, "c1"));
                    break;
                case "update":
                    r.P!.Update(ctx, Bool(st, "null") ? null : new Google.Protobuf.WellKnownTypes.Any { Value = Google.Protobuf.ByteString.CopyFromUtf8(Str(st, "data")) });
                    break;
                case "resize":
                {
                    try
                    {
                        r.P!.Resize(new WinSize((ushort)Int(st, "h"), (ushort)Int(st, "w"), 0, 0));
                    }
                    finally
                    {
                        res = r.Plat.Console is { } c ? $"{c.Size().Width}x{c.Size().Height}" : "no console";
                    }
                    break;
                }
                case "closestdin":
                    r.P!.Stdin!.Dispose();
                    break;
                case "exec":
                {
                    IProcess e = r.P!.Exec(ctx, d, new ExecConfig
                    {
                        ID = Str(st, "id"),
                        Stdin = r.Path(Str(st, "stdin")),
                        Stdout = r.Path(Str(st, "stdout")),
                        Stderr = r.Path(Str(st, "stderr")),
                        Terminal = Bool(st, "terminal"),
                        Spec = new Google.Protobuf.WellKnownTypes.Any { Value = Google.Protobuf.ByteString.CopyFromUtf8(Str(st, "spec")) },
                    });
                    r.Execs[Str(st, "id")] = e;
                    res = e.ID;
                    break;
                }
                case "execstart":
                    ep!.Start(ctx);
                    break;
                case "execstatus":
                    res = ep!.Status(ctx);
                    break;
                case "execpid":
                    res = ep!.Pid == Environment.ProcessId ? "self" : ep.Pid.ToString(CultureInfo.InvariantCulture);
                    break;
                case "execkill":
                    ep!.Kill(ctx, (uint)Int(st, "sig"), true);
                    break;
                case "execdelete":
                    ep!.Delete(ctx);
                    break;
                case "execresize":
                    ep!.Resize(new WinSize((ushort)Int(st, "h"), (ushort)Int(st, "w"), 0, 0));
                    break;
                case "execexitstatus":
                    res = ep!.ExitStatus.ToString(CultureInfo.InvariantCulture);
                    break;
                case "monexit":
                    r.Mon.Send(new RuncExit(Gvx.Time.GoTime.FromUnix(5, 0), ep!.Pid, Int(st, "status")));
                    res = r.Receive(e => ep.SetExited(e.Status));
                    break;
                default:
                    throw new InvalidOperationException("unknown op " + op);
            }
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            err = Errgrpc.GoText(e);
        }
        List<List<string>> all = ParseCalls(File.Exists(Path.Combine(d, "calls")) ? File.ReadAllText(Path.Combine(d, "calls")) : "");
        List<List<string>> calls = all[r.Calls..];
        r.Calls = all.Count;
        List<string> plat = r.Plat.Take();

        string where = $"{scenario} step {index} ({op})";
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
        string gotCalls = JsonSerializer.Serialize(calls.Select(c => c.Select(a => Norm(a, d)).ToList()).ToList());
        Check("calls", NormJson(wantCalls), NormJson(gotCalls));
        string wantPlat = st.GetProperty("plat").ValueKind == JsonValueKind.Null ? "[]" : st.GetProperty("plat").GetRawText();
        Check("plat", NormJson(wantPlat), NormJson(JsonSerializer.Serialize(plat.Select(p => Norm(p, d)).ToList())));
    }

    // Both sides' JSON through one serializer, so escaping matches.
    private static string NormJson(string s)
    {
        using JsonDocument doc = JsonDocument.Parse(s);
        return JsonSerializer.Serialize(doc.RootElement);
    }
}
