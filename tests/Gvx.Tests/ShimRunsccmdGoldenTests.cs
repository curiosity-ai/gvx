// Replays tests/golden/shimrunsccmd, written by oracle/golden_shimrunsccmd.go:
// the pkg/shim/v1/runsccmd client against fake-runsc.sh, a script that
// records each call and prints a canned reply.

using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Gvx.Runsc;
using Gvx.Shim.GoRunc;
using Gvx.Shim.V1.Runsccmd;
using Gvx.Specs;

namespace Gvx.Tests;

[Collection(ShimProcessHooksCollection.Name)]
public sealed class ShimRunsccmdGoldenTests
{
    private sealed class TestIO(string input, string? closeErr) : IIO, IStartCloser
    {
        public readonly MemoryStream Out = new();
        public readonly MemoryStream Err = new();

        public void Dispose()
        {
        }

        public Stream? Stdin() => null;

        public Stream? Stdout() => null;

        public Stream? Stderr() => null;

        public void Set(ExecCommand cmd)
        {
            cmd.Stdin = new MemoryStream(Encoding.UTF8.GetBytes(input));
            cmd.Stdout = Out;
            cmd.Stderr = Err;
        }

        public void CloseAfterStart()
        {
            if (closeErr is not null)
            {
                throw new RunscException(closeErr);
            }
        }
    }

    private sealed class Releaser(string path) : IDisposable
    {
        public void Dispose() => File.WriteAllBytes(path, []);
    }

    private sealed class Console(string path) : IConsoleSocket
    {
        public string Path() => path;
    }

    // Waits for every started process, as the oracle's shimDrainMonitor does.
    private sealed class DrainMonitor : IProcessMonitor
    {
        public readonly List<Task> Pending = [];

        public ChannelReader<Exit> Start(ExecCommand cmd)
        {
            ChannelReader<Exit> ec = DefaultMonitor.Instance.Start(cmd);
            var out_ = Channel.CreateBounded<Exit>(1);
            lock (Pending)
            {
                Pending.Add(Task.Run(async () =>
                {
                    await foreach (Exit e in ec.ReadAllAsync())
                    {
                        out_.Writer.TryWrite(e);
                    }
                    out_.Writer.Complete();
                }));
            }
            return out_.Reader;
        }

        public long Wait(ExecCommand cmd, ChannelReader<Exit> ec) => DefaultMonitor.Instance.Wait(cmd, ec);
    }

    [Fact]
    public void Cases()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        string script = File.ReadAllText(Golden.PathOf("shimrunsccmd", "fake-runsc.sh"));
        string work = Directory.CreateTempSubdirectory("gvx-shimrunsccmd-").FullName;
        IProcessMonitor prevMonitor = Runsccmd.Monitor;
        var drain = new DrainMonitor();
        Runsccmd.Monitor = new LogMonitor(drain);
        try
        {
            int i = 0;
            foreach (string line in File.ReadLines(Golden.PathOf("shimrunsccmd", "cases.jsonl")))
            {
                using JsonDocument doc = JsonDocument.Parse(line);
                RunCase(doc.RootElement, Path.Combine(work, $"case{i++}"), script, drain);
            }
        }
        finally
        {
            Runsccmd.Monitor = prevMonitor;
            Runsccmd.RuntimeDirForTest = null;
            Directory.Delete(work, recursive: true);
        }
    }

    private static string Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";

    private static bool Bool(JsonElement e, string name) => e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.True;

    private static long Int(JsonElement e, string name) => e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.Number ? v.GetInt64() : 0;

    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    private static void RunCase(JsonElement c, string d, string script, DrainMonitor drain)
    {
        string name = Str(c, "name");
        Directory.CreateDirectory(Path.Combine(d, "xdg"));
        File.WriteAllText(Path.Combine(d, "fake"), script);
        File.SetUnixFileMode(Path.Combine(d, "fake"), (UnixFileMode)0x1ED);
        File.WriteAllText(Path.Combine(d, "resp.out"), Str(c, "respOut"));
        File.WriteAllText(Path.Combine(d, "resp.err"), Str(c, "respErr"));
        File.WriteAllText(Path.Combine(d, "resp.code"), Int(c, "respCode").ToString(System.Globalization.CultureInfo.InvariantCulture));
        Runsccmd.RuntimeDirForTest = Path.Combine(d, "xdg");

        JsonElement rs = c.GetProperty("runsc");
        string command = Str(rs, "command");
        var r = new Gvx.Shim.V1.Runsccmd.Runsc
        {
            Command = command == "fake" ? Path.Combine(d, "fake") : command,
            Root = Str(rs, "root"),
            Log = Str(rs, "log"),
            LogFormat = Str(rs, "logFormat"),
            PanicLog = Str(rs, "panicLog"),
            Debug = Bool(rs, "debug"),
            DebugLog = Str(rs, "debugLog"),
            Setpgid = Bool(rs, "setpgid"),
            PdeathSignal = (int)Int(rs, "pdeathsig"),
        };
        if (rs.TryGetProperty("config", out JsonElement cfg))
        {
            r.Config = [];
            foreach (JsonProperty p in cfg.EnumerateObject())
            {
                r.Config[p.Name] = p.Value.GetString()!;
            }
        }
        if (rs.TryGetProperty("debugLogFD", out JsonElement fd))
        {
            r.DebugLogFD = fd.GetInt64();
        }
        TestIO? tio = Bool(c, "io") ? new TestIO(Str(c, "ioIn"), Str(c, "closeErr") is { Length: > 0 } ce ? ce : null) : null;
        IConsoleSocket? console = Str(c, "console") is { Length: > 0 } cs ? new Console(cs) : null;
        bool hasOpts = c.TryGetProperty("opts", out JsonElement o) && o.ValueKind == JsonValueKind.Object;
        string id = Str(c, "id");
        string bundle = Str(c, "bundle");
        string input = Str(c, "input");
        var ctx = CancellationToken.None;

        string result = "";
        string err = "";
        string method = Str(c, "method");
        try
        {
            switch (method)
            {
                case "list":
                    result = Encoding.UTF8.GetString(SpecJson.MarshalList(r.List(ctx)));
                    break;
                case "state":
                    result = Encoding.UTF8.GetString(SpecJson.Marshal(r.State(ctx, id)));
                    break;
                case "create":
                case "run":
                {
                    CreateOpts? co = hasOpts ? new CreateOpts
                    {
                        PidFile = Str(o, "PidFile"),
                        UserLog = Str(o, "UserLog"),
                        FSRestoreImagePath = Str(o, "FSRestoreImagePath"),
                        FSRestoreDirect = Bool(o, "FSRestoreDirect"),
                        IO = tio,
                        ConsoleSocket = console,
                    } : null;
                    if (method == "create")
                    {
                        r.Create(ctx, id, bundle, co);
                    }
                    else
                    {
                        result = "-1";
                        result = r.Run(ctx, id, bundle, co).ToString(System.Globalization.CultureInfo.InvariantCulture);
                    }
                    break;
                }
                case "pause":
                    r.Pause(ctx, id);
                    break;
                case "resume":
                    r.Resume(ctx, id);
                    break;
                case "update":
                {
                    string js = input.Replace("<&>", "5", StringComparison.Ordinal);
                    LinuxResources? res = null;
                    if (js != "null")
                    {
                        res = new LinuxResources();
                        Assert.Null(SpecJson.Unmarshal(Encoding.UTF8.GetBytes(js), res));
                    }
                    r.Update(ctx, id, res);
                    break;
                }
                case "start":
                    r.Start(ctx, id, tio);
                    break;
                case "restore":
                    r.Restore(ctx, id, tio, hasOpts ? new RestoreOpts
                    {
                        ImagePath = Str(o, "ImagePath"),
                        Detach = Bool(o, "Detach"),
                        Direct = Bool(o, "Direct"),
                        Background = Bool(o, "Background"),
                    } : null);
                    break;
                case "checkpoint":
                case "fscheckpoint":
                {
                    CheckpointOpts? co = hasOpts ? new CheckpointOpts
                    {
                        ImagePath = Str(o, "ImagePath"),
                        LeaveRunning = Bool(o, "LeaveRunning"),
                        Direct = Bool(o, "Direct"),
                        Compression = Str(o, "Compression"),
                        ExcludeCommittedZeroPages = Bool(o, "ExcludeCommittedZeroPages"),
                        SaveRestoreExecArgv = Str(o, "SaveRestoreExecArgv"),
                        SaveRestoreExecTimeout = Str(o, "SaveRestoreExecTimeout"),
                        CudaCheckpointPath = Str(o, "CudaCheckpointPath"),
                        CudaCheckpointSequential = Bool(o, "CudaCheckpointSequential"),
                        WorkPath = Str(o, "WorkPath"),
                        FSPath = Str(o, "FSPath"),
                    } : null;
                    if (method == "checkpoint")
                    {
                        r.Checkpoint(ctx, id, co);
                    }
                    else
                    {
                        r.FSCheckpoint(ctx, id, co);
                    }
                    break;
                }
                case "wait":
                    result = "0";
                    result = r.Wait(ctx, id).ToString(System.Globalization.CultureInfo.InvariantCulture);
                    break;
                case "waitopts":
                    result = "0";
                    result = r.WaitWithOptions(ctx, id, hasOpts ? new WaitOpts
                    {
                        Checkpoint = Bool(o, "Checkpoint"),
                        Restore = Bool(o, "Restore"),
                        FSCheckpoint = Bool(o, "FSCheckpoint"),
                        FSRestore = Bool(o, "FSRestore"),
                        PID = Int(o, "PID"),
                        RootPID = Int(o, "RootPID"),
                    } : null).ToString(System.Globalization.CultureInfo.InvariantCulture);
                    break;
                case "exec":
                {
                    var p = new Process();
                    Assert.Null(SpecJson.Unmarshal(Encoding.UTF8.GetBytes(input), p));
                    r.Exec(ctx, id, p, hasOpts ? new ExecOpts
                    {
                        PidFile = Str(o, "PidFile"),
                        InternalPidFile = Str(o, "InternalPidFile"),
                        Detach = Bool(o, "Detach"),
                        IO = tio,
                        ConsoleSocket = console,
                    } : null);
                    break;
                }
                case "delete":
                    r.Delete(ctx, id, hasOpts ? new DeleteOpts { Force = Bool(o, "Force") } : null);
                    break;
                case "kill":
                    r.Kill(ctx, id, Int(c, "sig"), hasOpts ? new KillOpts { All = Bool(o, "All"), Pid = Int(o, "Pid") } : null);
                    break;
                case "stats":
                    result = Encoding.UTF8.GetString(SpecJson.Marshal(r.Stats(ctx, id)));
                    break;
                case "events":
                {
                    File.WriteAllBytes(Path.Combine(d, "hold"), []);
                    using var release = new Releaser(Path.Combine(d, "release"));
                    ChannelReader<Event> ch = r.Events(ctx, id, Int(c, "interval"));
                    var sb = new StringBuilder();
                    while (ch.WaitToReadAsync().AsTask().GetAwaiter().GetResult())
                    {
                        Assert.True(ch.TryRead(out Event? e));
                        if (e!.Err is not null)
                        {
                            sb.Append($"error {e.Type}|{e.Err}\n");
                            break;
                        }
                        sb.Append(Encoding.UTF8.GetString(SpecJson.Marshal(e))).Append('\n');
                    }
                    result = sb.ToString();
                    break;
                }
                case "ps":
                    result = "[" + string.Join(' ', r.Ps(ctx, id) ?? []) + "]";
                    break;
                case "top":
                {
                    TopResults t = r.Top(ctx, id);
                    var sb = new StringBuilder();
                    sb.Append(string.Join('|', t.Headers ?? [])).Append('\n');
                    foreach (List<string> p in t.Processes ?? [])
                    {
                        sb.Append(string.Join('|', p)).Append('\n');
                    }
                    result = sb.ToString();
                    break;
                }
                case "formatlog":
                    result = Runsccmd.FormatShimLogPath(input, id);
                    break;
                default:
                    Assert.Fail($"unknown method {method}");
                    break;
            }
        }
        catch (RunscException e)
        {
            err = e.Message;
        }
        catch (Exception e) when (e is IndexOutOfRangeException or ArgumentOutOfRangeException)
        {
            result = "panic";
        }
        Task.WaitAll([.. drain.Pending]);
        drain.Pending.Clear();

        string cwd = Environment.CurrentDirectory;
        string Norm(string s) => System.Text.RegularExpressions.Regex.Replace(
            s.Replace(d, "$DIR", StringComparison.Ordinal).Replace(cwd, "$CWD", StringComparison.Ordinal), "runsc-process[0-9]+", "runsc-process*");

        Assert.Equal(name + ": " + Str(c, "err"), name + ": " + Norm(err));
        Assert.Equal(name + ": " + Str(c, "result"), name + ": " + Norm(result));
        Assert.Equal(name + ": " + Str(c, "ioOut"), name + ": " + (tio is null ? "" : Encoding.UTF8.GetString(tio.Out.ToArray())));
        Assert.Equal(Str(c, "ioErr"), tio is null ? "" : Encoding.UTF8.GetString(tio.Err.ToArray()));
        string calls = File.Exists(Path.Combine(d, "calls")) ? File.ReadAllText(Path.Combine(d, "calls")) : "";
        Assert.Equal(Canon(c.GetProperty("calls")), CanonCalls(calls, Norm));
        Assert.Equal(name + ": " + Str(c, "pgroup"), name + ": " + (File.Exists(Path.Combine(d, "pgroup")) ? File.ReadAllText(Path.Combine(d, "pgroup")) : ""));
        Assert.Equal(Str(c, "stdin"), File.Exists(Path.Combine(d, "stdin")) ? File.ReadAllText(Path.Combine(d, "stdin")) : "");
        Assert.Equal(Str(c, "process"), File.Exists(Path.Combine(d, "process")) ? Norm(File.ReadAllText(Path.Combine(d, "process"))) : "");
        string[] temps = [.. Directory.GetFileSystemEntries(Path.Combine(d, "xdg")).Select(Path.GetFileName).Order(StringComparer.Ordinal)!];
        Assert.Equal(c.GetProperty("temps").ValueKind == JsonValueKind.Null ? "" : string.Join(',', c.GetProperty("temps").EnumerateArray().Select(t => t.GetString())), string.Join(',', temps.Select(t => Norm(t!))));
    }

    private static string Canon(JsonElement calls) =>
        calls.ValueKind == JsonValueKind.Null ? "" : string.Join(";", calls.EnumerateArray().Select(a => string.Join(",", a.EnumerateArray().Select(x => x.GetString()))));

    private static string CanonCalls(string s, Func<string, string> norm)
    {
        string[] lines = s.Split('\n');
        var out_ = new List<string>();
        for (int i = 0; i < lines.Length && lines[i].Length != 0;)
        {
            int n = int.Parse(lines[i], System.Globalization.CultureInfo.InvariantCulture);
            out_.Add(string.Join(",", lines.Skip(i + 1).Take(n).Select(norm)));
            i += 1 + n;
        }
        return string.Join(";", out_);
    }
}
