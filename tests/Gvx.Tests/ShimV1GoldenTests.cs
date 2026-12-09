// Replays tests/golden/shimv1, written by oracle/golden_shimv1.go: the real
// Go runsc shim (shim/main.go) driven through a script of command lines,
// file checks, ttRPC calls, and the events it forwards to a recording
// events server. The test runs the same script against the C# shim
// (tools/Gvx.ShimRunsc.Cli) and compares every line.
//
// The serving shim creates its socket under /run/containerd/s, as the Go
// shim does. runsc is a fake script; nothing is mounted.

using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Google.Protobuf;
using Google.Protobuf.Reflection;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Gvx.Containerd;
using Gvx.Containerd.Runtime.Sandbox.V1.Proto;
using Gvx.Containerd.Runtime.Task.V3.Proto;
using Gvx.Containerd.Services.Ttrpc.Events.V1.Proto;
using Gvx.Containerd.Types.Proto;
using Gvx.Interop;
using Gvx.Internal.Gvxshim;
using Gvx.Proto;
using Gvx.Shim.Ttrpc;
using Method = Gvx.Shim.Ttrpc.Method;
using TtrpcServer = Gvx.Shim.Ttrpc.Server;

namespace Gvx.Tests;

public sealed partial class ShimV1GoldenTests
{
    /// <summary>The C# shim executable, built beside this test binary.</summary>
    internal static string ShimBinary()
    {
        string dir = AppContext.BaseDirectory.TrimEnd('/');
        string tfm = Path.GetFileName(dir);
        string cfg = Path.GetFileName(Path.GetDirectoryName(dir))!;
        string root = Path.GetFullPath(Golden.PathOf("..", ".."));
        return Path.Combine(root, "tools", "Gvx.ShimRunsc.Cli", "bin", cfg, tfm, "containerd-shim-runsc-v1");
    }

    [Fact]
    public void ScriptMatchesGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the runsc shim runs on Linux");
        Assert.SkipUnless(Posix.Geteuid() == 0, "the shim creates its socket under /run/containerd");
        string binary = ShimBinary();
        Assert.True(File.Exists(binary), $"build tools/Gvx.ShimRunsc.Cli first: {binary}");
        string[] lines = Golden.Lines("shimv1", "script.txt");
        string baseDir = Directory.CreateTempSubdirectory("gvxsv1-").FullName;
        var p = new Driver(binary, baseDir);
        try
        {
            p.Setup();
            int i = 0;
            while (i < lines.Length)
            {
                Assert.StartsWith("> ", lines[i]);
                string step = lines[i][2..];
                int j = i + 1;
                while (j < lines.Length && !lines[j].StartsWith("> ", StringComparison.Ordinal))
                {
                    j++;
                }
                string want = string.Join("\n", lines[(i + 1)..j]);
                p.Out.Clear();
                p.Step(step);
                string got = p.Out.ToString().TrimEnd('\n');
                Assert.True(want == got, $"step {step}:\nwant:\n{want}\ngot:\n{got}");
                i = j;
            }
        }
        finally
        {
            p.Cleanup();
            Directory.Delete(baseDir, recursive: true);
        }
    }

    /// <summary>Unit check of the socket address hash (Go: shim.SocketAddress).</summary>
    [Fact]
    public void SocketAddressHashesPath()
    {
        using ShimContext ctx = ShimContext.WithNamespace(ShimContext.Background, "ns");
        string got = ShimUtil.SocketAddress(ctx, "/run/containerd/containerd.sock", "id", false);
        string want = "unix:///run/containerd/s/" + Convert.ToHexStringLower(SHA256.HashData("/run/containerd/containerd.sock/ns/id"u8));
        Assert.Equal(want, got);
        string dbg = ShimUtil.SocketAddress(ctx, "/run/containerd/containerd.sock", "id", true);
        Assert.Equal("unix:///run/containerd/s/" + Convert.ToHexStringLower(SHA256.HashData("/run/containerd/containerd.sock/ns/id/debug"u8)), dbg);
        Assert.Equal("{\"version\":3,\"address\":\"unix:///x\\u003c\",\"protocol\":\"ttrpc\"}", new BootstrapParams(3, "unix:///x<", "ttrpc").Json());
        Assert.Equal("containerd-shim-runsc-v1", ShimUtil.BinaryName("io.containerd.runsc.v1"));
        Assert.Equal("", ShimUtil.BinaryName("runsc"));
    }

    private const long ZeroSeconds = -62135596800;

    // Go: shimV1Text. Set times other than the zero time print as one second.
    internal static string Text(IMessage m)
    {
        m = m.Descriptor.Parser.ParseFrom(m.ToByteString());
        FixTimes(m);
        return ProtoText.Marshal(m);
    }

    private static void FixTimes(IMessage m)
    {
        foreach (FieldDescriptor fd in m.Descriptor.Fields.InFieldNumberOrder())
        {
            if (fd.FieldType != FieldType.Message || fd.IsRepeated || fd.IsMap)
            {
                continue;
            }
            if (fd.Accessor.GetValue(m) is not IMessage v)
            {
                continue;
            }
            if (v is Timestamp ts)
            {
                if (ts.Seconds != ZeroSeconds || ts.Nanos != 0)
                {
                    fd.Accessor.SetValue(m, new Timestamp { Seconds = 1 });
                }
                continue;
            }
            FixTimes(v);
        }
    }

    [GeneratedRegex(@"""capabilities"":\[[^\]]*\]")]
    private static partial Regex CapsRe();

    // Go: shimV1SortCaps. runsc lists capabilities in map order.
    private static string SortCaps(string s) => CapsRe().Replace(s, m =>
    {
        string inner = m.Value["\"capabilities\":[".Length..^1];
        string[] caps = inner.Split(',');
        Array.Sort(caps, StringComparer.Ordinal);
        return "\"capabilities\":[" + string.Join(',', caps) + "]";
    });

    [GeneratedRegex(@"(?m)^  Go version: .*$")]
    private static partial Regex GoVersionRe();

    private sealed class Driver(string binary, string baseDir)
    {
        public readonly StringBuilder Out = new();
        private readonly string _bundle = Path.Combine(baseDir, "b");
        private readonly Lock _evMu = new();
        private readonly List<(string Md, Envelope Ev)> _events = [];
        private TtrpcServer? _server;
        private int _logFd = -1;
        private volatile bool _done;
        private string _pid = "";
        private int _seen;
        private int _calls;

        private static string Q(string s) => GoText.Quote(s);

        private string Address => Path.Combine(baseDir, "containerd.sock");

        private string SocketAddress()
        {
            byte[] d = SHA256.HashData(Encoding.UTF8.GetBytes(Address + "/gvx-golden/c1"));
            return "unix:///run/containerd/s/" + Convert.ToHexStringLower(d);
        }

        private string Normalize(string s)
        {
            s = s.Replace(SocketAddress(), "unix:///run/containerd/s/$HASH", StringComparison.Ordinal)
                .Replace(binary, "$BIN", StringComparison.Ordinal)
                .Replace(baseDir, "$BASE", StringComparison.Ordinal);
            return GoVersionRe().Replace(s, "  Go version: $$GO");
        }

        public void Setup()
        {
            foreach (string d in new[] { Path.Combine(baseDir, "r"), Path.Combine(baseDir, "root"), Path.Combine(baseDir, "xdg"), _bundle })
            {
                Directory.CreateDirectory(d);
            }
            File.WriteAllText(Path.Combine(baseDir, "r", "create.code"), "0");
            File.WriteAllText(Path.Combine(baseDir, "r", "create.pid"), "0");
            File.WriteAllText(Path.Combine(baseDir, "r", "state.out"), "{\"id\":\"c1\",\"pid\":0,\"status\":\"created\",\"bundle\":\"\",\"rootfs\":\"\",\"created\":\"0001-01-01T00:00:00Z\",\"annotations\":null}");
            File.WriteAllText(Path.Combine(_bundle, "config.json"), "{\"ociVersion\":\"1.0.0\",\"process\":{\"user\":{\"uid\":0,\"gid\":0},\"args\":[\"sh\"],\"cwd\":\"/\"},\"root\":{\"path\":\"rootfs\"}}");
            File.WriteAllText(Path.Combine(_bundle, "runsc.toml"), $"binary_name = {Q(Path.Combine(baseDir, "runsc"))}\nroot = {Q(Path.Combine(baseDir, "root"))}\n");
            string runsc = Path.Combine(baseDir, "runsc");
            File.WriteAllText(runsc, File.ReadAllText(Golden.PathOf("shimv1", "fake-runsc.sh")));
            Assert.Equal(0, Posix.ChmodPath(Gvx.Runsc.GoOs.CString(runsc), 0x1ed /* 0755 */));
            string log = Path.Combine(_bundle, "log");
            Assert.Equal(0, Posix.Mknodat(-100 /* AT_FDCWD */, Gvx.Runsc.GoOs.CString(log), 0x1000 | 0x180, 0));
            _logFd = Posix.Open(Gvx.Runsc.GoOs.CString(log), 0x2 | 0x800 | 0x80000 /* O_RDWR|O_NONBLOCK|O_CLOEXEC */, 0);
            Assert.True(_logFd >= 0);
            var drain = new Thread(() =>
            {
                byte[] buf = new byte[4096];
                while (!_done)
                {
                    while (Posix.Read(_logFd, buf) > 0)
                    {
                    }
                    Thread.Sleep(20);
                }
            })
            { IsBackground = true };
            drain.Start();
            _server = new TtrpcServer();
            _server.RegisterService(Gvx.Containerd.RemoteEventsPublisher.EventsService, new Dictionary<string, Method>
            {
                ["Forward"] = (payload, ctx) =>
                {
                    ForwardRequest req = ForwardRequest.Parser.ParseFrom(payload.Span);
                    string md = ctx.Metadata.FirstOrDefault(kv => kv.Key == Namespaces.TTRPCHeader).Value ?? "";
                    lock (_evMu)
                    {
                        _events.Add((md, req.Envelope));
                    }
                    return new Empty();
                },
            });
            var listener = new PollListener(ShimUtil.Listen(Path.Combine(baseDir, "events.sock")));
            var t = new Thread(() =>
            {
                try
                {
                    _server.Serve(listener);
                }
                catch (ObjectDisposedException)
                {
                }
            })
            { IsBackground = true };
            t.Start();
        }

        public void Cleanup()
        {
            if (int.TryParse(_pid, out int n) && !Exited(_pid))
            {
                Posix.Kill(n, 9);
            }
            try
            {
                File.Delete(SocketAddress()["unix://".Length..]);
            }
            catch (IOException)
            {
            }
            _server?.Close();
            _done = true;
        }

        public void Step(string step)
        {
            string[] f = step.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            switch (f[0])
            {
                case "run":
                    Run(f[1..]);
                    return;
                case "files":
                    Files();
                    return;
                case "rpc":
                    Rpc(f[1..]);
                    return;
                case "wait":
                    Wait();
                    return;
                case "exit":
                    // Ends the fake runsc wait with exit status 3.
                    File.WriteAllText(Path.Combine(baseDir, "r", "wait.out"), "{\"exitStatus\":3}");
                    File.WriteAllBytes(Path.Combine(baseDir, "exit"), []);
                    PrintEvents(1);
                    return;
            }
            throw new InvalidOperationException("unknown step " + step);
        }

        private void Run(string[] f)
        {
            var args = new List<string>();
            foreach (string a in f)
            {
                if (a == "$IDENT")
                {
                    args.AddRange(["-namespace", "gvx-golden", "-id", "c1", "-address", Address]);
                    continue;
                }
                args.Add(a);
            }
            // A user namespace makes the shim's OOM score write fail and be
            // ignored, and a private mount namespace lets Delete's rootfs
            // unmount see EINVAL, as in the Go run.
            var psi = new ProcessStartInfo("unshare")
            {
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                WorkingDirectory = _bundle,
            };
            foreach (string a in (string[])["--user", "--map-root-user", "--mount", binary, .. args])
            {
                psi.ArgumentList.Add(a);
            }
            psi.Environment["TTRPC_ADDRESS"] = Path.Combine(baseDir, "events.sock");
            psi.Environment["XDG_RUNTIME_DIR"] = Path.Combine(baseDir, "xdg");
            if (Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } host)
            {
                psi.Environment["DOTNET_ROOT"] = Path.GetDirectoryName(host);
            }
            using Process proc = Process.Start(psi)!;
            proc.StandardInput.Close();
            var stdout = new MemoryStream();
            Task copy = proc.StandardOutput.BaseStream.CopyToAsync(stdout);
            Task<string> stderr = proc.StandardError.ReadToEndAsync();
            Assert.True(proc.WaitForExit(TimeSpan.FromMinutes(1)), "the shim did not exit");
            copy.Wait();
            int code = proc.ExitCode;
            Out.Append($"exit={code}\n");
            string last = args[^1];
            if (code == 0 && last == "delete")
            {
                var r = DeleteResponse.Parser.ParseFrom(stdout.ToArray());
                Out.Append($"delete {Text(r)}\n");
            }
            else if (code == 0 && last == "-info")
            {
                var r = RuntimeInfo.Parser.ParseFrom(stdout.ToArray());
                Any? feat = r.Features;
                r.Features = null;
                Out.Append($"info {Text(r)}\n");
                if (feat is not null)
                {
                    Out.Append($"features {feat.TypeUrl}\n{SortCaps(feat.Value.ToStringUtf8())}\n");
                }
            }
            else
            {
                Out.Append($"stdout={Q(Normalize(Encoding.UTF8.GetString(stdout.ToArray())))}\n");
            }
            Out.Append($"stderr={Q(Normalize(stderr.Result))}\n");
            PrintCalls();
            if (code == 0 && last == "start" && _pid.Length == 0)
            {
                _pid = File.ReadAllText(Path.Combine(_bundle, "shim.pid"));
            }
        }

        private void Files()
        {
            foreach (string name in new[] { "address", "shim.pid" })
            {
                string path = Path.Combine(_bundle, name);
                if (!File.Exists(path))
                {
                    Out.Append($"{name} absent\n");
                    continue;
                }
                string b = File.ReadAllText(path);
                string s = name == "shim.pid" && b == _pid ? "$PID" : Normalize(b);
                Out.Append($"{name} {Q(s)}\n");
            }
            bool exists = Path.Exists(SocketAddress()["unix://".Length..]);
            Out.Append($"socket {(exists ? "true" : "false")}\n");
        }

        private static bool Exited(string pid)
        {
            string s;
            try
            {
                s = File.ReadAllText($"/proc/{pid}/stat");
            }
            catch (IOException)
            {
                return true;
            }
            int i = s.LastIndexOf(')');
            return i < 0 || i + 2 >= s.Length || s[i + 2] == 'Z';
        }

        private void Wait()
        {
            var sw = Stopwatch.StartNew();
            while (!Exited(_pid))
            {
                Assert.True(sw.Elapsed < TimeSpan.FromSeconds(20), "shim did not exit");
                Thread.Sleep(10);
            }
            Out.Append("exited\n");
        }

        private void PrintCalls()
        {
            string path = Path.Combine(baseDir, "calls");
            string[] lines = File.Exists(path) ? File.ReadAllText(path).Split('\n') : [];
            var calls = new List<string>();
            for (int i = 0; i < lines.Length && lines[i].Length != 0;)
            {
                int n = int.Parse(lines[i], System.Globalization.CultureInfo.InvariantCulture);
                calls.Add(string.Join(' ', lines[(i + 1)..(i + 1 + n)]));
                i += 1 + n;
            }
            foreach (string c in calls.Skip(_calls))
            {
                Out.Append($"call {Normalize(c)}\n");
            }
            _calls = calls.Count;
        }

        private void Rpc(string[] f)
        {
            string method = f[0], id = f[1];
            int want = 0;
            foreach (string a in f[2..])
            {
                if (a.StartsWith("events=", StringComparison.Ordinal))
                {
                    want = int.Parse(a["events=".Length..], System.Globalization.CultureInfo.InvariantCulture);
                }
            }
            int fd = ShimUtil.AnonDialer(SocketAddress(), TimeSpan.FromSeconds(1));
            using var client = new Client(new SocketConnection(new System.Net.Sockets.Socket(new System.Net.Sockets.SafeSocketHandle(fd, true))));
            KeyValuePair<string, string>[] md = [new(Namespaces.TTRPCHeader, "gvx-golden")];
            const string task = "containerd.task.v3.Task";
            const string sbx = "containerd.runtime.sandbox.v1.Sandbox";
            IMessage? resp = null;
            try
            {
                string cfg = Path.Combine(_bundle, "runsc.toml");
                resp = method switch
                {
                    "Connect" => client.Call(task, method, new ConnectRequest { Id = id }, ConnectResponse.Parser, md),
                    "State" => client.Call(task, method, new StateRequest { Id = id }, StateResponse.Parser, md),
                    "Pids" => client.Call(task, method, new PidsRequest { Id = id }, PidsResponse.Parser, md),
                    "Create" => client.Call(task, method, new CreateTaskRequest
                    {
                        Id = id,
                        Bundle = _bundle,
                        Options = new Any { TypeUrl = "runtimeoptions.v1.Options", Value = Google.Protobuf.ByteString.CopyFrom([0x12, (byte)cfg.Length, .. Encoding.UTF8.GetBytes(cfg)]) },
                    }, CreateTaskResponse.Parser, md),
                    "Start" => client.Call(task, method, new StartRequest { Id = id }, StartResponse.Parser, md),
                    "Pause" => client.Call(task, method, new PauseRequest { Id = id }, Empty.Parser, md),
                    "Resume" => client.Call(task, method, new ResumeRequest { Id = id }, Empty.Parser, md),
                    "Delete" => client.Call(task, method, new DeleteRequest { Id = id }, DeleteResponse.Parser, md),
                    "Shutdown" => client.Call(task, method, new ShutdownRequest { Id = id }, Empty.Parser, md),
                    "CreateSandbox" => client.Call(sbx, method, new CreateSandboxRequest { SandboxId = id }, CreateSandboxResponse.Parser, md),
                    "PingSandbox" => client.Call(sbx, method, new PingRequest { SandboxId = id }, PingResponse.Parser, md),
                    _ => throw new InvalidOperationException("unknown method " + method),
                };
            }
            catch (RpcException e)
            {
                Out.Append($"error {(int)e.StatusCode} {Q(Normalize(e.Status.Detail))}\n");
            }
            if (resp is not null)
            {
                string s = Text(resp);
                if (_pid.Length != 0)
                {
                    s = Regex.Replace(s, $@"\b{_pid}\b", "$$PID");
                }
                Out.Append($"ok {Q(Normalize(s))}\n");
            }
            PrintCalls();
            PrintEvents(want);
        }

        private static readonly Dictionary<string, MessageDescriptor> s_events =
            Gvx.Containerd.Events.Proto.TaskReflection.Descriptor.MessageTypes.ToDictionary(d => d.FullName);

        private void PrintEvents(int want)
        {
            var sw = Stopwatch.StartNew();
            while (true)
            {
                lock (_evMu)
                {
                    if (_events.Count >= _seen + want)
                    {
                        break;
                    }
                }
                Assert.True(sw.Elapsed < TimeSpan.FromSeconds(20), $"want {want} events");
                Thread.Sleep(10);
            }
            List<(string Md, Envelope Ev)> evs;
            lock (_evMu)
            {
                evs = _events[_seen..];
                _seen = _events.Count;
            }
            foreach ((string md, Envelope ev) in evs)
            {
                IMessage msg = s_events[ev.Event.TypeUrl].Parser.ParseFrom(ev.Event.Value);
                bool ts = ev.Timestamp.ToDateTime() > DateTime.UnixEpoch;
                Out.Append($"event md={md} ns={ev.Namespace} topic={ev.Topic} type={ev.Event.TypeUrl} ts={(ts ? "true" : "false")} {Normalize(Text(msg))}\n");
            }
        }
    }
}
