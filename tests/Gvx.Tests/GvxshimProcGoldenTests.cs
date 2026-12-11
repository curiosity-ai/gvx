// Replays tests/golden/gvxshimproc, written by oracle/golden_gvxshimproc.go:
// the real Go control shim driven through a script of command lines, state
// checks, ttRPC calls, and stop tokens. The test runs the same script
// against the C# shim (tools/Gvx.Gvxshim.Cli) and compares every line.

using System.Diagnostics;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Google.Protobuf;
using Grpc.Core;
using Gvx.Containerd.Runtime.Sandbox.V1.Proto;
using Gvx.Containerd.Runtime.Task.V3.Proto;
using Gvx.Interop;
using Gvx.Shim.Ttrpc;
using DeleteResponseV2 = Gvx.Containerd.Runtime.Task.V2.Proto.DeleteResponse;

namespace Gvx.Tests;

public sealed partial class GvxshimProcGoldenTests
{
    /// <summary>The C# shim executable, built beside this test binary.</summary>
    internal static string ShimBinary()
    {
        string dir = AppContext.BaseDirectory.TrimEnd('/');
        string tfm = Path.GetFileName(dir);
        string cfg = Path.GetFileName(Path.GetDirectoryName(dir))!;
        string root = Path.GetFullPath(Golden.PathOf("..", ".."));
        return Path.Combine(root, "tools", "Gvx.Gvxshim.Cli", "bin", cfg, tfm, "containerd-shim-gvx-v2");
    }

    [Fact]
    public void ScriptMatchesGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the Unix shim lifecycle runs on Linux");
        string binary = ShimBinary();
        Assert.True(File.Exists(binary), $"build tools/Gvx.Gvxshim.Cli first: {binary}");
        string[] lines = Golden.Lines("gvxshimproc", "script.txt");
        string tmpRoot = Directory.CreateTempSubdirectory("gvxg-").FullName;
        // The bundle parent must be resolved already, as canonicalBundle resolves it.
        string baseDir = Gvx.Internal.Gvxshim.Platform.CanonicalBundle(tmpRoot);
        var p = new Driver(binary, baseDir);
        try
        {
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
            Directory.Delete(tmpRoot, recursive: true);
        }
    }

    [GeneratedRegex("""\{"volume":[0-9]+,"object":\[[0-9,]+\]\}""")]
    private static partial Regex IdentityRe();

    [GeneratedRegex(@"\$ENDPOINTS/[0-9a-f]{64}")]
    private static partial Regex KeyRe();

    private sealed class Driver(string binary, string baseDir)
    {
        public readonly StringBuilder Out = new();
        private readonly List<string> _bundles = [];
        private string _bundle = "";
        private string _id = "";
        private JsonElement? _record;
        private string _pid = "";
        private string _gen = "";

        private static string Uid => Posix.Geteuid().ToString(System.Globalization.CultureInfo.InvariantCulture);

        private static string EndpointDir => "/tmp/gvx-shim-" + Uid;

        private string Normalize(string s)
        {
            s = s.Replace(EndpointDir, "$ENDPOINTS", StringComparison.Ordinal).Replace(baseDir, "$BASE", StringComparison.Ordinal);
            s = KeyRe().Replace(s, "$$ENDPOINTS/$$KEY");
            return _gen.Length != 0 ? s.Replace(_gen, "$GEN", StringComparison.Ordinal) : s;
        }

        private static string Q(string s) => GoText.Quote(s);

        public void Step(string step)
        {
            string[] f = step.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            switch (f[0])
            {
                case "bundle":
                    _id = f[1];
                    _bundle = Path.Combine(baseDir, f[1]);
                    _record = null;
                    _pid = _gen = "";
                    if (f.Length > 2 && f[2] == "nocreate")
                    {
                        return;
                    }
                    Directory.CreateDirectory(_bundle);
                    Posix.ChmodPath(Gvx.Runsc.GoOs.CString(_bundle), 0x1c0 /* 0700 */);
                    _bundles.Add(_bundle);
                    return;
                case "run":
                    Run(f[1..]);
                    return;
                case "state":
                    State();
                    return;
                case "ls":
                    Ls();
                    return;
                case "rpc":
                    Rpc(f[1..]);
                    return;
                case "stop":
                    Stop(f[1] == "good");
                    return;
                case "wait":
                    Wait(_bundle);
                    Out.Append("exited\n");
                    return;
                case "mkstate":
                {
                    string state = Path.Combine(_bundle, ".gvx-shim");
                    Directory.CreateDirectory(state);
                    Assert.Equal(0, Posix.ChmodPath(Gvx.Runsc.GoOs.CString(state), Convert.ToUInt32(f[1], 8)));
                    return;
                }
                case "linkstate":
                {
                    string target = Path.Combine(baseDir, _id + "-target");
                    Directory.CreateDirectory(target);
                    File.CreateSymbolicLink(Path.Combine(_bundle, ".gvx-shim"), target);
                    return;
                }
                case "mkdiag":
                    File.WriteAllBytes(Path.Combine(_bundle, ".gvx-shim", "diagnostics.log"), []);
                    Assert.Equal(0, Posix.ChmodPath(Gvx.Runsc.GoOs.CString(Path.Combine(_bundle, ".gvx-shim", "diagnostics.log")), 0x180));
                    return;
                case "mkfifo":
                    Assert.Equal(0, Posix.Mknodat(-100 /* AT_FDCWD */, Gvx.Runsc.GoOs.CString(Path.Combine(_bundle, "log")), 0x1000 | 0x180, 0));
                    return;
            }
            throw new InvalidOperationException("unknown step " + step);
        }

        private string[] IdentityArgs() =>
            ["-namespace", "gvx-golden", "-id", _id, "-address", "unix://" + baseDir + "/containerd.sock", "-bundle", _bundle, "-timeout", "10s"];

        private void Run(string[] f)
        {
            byte[] stdin = [];
            if (f.Length > 0 && f[0].StartsWith("stdin=", StringComparison.Ordinal))
            {
                stdin = Encoding.UTF8.GetBytes(f[0]["stdin=".Length..]);
                f = f[1..];
            }
            var args = new List<string>();
            foreach (string a in f)
            {
                if (a == "$ID")
                {
                    args.AddRange(IdentityArgs());
                    continue;
                }
                args.Add(a.Replace("$BASE", baseDir, StringComparison.Ordinal));
            }
            var psi = new ProcessStartInfo(binary) { RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            foreach (string a in args)
            {
                psi.ArgumentList.Add(a);
            }
            if (Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } host)
            {
                psi.Environment["DOTNET_ROOT"] = Path.GetDirectoryName(host);
            }
            using Process proc = Process.Start(psi)!;
            proc.StandardInput.BaseStream.Write(stdin);
            proc.StandardInput.Close();
            var stdout = new MemoryStream();
            Task copy = proc.StandardOutput.BaseStream.CopyToAsync(stdout);
            Task<string> stderr = proc.StandardError.ReadToEndAsync();
            Assert.True(proc.WaitForExit(TimeSpan.FromMinutes(1)), "the shim did not exit");
            copy.Wait();
            int code = proc.ExitCode;
            Out.Append($"exit={code}\n");
            string action = args.Count > 0 ? args[^1] : "";
            if (code == 0 && action == "delete")
            {
                var response = DeleteResponseV2.Parser.ParseFrom(stdout.ToArray());
                Out.Append($"delete pid={response.Pid} exit_status={response.ExitStatus} exited_at={(response.ExitedAt is not null ? "true" : "false")}\n");
            }
            else
            {
                Out.Append($"stdout={Q(Normalize(Encoding.UTF8.GetString(stdout.ToArray())))}\n");
            }
            Out.Append($"stderr={Q(Normalize(stderr.Result))}\n");
            if (code == 0 && action == "start")
            {
                using JsonDocument doc = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(_bundle, ".gvx-shim", "state.json")));
                _record = doc.RootElement.Clone();
                _pid = _record.Value.GetProperty("shim_pid").GetUInt32().ToString(System.Globalization.CultureInfo.InvariantCulture);
                _gen = _record.Value.GetProperty("generation").GetString()!;
            }
        }

        private void State()
        {
            string path = Path.Combine(_bundle, ".gvx-shim", "state.json");
            if (!File.Exists(path))
            {
                Out.Append("absent\n");
                return;
            }
            var ids = new Dictionary<string, int>();
            string s = IdentityRe().Replace(File.ReadAllText(path), m =>
            {
                if (!ids.TryGetValue(m.Value, out int n))
                {
                    n = ids.Count + 1;
                    ids[m.Value] = n;
                }
                return "#" + n;
            });
            s = s.Replace("\"shim_pid\":" + _pid + ",", "\"shim_pid\":$PID,", StringComparison.Ordinal);
            s = s.Replace("\"owner\":\"" + Uid + "\"", "\"owner\":\"$UID\"", StringComparison.Ordinal);
            Out.Append(Normalize(s)).Append('\n');
        }

        private static string Listing(string dir)
        {
            if (!Directory.Exists(dir))
            {
                return "absent";
            }
            var parts = new List<string>();
            foreach (string path in Directory.EnumerateFileSystemEntries(dir))
            {
                string name = Path.GetFileName(path);
                GoFileInfoEx info = GoFileInfoEx.Lstat(path);
                string kind = info.Type switch { 0x4000 => "dir", 0xc000 => "socket", 0x1000 => "fifo", _ => "file" };
                parts.Add($"{name}:{kind}:{Convert.ToString(info.Mode & 0x1ff, 8)}");
            }
            parts.Sort(StringComparer.Ordinal);
            return string.Join(' ', parts);
        }

        private void Ls()
        {
            Out.Append($"bundle {Listing(_bundle)}\n");
            Out.Append($"state {Listing(Path.Combine(_bundle, ".gvx-shim"))}\n");
            if (_record is null)
            {
                Out.Append("endpoints unknown\n");
                return;
            }
            string task = TaskAddress();
            string key = Path.GetFileName(Path.GetDirectoryName(task))!;
            Out.Append($"endpoints {Listing(Path.Combine(EndpointDir, key))}\n");
        }

        private string TaskAddress() => _record!.Value.GetProperty("task").GetProperty("address").GetString()!["unix://".Length..];

        private string StopAddress() => _record!.Value.GetProperty("stop").GetProperty("address").GetString()!["unix://".Length..];

        private void Rpc(string[] f)
        {
            string service = f[0] switch
            {
                "task" => "containerd.task.v3.Task",
                "sandbox" => "containerd.runtime.sandbox.v1.Sandbox",
                _ => "containerd.nosuch.v1.Nosuch",
            };
            string method = f[1], ns = f[2], id = f[3];
            var s = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            try
            {
                s.Connect(new UnixDomainSocketEndPoint(TaskAddress()));
            }
            catch (SocketException)
            {
                s.Dispose();
                Out.Append("dial error\n");
                return;
            }
            using var client = new Client(new SocketConnection(s));
            var md = new List<KeyValuePair<string, string>>();
            if (ns != "-")
            {
                md.Add(new("containerd-namespace-ttrpc", ns));
            }
            if (f.Length > 4)
            {
                md.Add(new("gvx-startup-probe", f[4] == "probe=good" ? _gen : new string('0', 64)));
            }
            IMessage req = method switch
            {
                "Connect" => new ConnectRequest { Id = id },
                "Shutdown" => new ShutdownRequest { Id = id },
                "Create" => new CreateTaskRequest { Id = id },
                "CreateSandbox" => new CreateSandboxRequest { SandboxId = id },
                _ => new ShutdownSandboxRequest { SandboxId = id },
            };
            byte[] resp;
            try
            {
                resp = client.Call(service, method, req, md, 30_000_000_000);
            }
            catch (RpcException e)
            {
                string code = e.StatusCode == StatusCode.Cancelled ? "Canceled" : e.StatusCode.ToString();
                Out.Append($"code={code} desc={Q(Normalize(e.Status.Detail))}\n");
                return;
            }
            if (method == "Connect")
            {
                var c = ConnectResponse.Parser.ParseFrom(resp);
                string pid = c.ShimPid.ToString(System.Globalization.CultureInfo.InvariantCulture);
                Out.Append($"ok shim_pid={(pid == _pid ? "$PID" : pid)} task_pid={c.TaskPid} version={c.Version}\n");
                return;
            }
            Out.Append("ok\n");
        }

        private void Stop(bool good)
        {
            byte[] token = good ? Convert.FromHexString(_gen) : new byte[32];
            using var s = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            s.ReceiveTimeout = 30_000;
            s.Connect(new UnixDomainSocketEndPoint(StopAddress()));
            s.Send(token);
            byte[] ack = new byte[1];
            Assert.Equal(1, s.Receive(ack));
            Out.Append($"ack={ack[0]}\n");
        }

        // Takes the lifetime lease, which the serving child holds until it exits.
        private static void Wait(string bundle)
        {
            // FileStream takes its own flock for FileShare, so open the descriptor directly.
            int fd = Posix.Open(Gvx.Runsc.GoOs.CString(Path.Combine(bundle, ".gvx-shim", "lease")), 2 | 0x80000 /* O_RDWR|O_CLOEXEC */, 0);
            Assert.True(fd >= 0, $"open lease: {fd}");
            try
            {
                var sw = Stopwatch.StartNew();
                while (Posix.Flock(fd, 2 | 4) < 0)
                {
                    Assert.True(sw.Elapsed < TimeSpan.FromMinutes(1), "the shim kept its lease");
                    Thread.Sleep(10);
                }
                Posix.Flock(fd, 8);
            }
            finally
            {
                Posix.Close(fd);
            }
        }

        // Stops shims a failed run left behind.
        public void Cleanup()
        {
            foreach (string b in _bundles)
            {
                if (!File.Exists(Path.Combine(b, ".gvx-shim", "state.json")))
                {
                    continue;
                }
                string id = Path.GetFileName(b);
                var psi = new ProcessStartInfo(binary) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
                foreach (string a in (string[])["-namespace", "gvx-golden", "-id", id, "-address", "unix://" + baseDir + "/containerd.sock", "-bundle", b, "-timeout", "10s", "delete"])
                {
                    psi.ArgumentList.Add(a);
                }
                if (Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } host)
                {
                    psi.Environment["DOTNET_ROOT"] = Path.GetDirectoryName(host);
                }
                using Process? proc = Process.Start(psi);
                proc?.WaitForExit(TimeSpan.FromSeconds(30));
            }
        }
    }

    /// <summary>The type and mode bits of lstat(2).</summary>
    private readonly record struct GoFileInfoEx(uint Mode)
    {
        public uint Type => Mode & 0xf000;

        public static GoFileInfoEx Lstat(string path)
        {
            Gvx.Runsc.GoFileInfo info = Gvx.Runsc.GoOs.Stat(path, follow: false);
            return new GoFileInfoEx(info.Mode);
        }
    }
}
