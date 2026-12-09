// The process flows of the gvxshimwin host golden: winProcEmit in
// oracle/gvxshimwinhostshadow/emit.go runs the Go shim through start, ttRPC,
// stop, and delete steps on Windows; this part of GvxshimWinHostGoldenTests
// runs the C# shim (tools/Gvx.Gvxshim.Cli) through the same steps and
// prints the same lines.

using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Google.Protobuf;
using Grpc.Core;
using Gvx.Containerd.Runtime.Task.V3.Proto;
using Gvx.Internal.Gvxshim;
using Gvx.Interop;
using Gvx.Shim.Ttrpc;
using DeleteResponseV2 = Gvx.Containerd.Runtime.Task.V2.Proto.DeleteResponse;

namespace Gvx.Tests;

public sealed partial class GvxshimWinHostGoldenTests
{
    private const string ProcAddress = @"\\.\pipe\gvxg-containerd";

    [GeneratedRegex("gvx-shim-[0-9a-f]{64}-")]
    private static partial Regex WinKeyRe();

    [GeneratedRegex("""\{"volume":[0-9]+,"object":\[[0-9,]+\]\}""")]
    private static partial Regex WinIdentityRe();

    [SupportedOSPlatform("windows")]
    private static void Proc(List<string> got)
    {
        string binary = GvxshimProcGoldenTests.ShimBinary() + ".exe";
        Assert.True(File.Exists(binary), $"build tools/Gvx.Gvxshim.Cli first: {binary}");
        string tmp = Directory.CreateTempSubdirectory("gvxg-").FullName;
        var p = new WinProc(binary, Platform.CanonicalBundle(tmp), WinShimPlatform.CurrentOwner(), got);
        got.Add($"proc canonical abs={T(WinRoot.IsAbs(p.Base))} clean={T(GoPathWindows.Clean(p.Base) == p.Base)}");
        try
        {
            foreach (string step in WinProcScript)
            {
                got.Add("> " + step);
                p.Step(step);
            }
        }
        finally
        {
            p.Cleanup();
            Directory.Delete(tmp, recursive: true);
        }
    }

    private static readonly string[] WinProcScript =
    [
        "bundle cli",
        "run $ID frob",
        "run $ID -address=relative start",
        "bundle missing nocreate",
        "run $ID start",
        "run $ID delete",
        "bundle live",
        "run $ID start",
        "state",
        "ls",
        "run $ID start",
        "rpc Connect gvx-golden live",
        "rpc Connect gvx-golden other",
        "rpc Connect gvx-golden live probe",
        "run $ID delete",
        "wait",
        "state",
        "ls",
        "bundle shut",
        "run $ID start",
        "rpc Shutdown gvx-golden shut",
        "wait",
        "state",
        "ls",
        "run $ID delete",
        "ls",
        "bundle token",
        "run $ID start",
        "stop bad",
        "stop good",
        "wait",
        "run $ID delete",
        "ls",
    ];

    [SupportedOSPlatform("windows")]
    private sealed class WinProc(string binary, string baseDir, string owner, List<string> got)
    {
        private string _bundle = "";
        private string _id = "";
        private JsonElement? _record;
        private string _pid = "";
        private string _gen = "";

        public string Base => baseDir;

        // Go: winProc.normalize.
        private string Normalize(string s)
        {
            s = s.Replace(baseDir.Replace("\\", "\\\\", StringComparison.Ordinal), "$BASE", StringComparison.Ordinal);
            s = s.Replace(baseDir, "$BASE", StringComparison.Ordinal).Replace(owner, "$OWNER", StringComparison.Ordinal);
            s = WinKeyRe().Replace(s, "gvx-shim-$$KEY-");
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
                    _bundle = GoPathWindows.Join(baseDir, f[1]);
                    _record = null;
                    _pid = _gen = "";
                    if (f.Length > 2 && f[2] == "nocreate")
                    {
                        return;
                    }
                    Directory.CreateDirectory(_bundle);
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
                    got.Add("exited");
                    return;
            }
            throw new InvalidOperationException("unknown step " + step);
        }

        private string[] IdentityArgs() => IdentityArgs(_id, _bundle);

        private static string[] IdentityArgs(string id, string bundle) =>
            ["-namespace", "gvx-golden", "-id", id, "-address", ProcAddress, "-bundle", bundle, "-timeout", "10s"];

        private void Run(string[] f)
        {
            var args = new List<string>();
            foreach (string a in f)
            {
                if (a == "$ID")
                {
                    args.AddRange(IdentityArgs());
                    continue;
                }
                args.Add(a);
            }
            (int code, byte[] stdout, string stderr) = Exec(args);
            got.Add($"exit={code}");
            string action = args[^1];
            if (code == 0 && action == "delete")
            {
                var response = DeleteResponseV2.Parser.ParseFrom(stdout);
                got.Add($"delete pid={response.Pid} exit_status={response.ExitStatus} exited_at={(response.ExitedAt is not null ? "true" : "false")}");
            }
            else
            {
                got.Add($"stdout={Q(Normalize(Encoding.UTF8.GetString(stdout)))}");
            }
            got.Add($"stderr={Q(Normalize(stderr))}");
            if (code == 0 && action == "start")
            {
                using JsonDocument doc = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(_bundle, ".gvx-shim", "state.json")));
                _record = doc.RootElement.Clone();
                _pid = _record.Value.GetProperty("shim_pid").GetUInt32().ToString(System.Globalization.CultureInfo.InvariantCulture);
                _gen = _record.Value.GetProperty("generation").GetString()!;
            }
        }

        private (int Code, byte[] Stdout, string Stderr) Exec(List<string> args)
        {
            var psi = new ProcessStartInfo(binary) { RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            foreach (string a in args)
            {
                psi.ArgumentList.Add(a);
            }
            using Process proc = Process.Start(psi)!;
            proc.StandardInput.Close();
            var stdout = new MemoryStream();
            Task copy = proc.StandardOutput.BaseStream.CopyToAsync(stdout);
            Task<string> stderr = proc.StandardError.ReadToEndAsync();
            Assert.True(proc.WaitForExit(TimeSpan.FromMinutes(1)), "the shim did not exit");
            copy.Wait();
            return (proc.ExitCode, stdout.ToArray(), stderr.Result);
        }

        private void State()
        {
            string path = Path.Combine(_bundle, ".gvx-shim", "state.json");
            if (!File.Exists(path))
            {
                got.Add("absent");
                return;
            }
            var ids = new Dictionary<string, int>();
            string s = WinIdentityRe().Replace(File.ReadAllText(path), m =>
            {
                if (!ids.TryGetValue(m.Value, out int n))
                {
                    n = ids.Count + 1;
                    ids[m.Value] = n;
                }
                return "#" + n;
            });
            s = s.Replace("\"shim_pid\":" + _pid + ",", "\"shim_pid\":$PID,", StringComparison.Ordinal);
            got.Add(Normalize(s));
        }

        // Go: winListing (os.ReadDir, sorted).
        private static string Listing(string dir)
        {
            if (!Directory.Exists(dir))
            {
                return "absent";
            }
            var parts = new List<string>();
            foreach (FileSystemInfo e in new DirectoryInfo(dir).EnumerateFileSystemInfos())
            {
                parts.Add(e.Name + ":" + ((e.Attributes & FileAttributes.Directory) != 0 ? "dir" : "file"));
            }
            parts.Sort(StringComparer.Ordinal);
            return string.Join(' ', parts);
        }

        private void Ls()
        {
            got.Add($"bundle {Listing(_bundle)}");
            got.Add($"state {Listing(Path.Combine(_bundle, ".gvx-shim"))}");
            if (_record is null)
            {
                got.Add("endpoints unknown");
                return;
            }
            got.Add($"endpoints absent={Class(Try(() => WinShimPlatform.AbsentEndpoints(Address("task"), Address("stop"))))}");
        }

        private string Address(string kind) => _record!.Value.GetProperty(kind).GetProperty("address").GetString()!;

        private void Rpc(string[] f)
        {
            string method = f[0], ns = f[1], id = f[2];
            using ShimContext ctx = ShimContext.WithTimeout(ShimContext.Background, TimeSpan.FromSeconds(30));
            ShimConn conn;
            try
            {
                conn = WinShimPlatform.DialLocal(ctx, Address("task"));
            }
            catch (Exception e) when (Gvx.Internal.Gvxshim.Defer.IsGoError(e))
            {
                got.Add("dial error");
                return;
            }
            using var client = new Client(new ShimConnConnection(conn));
            var md = new List<KeyValuePair<string, string>> { new("containerd-namespace-ttrpc", ns) };
            if (f.Length > 3)
            {
                md.Add(new("gvx-startup-probe", _gen));
            }
            IMessage req = method == "Connect" ? new ConnectRequest { Id = id } : new ShutdownRequest { Id = id };
            byte[] resp;
            try
            {
                resp = client.Call("containerd.task.v3.Task", method, req, md, 30_000_000_000);
            }
            catch (RpcException e)
            {
                string code = e.StatusCode == StatusCode.Cancelled ? "Canceled" : e.StatusCode.ToString();
                got.Add($"code={code} desc={Q(Normalize(e.Status.Detail))}");
                return;
            }
            if (method == "Connect")
            {
                var c = ConnectResponse.Parser.ParseFrom(resp);
                string pid = c.ShimPid.ToString(System.Globalization.CultureInfo.InvariantCulture);
                got.Add($"ok shim_pid={(pid == _pid ? "$PID" : pid)} task_pid={c.TaskPid} version={c.Version}");
                return;
            }
            got.Add("ok");
        }

        private void Stop(bool good)
        {
            byte[] token = good ? Convert.FromHexString(_gen) : new byte[32];
            using ShimContext ctx = ShimContext.WithTimeout(ShimContext.Background, TimeSpan.FromSeconds(30));
            using ShimConn conn = WinShimPlatform.DialLocal(ctx, Address("stop"));
            conn.WriteWithin(token, TimeSpan.FromSeconds(30));
            byte[] ack = new byte[1];
            int n = conn.Receive(ack);
            got.Add(n == 0 ? "ack none eof=true" : $"ack={ack[0]}");
        }

        // Takes the lifetime lease, which the serving child holds until it exits.
        private static void Wait(string bundle)
        {
            using var f = new FileStream(Path.Combine(bundle, ".gvx-shim", "lease"), FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
            nint h = f.SafeFileHandle.DangerousGetHandle();
            var sw = Stopwatch.StartNew();
            while (true)
            {
                int err = Win32Hostfs.LockFileEx(h, 0x2 | 0x1, 0, 1);
                if (err == 0)
                {
                    break;
                }
                Assert.True(err is 33 or 997, $"LockFileEx: {err}");
                Assert.True(sw.Elapsed < TimeSpan.FromMinutes(1), "the shim kept its lease");
                Thread.Sleep(10);
            }
            Assert.Equal(0, Win32Hostfs.UnlockFileEx(h, 0, 1));
        }

        // Deletes instances a failed run left behind.
        public void Cleanup()
        {
            foreach (string dir in Directory.EnumerateDirectories(baseDir))
            {
                if (File.Exists(Path.Combine(dir, ".gvx-shim", "state.json")))
                {
                    Exec([.. IdentityArgs(Path.GetFileName(dir), dir), "delete"]);
                }
            }
        }
    }
}
