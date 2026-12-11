// Differential tests for pkg/control/api, pkg/control/client, and
// pkg/sentry/control/controlapi against tests/golden/control
// (oracle/golden_control.go).

using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Gvx.Control.Api;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Unet;
using Gvx.Urpc;
using Microsoft.Win32.SafeHandles;
using ControlClient = Gvx.Control.Client.Client;
using UnetSocket = Gvx.Unet.Socket;
using UrpcClient = Gvx.Urpc.Client;
using UrpcFilePayload = Gvx.Urpc.FilePayload;

namespace Gvx.Tests;

public class ControlGoldenTests
{
    private static readonly ControlapiJson J = ControlapiJson.Default;

    private static byte[] Hex(string s) => s == "-" ? [] : Convert.FromHexString(s);

    private static string Text(string hex) => Encoding.UTF8.GetString(Hex(hex));

    private static IEnumerable<string[]> Lines(string file, string kind) =>
        Golden.Lines("control", file).Select(l => l.Split(' ')).Where(f => f[0] == kind);

    [Fact]
    public void ProcessListHelpers()
    {
        var lists = new Dictionary<string, Process?[]?>();
        foreach (string[] f in Lines("funcs.txt", "procs"))
        {
            lists[f[1]] = JsonSerializer.Deserialize(Hex(f[2]), J.ProcessArray);
        }
        int n = 0;
        foreach (string[] f in Lines("funcs.txt", "table"))
        {
            Assert.Equal(Text(f[2]), Controlapi.ProcessListToTable(lists[f[1]]?.Select(p => p!).ToArray()));
            n++;
        }
        foreach (string[] f in Lines("funcs.txt", "json"))
        {
            Assert.Equal(Text(f[2]), Controlapi.ProcessListToJSON(lists[f[1]]));
            n++;
        }
        foreach (string[] f in Lines("funcs.txt", "pids"))
        {
            Assert.Equal(Text(f[2]), Controlapi.PrintPIDsJSON(lists[f[1]]?.Select(p => p!).ToArray()));
            n++;
        }
        Assert.True(n >= 13);
    }

    [Fact]
    public void ExecArgsJsonAndString()
    {
        var buf = new GoJsonBuffer();
        int n = 0;
        foreach (string[] f in Lines("funcs.txt", "string"))
        {
            byte[] json = Hex(f[1]);
            ExecArgs a = JsonSerializer.Deserialize(json, J.ExecArgs)!;
            Assert.Equal(Text(f[2]), a.ToString());
            buf.Clear();
            Urpc.Urpc.WriteValue(buf, a, J.ExecArgs);
            Assert.Equal(Encoding.UTF8.GetString(json), Encoding.UTF8.GetString(buf.WrittenSpan));
            n++;
        }
        Assert.Equal(5, n);
    }

    [Fact]
    public void NewFilePayloadOrder()
    {
        int n = 0;
        foreach (string[] f in Lines("funcs.txt", "payload"))
        {
            long[] keys = f[1] == "-" ? [] : Text(f[1]).Split(',').Select(long.Parse).ToArray();
            var names = new Dictionary<SafeFileHandle, string>(ReferenceEqualityComparer.Instance);
            var map = new Dictionary<long, SafeFileHandle>();
            foreach (long k in keys)
            {
                var h = new SafeFileHandle(-1, ownsHandle: false);
                names[h] = "guest" + k;
                map[k] = h;
            }
            SafeFileHandle? exec = null;
            if (bool.Parse(f[2]))
            {
                exec = new SafeFileHandle(-1, ownsHandle: false);
                names[exec] = "exec";
            }
            var p = Controlapi.NewFilePayload(map, exec);
            Assert.Equal(f[3] == "-" ? "" : Text(f[3]), string.Join(",", p.Files!.Select(h => names[h])));
            var buf = new GoJsonBuffer();
            Urpc.Urpc.WriteValue(buf, p.GuestFDs, J.Int64Array);
            Assert.Equal(Text(f[4]), Encoding.UTF8.GetString(buf.WrittenSpan));
            n++;
        }
        Assert.Equal(8, n);
    }

    [Fact]
    public void CgroupsResultErrors()
    {
        foreach (string[] f in Lines("funcs.txt", "cgresult"))
        {
            var r = new CgroupsResult { Data = Text(f[1]), IsError = bool.Parse(f[2]) };
            Exception? e = r.AsError();
            Assert.Equal(f[3] == "-" ? "-" : Text(f[3]), e is null ? "-" : "E" + e.Message);
            string v = "";
            Exception? ue = Record.Exception(() => v = r.Unpack());
            Assert.Equal(f[4] == "-" ? "" : Text(f[4]), v);
            Assert.Equal(f[5] == "-" ? "-" : Text(f[5]), ue is null ? "-" : "E" + ue.Message);
        }
        string[] c = Lines("funcs.txt", "const").Single();
        Assert.True(long.Parse(c[1]) == Controlapi.DefaultBlockProfileRate);
        Assert.True(long.Parse(c[2]) == Controlapi.DefaultMutexProfileRate);
    }

    /// <summary>The C# twin of the stand-in receivers in oracle/golden_control.go.</summary>
    private static Server FakeServer()
    {
        var s = new Server();
        Empty Profile(UrpcFilePayload o, long d)
        {
            int files = o.Files?.Length ?? 0;
            if (files != 1)
            {
                throw new InvalidOperationException($"profile: got {files} files, want 1");
            }
            if (d < 0)
            {
                throw new InvalidOperationException($"profile: negative duration {d}");
            }
            return new Empty();
        }
        s.Register("Profile.CPU", (CPUProfileOpts o) => Profile(o, o.Duration), J.CPUProfileOpts, J.Empty, () => new());
        s.Register("Profile.Heap", (HeapProfileOpts o) => Profile(o, o.Delay), J.HeapProfileOpts, J.Empty, () => new());
        s.Register("Profile.Goroutine", (GoroutineProfileOpts o) => Profile(o, 0), J.GoroutineProfileOpts, J.Empty, () => new());
        s.Register("Profile.Block", (BlockProfileOpts o) => Profile(o, o.Duration * o.Rate), J.BlockProfileOpts, J.Empty, () => new());
        s.Register("Profile.Mutex", (MutexProfileOpts o) => Profile(o, o.Duration * o.Fraction), J.MutexProfileOpts, J.Empty, () => new());
        s.Register("Profile.Trace", (TraceProfileOpts o) => Profile(o, o.Duration), J.TraceProfileOpts, J.Empty, () => new());
        s.Register("Cgroups.ReadControlFiles", (CgroupsReadArgs a) =>
        {
            var r = new CgroupsResults();
            foreach (var x in a.Args ?? [])
            {
                CgroupControlFile f = x.File;
                r.Results = [.. r.Results ?? [], f.Name == "bad"
                    ? new CgroupsResult { Data = "no such control file", IsError = true }
                    : new CgroupsResult { Data = f.Controller + ":" + f.Path + "/" + f.Name }];
            }
            return r;
        }, J.CgroupsReadArgs, J.CgroupsResults, () => new());
        s.Register("Cgroups.WriteControlFiles", (CgroupsWriteArgs a) =>
        {
            if (a.Args is not { Length: > 0 })
            {
                throw new InvalidOperationException("no control files");
            }
            return new CgroupsResults
            {
                Results = a.Args.Select(x => new CgroupsResult { Data = "wrote " + x.Value + " to " + x.File.Name, IsError = x.Value.Length == 0 }).ToArray(),
            };
        }, J.CgroupsWriteArgs, J.CgroupsResults, () => new());
        s.Register("Logging.Change", (LoggingArgs a) =>
        {
            if (a.SetLevel && a.Level > LogLevel.Debug)
            {
                throw new InvalidOperationException($"invalid level {(uint)a.Level}");
            }
            return (a.StraceAllowlist?.Length ?? 0) + 10L * (a.StraceEventAllowlist?.Length ?? 0) + 100L * (uint)a.Level;
        }, J.LoggingArgs, J.Int64, () => new());
        s.Register("Fs.TarRootfsUpperLayer", (TarRootfsUpperLayerOpts o) =>
        {
            if (o.ContainerID.Length == 0)
            {
                throw new InvalidOperationException("container ID must be set");
            }
            return Profile(o, 0);
        }, J.TarRootfsUpperLayerOpts, J.Empty, () => new());
        s.Register("Fs.Read", (ReadOpts o) =>
        {
            if (o.Offset < 0 || o.Size < 0)
            {
                throw new InvalidOperationException($"invalid range {o.Offset}+{o.Size}");
            }
            return Profile(o, 0);
        }, ApiJson.Default.ReadOpts, J.Empty, () => new());
        s.Register("containerManager.Processes", (string cid) => cid switch
        {
            "none" => null,
            "empty" => [],
            "missing" => throw new InvalidOperationException($"container \"{cid}\" not found"),
            _ => Procs(cid),
        }, J.String, J.ProcessArray, () => "");
        s.Register("containerManager.ExecuteAsync", (ExecArgs a) =>
        {
            if (a.ContainerID == "missing")
            {
                throw new InvalidOperationException($"container \"{a.ContainerID}\" not found");
            }
            return (a.Argv?.Length ?? 0) * 100 + (a.GuestFDs?.Length ?? 0) * 10 + (a.Files?.Length ?? 0);
        }, J.ExecArgs, J.Int32, () => new());
        return s;
    }

    private static Process?[] Procs(string cid) =>
    [
        new Process { PID = 1, PGID = 1, Threads = [1], TTY = "?", STime = "14:04", Time = "505262ns", Cmd = "sleep" },
        new Process { UID = new KUID(1000), PID = 22, PPID = 1, PGID = 22, Threads = [22, 23, 24], C = 7, TTY = "pts/4", STime = "Dec08", Time = "1.5s", Cmd = cid + "-<sh>" },
        new Process { UID = new KUID(4294967295), PID = -3, TTY = "caf" + (char)0xe9, Cmd = "tab\tcmd" },
    ];

    internal static SafeFileHandle[] DevNulls(int n)
    {
        var fs = new SafeFileHandle[n];
        for (int i = 0; i < n; i++)
        {
            fs[i] = File.OpenHandle("/dev/null");
        }
        return fs;
    }

    internal static (byte[]? Data, int Fds) ReadMessage(UnetSocket s)
    {
        var all = new List<byte>();
        int fds = 0;
        byte[] buf = new byte[1 << 16];
        while (true)
        {
            var r = s.Reader(true);
            r.EnableFDs(128);
            Errno err = r.Read(buf, out long n);
            if (err == GoErr.EOF)
            {
                return (all.Count == 0 ? null : all.ToArray(), fds);
            }
            Assert.Equal(Errno.NOERRNO, err);
            Assert.Equal(Errno.NOERRNO, r.ExtractFDs(out int[] got));
            foreach (int fd in got)
            {
                UnixSocket.Close(fd);
            }
            fds += got.Length;
            all.AddRange(buf.AsSpan(0, (int)n));
            if (GoJson.TryFrame(all.ToArray(), final: false, out int end) && end == all.Count)
            {
                return (all.ToArray(), fds);
            }
        }
    }

    internal static void WriteMessage(UnetSocket s, byte[] data, int fds)
    {
        SafeFileHandle[] fs = DevNulls(fds);
        try
        {
            var w = s.Writer(true);
            if (fds > 0)
            {
                w.PackFDs(fs.Select(h => (int)h.DangerousGetHandle()).ToArray());
            }
            for (long off = 0; off < data.Length;)
            {
                Assert.Equal(Errno.NOERRNO, w.Write(data.AsSpan((int)off), out long n));
                w.UnpackFDs();
                off += n;
            }
        }
        finally
        {
            Urpc.Urpc.CloseAll(fs);
        }
    }

    private static string ErrText(Exception? e) => e switch
    {
        null => "-",
        UrpcRemoteException r => "R" + r.Message,
        _ => "E" + e.Message,
    };

    // Decodes the Go request's argument into TArg, attaches nfds files, and calls.
    private static Exception? CallFromGo<TArg, TResult>(UrpcClient c, string method, byte[] req, int nfds, JsonTypeInfo<TArg> ai, JsonTypeInfo<TResult> ri, TResult res)
    {
        Urpc.Urpc.DecodeCall(req, out _, out ReadOnlySpan<byte> argJson, out _);
        TArg arg = JsonSerializer.Deserialize(argJson, ai)!;
        if (arg is UrpcFilePayload fp && nfds > 0)
        {
            fp.Files = DevNulls(nfds);
        }
        Exception? e = Record.Exception(() => c.Call(method, arg, ref res, ai, ri));
        (arg as UrpcFilePayload)?.Close();
        return e;
    }

    private static Exception? CallFromGo(UrpcClient c, string method, byte[] req, int nfds) => method switch
    {
        "Profile.CPU" => CallFromGo(c, method, req, nfds, J.CPUProfileOpts, J.Empty, new Empty()),
        "Profile.Heap" => CallFromGo(c, method, req, nfds, J.HeapProfileOpts, J.Empty, new Empty()),
        "Profile.Goroutine" => CallFromGo(c, method, req, nfds, J.GoroutineProfileOpts, J.Empty, new Empty()),
        "Profile.Block" => CallFromGo(c, method, req, nfds, J.BlockProfileOpts, J.Empty, new Empty()),
        "Profile.Mutex" => CallFromGo(c, method, req, nfds, J.MutexProfileOpts, J.Empty, new Empty()),
        "Profile.Trace" => CallFromGo(c, method, req, nfds, J.TraceProfileOpts, J.Empty, new Empty()),
        "Cgroups.ReadControlFiles" => CallFromGo(c, method, req, nfds, J.CgroupsReadArgs, J.CgroupsResults, new CgroupsResults()),
        "Cgroups.WriteControlFiles" => CallFromGo(c, method, req, nfds, J.CgroupsWriteArgs, J.CgroupsResults, new CgroupsResults()),
        "Logging.Change" => CallFromGo(c, method, req, nfds, J.LoggingArgs, J.Int64, 0L),
        "Fs.TarRootfsUpperLayer" => CallFromGo(c, method, req, nfds, J.TarRootfsUpperLayerOpts, J.Empty, new Empty()),
        "Fs.Read" => CallFromGo(c, method, req, nfds, ApiJson.Default.ReadOpts, J.Empty, new Empty()),
        "containerManager.Processes" => CallFromGo<string, Process?[]?>(c, method, req, nfds, J.String, J.ProcessArray, null),
        "containerManager.ExecuteAsync" => CallFromGo(c, method, req, nfds, J.ExecArgs, J.Int32, 0),
        _ => throw new InvalidOperationException(method),
    };

    [Fact]
    public void ClientSendsGoRequests()
    {
        // The C# client connects with ConnectTo to a peer that checks each
        // request against Go's bytes and answers with Go's reply.
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("needs AF_UNIX fd passing on Linux");
        }
        string dir = Directory.CreateTempSubdirectory("gvx-control").FullName;
        try
        {
            string path = Path.Combine(dir, "control.sock");
            Assert.Equal(Errno.NOERRNO, ServerSocket.BindAndListen(path, false, out ServerSocket? l));
            string[][] calls = Lines("rpc.txt", "call").ToArray();
            var mismatches = new List<string>();
            var peer = new Thread(() =>
            {
                Assert.Equal(Errno.NOERRNO, l!.Accept(out UnetSocket? s));
                foreach (string[] f in calls.Where(f => f[2] != "-"))
                {
                    (byte[]? got, int fds) = ReadMessage(s!);
                    if (got is null || !Hex(f[2]).AsSpan().SequenceEqual(got) || fds != int.Parse(f[3]))
                    {
                        mismatches.Add($"{f[1]}: {(got is null ? "EOF" : Encoding.UTF8.GetString(got))} fds={fds}");
                    }
                    WriteMessage(s!, Hex(f[4]), int.Parse(f[5]));
                }
                s!.Close();
            });
            peer.Start();
            Assert.Equal(Errno.NOERRNO, ControlClient.ConnectTo(path, out UrpcClient? c));
            foreach (string[] f in calls)
            {
                Exception? e;
                if (f[2] == "-")
                {
                    // Go failed before sending: log.Level 3 has no JSON form.
                    long code = 0;
                    e = Record.Exception(() => c!.Call(f[1], new LoggingArgs { SetLevel = true, Level = (LogLevel)3 }, ref code, J.LoggingArgs, J.Int64));
                }
                else
                {
                    e = CallFromGo(c!, f[1], Hex(f[2]), int.Parse(f[3]));
                }
                Assert.Equal(f[6] == "-" ? "-" : Text(f[6]), ErrText(e));
            }
            peer.Join();
            c!.Close();
            l!.Close();
            Assert.Empty(mismatches);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void ServerRepliesMatchGo()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("needs AF_UNIX fd passing on Linux");
        }
        Server srv = FakeServer();
        Assert.Equal(Errno.NOERRNO, UnetSocket.SocketPair(false, out UnetSocket? c, out UnetSocket? s));
        srv.StartHandling(s!);
        int n = 0;
        foreach (string[] f in Lines("rpc.txt", "call").Where(f => f[2] != "-"))
        {
            WriteMessage(c!, Hex(f[2]), int.Parse(f[3]));
            (byte[]? got, int fds) = ReadMessage(c!);
            Assert.NotNull(got);
            Assert.True(Hex(f[4]).AsSpan().SequenceEqual(got), $"{f[1]}: want {Text(f[4])}\ngot  {Encoding.UTF8.GetString(got!)}");
            Assert.Equal(int.Parse(f[5]), fds);
            n++;
        }
        Assert.True(n >= 25);
        c!.Close();
        srv.Stop(0);
    }

    [Fact]
    public void ConnectToMissingSocket()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("Linux errno");
        }
        Assert.Equal(Errno.ENOENT, ControlClient.ConnectTo("/nonexistent/control.sock", out UrpcClient? c));
        Assert.Null(c);
    }

    [Fact]
    public void LogLevelJson()
    {
        var a = JsonSerializer.Deserialize("{\"Level\":1}"u8, J.LoggingArgs)!;
        Assert.Equal(LogLevel.Info, a.Level);
        a = JsonSerializer.Deserialize("{\"level\":\"debug\"}"u8, J.LoggingArgs)!;
        Assert.Equal(LogLevel.Debug, a.Level);
        var e = Assert.Throws<JsonException>(() => JsonSerializer.Deserialize("{\"Level\":\"Debug\"}"u8, J.LoggingArgs));
        Assert.Contains("unknown level \"\\\"Debug\\\"\"", e.Message, StringComparison.Ordinal);
    }
}
