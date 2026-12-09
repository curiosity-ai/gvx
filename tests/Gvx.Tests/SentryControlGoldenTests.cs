// Tests pkg/sentry/control (Gvx.Sentry.Control) against
// oracle/controlgolden/control_golden_test.go: the handlers run on the
// kernel fixture of KernelGoldenTests.cs with clocks that never advance,
// partly through a urpc server and client.

using System.Globalization;
using System.Text.Json.Serialization.Metadata;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Control;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Sentry.Time;
using Gvx.Urpc;
using KTime = Gvx.Sentry.Ktime.Time;
using Sniffer = Gvx.Tcpip.Link.Sniffer.Sniffer;
using UnetSocket = Gvx.Unet.Socket;
using UrpcClient = Gvx.Urpc.Client;
using UrpcServer = Gvx.Urpc.Server;
using UsageCPUStats = Gvx.Sentry.Usage.CPUStats;
using ControlUsage = Gvx.Sentry.Control.Usage;
using FsmetricPkg = Gvx.Sentry.Fsmetric;

namespace Gvx.Tests;

[Collection(KernelFixtureCollection.Name)]
public sealed class SentryControlGoldenTests
{
    private const long ControlRealtime = 1_700_000_000_000_000_123;

    /// <summary>Clocks that read the same time forever (Go: controlClocks).</summary>
    private sealed class ConstClocks : IClocks
    {
        public UpdateResult Update(bool parked)
        {
            var p = new Parameters(1000, 5000, 1_000_000_000);
            return new UpdateResult { Monotonic = p, MonotonicOk = true, Realtime = p, RealtimeOk = true };
        }

        public Errno GetTime(ClockID c, out long ns)
        {
            ns = c == ClockID.Realtime ? ControlRealtime : 5_000_000_000;
            return Errno.NOERRNO;
        }

        public bool MonotonicRawEnabled() => false;

        public bool TSCSnapshot(out TSCSnapshot snap)
        {
            snap = default;
            return false;
        }
    }

    private static readonly string[] s_script = ["fork 1", "fork 2", "clone 1 0x50f00 1", "setsid 2", "fork 1", "exit 5 3"];

    private static readonly System.Text.RegularExpressions.Regex s_timeJson = new("(\"time\": ?)\"[^\"]*\"");
    private static readonly System.Text.RegularExpressions.Regex s_timeCol = new(@"^((?:\S+ +){7})(\S+)");

    /// <summary>Masks the TIME of each process in a Ps listing (twin of controlMaskTime).</summary>
    private static string MaskTime(string s)
    {
        s = s_timeJson.Replace(s, "$1\"*\"");
        string[] lines = s.Split('\n');
        if (lines.Length > 0 && lines[0].StartsWith("UID", StringComparison.Ordinal))
        {
            for (int i = 1; i < lines.Length; i++)
            {
                var m = s_timeCol.Match(lines[i]);
                if (m.Success)
                {
                    lines[i] = m.Groups[1].Value + "*" + new string(' ', m.Groups[2].Length - 1) + lines[i][m.Length..];
                }
            }
        }
        return string.Join('\n', lines);
    }

    private static string Json<T>(T value)
    {
        var dst = new GoJsonBuffer(256);
        Urpc.Urpc.WriteValue(dst, value, (JsonTypeInfo<T>)Urpc.Urpc.DefaultOptions.GetTypeInfo(typeof(T)));
        return System.Text.Encoding.UTF8.GetString(dst.WrittenSpan);
    }

    private static string Err(Action a)
    {
        try
        {
            a();
            return "-";
        }
        catch (Exception e) when (e is InvalidOperationException or NotSupportedException or ControlException or UrpcException)
        {
            return e.Message;
        }
    }

    private static bool Supported() =>
        OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
        System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096;

    [Fact]
    public void MatchesGo()
    {
        if (!Supported())
        {
            return;
        }
        uint logPackets = Volatile.Read(ref Sniffer.LogPackets);
        var level = Log.Level;
        Proc.ZoneOverride = TimeZoneInfo.Utc;
        var f = new KernelTestFixture();
        f.Init(new KernelTestOptions { Clocks = new ConstClocks() });
        try
        {
            f.Dump();
            foreach (string line in s_script)
            {
                f.Op(line);
            }
            var o = f.Out;
            var k = f.K;
            var proc = new Proc { Kernel = k };

            var ps = new List<Process>();
            Proc.Processes(k, "", ps);
            foreach (var p in ps)
            {
                p.Time = "*";
            }
            o.Add($"processes {Json(ps.ToArray())}");
            var none = new List<Process>();
            Proc.Processes(k, "nope", none);
            o.Add($"processes-nope {Json(none.Count == 0 ? null : none.ToArray())}");
            foreach (bool j in new[] { false, true })
            {
                var res = new StringResult();
                string err = Err(() => proc.Ps(new PsArgs { JSON = j }, res));
                o.Add($"ps {(j ? "true" : "false")} {GoText.Quote(MaskTime(res.Value))} {err}");
            }
            foreach (string cid in Proc.ContainerUsage(k).Keys.Order(StringComparer.Ordinal))
            {
                o.Add($"usage {GoText.Quote(cid)}");
            }

            // Calls through urpc.
            var server = new UrpcServer();
            server.Register(proc);
            var life = new Lifecycle { Kernel = k };
            server.Register(life);
            server.Register(new Logging());
            server.Register(new ControlUsage { Kernel = k });
            Assert.Equal(Errno.NOERRNO, UnetSocket.SocketPair(false, out var cs, out var ss));
            server.StartHandling(ss!);
            var client = new UrpcClient(cs!);
            void Call<TArg, TResult>(string method, TArg arg, TResult result)
            {
                string err = Err(() => client.Call(method, arg, ref result));
                if (result is StringResult sr && method.StartsWith("Proc.Ps", StringComparison.Ordinal))
                {
                    sr.Value = MaskTime(sr.Value);
                }
                o.Add($"call {method} {Json(result)} {GoText.Quote(err)}");
            }
            Call("Proc.Ps", new PsArgs { JSON = true }, new StringResult());
            Call("Proc.Ps", new PsArgs(), new StringResult());
            Call("Proc.SignalProcess", new SignalProcessArgs { Signo = 10, PID = 99 }, new Empty());
            Call("Lifecycle.GetExitStatus", new ContainerArgs { ContainerID = "c" }, new UInt32Result());
            Call("Lifecycle.IsContainerRunning", new ContainerArgs { ContainerID = "c" }, new BoolResult());
            Call("Lifecycle.SignalContainer", new SignalContainerArgs { ContainerID = "c", Signo = 15 }, new Empty());
            Call("Lifecycle.Reap", new ContainerArgs { ContainerID = "c" }, new Empty());
            Call("Lifecycle.Shutdown", new Empty(), new Empty());
            Call("Lifecycle.StartContainer", new StartContainerArgs { ContainerID = "c" }, new UInt32Result());
            Call("Lifecycle.StartContainer", new StartContainerArgs { ContainerID = "c", DonatedFDs = [3] }, new UInt32Result());
            Call("Logging.Change", new LoggingArgs { SetLevel = true, Level = LogLevel.Info, SetLogPackets = true }, new Int64Result());
            Call("Logging.Change", new LoggingArgs { SetLogPackets = true, LogPackets = true }, new Int64Result());
            Call("Logging.Change", new LoggingArgs { SetLogPackets = true }, new Int64Result());
            Call("Usage.Reduce", new UsageReduceOpts { Wait = true }, new UsageReduceOutput());
            ulong rw = FsmetricPkg.ReadWait.Value(), rw9 = FsmetricPkg.GoferReadWait9P.Value();
            Call("Usage.GetFileIoStats", new Empty(), new StringResult());
            o.Add($"fileio {rw} {rw9}");
            Call("Usage.UsageFD", new MemoryUsageFileOpts { Version = 2 }, new MemoryUsageFile());
            Call("Proc.Nope", new Empty(), new Empty());
            client.Close();
            server.Stop(0);

            o.Add($"> signalprocess 3 19 {Err(() => proc.SignalProcess(new SignalProcessArgs { Signo = 19, PID = 3 }, new Empty()))}");
            f.Dump();
            o.Add($"> pause {Err(() => life.Pause(new ContainerArgs(), new Empty()))}");
            o.Add($"> resume {Err(() => life.Resume(new ContainerArgs(), new Empty()))}");
            f.Dump();

            foreach (string line in Golden.Lines("sentrycontrol", "control.txt").Where(l => l.StartsWith("stime ", StringComparison.Ordinal)))
            {
                string[] p = line.Split(' ');
                long now = long.Parse(p[1], CultureInfo.InvariantCulture), start = long.Parse(p[2], CultureInfo.InvariantCulture);
                o.Add($"stime {now} {start} {Proc.FormatStartTime(KTime.FromNanoseconds(now), KTime.FromNanoseconds(start))}");
            }
            foreach (string line in Golden.Lines("sentrycontrol", "control.txt").Where(l => l.StartsWith("cpu ", StringComparison.Ordinal)))
            {
                long[] p = [.. line.Split(' ')[1..5].Select(s => long.Parse(s, CultureInfo.InvariantCulture))];
                var stats = new UsageCPUStats { UserTime = p[0], SysTime = p[1] };
                o.Add($"cpu {p[0]} {p[1]} {p[2]} {p[3]} {Proc.PercentCPU(stats, KTime.FromNanoseconds(p[2]), KTime.FromNanoseconds(p[3]))}");
            }

            // Cgroup control files through urpc: no cgroupfs hierarchy is
            // mounted, then cgroup2fs once its internal mount exists.
            {
                var cgServer = new UrpcServer();
                cgServer.Register(new Cgroups { Kernel = k });
                Assert.Equal(Errno.NOERRNO, UnetSocket.SocketPair(false, out var cgc, out var cgs));
                cgServer.StartHandling(cgs!);
                var cgClient = new UrpcClient(cgc!);
                void CgCall<TArg>(string method, TArg arg)
                {
                    var res = new CgroupsResults();
                    string err = Err(() => cgClient.Call(method, arg, ref res));
                    o.Add($"call {method} {Json(res)} {GoText.Quote(err)}");
                }
                static CgroupControlFile File(string ctl, string path, string name) => new() { Controller = ctl, Path = path, Name = name };
                void Read(params CgroupControlFile[] files) =>
                    CgCall("Cgroups.ReadControlFiles", new CgroupsReadArgs { Args = [.. files.Select(f => new CgroupsReadArg { File = f })] });
                Read(File("memory", "/", "memory.limit_in_bytes"), File("bogus", "/", "x"), File("cpu", "rel", "cpu.shares"));
                CgCall("Cgroups.WriteControlFiles", new CgroupsWriteArgs { Args = [new CgroupsWriteArg { File = File("cpu", "/", "cpu.shares"), Value = "512" }] });
                var mnt = Gvx.Sentry.Fsimpl.Cgroup2fs.Cgroup2fs.NewInternalMount(k);
                Read(File("cpu", "/", "cgroup.controllers"), File("", "/", "cgroup.subtree_control"), File("", "/", "nope"), File("", "/missing", "cgroup.procs"));
                CgCall("Cgroups.WriteControlFiles", new CgroupsWriteArgs
                {
                    Args =
                    [
                        new CgroupsWriteArg { File = File("", "/", "cgroup.subtree_control"), Value = "+cpu +memory" },
                        new CgroupsWriteArg { File = File("", "/", "cgroup.subtree_control"), Value = "+bogus" },
                        new CgroupsWriteArg { File = File("", "/", "cpu.max"), Value = "50000 100000" },
                    ],
                });
                Read(File("", "/", "cgroup.subtree_control"), File("", "/", "cgroup.max.depth"), File("memory", "/", "memory.limit_in_bytes"));
                mnt.DecRef(k.SupervisorContext());
                cgClient.Close();
                cgServer.Stop(0);
            }
            f.Op("killall 0");

            string[] want = Golden.Lines("sentrycontrol", "control.txt");
            for (int i = 0; i < Math.Min(want.Length, o.Count); i++)
            {
                string w = want[i], got = o[i];
                if (w.StartsWith("fileio ", StringComparison.Ordinal) || w.StartsWith("call Usage.GetFileIoStats ", StringComparison.Ordinal))
                {
                    // The counters are process-wide; each side must report
                    // its own values in Go's format.
                    string[] gw = want[want.ToList().FindIndex(l => l.StartsWith("fileio ", StringComparison.Ordinal))].Split(' ');
                    string[] cw = o[o.FindIndex(l => l.StartsWith("fileio ", StringComparison.Ordinal))].Split(' ');
                    if (w.StartsWith("call", StringComparison.Ordinal))
                    {
                        Assert.Equal($"call Usage.GetFileIoStats {GoText.Quote(ControlUsage.FileIoStatsJson(ulong.Parse(gw[1], CultureInfo.InvariantCulture), ulong.Parse(gw[2], CultureInfo.InvariantCulture)))} \"-\"", w);
                        Assert.Equal($"call Usage.GetFileIoStats {GoText.Quote(ControlUsage.FileIoStatsJson(ulong.Parse(cw[1], CultureInfo.InvariantCulture), ulong.Parse(cw[2], CultureInfo.InvariantCulture)))} \"-\"", got);
                    }
                    continue;
                }
                Assert.True(w == got, $"line {i + 1}:\n go {w}\n cs {got}");
            }
            Assert.Equal(want.Length, o.Count);
        }
        finally
        {
            Proc.ZoneOverride = null;
            Volatile.Write(ref Sniffer.LogPackets, logPackets);
            Log.SetLevel(level);
            if (f.K.TaskSet()!.Root.TaskWithID(1) is not null)
            {
                f.K.Kill(Linux.WaitStatusExit(0));
                f.K.WaitExited();
            }
        }
    }

    /// <summary>The container state machine follows Go's transitions and queries.</summary>
    [Fact]
    public void LifecycleStateMachine()
    {
        var life = new Lifecycle();
        Assert.Equal("container x not started", Assert.Throws<InvalidOperationException>(() => life.UpdateContainerState("x", ContainerState.Stopped)).Message);
        Assert.Equal(
            "{\"filename\":\"\",\"argv\":null,\"envv\":null,\"secret_envv\":[\"(hidden)\",\"(hidden)\"],\"wd\":\"\",\"KUID\":0,\"KGID\":0,\"user\":\"\",\"container_id\":\"c\",\"initial_cgroups\":null,\"limits\":null,\"resolve_home\":false,\"resolve_binary_path\":false,\"donated_fds\":null}",
            Lifecycle.StartContainerArgsString(new StartContainerArgs { ContainerID = "c", SecretEnvv = ["a=1", "b=2"] }));
        var shutdown = new CancellationTokenSource();
        life.ShutdownCh = shutdown;
        life.Shutdown(new Empty(), new Empty());
        Assert.True(shutdown.IsCancellationRequested);
        Assert.Null(life.ShutdownCh);
        life.Shutdown(new Empty(), new Empty());
    }

    [Fact]
    public void TtyNamesAndFileIoStats()
    {
        Assert.Equal("?", Proc.TtyName(null));
        Assert.Equal("{\"ReadWait\":{\"/\":5},\"ReadWait9P\":{\"/\":18446744073709551615}}", ControlUsage.FileIoStatsJson(5, ulong.MaxValue));
    }
}
