// Tests pkg/sentry/control (Gvx.Sentry.Control) against
// oracle/controlgolden/control_golden_test.go: the handlers run on the
// kernel fixture of KernelGoldenTests.cs with clocks that never advance,
// partly through a urpc server and client. The second part starts a
// container through Lifecycle.StartContainer and drives Fs, Profile, and
// Metrics.Export (twin of controlExtra).

using System.Globalization;
using System.Text;
using System.Text.Json.Serialization.Metadata;
using Gvx.Abi;
using Gvx.Control.Api;
using Gvx.Errors;
using Gvx.Metric;
using Gvx.Metric.Proto;
using Gvx.Prometheus;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Microsoft.Win32.SafeHandles;
using Gvx.Sentry.Control;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Sentry.Time;
using Gvx.Urpc;
using KTime = Gvx.Sentry.Ktime.Time;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using LimitT = Gvx.Sentry.Limits.Limit;
using ThreadGroupT = Gvx.Sentry.Kernel.ThreadGroup;
using Profile = Gvx.Sentry.Control.Profile;
using Fs = Gvx.Sentry.Control.Fs;
using Metrics = Gvx.Sentry.Control.Metrics;
using Empty = Gvx.Urpc.Empty;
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
            Extra(f);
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

    /// <summary>Creates path and its parents in mntns and writes data (twin of controlWriteFile).</summary>
    private static void WriteFile(KernelT k, MountNamespace mntns, string path, string data)
    {
        IContext ctx = k.SupervisorContext();
        var creds = Credentials.NewRootCredentials(k.RootUserNamespace()!);
        VirtualDentry root = mntns.Root(ctx);
        try
        {
            string dir = GoPath.Dir(path);
            if (dir != "/")
            {
                var mk = new MkdirOptions { Mode = new Gvx.Abi.FileMode(0x1ED) };
                Assert.Equal(Errno.NOERRNO, k.VFS().MkdirAllAt(ctx, dir, root, creds, ref mk, true));
            }
            var pop = new PathOperation { Root = root, Start = root, Path = Gvx.Fspath.Path.Parse(Encoding.UTF8.GetBytes(path)) };
            var opts = new OpenOptions { Flags = Linux.O_CREAT | Linux.O_WRONLY | Linux.O_TRUNC, Mode = new Gvx.Abi.FileMode(0x1A4) };
            Assert.Equal(Errno.NOERRNO, k.VFS().OpenAt(ctx, creds, ref pop, ref opts, out FileDescription? fd));
            try
            {
                Assert.Equal(Errno.NOERRNO, fd!.Write(ctx, IOSequence.OfBytes(Encoding.UTF8.GetBytes(data)), default, out _));
            }
            finally
            {
                fd!.DecRef(ctx);
            }
        }
        finally
        {
            root.DecRef(ctx);
        }
    }

    private static string GoFloat(double f) => GoText.FormatFloat(f, 'g', 64);

    /// <summary>Prints an exported snapshot as sorted lines (twin of controlSnapshot).</summary>
    private static void PrintSnapshot(List<string> o, MetricsExportData data)
    {
        if (data.Snapshot is null)
        {
            o.Add("snapshot nil");
            return;
        }
        var lines = new List<string>();
        foreach (Data d in data.Snapshot.Data)
        {
            string labels = string.Join(',', (d.Labels ?? []).OrderBy(kv => kv.Key, StringComparer.Ordinal).Select(kv => kv.Key + "=" + kv.Value));
            string line = $"data {d.Metric.Name} {(long)d.Metric.Type} {GoText.Quote(d.Metric.Help)} {{{labels}}}";
            if (d.Number is { } n)
            {
                line += $" n={n.Int}/{GoFloat(n.Float)}";
            }
            if (d.HistogramValue is { } h)
            {
                line += $" h={h.Total.Int}/{GoFloat(h.Total.Float)} ssd={h.SumOfSquaredDeviations.Int}/{GoFloat(h.SumOfSquaredDeviations.Float)} min={h.Min.Int} max={h.Max.Int}";
                foreach (Bucket b in h.Buckets ?? [])
                {
                    line += $" {b.Samples}@{b.UpperBound.Int}/{GoFloat(b.UpperBound.Float)}";
                }
            }
            lines.Add(line);
        }
        lines.Sort(StringComparer.Ordinal);
        o.Add($"snapshot {lines.Count}");
        o.AddRange(lines);
    }

    /// <summary>Twin of controlExtra.</summary>
    private static void Extra(KernelTestFixture f)
    {
        var o = f.Out;
        KernelT k = f.K;
        IContext ctx = k.SupervisorContext();
        MountNamespace mntns = k.GlobalInitMountNamespace()!;
        WriteFile(k, mntns, "/etc/passwd", "root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1001::/home/alice:/bin/sh\n");
        WriteFile(k, mntns, "/ctl.txt", "hello control\n");

        var server = new UrpcServer();
        var life = new Lifecycle { Kernel = k };
        life.ContainerNamespacesMap["c2"] = new ContainerNamespaces { MountNamespace = mntns, PIDNamespace = k.RootPIDNamespace() };
        server.Register(life);
        server.Register(new Fs { Kernel = k });
        server.Register(Profile.NewProfile(k));
        var metricSet = new MetricSet(new MetricGoldenTests.Capture());
        server.Register(new Metrics { Set = metricSet });
        Assert.Equal(Errno.NOERRNO, UnetSocket.SocketPair(false, out var cs, out var ss));
        server.StartHandling(ss!);
        var client = new UrpcClient(cs!);
        void Call<TArg, TResult>(string method, TArg arg, TResult result)
        {
            string err = Err(() => client.Call(method, arg, ref result));
            o.Add($"call {method} {Json(result)} {GoText.Quote(err)}");
        }
        var tmpFiles = new List<SafeFileHandle>();
        SafeFileHandle Tmp()
        {
            string p = Path.Combine(Path.GetTempPath(), "ctlgolden-" + Guid.NewGuid().ToString("N"));
            SafeFileHandle h = File.OpenHandle(p, System.IO.FileMode.CreateNew, FileAccess.ReadWrite);
            File.Delete(p);
            tmpFiles.Add(h);
            return h;
        }
        static string TarListing(SafeFileHandle h)
        {
            byte[] b = new byte[RandomAccess.GetLength(h)];
            RandomAccess.Read(h, b, 0);
            var ents = new List<string>();
            using (var tr = new System.Formats.Tar.TarReader(new MemoryStream(b)))
            {
                while (tr.GetNextEntry() is { } e)
                {
                    byte[] data = [];
                    if (e.DataStream is { } ds)
                    {
                        using var ms = new MemoryStream();
                        ds.CopyTo(ms);
                        data = ms.ToArray();
                    }
                    var xs = new List<string>();
                    if (e is System.Formats.Tar.PaxTarEntry pe)
                    {
                        foreach ((string key, string v) in pe.ExtendedAttributes)
                        {
                            if (key.StartsWith("SCHILY.xattr.", StringComparison.Ordinal))
                            {
                                xs.Add(GoText.Quote(key + "=" + v));
                            }
                        }
                    }
                    xs.Sort(StringComparer.Ordinal);
                    ents.Add(string.Create(CultureInfo.InvariantCulture,
                        $"{GoText.Quote(e.Name)} {(char)e.EntryType} {Convert.ToString((int)e.Mode, 8)} {e.Uid} {e.Gid} {GoText.Quote(e.LinkName)} {GoText.Quote(data)} [{string.Join(',', xs)}]"));
                }
            }
            ents.Sort(StringComparer.Ordinal);
            return string.Create(CultureInfo.InvariantCulture, $"{b.Length} {string.Join(' ', ents)}");
        }
        static string ReadTmp(SafeFileHandle h)
        {
            byte[] b = new byte[4096];
            int n = RandomAccess.Read(h, b, 0);
            return GoText.Quote(b.AsSpan(0, n));
        }
        try
        {
            // StartContainer: the argument checks, then a container that runs.
            Call("Lifecycle.StartContainer", new StartContainerArgs { ContainerID = "c3" }, new UInt32Result());
            Call("Lifecycle.StartContainer", new StartContainerArgs { ContainerID = "c2", User = "root", KUID = new KUID(1) }, new UInt32Result());
            Call("Lifecycle.StartContainer", new StartContainerArgs { ContainerID = "c2", User = "nobody" }, new UInt32Result());
            Call("Lifecycle.StartContainer", new StartContainerArgs { ContainerID = "c2", Limits = new() { ["RLIMIT_BOGUS"] = new LimitT(1, 1) } }, new UInt32Result());
            Call("Lifecycle.StartContainer", new StartContainerArgs { ContainerID = "c2", ResolveBinaryPath = true, Argv = ["nope"], Envv = ["PATH=/bin"], WorkingDirectory = "/" }, new UInt32Result());
            Call("Lifecycle.StartContainer", new StartContainerArgs { ContainerID = "c2", ResolveBinaryPath = true, Envv = ["PATH=/bin"] }, new UInt32Result());
            Call("Lifecycle.StartContainer", new StartContainerArgs
            {
                ContainerID = "c2",
                Argv = ["init", "x"],
                Envv = ["PATH=/", "A=1"],
                SecretEnvv = ["S=2"],
                WorkingDirectory = "/",
                User = "alice",
                InitialCgroups = new() { ["cpu"] = "/" },
                Limits = new() { ["RLIMIT_NOFILE"] = new LimitT(32, 64) },
                ResolveHome = true,
                ResolveBinaryPath = true,
            }, new UInt32Result());
            f.Dump();
            {
                ThreadGroupT tg = k.RootPIDNamespace().ThreadGroups().Single(g => g.Leader()?.ContainerID() == "c2");
                KTask leader = tg.Leader()!;
                var creds = leader.Credentials();
                var nofile = tg.Limits().Get(LimitType.NumberOfFiles);
                o.Add($"c2 tid={k.RootPIDNamespace().IDOfTask(leader).Value} uid={creds.RealKUID.Value} gid={creds.RealKGID.Value} init={(tg.IsContainerInit() ? "true" : "false")} nofile={nofile.Cur}/{nofile.Max}");
                var mm = leader.MemoryManager()!;
                foreach (var (name, start, end) in new[] { ("argv", mm.ArgvStart(), mm.ArgvEnd()), ("envv", mm.EnvvStart(), mm.EnvvEnd()) })
                {
                    byte[] b = new byte[(int)(end.Value - start.Value)];
                    Assert.Equal(Errno.NOERRNO, mm.CopyIn(ctx, start, b, new IOOpts(true), out _));
                    o.Add($"c2 {name} {GoText.Quote(b)}");
                }
            }
            Call("Lifecycle.IsContainerRunning", new ContainerArgs { ContainerID = "c2" }, new BoolResult());
            Call("Lifecycle.GetExitStatus", new ContainerArgs { ContainerID = "c2" }, new UInt32Result());

            // Fs, with c2 running.
            {
                SafeFileHandle t = Tmp();
                Call("Fs.Cat", new CatOpts { FilePaths = ["/ctl.txt", "/nope"], Files = [t] }, new Empty());
                o.Add($"out {ReadTmp(t)}");
                Call("Fs.Cat", new CatOpts { FilePaths = ["/ctl.txt"] }, new Empty());
                foreach (var r in new[]
                {
                    new ReadOpts { Path = "/ctl.txt" },
                    new ReadOpts { Path = "/ctl.txt", Offset = 6, Size = 4 },
                    new ReadOpts { ContainerID = "c2", Path = "/etc/passwd", Size = 5 },
                    new ReadOpts { ContainerID = "zz", Path = "/ctl.txt" },
                    new ReadOpts { Path = "/nope" },
                })
                {
                    SafeFileHandle rt = Tmp();
                    r.Files = [rt];
                    Call("Fs.Read", r, new Empty());
                    o.Add($"out {ReadTmp(rt)}");
                }
                Call("Fs.Read", new ReadOpts { Path = "/ctl.txt" }, new Empty());
                foreach (var m in new[]
                {
                    new MountOpts { Target = "rel", FSType = "tmpfs" },
                    new MountOpts { Target = "/mnt", FSType = "tmpfs", Flags = Linux.MS_BIND },
                    new MountOpts { Target = "/mnt", FSType = "gofer", Data = "directfs" },
                    new MountOpts { Target = "/a/b", FSType = "tmpfs" },
                    new MountOpts { Target = "/ctl.txt/x", FSType = "tmpfs" },
                    new MountOpts { ContainerID = "zz", Target = "/mnt", FSType = "tmpfs" },
                    new MountOpts { Target = "/mnt", FSType = "bogusfs" },
                    new MountOpts { Target = "/mnt", FSType = "tmpfs", Flags = Linux.MS_RDONLY | Linux.MS_NOEXEC },
                    new MountOpts { ContainerID = "c2", Target = "/m2/", FSType = "tmpfs" },
                })
                {
                    Call("Fs.Mount", m, new Empty());
                }
                WriteFile(k, mntns, "/m2/f", "mounted data");
                {
                    SafeFileHandle rt = Tmp();
                    Call("Fs.Read", new ReadOpts { Path = "/m2/f", Offset = 2, Size = 4, Files = [rt] }, new Empty());
                    o.Add($"out {ReadTmp(rt)}");
                }
                foreach (var u in new[]
                {
                    new UmountOpts { Target = "m2" },
                    new UmountOpts { Target = "/m2" },
                    new UmountOpts { Target = "/m2" },
                    new UmountOpts { Target = "/mnt", Flags = Linux.MNT_DETACH },
                    new UmountOpts { ContainerID = "zz", Target = "/mnt" },
                })
                {
                    Call("Fs.Umount", u, new Empty());
                }
                {
                    SafeFileHandle rt = Tmp();
                    Call("Fs.Read", new ReadOpts { Path = "/m2/f", Files = [rt] }, new Empty());
                    o.Add($"out {ReadTmp(rt)}");
                }
                Call("Fs.TarRootfsUpperLayer", new TarRootfsUpperLayerOpts(), new Empty());
                {
                    // As the oracle: a sorted listing, since Go writes
                    // directory children in map order.
                    SafeFileHandle th = Tmp();
                    Call("Fs.TarRootfsUpperLayer", new TarRootfsUpperLayerOpts { Files = [th] }, new Empty());
                    o.Add($"tar {TarListing(th)}");
                }
                Call("Fs.TarRootfsUpperLayer", new TarRootfsUpperLayerOpts { ContainerID = "zz", Files = [Tmp()] }, new Empty());
            }

            // Stop c2 and wait for the reaper to mark it stopped.
            Call("Lifecycle.SignalContainer", new SignalContainerArgs { ContainerID = "c2", Signo = (int)Linux.SIGKILL }, new Empty());
            var deadline = DateTime.UtcNow.AddSeconds(20);
            while (true)
            {
                var running = new BoolResult();
                client.Call("Lifecycle.IsContainerRunning", new ContainerArgs { ContainerID = "c2" }, ref running);
                if (!running.Value)
                {
                    break;
                }
                Assert.True(DateTime.UtcNow < deadline, "container c2 did not stop");
                Thread.Sleep(1);
            }
            // As the oracle: IsContainerRunning turns false once the tasks
            // exit, which can be before the reap thread records the stopped
            // state. With no event emitters, a failed GetExitStatus has no
            // side effect.
            while (Err(() =>
            {
                var st = new UInt32Result();
                client.Call("Lifecycle.GetExitStatus", new ContainerArgs { ContainerID = "c2" }, ref st);
            }) != "-")
            {
                Assert.True(DateTime.UtcNow < deadline, "container c2 was not reaped");
                Thread.Sleep(1);
            }
            Call("Lifecycle.GetExitStatus", new ContainerArgs { ContainerID = "c2" }, new UInt32Result());
            Call("Lifecycle.SignalContainer", new SignalContainerArgs { ContainerID = "c2", Signo = (int)Linux.SIGKILL }, new Empty());
            f.Dump();

            // Profile.
            SafeFileHandle[] DevNull() => [File.OpenHandle("/dev/null", System.IO.FileMode.Open, FileAccess.Write)];
            const long Hour = 3_600_000_000_000, Ms = 1_000_000;
            Call("Profile.CPU", new CPUProfileOpts { Duration = Hour }, new Empty());
            Call("Profile.Heap", new HeapProfileOpts { Delay = Hour }, new Empty());
            Call("Profile.Goroutine", new GoroutineProfileOpts(), new Empty());
            Call("Profile.Block", new BlockProfileOpts { Duration = Hour }, new Empty());
            Call("Profile.Mutex", new MutexProfileOpts { Duration = Hour }, new Empty());
            Call("Profile.Trace", new TraceProfileOpts { Duration = Hour }, new Empty());
            Call("Profile.CPU", new CPUProfileOpts { Files = DevNull(), Duration = Ms }, new Empty());
            Call("Profile.Heap", new HeapProfileOpts { Files = DevNull() }, new Empty());
            Call("Profile.Goroutine", new GoroutineProfileOpts { Files = DevNull() }, new Empty());
            Call("Profile.Block", new BlockProfileOpts { Files = DevNull(), Duration = Ms, Rate = 5 }, new Empty());
            Call("Profile.Mutex", new MutexProfileOpts { Files = DevNull(), Duration = Ms }, new Empty());
            Call("Profile.Trace", new TraceProfileOpts { Files = DevNull(), Duration = Ms }, new Empty());

            // Metrics.Export.
            var opA = new FieldValue("a");
            var opB = new FieldValue("b");
            Uint64Metric Uint(string name, Uint64Metadata md)
            {
                Assert.Null(metricSet.NewUint64Metric(name, md, out Uint64Metric? m));
                return m!;
            }
            Uint64Metric ops = Uint("/ctl/ops", new Uint64Metadata { Cumulative = true, Description = "Control golden operations.", Fields = [Field.New("op", opA, opB)] });
            Uint64Metric level = Uint("/ctl/level", new Uint64Metadata { Description = "Control golden level." });
            Uint("/ctl/idle", new Uint64Metadata { Cumulative = true, Description = "Control golden idle counter." });
            Assert.Null(metricSet.NewDistributionMetric("/ctl/latency", false, new ExponentialBucketer(3, 10, 1, 2), MetricMetadata.Types.Units.Nanoseconds, "Control golden latency.", [Field.New("op", opA, opB)], out DistributionMetric? lat));
            void Export(string only)
            {
                var res = new MetricsExportData();
                string err = Err(() => client.Call("Metrics.Export", new MetricsExportOpts { OnlyMetrics = only }, ref res));
                o.Add($"call Metrics.Export {GoText.Quote(only)} {GoText.Quote(err)}");
                if (err == "-")
                {
                    PrintSnapshot(o, res);
                }
            }
            void Direct(string only)
            {
                var res = new MetricsExportData();
                string err = Err(() => new Metrics { Set = metricSet }.Export(new MetricsExportOpts { OnlyMetrics = only }, res));
                o.Add($"direct Metrics.Export {GoText.Quote(only)} {GoText.Quote(err)}");
                if (err == "-")
                {
                    PrintSnapshot(o, res);
                }
            }
            Export("ctl_.*");
            Assert.Null(metricSet.Initialize());
            ops.Increment(opA);
            ops.Increment(opA);
            ops.IncrementBy(5, opB);
            level.IncrementBy(7);
            lat!.AddSample(15, opB);
            lat.AddSample(1000, opB);
            lat.AddSample(-3, opB);
            Direct("ctl_.*");
            Direct("nothing");
            Export("ctl_(ops|level|idle)");
            Export("ctl_level");
            // The histogram fails the encoding, and the server drops the client.
            Export("ctl_.*");
        }
        finally
        {
            client.Close();
            server.Stop(0);
            foreach (SafeFileHandle h in tmpFiles)
            {
                h.Dispose();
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
