// Tests the control calls of runsc/sandbox (SandboxRpc.cs, SandboxCheckpoint.cs,
// SandboxNetwork.cs) against oracle/sandboxrpcshadow: both sides call a
// recording urpc server that answers with the same scripted replies, and the
// recorded requests, files, results, and errors must match byte for byte.

using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Runsc.Sandbox;
using Gvx.Runsc.Specutils;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Sentry.Seccheck;
using Gvx.Specs;
using Gvx.State.Statefile;
using LinuxAbi = Gvx.Abi.Linux;
using SB = Gvx.Runsc.Sandbox.Sandbox;

namespace Gvx.Tests;

/// <summary>Differential tests of the runsc/sandbox control calls (oracle/sandboxrpcshadow).</summary>
[Collection("RunscSandboxRpc")]
public sealed partial class RunscSandboxRpcGoldenTests
{
    [GeneratedRegex(@"^(socket|pipe):\[[0-9]+\]$")]
    private static partial Regex SocketLink();

    [GeneratedRegex(@"\(FD [0-9]+\)")]
    private static partial Regex FdRef();

    private static List<JsonElement> Lines() =>
        [.. Golden.Lines("runschostcontainer", "sandboxrpc.txt").Select(l => JsonDocument.Parse(l).RootElement)];

    private static string Str(JsonElement e, string n) => RunscHostGoldenTests.Str(e, n);

    private static string B(bool b) => b ? "true" : "false";

    private static string Q(string s)
    {
        var sb = new StringBuilder();
        GoText.AppendJsonString(sb, s);
        return sb.ToString();
    }

    private static string ErrOf(Func<string> f, out string err)
    {
        try
        {
            string o = f();
            err = "<nil>";
            return o;
        }
        catch (Exception e) when (e is RunscException or IOException or InvalidOperationException)
        {
            err = e.Message;
            return "";
        }
    }

    /// <summary>A urpc server that records requests and answers with scripted replies.</summary>
    internal sealed class RecordingServer
    {
        private readonly int _fd;
        private readonly string _tmp;
        private readonly Thread _acceptor;
        private readonly List<Thread> _handlers = [];
        private readonly List<string> _conns = [];
        private readonly Dictionary<string, Queue<(string Json, int Files)>> _replies = [];
        private readonly Lock _mu = new();

        private readonly Func<string, string?>? _defaults;

        public RecordingServer(string path, string tmp, JsonElement replies, Func<string, string?>? defaults = null)
        {
            _tmp = tmp;
            _defaults = defaults;
            File.Delete(path);
            if (replies.ValueKind == JsonValueKind.Object)
            {
                foreach (JsonProperty p in replies.EnumerateObject())
                {
                    var q = new Queue<(string, int)>();
                    foreach (JsonElement r in p.Value.EnumerateArray())
                    {
                        q.Enqueue((r.GetProperty("json").GetString()!, r.TryGetProperty("files", out JsonElement f) ? f.GetInt32() : 0));
                    }
                    _replies[p.Name] = q;
                }
            }
            Assert.Equal(0, UnixSocket.Socket(false, out _fd));
            Assert.Equal(0, UnixSocket.Bind(_fd, path));
            Assert.Equal(0, UnixSocket.Listen(_fd, 16));
            _acceptor = new Thread(Accept) { IsBackground = true };
            _acceptor.Start();
        }

        private void Accept()
        {
            while (true)
            {
                if (UnixSocket.Accept(_fd, out int c) != 0)
                {
                    return;
                }
                var t = new Thread(() => Serve(c)) { IsBackground = true };
                lock (_mu)
                {
                    _handlers.Add(t);
                }
                t.Start();
            }
        }

        private void Serve(int c)
        {
            var calls = new List<string>();
            try
            {
                while (true)
                {
                    var msg = new List<byte>();
                    var fds = new List<int>();
                    byte[] buf = new byte[1 << 16];
                    byte[] control = new byte[UnixSocket.CmsgSpace(64 * 4)];
                    while (true)
                    {
                        if (UnixSocket.RecvMsg(c, buf, control, out long n, out int controlLen) != 0 || n <= 0)
                        {
                            if (n == 0)
                            {
                                return;
                            }
                            // The receive does not block; wait for data.
                            Span<PollEvent> pe = [new PollEvent { FD = c, Events = 1 /* POLLIN */ }];
                            Posix.Poll(pe, -1);
                            continue;
                        }
                        if (controlLen > 0)
                        {
                            UnixSocket.ParseUnixRights(control.AsSpan(0, controlLen), fds);
                        }
                        msg.AddRange(buf.AsSpan(0, (int)n));
                        if (Valid(msg))
                        {
                            break;
                        }
                    }
                    using JsonDocument req = JsonDocument.Parse(msg.ToArray());
                    string method = req.RootElement.GetProperty("method").GetString()!;
                    string arg = req.RootElement.TryGetProperty("arg", out JsonElement a) ? a.GetRawText() : "null";
                    var sb = new StringBuilder("{\"method\":").Append(Q(method)).Append(",\"arg\":").Append(HtmlEscape(arg));
                    if (fds.Count > 0)
                    {
                        sb.Append(",\"files\":[").Append(string.Join(',', fds.Select(fd => Q(Describe(fd, _tmp))))).Append(']');
                        foreach (int fd in fds)
                        {
                            Posix.Close(fd);
                        }
                    }
                    calls.Add(sb.Append('}').ToString());
                    (string Json, int Files) reply = ("{\"success\":true,\"err\":\"\",\"result\":null}", 0);
                    lock (_mu)
                    {
                        if (_replies.TryGetValue(method, out var q) && q.Count > 0)
                        {
                            reply = q.Dequeue();
                        }
                        else if (_defaults?.Invoke(method) is { } d)
                        {
                            reply = (d, 0);
                        }
                    }
                    var files = new List<FileStream>();
                    for (int i = 0; i < reply.Files; i++)
                    {
                        string p = Path.Combine(_tmp, "reply" + i);
                        var f = new FileStream(p, FileMode.Create, FileAccess.ReadWrite);
                        f.SetLength(4096);
                        File.Delete(p);
                        files.Add(f);
                    }
                    byte[] rights = files.Count == 0 ? [] : UnixSocket.UnixRights([.. files.Select(f => (int)f.SafeFileHandle.DangerousGetHandle())]);
                    Assert.Equal(0, UnixSocket.SendMsg(c, Encoding.UTF8.GetBytes(reply.Json), rights, out _));
                    foreach (FileStream f in files)
                    {
                        f.Dispose();
                    }
                }
            }
            finally
            {
                UnixSocket.Close(c);
                lock (_mu)
                {
                    // A connection without calls may close before it is accepted.
                    if (calls.Count != 0)
                    {
                        _conns.Add("[" + string.Join(',', calls) + "]");
                    }
                }
            }
        }

        private static bool Valid(List<byte> msg)
        {
            try
            {
                using JsonDocument d = JsonDocument.Parse(msg.ToArray());
                return true;
            }
            catch (JsonException)
            {
                return false;
            }
        }

        /// <summary>Stops the server and returns the recorded connections, sorted.</summary>
        public List<string> Done()
        {
            UnixSocket.Shutdown(_fd, 2);
            _acceptor.Join();
            UnixSocket.Close(_fd);
            Thread[] hs;
            lock (_mu)
            {
                hs = [.. _handlers];
            }
            foreach (Thread t in hs)
            {
                t.Join();
            }
            return [.. _conns.Order(StringComparer.Ordinal)];
        }
    }

    // encoding/json escapes these when it compacts a RawMessage.
    private static string HtmlEscape(string s) =>
        s.Replace("<", "\\u003c", StringComparison.Ordinal).Replace(">", "\\u003e", StringComparison.Ordinal).Replace("&", "\\u0026", StringComparison.Ordinal);

    /// <summary>A descriptor's type, /proc link target, and open flags (oracle: rpcDescribe).</summary>
    internal static string Describe(int fd, string tmp)
    {
        Span<byte> st = stackalloc byte[256];
        if (Posix.Fstatat(fd, "\0"u8, st, 0x1000) < 0)
        {
            return "fstat error";
        }
        uint mode = BinaryPrimitives.ReadUInt32LittleEndian(st[(System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64 ? 24 : 16)..]);
        string kind = (mode & 0xf000) switch
        {
            0x8000 => "reg",
            0x4000 => "dir",
            0xc000 => "sock",
            0x2000 => "chr",
            0x1000 => "fifo",
            0x6000 => "blk",
            0xa000 => "lnk",
            _ => "",
        };
        string link = GoOs.Readlink("/proc/self/fd/" + fd);
        if (SocketLink().Match(link) is { Success: true } m)
        {
            link = m.Groups[1].Value;
        }
        else if (link.StartsWith("anon_inode:", StringComparison.Ordinal))
        {
            link = "anon_inode";
        }
        ulong flags = 0;
        foreach (string l in File.ReadAllLines("/proc/self/fdinfo/" + fd))
        {
            if (l.StartsWith("flags:", StringComparison.Ordinal))
            {
                flags = Convert.ToUInt64(l["flags:".Length..].Trim(), 8);
            }
        }
        // The golden holds linux/amd64 open flags; fdinfo shows the host's.
        flags = VtState.Amd64OpenFlags((uint)flags);
        flags &= ~(ulong)(0x80000 /* O_CLOEXEC */ | 0x8000 /* O_LARGEFILE */);
        return $"{kind} {link.Replace(tmp, "$T", StringComparison.Ordinal)} {Convert.ToString((long)flags, 8)}";
    }

    private sealed record Case(string Name, Func<SB, string> Run);

    private static string Tmp => s_tmp!;

    private static string? s_tmp;

    private static Config BaseConf() => new() { RootDir = Tmp, Platform = "systrap", HostSettings = HostSettingsPolicy.Ignore, Network = NetworkType.None };

    private static FileStream TmpFile(string name) => GoOs.OpenFile(Path.Combine(Tmp, name), LinuxAbi.O_RDWR | LinuxAbi.O_CREAT, 0x1a4);

    private static void Mkdirs(params string[] ps)
    {
        foreach (string p in ps)
        {
            Directory.CreateDirectory(Path.Combine(Tmp, p));
        }
    }

    private static void WriteFiles(params (string Path, string Content)[] files)
    {
        foreach ((string p, string c) in files)
        {
            string full = Path.Combine(Tmp, p);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, c);
        }
    }

    // oracle: listDir (filepath.Walk order, directories with a slash).
    private static string ListDir(string dir)
    {
        var o = new List<string>();
        void Walk(string d, string rel)
        {
            foreach (string full in Directory.EnumerateFileSystemEntries(d).Order(StringComparer.Ordinal))
            {
                string name = Path.GetFileName(full);
                string r = rel.Length == 0 ? name : rel + "/" + name;
                if (Directory.Exists(full))
                {
                    o.Add(r + "/");
                    Walk(full, r);
                }
                else
                {
                    o.Add(r);
                }
            }
        }
        if (Directory.Exists(dir))
        {
            Walk(dir, "");
        }
        return string.Join(' ', o);
    }

    private static Spec MustSpec(string js)
    {
        var spec = new Spec();
        Assert.Null(SpecJson.Unmarshal(Encoding.UTF8.GetBytes(js), spec));
        return spec;
    }

    private static string Namespaces(Spec s) => Encoding.UTF8.GetString(SpecJson.MarshalList(s.Linux!.Namespaces));

    private static GoferMountConfFlags Gmc(string s)
    {
        var g = new GoferMountConfFlags();
        Assert.Null(g.Set(s));
        return g;
    }

    private static string ErrStr(Action a)
    {
        try
        {
            a();
            return "<nil>";
        }
        catch (Exception e) when (e is RunscException or IOException or InvalidOperationException)
        {
            return e.Message;
        }
    }

    private static Case[] Cases(string subSpec) =>
    [
        new("CreateSubcontainer", s => { s.CreateSubcontainer(BaseConf(), "c1", null); return ""; }),
        new("CreateSubcontainer.tty", s =>
        {
            using FileStream tty = TmpFile("tty");
            s.CreateSubcontainer(BaseConf(), "c1", tty);
            return "";
        }),
        new("CreateSubcontainer.dir", s =>
        {
            using GoFile d = GoOs.OpenFile(Path.Combine(Tmp, "adir"), LinuxAbi.O_RDONLY, 0);
            string err = ErrStr(() => s.CreateSubcontainer(BaseConf(), "c1", d));
            throw new RunscException(FdRef().Replace(err.Replace(Tmp, "$T", StringComparison.Ordinal), "(FD N)"));
        }),
        new("CreateSubcontainer.fail", s => { s.CreateSubcontainer(BaseConf(), "c1", null); return ""; }),
        new("StartRoot.none", s =>
        {
            Config conf = BaseConf();
            conf.GVisorGRO = true;
            conf.LogPackets = true;
            s.StartRoot(conf, MustSpec("{}"));
            return B(s.RegisteredMetrics is null);
        }),
        new("StartRoot.host", s =>
        {
            Config conf = BaseConf();
            conf.Network = NetworkType.Host;
            s.StartRoot(conf, MustSpec("{}"));
            return "";
        }),
        new("StartRoot.plugin", s =>
        {
            Config conf = BaseConf();
            conf.Network = NetworkType.Plugin;
            s.StartRoot(conf, MustSpec("{}"));
            return "";
        }),
        new("StartRoot.badsysctl", s => { s.StartRoot(BaseConf(), MustSpec("{\"linux\":{\"sysctl\":{\"net.ipv6.conf.all.disable_ipv6\":\"x\"}}}")); return ""; }),
        new("StartRoot.fail", s => { s.StartRoot(BaseConf(), MustSpec("{}")); return ""; }),
        new("StartRoot.netfail", s => { s.StartRoot(BaseConf(), MustSpec("{}")); return ""; }),
        new("StartRoot.creating", s =>
        {
            s.Creating = true;
            s.StartRoot(BaseConf(), MustSpec("{}"));
            return "";
        }),
        new("StartSubcontainer", s =>
        {
            Spec spec = MustSpec(subSpec);
            FileStream[] stdios = [TmpFile("in"), TmpFile("out"), TmpFile("err")];
            Assert.True(Posix.Socketpair(1, 1 | LinuxAbi.SOCK_CLOEXEC, 0, out int f0, out int f1) >= 0);
            FileStream[] gofer = [new GoFile(f0, "g0"), new GoFile(f1, "g1")];
            FileStream[] fs = [TmpFile("filestore")];
            FileStream dev = TmpFile("devio");
            Config conf = BaseConf();
            conf.Rootless = true;
            bool started = s.StartSubcontainer(spec, conf, "c2", stdios, gofer, fs, dev, Gmc("lisafs:self,erofs:none"));
            return B(started) + " " + Namespaces(spec);
        }),
        new("StartSubcontainer.fail", s =>
        {
            Spec spec = MustSpec("{\"process\":{\"args\":[\"sh\",\"-c\",\"x\"]},\"linux\":{\"namespaces\":[{\"type\":\"pid\",\"path\":\"/proc/1/ns/pid\"}]}}");
            bool started = false;
            string err = ErrStr(() => started = s.StartSubcontainer(spec, BaseConf(), "c2", [], [], [], null, null));
            throw new WithOut(B(started) + " " + Namespaces(spec), err);
        }),
        new("StartSubcontainer.notar", s =>
        {
            Spec spec = MustSpec("{\"annotations\":{\"dev.gvisor.tar.rootfs.upper\":\"" + Tmp + "/missing.tar\"}}");
            s.StartSubcontainer(spec, BaseConf(), "c2", [], [], [], null, null);
            return "";
        }),
        new("RestoreSubcontainer", s =>
        {
            Spec spec = MustSpec(subSpec);
            Config conf = BaseConf();
            conf.Rootless = true;
            bool started = s.RestoreSubcontainer(spec, conf, "c3", [TmpFile("in")], [TmpFile("gofer")], [], TmpFile("devio"), Gmc("lisafs:none"));
            return B(started) + " " + Namespaces(spec);
        }),
        new("Execute", s =>
        {
            using GoFile d = GoOs.OpenFile(Path.Combine(Tmp, "adir"), LinuxAbi.O_RDONLY, 0);
            using FileStream stdin = TmpFile("stdin");
            var args = new ExecArgs
            {
                Filename = "/bin/ls",
                Argv = ["ls", "-l"],
                Envv = ["A=B"],
                WorkingDirectory = "/w",
                ContainerID = "c1",
                Files = SB.Handles([stdin, d]),
                GuestFDs = [0, 5],
            };
            return s.Execute(BaseConf(), args).ToString(CultureInfo.InvariantCulture);
        }),
        new("Execute.fail", s =>
        {
            int pid = 0;
            string err = ErrStr(() => pid = s.Execute(BaseConf(), new ExecArgs { Argv = ["ls", "-l"] }));
            throw new WithOut(pid.ToString(CultureInfo.InvariantCulture), err);
        }),
        new("PortForward", s =>
        {
            Assert.True(Posix.Socketpair(1, 1 | LinuxAbi.SOCK_CLOEXEC, 0, out int f0, out int f1) >= 0);
            using var f = new GoFile(f0, "pf");
            try
            {
                s.PortForward(new PortForwardOpts { ContainerID = "c1", Port = 8080, Files = SB.Handles([f]) });
            }
            finally
            {
                Posix.Close(f1);
            }
            return "";
        }),
        new("PortForward.fail", s => { s.PortForward(new PortForwardOpts { ContainerID = "c1", Port = 1 }); return ""; }),
        new("CreateTraceSession", s =>
        {
            s.CreateTraceSession(new SessionConfig { Name = "Default", Points = [new PointConfig { Name = "syscall/openat/enter", ContextFields = ["time"] }], IgnoreMissing = true }, true);
            return "";
        }),
        new("DeleteTraceSession", s => { s.DeleteTraceSession("x"); return ""; }),
        new("ListTraceSessions", s =>
        {
            SessionConfig[]? sessions = s.ListTraceSessions();
            if (sessions is null)
            {
                return "null";
            }
            var conv = new SessionConfigJsonConverter();
            var ms = new MemoryStream();
            using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
            {
                w.WriteStartArray();
                foreach (SessionConfig c in sessions)
                {
                    conv.Write(w, c, JsonSerializerOptions.Default);
                }
                w.WriteEndArray();
            }
            return Encoding.UTF8.GetString(ms.ToArray());
        }),
        new("ProcfsDump", s => string.Join('\n', (s.ProcfsDump() ?? []).Select(d => d.ToJson()))),
        new("Usage", s =>
        {
            MemoryUsage m = s.Usage(true);
            return $"{{\"Unknown\":{m.Unknown},\"System\":{m.System},\"Anonymous\":{m.Anonymous},\"PageCache\":{m.PageCache},\"Mapped\":{m.Mapped},\"Tmpfs\":{m.Tmpfs},\"Ramdiskfs\":{m.Ramdiskfs},\"Total\":{m.Total}}}";
        }),
        new("UsageFD", s =>
        {
            using MemoryUsageRecord r = s.UsageFD();
            (ulong a, ulong b, ulong c) = r.Fetch();
            return $"{a} {b} {c}";
        }),
        new("UsageFD.one", s => { s.UsageFD(); return ""; }),
        new("ExportMetrics", s =>
        {
            s.Restored = true;
            Gvx.Prometheus.Snapshot? snap = s.ExportMetrics(new MetricsExportOpts { OnlyMetrics = "^a" });
            (long cpu, long wall) = s.TimeSaved();
            return $"{B(snap is null)} {cpu} {wall}";
        }),
        new("ExportMetrics.fail", s => { s.ExportMetrics(new MetricsExportOpts()); return ""; }),
        new("Profiles", s =>
        {
            using FileStream pf = TmpFile("prof");
            string[] errs =
            [
                ErrStr(() => s.HeapProfile(pf, 2_000_000_000)),
                ErrStr(() => s.GoroutineProfile(pf)),
                ErrStr(() => s.CPUProfile(pf, 1_000_000_000)),
                ErrStr(() => s.BlockProfile(pf, 1_000_000)),
                ErrStr(() => s.MutexProfile(pf, 3)),
                ErrStr(() => s.Trace(pf, 60_000_000_000)),
            ];
            return string.Join(',', errs);
        }),
        new("Mount", s => { s.Mount("c1", "erofs", Path.Combine(Tmp, "image.erofs"), "/mnt"); return ""; }),
        new("Mount.missing", s => { s.Mount("c1", "erofs", Path.Combine(Tmp, "none.erofs"), "/mnt"); return ""; }),
        new("Mount.badtype", s => { s.Mount("c1", "ext4", "/x", "/mnt"); return ""; }),
        new("TarRootfsUpperLayer", s =>
        {
            using FileStream o = TmpFile("tarout");
            s.TarRootfsUpperLayer("c1", o);
            return "";
        }),
        new("ReadFile", s =>
        {
            using FileStream o = TmpFile("readout");
            s.ReadFile("c1", "/etc/hosts", 3, 100, o);
            return "";
        }),
        new("GetNetworkConfig", s =>
        {
            CreateLinksAndRoutesArgs a = s.GetNetworkConfig();
            var buf = new Gvx.Urpc.GoJsonBuffer();
            Gvx.Urpc.Urpc.WriteValue(buf, a, SentryapiJson.Default.CreateLinksAndRoutesArgs);
            return Encoding.UTF8.GetString(buf.WrittenSpan);
        }),
        new("Checkpoint.none", s =>
        {
            Mkdirs("ck1");
            string err = ErrStr(() => s.Checkpoint(BaseConf(), "c1", Path.Combine(Tmp, "ck1"), new CheckpointOpts
            {
                Compression = CompressionLevel.None,
                Resume = true,
                ExcludeCommittedZeroPages = true,
                CudaCheckpointPath = "/cuda",
                SaveRestoreExecArgv = "/bin/save x",
                SaveRestoreExecTimeout = 60_000_000_000,
                SaveRestoreExecContainerID = "c9",
            }));
            throw new WithOut(ListDir(Path.Combine(Tmp, "ck1")) + " " + B(s.Checkpointed), err);
        }),
        new("Checkpoint.split", s =>
        {
            Mkdirs("ck2");
            string err = ErrStr(() => s.Checkpoint(BaseConf(), "c1", Path.Combine(Tmp, "ck2"), new CheckpointOpts
            {
                Compression = CompressionLevel.FlateBestSpeed,
                SkipWaitForExit = true,
                SplitFSCheckpointPaths = ["/data", "x/=c1:/y"],
                StateEngine = StateEnginePolicy.Graph,
            }));
            throw new WithOut(ListDir(Path.Combine(Tmp, "ck2")), err);
        }),
        new("Checkpoint.exists", s =>
        {
            WriteFiles(("ck3/checkpoint.img", ""));
            string err = ErrStr(() => s.Checkpoint(BaseConf(), "c1", Path.Combine(Tmp, "ck3"), new CheckpointOpts { Compression = CompressionLevel.None, Resume = true }));
            throw new WithOut(ListDir(Path.Combine(Tmp, "ck3")), err);
        }),
        new("Checkpoint.fail", s =>
        {
            Mkdirs("ck4");
            string err = ErrStr(() => s.Checkpoint(BaseConf(), "c1", Path.Combine(Tmp, "ck4"), new CheckpointOpts { Compression = CompressionLevel.FlateBestSpeed, Resume = true }));
            throw new WithOut(ListDir(Path.Combine(Tmp, "ck4")) + " " + B(s.Checkpointed), err);
        }),
        new("Checkpoint.gcssplit", s =>
        {
            WriteFiles(("ck5/gcs_opts.json", "{\"bucket\":\"b\"}"));
            s.Checkpoint(BaseConf(), "c1", Path.Combine(Tmp, "ck5"), new CheckpointOpts { SplitFSCheckpointPaths = ["/"] });
            return "";
        }),
        new("Checkpoint.badpath", s => { s.Checkpoint(BaseConf(), "c1", Path.Combine(Tmp, "ck6"), new CheckpointOpts { SplitFSCheckpointPaths = ["a=b=c"] }); return ""; }),
        new("FSSave.gcs", s =>
        {
            WriteFiles(("fs3/gcs_opts.json", "{\"bucket\":\"b\"}"));
            Config conf = BaseConf();
            conf.LogFilename = Path.Combine(Tmp, "gofer.log");
            s.FSSave(conf, "c1", Path.Combine(Tmp, "fs3"), new FSSaveOpts());
            return "";
        }),
        new("FSSave.gcsprefix", s => { s.FSSave(BaseConf(), "c1", Path.Combine(Tmp, "fs3"), new FSSaveOpts { Paths = ["p=/a"] }); return ""; }),
        new("Checkpoint.gcs", s =>
        {
            WriteFiles(("ck7/gcs_opts.json", "{\"bucket\":\"bb\"}"));
            s.Checkpoint(BaseConf(), "c1", Path.Combine(Tmp, "ck7"), new CheckpointOpts { Compression = CompressionLevel.None, Resume = true });
            return "";
        }),
        new("FSSave", s =>
        {
            Mkdirs("fs1");
            string err = ErrStr(() => s.FSSave(BaseConf(), "c1", Path.Combine(Tmp, "fs1"), new FSSaveOpts { Paths = ["fs=/", "p/=c2:/d"], ExitAfterSaving = true }));
            throw new WithOut(ListDir(Path.Combine(Tmp, "fs1")), err);
        }),
        new("FSSave.default", s =>
        {
            Mkdirs("fs2");
            string err = ErrStr(() => s.FSSave(BaseConf(), "c1", Path.Combine(Tmp, "fs2"), new FSSaveOpts()));
            throw new WithOut(ListDir(Path.Combine(Tmp, "fs2")), err);
        }),
        new("Restore.pages", s =>
        {
            WriteFiles(("rs1/checkpoint.img", "s"), ("rs1/pages_meta.img", "m"), ("rs1/pages.img", "p"));
            string err = ErrStr(() => s.Restore(BaseConf(), MustSpec("{}"), "c1", Path.Combine(Tmp, "rs1"), DirectIO.Off, true, null));
            throw new WithOut(B(s.Restored), err);
        }),
        new("Restore.single", s =>
        {
            WriteFiles(("rs2/checkpoint.img", "s"));
            Config conf = BaseConf();
            conf.Network = NetworkType.Host;
            string err = ErrStr(() => s.Restore(conf, MustSpec("{}"), "c1", Path.Combine(Tmp, "rs2"), DirectIO.Auto, false, new CreateLinksAndRoutesArgs { LogPackets = true, IsRestore = true }));
            throw new WithOut(B(s.Restored), err);
        }),
        new("Restore.missing", s =>
        {
            Mkdirs("rs3");
            s.Restore(BaseConf(), MustSpec("{}"), "c1", Path.Combine(Tmp, "rs3"), DirectIO.Off, false, null);
            return "";
        }),
        new("Restore.fsmanifest", s =>
        {
            WriteFiles(("rs4/checkpoint.img", "s"), ("rs4/sub/x_fscheckpoint.pb", ""));
            s.Restore(BaseConf(), MustSpec("{}"), "c1", Path.Combine(Tmp, "rs4"), DirectIO.Off, false, null);
            return "";
        }),
        new("Restore.fail", s =>
        {
            WriteFiles(("rs5/gcs_opts.json", "{\"bucket\":\"b\",\"object_prefix\":\"/o\"}"));
            string err = ErrStr(() => s.Restore(BaseConf(), MustSpec("{}"), "c1", Path.Combine(Tmp, "rs5"), DirectIO.Off, false, null));
            throw new WithOut(B(s.Restored), err);
        }),
    ];

    /// <summary>Carries the output of a case whose error is part of the result.</summary>
    private sealed class WithOut(string output, string err) : Exception(err)
    {
        public string Output { get; } = output;
    }

    // oracle: rpcForkExec.
    private static string RecordForkExec(Gvx.Runsc.Gvisorbinaries.Options o)
    {
        List<string> argv = o.Argv;
        int end = argv.IndexOf("checkpointgofer");
        if (end < 0)
        {
            end = argv.Count;
        }
        var flags = new List<string>();
        var extra = new List<string>();
        foreach (string a in argv.Skip(1).Take(end - 1))
        {
            if (a.StartsWith("--log-fd=", StringComparison.Ordinal) || a.StartsWith("--debug-log-fd=", StringComparison.Ordinal))
            {
                extra.Add(a);
                continue;
            }
            flags.Add(a.Replace(Tmp, "$T", StringComparison.Ordinal));
        }
        flags.Sort(StringComparer.Ordinal);
        var files = o.Files.Select(fd => Describe(fd, Tmp)).ToList();
        // json.Marshal of a map sorts the keys.
        return "{\"args\":" + RunscHostGoldenTests.JsonStrings(argv.Skip(end)) +
            ",\"argv0\":" + Q(argv[0]) +
            ",\"cgroupfd\":" + B(o.SysProcAttr!.UseCgroupFD) +
            ",\"extra\":" + RunscHostGoldenTests.JsonStrings(extra.Count == 0 ? null : extra) +
            ",\"files\":" + RunscHostGoldenTests.JsonStrings(files.Count == 0 ? null : files) +
            ",\"flags\":" + RunscHostGoldenTests.JsonStrings(flags.Count == 0 ? null : flags) +
            ",\"setsid\":" + B(o.SysProcAttr.Setsid) + "}";
    }

    private static string[] Strings(JsonElement e) =>
        e.ValueKind == JsonValueKind.Array ? [.. e.EnumerateArray().Select(x => x.GetString()!)] : [];

    [Fact]
    public void ControlCallsMatchGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Linux control sockets");
        Assert.SkipUnless(Posix.Geteuid() == 0, "open_tree and chown need root, as for the golden data");
        s_tmp = GoOs.EvalSymlinks(Directory.CreateTempSubdirectory("gvx-sbrpc-").FullName);
        var gofer = new List<string>();
        SB.TestForkExecCheckpointGofer = o => gofer.Add(RecordForkExec(o));
        SB.CloExecDone = true;
        try
        {
            string subSpec = "{\"process\":{\"args\":[\"sh\",\"-c\",\"x\"],\"user\":{\"uid\":0,\"gid\":0},\"cwd\":\"/\"},\"root\":{\"path\":\"/r\"},\"annotations\":{\"dev.gvisor.tar.rootfs.upper\":\"" + Tmp + "/upper.tar\"},\"linux\":{\"namespaces\":[{\"type\":\"pid\",\"path\":\"/proc/4242/ns/pid\"},{\"type\":\"mount\"}]}}";
            WriteFiles(("upper.tar", "tar"), ("image.erofs", "erofs"));
            Mkdirs("adir");
            List<JsonElement> golden = [.. Lines().Where(l => Str(l, "op") == "rpc")];
            Case[] cases = Cases(subSpec);
            Assert.Equal(cases.Length, golden.Count);
            for (int i = 0; i < cases.Length; i++)
            {
                Case c = cases[i];
                JsonElement g = golden[i];
                Assert.Equal(Str(g, "case"), c.Name);
                string sock = Path.Combine(Tmp, "ctl.sock");
                var srv = new RecordingServer(sock, Tmp, g.GetProperty("replies"));
                var s = new SB { ID = "sb", ControlSocketPath = sock, UID = Posix.Getuid(), GID = Posix.Getgid() };
                s.Pid.Store(4242);
                gofer.Clear();
                string output;
                string err;
                try
                {
                    output = c.Run(s);
                    err = "<nil>";
                }
                catch (WithOut w)
                {
                    output = w.Output;
                    err = w.Message;
                }
                catch (Exception e) when (e is RunscException or IOException or InvalidOperationException)
                {
                    output = "";
                    err = e.Message;
                }
                List<string> conns = srv.Done();
                string Rel(string x) => x.Replace(Tmp, "$T", StringComparison.Ordinal);
                // The case name leads each compared value, so a failure names it.
                Assert.Equal([c.Name, .. Strings(g.GetProperty("conns"))], [c.Name, .. conns.Select(Rel)]);
                Assert.Equal([c.Name, .. Strings(g.GetProperty("gofer"))], [c.Name, .. gofer]);
                Assert.Equal(c.Name + ": " + Str(g, "out"), c.Name + ": " + Rel(output));
                Assert.Equal(c.Name + ": " + Str(g, "err"), c.Name + ": " + Rel(err));
            }
            CheckHelpers();
            CheckNetwork();
        }
        finally
        {
            SB.TestForkExecCheckpointGofer = null;
            Directory.Delete(Tmp, recursive: true);
        }
    }

    private static void CheckHelpers()
    {
        WriteFiles(
            ("d1/fscheckpoint.pb", ""),
            ("d1/a_fscheckpoint.pb", ""),
            ("d1/b/fscheckpoint.pb", ""),
            ("d1/b/c/z_fscheckpoint.pb", ""),
            ("d1/_fscheckpoint.pb", ""),
            ("d1/other.pb", ""),
            ("d2/x.img", ""),
            ("g1/gcs_opts.json", "{\"bucket\":\"bk\",\"object_prefix\":\"/pre/fix\"}"),
            ("g2/gcs_opts.json", "{\"Bucket\":\"bk\"}"),
            ("g3/gcs_opts.json", "{\"bucket\":\"\"}"),
            ("g4/gcs_opts.json", "not json"),
            ("f1/fscheckpoint.pb", "m"),
            ("f1/multitar.img", "t"),
            ("f1/pages_meta.img", "pm"),
            ("f1/pages.img", "p"),
            ("f1/q_fscheckpoint.pb", "m"),
            ("f1/q_multitar.img", "t"),
            ("f1/q_pages_meta.img", "pm"),
            ("f1/q_pages.img", "p"),
            ("f2/r/fscheckpoint.pb", "m"),
            ("f2/r/multitar.img", "t"),
            ("f2/r/pages_meta.img", "pm"),
            ("f2/r/pages.img", "p"),
            ("f3/fscheckpoint.pb", "m"));
        string Rel(string x) => x.Replace(Tmp, "$T", StringComparison.Ordinal);
        foreach (JsonElement g in Lines())
        {
            string op = Str(g, "op");
            string name = Str(g, "case");
            switch (op)
            {
                case "discover":
                {
                    string p = name.Length == 0 ? "" : Path.Combine(Tmp, name);
                    List<string>? prefixes = null;
                    string err = ErrStr(() => prefixes = SB.DiscoverFSCheckpointPrefixes(p));
                    Assert.Equal(Str(g, "out"), RunscHostGoldenTests.JsonStrings(prefixes));
                    Assert.Equal(g.GetProperty("has").GetBoolean(), SB.HasFSCheckpointManifest(p));
                    Assert.Equal(Str(g, "err"), Rel(err));
                    break;
                }
                case "gcsuri":
                    Assert.Equal(Str(g, "out"), SB.GetGCSURIFromImagePath(Path.Combine(Tmp, name)));
                    break;
                case "isgcs":
                {
                    (bool a, bool b) = SB.IsGCSRestorePath(Path.Combine(Tmp, name));
                    Assert.Equal(Str(g, "out"), B(a) + " " + B(b));
                    break;
                }
                case "fsrestore":
                {
                    var full = name.Split(',').Select(p => p.Length == 0 ? "" : GoPath.Join(Tmp, p) + (p.EndsWith('/') ? "/" : "")).ToList();
                    if (name.Length == 0)
                    {
                        full = [""];
                    }
                    List<GoFile>? files = null;
                    string err = ErrStr(() => files = SB.OpenFSRestoreFilesForLocalCheckpoint(full, false));
                    string[] got = [.. (files ?? []).Select(f => Describe(f.Fd, Tmp))];
                    foreach (GoFile f in files ?? [])
                    {
                        f.Dispose();
                    }
                    Assert.Equal(Strings(g.GetProperty("out")), got);
                    Assert.Equal(Str(g, "err"), Rel(err));
                    break;
                }
                case "primary":
                {
                    CreateLinksAndRoutesArgs? a = int.Parse(name, CultureInfo.InvariantCulture) switch
                    {
                        0 => null,
                        1 => new() { FDBasedLinks = [new() { Name = "eth1" }] },
                        2 => new() { FDBasedLinks = [new() { Name = "a" }, new() { Name = "eth0" }] },
                        3 => new() { FDBasedLinks = [new() { Name = "a" }, new() { Name = "b" }] },
                        4 => new() { FDBasedLinks = [new() { Name = "a" }, new() { Name = "b" }], Defaultv4Gateway = new() { Name = "b" } },
                        5 => new() { FDBasedLinks = [new() { Name = "a" }], Defaultv6Gateway = new() { Name = "a" } },
                        6 => new() { FDBasedLinks = [new() { Name = "a" }], Defaultv4Gateway = new() { Name = "x" } },
                        7 => new() { FDBasedLinks = [new() { Name = "a" }], Defaultv6Gateway = new() { Name = "x" } },
                        _ => new() { FDBasedLinks = [new() { Name = "a" }, new() { Name = "b" }], Defaultv4Gateway = new() { Name = "a" }, Defaultv6Gateway = new() { Name = "b" } },
                    };
                    string got = "";
                    string err = ErrStr(() => got = SB.PrimaryInterface(a));
                    Assert.Equal(Str(g, "out"), got);
                    Assert.Equal(Str(g, "err"), err);
                    break;
                }
            }
        }
    }
}
