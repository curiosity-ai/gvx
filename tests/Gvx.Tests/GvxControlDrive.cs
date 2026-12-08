// C# twin of oracle/gvxctldrive: the pkg/gvx/control scenarios whose text
// the oracle records in tests/golden/gvxctl and oracle/hostgolden records on
// Windows and macOS. Every line must match the Go driver's line.

using System.Buffers.Binary;
using System.IO.Compression;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Gvx.GvxControl;
using Gvx.Runsc;
using Gvx.Specs;
using CStream = Gvx.GvxControl.Stream;

namespace Gvx.Tests;

internal static class GvxControlDrive
{
    public static byte[] Pattern(int n)
    {
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++)
        {
            b[i] = (byte)(i * 7 + i / 251);
        }
        return b;
    }

    public static byte[] Compressible(int n)
    {
        var sb = new StringBuilder();
        for (int i = 0; sb.Length < n; i++)
        {
            sb.Append("gvx control zstd payload line ").Append(i % 97).Append('\n');
        }
        return Encoding.ASCII.GetBytes(sb.ToString())[..n];
    }

    public static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    /// <summary>The scenario handler (gvxctldrive.Handler).</summary>
    public sealed class Handler : IHandler
    {
        public void HandleStream(CancellationToken ctx, CStream s, RequestEnvelope req, int[]? fds)
        {
            switch (req.Method)
            {
                case Method.Ping:
                    s.Reply(new PingResponse { Version = 2, SandboxID = "sb-1", State = "running", UptimeNanos = 12345, Capabilities = ["system.ping"] });
                    return;
                case Method.Inspect:
                    throw ProtoException.New(ErrorCode.NotFound, "no such sandbox");
                case Method.FSStat:
                    throw new RunscException("boom <&>");
                case Method.ExecStart:
                {
                    var r = new ExecStartRequest();
                    if (ControlJson.Unmarshal(req.Params ?? [], r) is { } jerr)
                    {
                        throw ProtoException.New(ErrorCode.InvalidArgument, "bad params: " + jerr);
                    }
                    s.SendResponse(new ExecStartResponse { PID = 42 });
                    byte[] input = ReadAll(ctx, s, Channel.Stdin);
                    string outText = (string.Join(" ", r.Argv ?? []) + ":" + Encoding.UTF8.GetString(input)).ToUpperInvariant();
                    s.WriteData(ctx, Channel.Stdout, Encoding.UTF8.GetBytes(outText), false);
                    s.CloseChannel(Channel.Stdout);
                    s.SendEvent(ctx, "exec.signal", new ExecSignalEvent { Signal = "SIGWINCH" });
                    s.SendFinalEvent(ctx, "exec.exit", new ExecExitEvent { ExitCode = 3 });
                    return;
                }
                case Method.FSExport:
                {
                    var r = new FSExportRequest();
                    if (ControlJson.Unmarshal(req.Params ?? [], r) is { } jerr)
                    {
                        throw new RunscException(jerr);
                    }
                    int n = 8 * 262144 + 1000;
                    s.SendResponse(new FSExportResponse { Stat = new FSStatResponse { Path = r.Path, Exists = true, Type = "file", Size = n, Mode = 0x1A4 } });
                    s.WriteData(ctx, Channel.Generic, Pattern(n), r.Compress);
                    s.CloseChannel(Channel.Generic);
                    return;
                }
                case Method.FSImport:
                {
                    var data = new List<byte>(ReadAll(ctx, s, Channel.Generic));
                    if (fds is { Length: > 0 })
                    {
                        byte[] buf = new byte[64];
                        long n = Gvx.Interop.Posix.Read(fds[0], buf);
                        Gvx.Interop.Posix.Close(fds[0]);
                        data.AddRange(buf.AsSpan(0, (int)Math.Max(0, n)).ToArray());
                    }
                    byte[] sum = SHA256.HashData([.. data]);
                    s.Reply(new Dictionary<string, object?>
                    {
                        ["files_written"] = 1.0,
                        ["bytes_written"] = (double)data.Count,
                        ["sha"] = Hex(sum.AsSpan(0, 8)),
                    });
                    return;
                }
                case Method.Events:
                {
                    s.SendResponse(null);
                    var ev = new SandboxEvent
                    {
                        Timestamp = Gvx.Time.GoTime.FromUnixUtc(1700000000, 5),
                        Type = "port",
                        Action = "add",
                        Attributes = new Dictionary<string, string> { ["b"] = "2", ["a"] = "<1>" },
                    };
                    s.SendEvent(ctx, "sandbox.event", ev);
                    s.SendEvent(ctx, "sandbox.note", "plain");
                    s.SendFinalEvent(ctx, "sandbox.end", null);
                    return;
                }
                case Method.ResourceUpdate:
                    s.Reply(req.Params);
                    return;
                case Method.ProcList:
                    ctx.WaitHandle.WaitOne();
                    throw ControlErrors.Wrap(ControlErrors.Canceled);
                default:
                    throw ProtoException.New(ErrorCode.Unsupported, $"method {GoText.Quote(req.Method)}");
            }
        }

        public void HandleLegacyCheckpoint(CancellationToken ctx, LegacyCheckpointRequest req)
        {
            if (req.Dir == "fail")
            {
                throw new RunscException("checkpoint failed: disk full");
            }
        }
    }

    public static byte[] ReadAll(CancellationToken ctx, CStream s, Channel ch)
    {
        var outBytes = new List<byte>();
        byte[] buf = new byte[1 << 20];
        while (true)
        {
            int n = s.ReadData(ctx, ch, buf);
            if (n == 0)
            {
                return [.. outBytes];
            }
            outBytes.AddRange(buf.AsSpan(0, n).ToArray());
        }
    }

    /// <summary>FrameText: one frame as the Go driver prints it.</summary>
    public static string FrameText(ReadOnlySpan<byte> hdr, byte[] payload)
    {
        byte t = hdr[0];
        byte flags = hdr[1];
        ushort ch = BinaryPrimitives.ReadUInt16BigEndian(hdr[2..]);
        uint id = BinaryPrimitives.ReadUInt32BigEndian(hdr[4..]);
        if ((flags & (byte)FrameFlags.CompressedZstd) != 0)
        {
            payload = Unzstd(payload) ?? "zstd error"u8.ToArray();
        }
        string body;
        switch ((FrameType)t)
        {
            case FrameType.Hello or FrameType.Request or FrameType.Response or FrameType.Event or FrameType.Cancel or FrameType.GoAway:
                body = GoText.Quote(payload);
                break;
            default:
                body = payload.Length <= 32 ? Hex(payload) : "sha:" + Hex(SHA256.HashData(payload).AsSpan(0, 8));
                break;
        }
        return $"t={t:x2} f={flags:x2} ch={ch} id={id} n={payload.Length} {body}";
    }

    public static byte[]? Unzstd(byte[] src)
    {
        using var dec = new ZstandardDecoder();
        byte[] dst = new byte[8 << 20];
        System.Buffers.OperationStatus st = dec.Decompress(src, dst, out _, out int written);
        return st == System.Buffers.OperationStatus.Done ? dst[..written] : null;
    }

    private static string? CodeOf(Exception e) => ControlErrors.As(e)?.Code;

    public static string ErrText(Exception? e) =>
        e is null ? "ok" : "err " + e.Message + (CodeOf(e) is { } c ? " code=" + c : "");

    public static string ErrTextPlain(Exception? e) => e is null ? "ok" : "err " + e.Message;

    /// <summary>Runs f and returns its exception, or null.</summary>
    public static Exception? Try(Action f)
    {
        try
        {
            f();
            return null;
        }
        catch (Exception e) when (e is RunscException or IOException or InvalidOperationException)
        {
            return e;
        }
    }

    public static string JsonText(GoStruct v) => Encoding.UTF8.GetString(ControlJson.Marshal(v));

    /// <summary>json.Unmarshal into map[string]any, then json.Marshal.</summary>
    public static string MapText(byte[]? raw)
    {
        if (raw is null)
        {
            return "null";
        }
        object? v = ControlJson.UnmarshalAny(raw);
        return Encoding.UTF8.GetString(ControlJson.MarshalAny(v));
    }

    public static List<string> ServerCaps()
    {
        string[] all =
        [
            "system.ping", "sandbox.inspect", "sandbox.stats", "sandbox.events", "lifecycle.pause", "lifecycle.stop", "checkpoint.local",
            "checkpoint.stream", "exec", "exec.tty", "fs.export", "fs.import", "resource.memory", "resource.cpu", "resource.pids",
            "resource.network", "resource.tuning", "port.list", "port.remove", "port.dynamic_loopback", "port.dynamic_any", "port.any_bind",
            "net.dial", "net.policy.read", "net.policy.write", "net.unix_forward", "mount.list", "mount.tmpfs", "mount.remount", "mount.remove",
            "mount.volume_attach", "mount.bind_attach", "mount.bind", "mount.serve", "proc.list", "proc.signal", "kernel.log",
            "kernel.log_clear", "debug",
        ];
        return ControlProtocol.FilterCapabilities(all, Policy.Default, [" DEBUG "]);
    }

    /// <summary>A relay that logs each direction's frames.</summary>
    private sealed class Relay(Socket ln, string target)
    {
        private readonly object _mu = new();
        private List<string> _c = [];
        private List<string> _s = [];
        private int _done;

        public void ServeOne() => new Thread(() =>
        {
            Socket cc;
            try
            {
                cc = ln.Accept();
            }
            catch (SocketException)
            {
                return;
            }
            var sc = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            sc.Connect(new UnixDomainSocketEndPoint(target));
            new Thread(() => Pump(cc, sc, true)) { IsBackground = true }.Start();
            new Thread(() => Pump(sc, cc, false)) { IsBackground = true }.Start();
        })
        { IsBackground = true }.Start();

        private void Add(bool client, string line)
        {
            lock (_mu)
            {
                (client ? _c : _s).Add((client ? "C " : "S ") + line);
                Monitor.PulseAll(_mu);
            }
        }

        private static bool ReadFull(Socket s, Span<byte> b)
        {
            int got = 0;
            while (got < b.Length)
            {
                int n;
                try
                {
                    n = s.Receive(b[got..]);
                }
                catch (SocketException)
                {
                    return false;
                }
                if (n <= 0)
                {
                    return false;
                }
                got += n;
            }
            return true;
        }

        private void Pump(Socket from, Socket to, bool client)
        {
            try
            {
                if (client)
                {
                    byte[] pre = new byte[4];
                    if (!ReadFull(from, pre))
                    {
                        return;
                    }
                    Add(true, "preface " + Encoding.ASCII.GetString(pre));
                    to.Send(pre);
                }
                byte[] hdr = new byte[ControlProtocol.FrameHeaderSize];
                while (true)
                {
                    if (!ReadFull(from, hdr))
                    {
                        return;
                    }
                    byte[] payload = new byte[BinaryPrimitives.ReadUInt32BigEndian(hdr.AsSpan(8))];
                    if (!ReadFull(from, payload))
                    {
                        return;
                    }
                    Add(client, FrameText(hdr, payload));
                    to.Send(hdr);
                    to.Send(payload);
                }
            }
            catch (SocketException)
            {
            }
            finally
            {
                try
                {
                    to.Shutdown(SocketShutdown.Send);
                }
                catch (SocketException)
                {
                }
                lock (_mu)
                {
                    _done++;
                    Monitor.PulseAll(_mu);
                }
            }
        }

        public void WaitDone()
        {
            lock (_mu)
            {
                while (_done < 2)
                {
                    Monitor.Wait(_mu);
                }
            }
        }

        public void WaitS(int n)
        {
            lock (_mu)
            {
                while (_s.Count < n && _done < 2)
                {
                    Monitor.Wait(_mu);
                }
            }
        }

        public (List<string> C, List<string> S) Take()
        {
            lock (_mu)
            {
                var r = (_c, _s);
                _c = [];
                _s = [];
                _done = 0;
                return r;
            }
        }
    }

    private static Socket ListenUnix(string path)
    {
        var s = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        s.Bind(new UnixDomainSocketEndPoint(path));
        s.Listen(64);
        return s;
    }

    /// <summary>Conversations: the relay scenarios and the raw protocol scenarios.</summary>
    public static void Conversations(List<string> w, string dir)
    {
        string srvPath = Path.Combine(dir, "srv.sock");
        string relPath = Path.Combine(dir, "rel.sock");
        var sln = new NetListener(ListenUnix(srvPath));
        var server = new Server(sln, new ServerConfig
        {
            SandboxID = "sb-1",
            Token = "tok",
            Capabilities = ServerCaps(),
            Features = [ControlProtocol.FeatureNetQoS],
            Handler = new Handler(),
        });
        using var cts = new CancellationTokenSource();
        CancellationToken ctx = cts.Token;
        var serveThread = new Thread(() => server.Serve(ctx)) { IsBackground = true };
        serveThread.Start();
        using Socket rln = ListenUnix(relPath);
        var rel = new Relay(rln, srvPath);

        var scenarios = new List<(string Name, Action<ControlClient, Action<string>> Run)>
        {
            ("ping", (c, log) =>
            {
                var o = new PingResponse();
                Exception? e = Try(() => c.Call(ctx, Method.Ping, null, o));
                log(ErrText(e) + " " + JsonText(o));
            }),
            ("forbidden", (c, log) => log(ErrText(Try(() => c.Call(ctx, Method.DebugLogLevel, new DebugLogLevelRequest { Level = "debug" }, null))))),
            ("unknown-method", (c, log) => log(ErrText(Try(() => c.Call(ctx, "bogus.method", null, null))))),
            ("proto-error", (c, log) => log(ErrText(Try(() => c.Call(ctx, Method.Inspect, null, null))))),
            ("plain-error", (c, log) => log(ErrText(Try(() => c.Call(ctx, Method.FSStat, new FSStatRequest { Path = "/x" }, null))))),
            ("exec", (c, log) =>
            {
                CStream s = c.OpenStream(ctx, Method.ExecStart, new ExecStartRequest { Argv = ["echo", "hi"], Stdin = true });
                try
                {
                    var resp = new ExecStartResponse();
                    log("response " + ErrText(Try(() => s.WaitResponse(ctx, resp))) + " " + JsonText(resp));
                    log("write " + ErrText(Try(() => s.WriteData(ctx, Channel.Stdin, "hello, world"u8.ToArray(), false))));
                    log("close " + ErrText(Try(() => s.CloseChannel(Channel.Stdin))));
                    byte[] output = [];
                    Exception? re = Try(() => output = ReadAll(ctx, s, Channel.Stdout));
                    log($"stdout {GoText.Quote(output)} {ErrText(re)}");
                    while (true)
                    {
                        EventEnvelope? ev = null;
                        Exception? ee = Try(() => ev = s.RecvEvent(ctx));
                        if (ev is null)
                        {
                            log("events " + (ee is null ? "err EOF" : ErrText(ee)));
                            break;
                        }
                        log($"event {ev.Type} {(ev.Data is null ? "null" : Encoding.UTF8.GetString(ev.Data))}");
                    }
                }
                finally
                {
                    s.Close();
                }
            }),
            ("export", (c, log) =>
            {
                CStream s = c.OpenStream(ctx, Method.FSExport, new FSExportRequest { Path = "/data" });
                try
                {
                    var resp = new FSExportResponse();
                    log("response " + ErrText(Try(() => s.WaitResponse(ctx, resp))) + " " + JsonText(resp));
                    byte[] output = [];
                    Exception? re = Try(() => output = ReadAll(ctx, s, Channel.Generic));
                    log($"data {output.Length} {Hex(SHA256.HashData(output).AsSpan(0, 8))} {ErrText(re)}");
                }
                finally
                {
                    s.Close();
                }
            }),
            ("export-zstd", (c, log) =>
            {
                CStream s = c.OpenStream(ctx, Method.FSExport, new FSExportRequest { Path = "/z", Compress = true });
                try
                {
                    log("response " + ErrText(Try(() => s.WaitResponse(ctx, null))));
                    byte[] output = [];
                    Exception? re = Try(() => output = ReadAll(ctx, s, Channel.Generic));
                    log($"data {output.Length} {Hex(SHA256.HashData(output).AsSpan(0, 8))} {ErrText(re)}");
                }
                finally
                {
                    s.Close();
                }
            }),
            ("import-zstd", (c, log) =>
            {
                CStream s = c.OpenStream(ctx, Method.FSImport, new FSImportRequest { DestPath = "/in", Compress = true });
                try
                {
                    log("write " + ErrText(Try(() => s.WriteData(ctx, Channel.Generic, Compressible(300000), true))));
                    log("close " + ErrText(Try(() => s.CloseChannel(Channel.Generic))));
                    byte[]? raw = null;
                    Exception? e = Try(() => raw = s.WaitResponse(ctx));
                    log("response " + ErrText(e) + " " + MapText(raw));
                }
                finally
                {
                    s.Close();
                }
            }),
            ("events", (c, log) =>
            {
                CStream s = c.OpenStream(ctx, Method.Events, new EventsRequest { Filters = ["type=port"] });
                try
                {
                    log("response " + ErrText(Try(() => s.WaitResponse(ctx, null))));
                    while (true)
                    {
                        EventEnvelope? ev = null;
                        Exception? ee = Try(() => ev = s.RecvEvent(ctx));
                        if (ev is null)
                        {
                            log("events " + (ee is null ? "err EOF" : ErrText(ee)));
                            break;
                        }
                        log($"event {ev.Type} {(ev.Data is null ? "null" : Encoding.UTF8.GetString(ev.Data))}");
                    }
                }
                finally
                {
                    s.Close();
                }
            }),
            ("resource", (c, log) =>
            {
                var o = new ResourceUpdateRequest();
                Exception? e = Try(() => c.Call(ctx, Method.ResourceUpdate, new ResourceUpdateRequest
                {
                    MemoryBytes = 1L << 30,
                    NetTXBPS = 1000000,
                    Tuning = new Dictionary<string, string> { ["z"] = "1", ["a"] = "<b>" },
                }, o));
                log(ErrText(e) + " " + JsonText(o));
            }),
            ("conn-ping", (c, log) => log(ErrText(Try(() => c.Ping(ctx))))),
            ("cancel", (c, log) =>
            {
                CStream s = c.OpenStream(ctx, Method.ProcList, null);
                s.Cancel(ProtoException.New(ErrorCode.Busy, "stop"));
                rel.WaitS(2);
                log("canceled");
            }),
            ("client-info", (c, log) => log($"sandbox {c.SandboxID} network {c.Network} max {c.MaxFrameBytes} qos {GoBool(c.HasFeature(ControlProtocol.FeatureNetQoS))} scm {GoBool(c.HasFeature("scm_rights"))} caps {c.Capabilities!.Count} debug {GoBool(c.HasCapability("debug"))}")),
        };
        foreach ((string name, Action<ControlClient, Action<string>> run) in scenarios)
        {
            rel.ServeOne();
            var results = new List<string>();
            ControlClient c = ControlClient.Dial(ctx, new DialOptions { Endpoint = relPath, Token = "tok", ClientName = "gvxctl-test" });
            run(c, s => results.Add("R " + s));
            c.Close();
            rel.WaitDone();
            (List<string> cl, List<string> sl) = rel.Take();
            w.Add("== " + name);
            w.AddRange(results);
            w.AddRange(cl);
            w.AddRange(sl);
        }

        byte[] Hello(int version, string token) =>
            ControlJson.Marshal(new HelloRequest { Version = version, Token = token, Client = "raw" });
        byte[] Fr(FrameType t, FrameFlags flags, uint id, byte[]? payload)
        {
            var ms = new MemoryStream();
            ControlProtocol.WriteFrame(ms, new Frame { Type = t, Flags = flags, StreamID = id, Payload = payload }, ControlProtocol.AbsoluteMaxFrameBytes);
            return ms.ToArray();
        }
        byte[] pre = "GVX2"u8.ToArray();
        byte[] okHello = Fr(FrameType.Hello, 0, 0, Hello(2, "tok"));
        var raws = new List<(string Name, bool Legacy, byte[][] Data)>
        {
            ("legacy-ok", true, [Encoding.UTF8.GetBytes("{\"dir\":\"/ck\",\"leave_running\":true,\"token\":\"tok\"}\n")]),
            ("legacy-fail", true, [Encoding.UTF8.GetBytes("{\"dir\":\"fail\",\"token\":\"tok\"}")]),
            ("legacy-bad-token", true, [Encoding.UTF8.GetBytes("{\"dir\":\"/ck\",\"token\":\"nope\"}")]),
            ("legacy-bad-json", true, [Encoding.UTF8.GetBytes("{\"dir\":5,\"token\":\"tok\"}")]),
            ("legacy-truncated", true, [Encoding.UTF8.GetBytes("{\"dir\":\"/ck\",")]),
            ("hello-bad-version", false, [pre, Fr(FrameType.Hello, 0, 0, Hello(1, "tok"))]),
            ("hello-bad-token", false, [pre, Fr(FrameType.Hello, 0, 0, Hello(2, "wrong"))]),
            ("hello-bad-json", false, [pre, Fr(FrameType.Hello, 0, 0, "{\"version\":\"2\"}"u8.ToArray())]),
            ("hello-wrong-type", false, [pre, Fr(FrameType.Ping, 0, 0, Hello(2, "tok"))]),
            ("bad-preface", false, ["GVX9"u8.ToArray(), okHello]),
            ("garbage", false, ["xyz"u8.ToArray()]),
            ("request-bad-json", false, [pre, okHello, Fr(FrameType.Request, 0, 1, "{"u8.ToArray())]),
            ("unknown-frame", false, [pre, okHello, Fr((FrameType)0x0f, 0, 1, null)]),
            ("bad-window", false, [pre, okHello, Fr(FrameType.WindowUpdate, 0, 1, [0, 0, 0, 0])]),
            ("request-stream-zero", false, [pre, okHello, Fr(FrameType.Request, 0, 0, "{\"method\":\"system.ping\"}"u8.ToArray())]),
            ("unexpected-fds", false, [pre, okHello, Fr(FrameType.Request, FrameFlags.HasFDs, 1, "{\"method\":\"system.ping\"}"u8.ToArray())]),
            ("ping-and-request", false, [pre, okHello, Fr(FrameType.Ping, 0, 0, [1, 2, 3, 4, 5, 6, 7, 8])]),
        };
        foreach ((string name, bool legacy, byte[][] data) in raws)
        {
            w.Add("== raw " + name);
            using var nc = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            nc.Connect(new UnixDomainSocketEndPoint(srvPath));
            foreach (byte[] d in data)
            {
                w.Add("W " + Hex(d));
                nc.Send(d);
            }
            if (name == "ping-and-request")
            {
                for (int i = 0; i < 2; i++)
                {
                    if (ReadFrameText(nc, out string line) is not null)
                    {
                        break;
                    }
                    w.Add("S " + line);
                }
                continue;
            }
            nc.Shutdown(SocketShutdown.Send);
            if (legacy)
            {
                var all = new List<byte>();
                byte[] buf = new byte[4096];
                int n;
                while ((n = nc.Receive(buf)) > 0)
                {
                    all.AddRange(buf.AsSpan(0, n).ToArray());
                }
                w.Add("L " + GoText.Quote([.. all]));
            }
            else
            {
                while (true)
                {
                    string? err = ReadFrameText(nc, out string line);
                    if (err is not null)
                    {
                        w.Add("E " + err);
                        break;
                    }
                    w.Add("S " + line);
                }
            }
        }

        // GOAWAY: an idle client sees GOAWAY and then the close.
        rel.ServeOne();
        ControlClient gc = ControlClient.Dial(ctx, new DialOptions { Endpoint = relPath, Token = "tok", ClientName = "gvxctl-test" });
        Exception? pingErr = Try(() => gc.Ping(ctx));
        Exception? shutErr = null;
        var shut = new Thread(() =>
        {
            using var sc = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            shutErr = Try(() => server.Shutdown(sc.Token));
        });
        shut.Start();
        gc.Done.WaitHandle.WaitOne();
        shut.Join();
        gc.Close();
        rel.WaitDone();
        (List<string> gcl, List<string> gsl) = rel.Take();
        w.Add("== goaway");
        w.Add("R ping " + ErrText(pingErr));
        w.Add("R shutdown " + ErrText(shutErr));
        w.AddRange(gcl);
        w.AddRange(gsl);
        cts.Cancel();
        serveThread.Join();
    }

    private static string GoBool(bool b) => b ? "true" : "false";

    // Reads one frame; returns null and its text, or the end text (EOF, unexpected EOF, reset).
    private static string? ReadFrameText(Socket s, out string line)
    {
        line = "";
        byte[] hdr = new byte[ControlProtocol.FrameHeaderSize];
        string? e = ReadFullText(s, hdr);
        if (e is not null)
        {
            return e;
        }
        byte[] payload = new byte[BinaryPrimitives.ReadUInt32BigEndian(hdr.AsSpan(8))];
        e = ReadFullText(s, payload);
        if (e is not null)
        {
            return e == "EOF" ? "unexpected EOF" : e;
        }
        line = FrameText(hdr, payload);
        return null;
    }

    private static string? ReadFullText(Socket s, byte[] b)
    {
        int got = 0;
        while (got < b.Length)
        {
            int n;
            try
            {
                n = s.Receive(b, got, b.Length - got, SocketFlags.None);
            }
            catch (SocketException)
            {
                return "reset";
            }
            if (n <= 0)
            {
                return got == 0 ? "EOF" : "unexpected EOF";
            }
            got += n;
        }
        return null;
    }

    /// <summary>FDScenario: a pipe descriptor rides with a request (Linux and macOS).</summary>
    public static void FDScenario(List<string> w, string dir)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        string path = Path.Combine(dir, "fd.sock");
        var server = new Server(new NetListener(ListenUnix(path)), new ServerConfig
        {
            SandboxID = "sb-fd",
            Capabilities = ServerCaps(),
            AllowFDs = true,
            Handler = new Handler(),
        });
        using var cts = new CancellationTokenSource();
        CancellationToken ctx = cts.Token;
        var t = new Thread(() => server.Serve(ctx)) { IsBackground = true };
        t.Start();
        ControlClient c = ControlClient.Dial(ctx, new DialOptions { Endpoint = "unix://" + path, ClientName = "fd" });
        w.Add("== fds");
        w.Add("R scm " + GoBool(c.HasFeature("scm_rights")));
        int[] p = Pipe();
        Gvx.Interop.Posix.Write(p[1], "fd-data"u8);
        Gvx.Interop.Posix.Close(p[1]);
        CStream s;
        try
        {
            s = c.OpenStream(ctx, Method.FSImport, null, p[0]);
        }
        finally
        {
            Gvx.Interop.Posix.Close(p[0]);
        }
        s.WriteData(ctx, Channel.Generic, "data+"u8.ToArray(), false);
        s.CloseChannel(Channel.Generic);
        byte[]? raw = null;
        Exception? e = Try(() => raw = s.WaitResponse(ctx));
        s.Close();
        w.Add("R response " + ErrText(e) + " " + MapText(raw));
        c.Close();
        server.Close();
        cts.Cancel();
        t.Join();
    }

    private static int[] Pipe()
    {
        // A socket pair serves as the pipe: the handler only reads it.
        Assert.Equal(0, Gvx.Interop.UnixSocket.SocketPair(false, out int a, out int b));
        return [a, b];
    }

    /// <summary>Errno: HostErrorToLinuxErrno over this host's error codes.</summary>
    public static void Errno(List<string> w)
    {
        w.Add($"nil {HostErrors.HostErrorToLinuxErrno(null)}");
        w.Add($"plain {HostErrors.HostErrorToLinuxErrno(new RunscException("x"))}");
        w.Add($"notexist {HostErrors.HostErrorToLinuxErrno(new RunscException("wrap: file does not exist", new FileNotFoundException()))}");
        w.Add($"permission {HostErrors.HostErrorToLinuxErrno(new UnauthorizedAccessException())}");
        foreach (int n in ErrnoCodes())
        {
            Exception err = OperatingSystem.IsWindows()
                ? new System.ComponentModel.Win32Exception(n)
                : new GoPathError("open", "x", Gvx.Host.HostErrno.FromHost(n));
            w.Add($"errno {n} {HostErrors.HostErrorToLinuxErrno(err)}");
        }
    }

    private static IEnumerable<int> ErrnoCodes()
    {
        if (OperatingSystem.IsWindows())
        {
            return Enumerable.Range(0, 301).Concat([1920, 1921, 1922, 10013]);
        }
        return Enumerable.Range(0, (OperatingSystem.IsMacOS() ? 106 : 133) + 1);
    }

    private static string Perm(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return File.Exists(path) || Directory.Exists(path) || new FileInfo(path).LinkTarget is not null ? "present" : "missing";
        }
        int e = Gvx.Interop.Posix.StatOwner(HostCString(path), true, out uint mode, out _);
        return e != 0 ? "missing" : Convert.ToString(mode & 0x1FF, 8).PadLeft(4, '0');
    }

    private static byte[] HostCString(string s) => Encoding.UTF8.GetBytes(s + "\0");

    private static string TokenSddl(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return "";
        }
        var sec = new FileInfo(path).GetAccessControl(System.Security.AccessControl.AccessControlSections.Access);
        return sec.GetSecurityDescriptorSddlForm(System.Security.AccessControl.AccessControlSections.Access);
    }

    private static readonly System.Text.RegularExpressions.Regex s_sid = new(@"S-1-5-21-[0-9-]+|S-1-5-[0-9]+-[0-9-]+");

    /// <summary>Endpoint: the endpoint scenarios of oracle/gvxctldrive/endpoint.go.</summary>
    public static void Endpoint(List<string> w, string root)
    {
        string J(params string[] parts) => Path.Combine([root, .. parts]);
        var env = new Dictionary<string, string>
        {
            ["XDG_RUNTIME_DIR"] = J("run"),
            ["XDG_CACHE_HOME"] = J("cache"),
            ["HOME"] = J("home"),
            ["TMPDIR"] = J("tmp"),
            ["LocalAppData"] = J("cache"),
            ["TMP"] = J("tmp"),
            ["TEMP"] = J("tmp"),
        };
        var saved = new Dictionary<string, string?>();
        foreach ((string k, string v) in env)
        {
            saved[k] = Environment.GetEnvironmentVariable(k);
            Environment.SetEnvironmentVariable(k, v);
        }
        try
        {
            EndpointCore(w, root, J);
        }
        finally
        {
            foreach ((string k, string? v) in saved)
            {
                Environment.SetEnvironmentVariable(k, v);
            }
        }
    }

    private static void EndpointCore(List<string> w, string root, Func<string[], string> jj)
    {
        string J(params string[] parts) => jj(parts);
        foreach (string d in new[] { "run", "cache", "home", "tmp" })
        {
            Directory.CreateDirectory(J(d));
        }
        string euid = "-" + Gvx.Interop.Posix.Geteuid().ToString(System.Globalization.CultureInfo.InvariantCulture);
        string Norm(string s)
        {
            s = s.Replace(root.Replace("\\", "\\\\", StringComparison.Ordinal), "$ROOT", StringComparison.Ordinal);
            s = s.Replace(root, "$ROOT", StringComparison.Ordinal);
            s = s.Replace("gvx-run" + euid, "gvx-run-EUID", StringComparison.Ordinal);
            s = s.Replace("gvx-control" + euid, "gvx-control-EUID", StringComparison.Ordinal);
            return s_sid.Replace(s, "OWNER");
        }
        void P(string s) => w.Add(Norm(s));
        string E(Exception? e) => ErrTextPlain(e);
        bool unix = !OperatingSystem.IsWindows();

        string s = "";
        Exception? err = Try(() => s = Gvx.GvxControl.Endpoint.NamedSocketPath("sb-1"));
        P($"named {s} {E(err)}");
        P($"named-bad {E(Try(() => Gvx.GvxControl.Endpoint.NamedSocketPath(" bad name ")))}");
        P($"named-long {E(Try(() => Gvx.GvxControl.Endpoint.NamedSocketPath(new string('n', 90))))}");

        string addr = J("s1", "ctl.sock");
        var opts = new Gvx.GvxControl.Endpoint.ListenOptions();
        Gvx.GvxControl.Endpoint? ep = null;
        err = Try(() => ep = Gvx.GvxControl.Endpoint.Listen("unix://" + addr, opts));
        if (err is not null)
        {
            P($"listen {E(err)}");
            return;
        }
        P($"listen {ep!.Network} {ep.Address} token={GoBool(ep.Token.Length != 0)} path={ep.TokenPath} dir={Perm(J("s1"))} sock={Perm(addr)}");
        if (ep.TokenPath.Length != 0)
        {
            P($"token-file {Perm(ep.TokenPath)} {TokenSddl(ep.TokenPath)}");
        }
        string tok = "";
        err = Try(() => tok = Gvx.GvxControl.Endpoint.ReadToken("unix", addr, ""));
        P($"read-token match={GoBool(tok == ep.Token)} {E(err)}");
        P($"listen-live {E(Try(() => Gvx.GvxControl.Endpoint.Listen("unix://" + addr, opts)))}");
        ep.Listener.Close();
        P($"after-close sock={Perm(addr)}");
        Gvx.GvxControl.Endpoint? ep2 = null;
        err = Try(() => ep2 = Gvx.GvxControl.Endpoint.Listen("unix:" + addr, opts));
        P($"listen-stale {E(err)}");
        if (err is null)
        {
            ep2!.Listener.Close();
            ep2.Cleanup();
            P($"after-cleanup sock={Perm(addr)} token={Perm(addr + ".token")}");
        }

        string tf = J("tok", "t.token");
        string addr2 = J("s2", "c.sock");
        Gvx.GvxControl.Endpoint? ep3 = null;
        err = Try(() => ep3 = Gvx.GvxControl.Endpoint.Listen(addr2, new Gvx.GvxControl.Endpoint.ListenOptions { TokenFile = " " + tf + " " }));
        if (err is null)
        {
            string data = File.ReadAllText(tf);
            P($"token-listen len={ep3!.Token.Length} content={GoBool(data == ep3.Token + "\n")} path={ep3.TokenPath} file={Perm(tf)} dir={Perm(J("tok"))}");
            err = Try(() => tok = Gvx.GvxControl.Endpoint.ReadToken("unix", addr2, tf));
            P($"token-read match={GoBool(tok == ep3.Token)} {E(err)}");
            ep3.Listener.Close();
            ep3.Cleanup();
            P($"token-cleanup sock={Perm(addr2)} token={Perm(tf)}");
        }
        else
        {
            P($"token-listen {E(err)}");
        }

        Gvx.GvxControl.Endpoint? ep4 = null;
        err = Try(() => ep4 = Gvx.GvxControl.Endpoint.Listen("127.0.0.1:0", opts));
        if (err is null)
        {
            GoNet.SplitHostPort(ep4!.Address, out _, out string port, out _);
            string Pn(string x) => x.Replace(port, "PORT", StringComparison.Ordinal);
            P($"tcp {ep4.Network} {Pn(ep4.Address)} token={ep4.Token.Length} path={Pn(ep4.TokenPath)}");
            err = Try(() => tok = Gvx.GvxControl.Endpoint.ReadToken("tcp", ep4.Address, ""));
            P($"tcp-read match={GoBool(tok == ep4.Token)} {E(err)}");
            err = Try(() => tok = Gvx.GvxControl.Endpoint.ReadToken("tcp", "localhost:" + port, ""));
            P($"tcp-read-localhost match={GoBool(tok == ep4.Token)} {E(err)}");
            ep4.Listener.Close();
            ep4.Cleanup();
            err = Try(() => tok = Gvx.GvxControl.Endpoint.ReadToken("tcp", ep4.Address, ""));
            P($"tcp-after-cleanup {GoText.Quote(tok)} {E(err)}");
        }
        else
        {
            P($"tcp {E(err)}");
        }
        P($"tcp-any {E(Try(() => Gvx.GvxControl.Endpoint.Listen("tcp://0.0.0.0:0", opts)))}");

        Directory.CreateDirectory(J("s3"));
        File.WriteAllText(J("s3", "file.sock"), "x");
        P($"not-socket {E(Try(() => Gvx.GvxControl.Endpoint.Listen(J("s3", "file.sock"), opts)))}");
        P($"parent-file {E(Try(() => Gvx.GvxControl.Endpoint.Listen(J("s3", "file.sock", "z.sock"), opts)))}");
        P($"parent-under-file {E(Try(() => Gvx.GvxControl.Endpoint.Listen(J("s3", "file.sock", "sub", "z.sock"), opts)))}");
        if (unix && !OperatingSystem.IsWindows())
        {
            string ww = J("ww");
            Directory.CreateDirectory(ww);
            File.SetUnixFileMode(ww, (UnixFileMode)0x1FF);
            P($"world-writable {E(Try(() => Gvx.GvxControl.Endpoint.Listen(Path.Combine(ww, "x.sock"), opts)))}");
            Directory.CreateDirectory(J("run", "gvx"));
            File.SetUnixFileMode(J("run", "gvx"), (UnixFileMode)0x1ED);
            string path = Gvx.GvxControl.Endpoint.NamedSocketPath("m1");
            P($"managed-unsafe {E(Try(() => Gvx.GvxControl.Endpoint.Listen(path, opts)))}");
            File.CreateSymbolicLink(J("link"), J("s1"));
            P($"symlink {E(Try(() => Gvx.GvxControl.Endpoint.Listen(J("link", "y.sock"), opts)))}");
        }

        P($"token-missing-explicit {E(Try(() => Gvx.GvxControl.Endpoint.ReadToken("unix", J("none.sock"), J("missing.token"))))}");
        err = Try(() => tok = Gvx.GvxControl.Endpoint.ReadToken("unix", J("none.sock"), ""));
        P($"token-missing-default {GoText.Quote(tok)} {E(err)}");
        File.WriteAllText(J("crlf.token"), "abc\r\n\r\n");
        err = Try(() => tok = Gvx.GvxControl.Endpoint.ReadToken("unix", "", J("crlf.token")));
        P($"token-crlf {GoText.Quote(tok)} {E(err)}");
        File.WriteAllText(J("long.token"), new string('t', 300));
        err = Try(() => tok = Gvx.GvxControl.Endpoint.ReadToken("unix", "", J("long.token")));
        P($"token-long {tok.Length} {E(err)}");
        P($"token-dir {E(Try(() => Gvx.GvxControl.Endpoint.ReadToken("unix", "", J("s1"))))}");

        foreach ((string n, string a) in new[] { ("tcp", "[::1]:99"), ("tcp", "localhost:7"), ("tcp", "127.0.0.1:8"), ("tcp", "[::ffff:127.0.0.1]:9"), ("tcp", "bad"), ("tcp", "h:"), ("unix", "/a/b.sock") })
        {
            string path = "";
            err = Try(() => path = Gvx.GvxControl.Endpoint.DefaultTokenPath(n, a));
            P($"default-token {n} {a} {path} {E(err)}");
        }
        Environment.SetEnvironmentVariable("XDG_CACHE_HOME", null);
        Environment.SetEnvironmentVariable("HOME", null);
        Environment.SetEnvironmentVariable("LocalAppData", null);
        string fp = "";
        err = Try(() => fp = Gvx.GvxControl.Endpoint.DefaultTokenPath("tcp", "127.0.0.1:5"));
        P($"default-token-fallback {fp} {E(err)}");
        err = Try(() => s = Gvx.GvxControl.Endpoint.NamedSocketPath("sb-2"));
        P($"named-nocache {s} {E(err)}");
        Environment.SetEnvironmentVariable("XDG_RUNTIME_DIR", string.Concat(Enumerable.Repeat("/r", 40)));
        err = Try(() => s = Gvx.GvxControl.Endpoint.NamedSocketPath("sb-3"));
        P($"named-longxdg {s} {E(err)}");
        Environment.SetEnvironmentVariable("XDG_RUNTIME_DIR", "  ");
        err = Try(() => s = Gvx.GvxControl.Endpoint.NamedSocketPath("sb-4"));
        P($"named-blankxdg {s} {E(err)}");
    }
}
