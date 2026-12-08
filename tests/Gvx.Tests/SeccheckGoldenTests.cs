// Replays tests/golden/seccheck (pkg/sentry/seccheck, sinks/null,
// sinks/remote, and sinks/remote/wire). See oracle/golden_seccheck.go for
// the formats.

using System.Globalization;
using System.Net.Sockets;
using System.Text;
using Google.Protobuf;
using Google.Protobuf.Reflection;
using Gvx.Errors;
using Gvx.Sentry.Seccheck;
using Gvx.Sentry.Seccheck.Points.Proto;
using Gvx.Sentry.Seccheck.Sinks.Remote;
using Gvx.Time;
using NetSocket = System.Net.Sockets.Socket;
using PbSyscall = Gvx.Sentry.Seccheck.Points.Proto.Syscall;
using Sc = Gvx.Sentry.Seccheck.Seccheck;
using ScState = Gvx.Sentry.Seccheck.State;

namespace Gvx.Tests;

/// <summary>A sink endpoint that records packets and can refuse them with EAGAIN.</summary>
internal sealed class FakeSinkEndpoint : ISinkEndpoint
{
    public readonly List<byte[]> Sent = [];
    public bool Full;
    public int Attempts;
    public bool Record = true;
    public bool Disposed;

    public Errno Send(ReadOnlySpan<byte> message)
    {
        Attempts++;
        if (Full)
        {
            return Errno.EAGAIN;
        }
        if (Record)
        {
            Sent.Add(message.ToArray());
        }
        return Errno.NOERRNO;
    }

    public void Dispose() => Disposed = true;
}

[Collection("seccheck-global")]
public sealed class SeccheckGoldenTests
{
    private const string Dir = "seccheck";

    private static string Hex(string s) => Convert.ToHexStringLower(Encoding.UTF8.GetBytes(s));

    private static string Unhex(string s) => Encoding.UTF8.GetString(Convert.FromHexString(s));

    private static string FieldList(FieldDesc[]? fs) =>
        fs is null || fs.Length == 0 ? "-" : string.Join(",", fs.Select(f => $"{f.Name}:{(ulong)f.ID}"));

    [Theory]
    [InlineData("amd64", false)]
    [InlineData("arm64", true)]
    public void PointRegistry(string arch, bool arm64)
    {
        string[] want = Golden.Lines(Dir, "points_" + arch + ".txt");
        var got = Sc.BuildPoints(arm64).OrderBy(p => (ulong)p.ID)
            .Select(p => $"{(ulong)p.ID} {p.Name} {FieldList(p.OptionalFields)} {FieldList(p.ContextFields)}").ToArray();
        Assert.Equal(want, got);
        // Registration must not reject the table (duplicate names or fields).
        foreach (PointDesc p in Sc.BuildPoints(arm64))
        {
            Assert.Null(Sc.ValidateFields(p.OptionalFields));
            Assert.Null(Sc.ValidateFields(p.ContextFields));
        }
    }

    private static string MaskBits(FieldMask m)
    {
        var sb = new StringBuilder(70);
        for (ulong f = 0; f < 70; f++)
        {
            sb.Append(m.Contains((Field)f) ? '1' : '0');
        }
        return sb.ToString();
    }

    [Fact]
    public void FieldMasks()
    {
        FieldMask m = default;
        foreach (string line in Golden.Lines(Dir, "fieldmask.txt"))
        {
            string[] p = line.Split(' ');
            string got;
            switch (p[0])
            {
                case "a":
                    m.Add((Field)ulong.Parse(p[1], CultureInfo.InvariantCulture));
                    got = $"a {p[1]} {MaskBits(m)} {(m.Empty() ? "true" : "false")}";
                    break;
                case "r":
                    m.Remove((Field)ulong.Parse(p[1], CultureInfo.InvariantCulture));
                    got = $"r {p[1]} {MaskBits(m)} {(m.Empty() ? "true" : "false")}";
                    break;
                default:
                    Field[] fs = p[1] == "-" ? [] : p[1].Split(',').Select(x => (Field)ulong.Parse(x, CultureInfo.InvariantCulture)).ToArray();
                    FieldMask mm = FieldMask.Make(fs);
                    got = $"m {p[1]} {MaskBits(mm)} {(mm.Empty() ? "true" : "false")}";
                    break;
            }
            Assert.Equal(line, got);
        }
    }

    [Fact]
    public void ParseDuration()
    {
        foreach (string line in Golden.Lines(Dir, "durations.txt"))
        {
            string[] p = line.Split(' ', 3);
            byte[] input = Convert.FromHexString(p[0]);
            GoError? err = DurationParser.Parse(input, out Duration d);
            string got = err is not null
                ? $"{p[0]} err {Hex(err.Message)}"
                : $"{p[0]} {d.Nanoseconds()} {d}";
            Assert.Equal(line, got);
        }
    }

    private static string HashDump(byte[]? b) => b is null ? "n" : "x" + Convert.ToHexStringLower(b);

    private static byte[]? HashParse(string s) => s == "n" ? null : Convert.FromHexString(s[1..]);

    private static ExecveKey KeyParse(string s)
    {
        string[] p = s.Split('.');
        return new ExecveKey(ulong.Parse(p[0], CultureInfo.InvariantCulture), ulong.Parse(p[1], CultureInfo.InvariantCulture),
            ulong.Parse(p[2], CultureInfo.InvariantCulture), long.Parse(p[3], CultureInfo.InvariantCulture), uint.Parse(p[4], CultureInfo.InvariantCulture));
    }

    [Fact]
    public void ExecveHashCacheTrace()
    {
        ExecveHashCache? c = null;
        foreach (string line in Golden.Lines(Dir, "hashcache.txt"))
        {
            string[] p = line.Split(' ');
            switch (p[0])
            {
                case "new":
                    c = new ExecveHashCache(long.Parse(p[1], CultureInfo.InvariantCulture), new ExecveHashOptions { SHA256 = p[2] == "true", SHA1 = p[3] == "true" });
                    break;
                case "cap":
                    Assert.Equal(line, $"cap {c!.Capacity()} {B(c.Opts().SHA256)} {B(c.Opts().SHA1)}");
                    break;
                case "add":
                    c!.Add(KeyParse(p[1]), new ExecveHashes { SHA256 = HashParse(p[2]), SHA1 = HashParse(p[3]) });
                    break;
                case "get":
                    bool ok = c!.Lookup(KeyParse(p[1]), out ExecveHashes h);
                    Assert.Equal(line, $"get {p[1]} {B(ok)} {HashDump(h.SHA256)} {HashDump(h.SHA1)}");
                    break;
            }
        }
    }

    private static string B(bool b) => b ? "true" : "false";

    // ------------------------------------------------------------ config

    private static void DumpJson(StringBuilder b, object? v)
    {
        switch (v)
        {
            case null:
                b.Append('n');
                break;
            case bool x:
                b.Append(x ? 't' : 'f');
                break;
            case double d:
                b.Append('d').Append(BitConverter.DoubleToUInt64Bits(d).ToString("x", CultureInfo.InvariantCulture));
                break;
            case string s:
                b.Append('s').Append(Hex(s));
                break;
            case List<object?> l:
                b.Append('[');
                for (int i = 0; i < l.Count; i++)
                {
                    if (i > 0)
                    {
                        b.Append(',');
                    }
                    DumpJson(b, l[i]);
                }
                b.Append(']');
                break;
            case Dictionary<string, object?> m:
                b.Append('{');
                var keys = m.Keys.ToList();
                keys.Sort(GoText.CompareUtf8);
                for (int i = 0; i < keys.Count; i++)
                {
                    if (i > 0)
                    {
                        b.Append(',');
                    }
                    b.Append(Hex(keys[i])).Append('=');
                    DumpJson(b, m[keys[i]]);
                }
                b.Append('}');
                break;
            default:
                throw new InvalidOperationException(v.GetType().ToString());
        }
    }

    private static void DumpStrings(StringBuilder b, List<string>? ss)
    {
        if (ss is null)
        {
            b.Append('n');
            return;
        }
        b.Append('[').Append(string.Join(",", ss.Select(Hex))).Append(']');
    }

    private static string DumpConfig(SessionConfig c)
    {
        var b = new StringBuilder();
        b.Append($"name={Hex(c.Name)} ignore={B(c.IgnoreMissing)} points=");
        if (c.Points is null)
        {
            b.Append('n');
        }
        else
        {
            b.Append('[');
            for (int i = 0; i < c.Points.Count; i++)
            {
                if (i > 0)
                {
                    b.Append('|');
                }
                b.Append($"name={Hex(c.Points[i].Name)};opt=");
                DumpStrings(b, c.Points[i].OptionalFields);
                b.Append(";ctx=");
                DumpStrings(b, c.Points[i].ContextFields);
            }
            b.Append(']');
        }
        b.Append(" sinks=");
        if (c.Sinks is null)
        {
            b.Append('n');
        }
        else
        {
            b.Append('[');
            for (int i = 0; i < c.Sinks.Count; i++)
            {
                SinkConfig s = c.Sinks[i];
                if (i > 0)
                {
                    b.Append('|');
                }
                b.Append($"name={Hex(s.Name)};config=");
                DumpJson(b, s.Config);
                b.Append($";ignore={B(s.IgnoreSetupError)};dropped={s.Status.DroppedCount}");
            }
            b.Append(']');
        }
        b.Append(" options=");
        DumpJson(b, c.Options);
        return b.ToString();
    }

    private static string DumpState()
    {
        var b = new StringBuilder("points=");
        bool first = true;
        for (ulong p = 0; p < (ulong)Sc.GetPointForSyscall(SyscallType.RawExit, 2000) + 4; p++)
        {
            if (!Sc.Global.Enabled((Point)p))
            {
                continue;
            }
            FieldSet fs = Sc.Global.GetFieldSet((Point)p);
            if (!first)
            {
                b.Append(',');
            }
            first = false;
            b.Append(CultureInfo.InvariantCulture, $"{p}:{fs.Local.Bits:x}:{fs.Context.Bits:x}");
        }
        if (first)
        {
            b.Append('-');
        }
        b.Append(" sinks=");
        first = true;
        Sc.Global.SentToSinks(s =>
        {
            if (!first)
            {
                b.Append(',');
            }
            first = false;
            b.Append(s.Name());
            if (s is RemoteSink r)
            {
                b.Append(CultureInfo.InvariantCulture, $"({r.Retries}/{r.InitialBackoffNs}/{r.MaxBackoffNs})");
            }
            b.Append(CultureInfo.InvariantCulture, $":{s.Status().DroppedCount}");
            return null;
        });
        if (first)
        {
            b.Append('-');
        }
        b.Append(" sessions=");
        var sessions = new List<SessionConfig>();
        Sc.List(sessions);
        if (sessions.Count == 0)
        {
            b.Append('-');
        }
        for (int i = 0; i < sessions.Count; i++)
        {
            if (i > 0)
            {
                b.Append(';');
            }
            b.Append(Hex(sessions[i].Name)).Append('[');
            b.Append(string.Join(",", (sessions[i].Sinks ?? []).Select(s => $"{s.Name}:{s.Status.DroppedCount}")));
            b.Append(']');
        }
        b.Append(" hash=");
        ExecveHashCache? c = Sc.Global.ExecveHashCache();
        b.Append(c is null ? "-" : $"{c.Capacity()}:{B(c.Opts().SHA256)}:{B(c.Opts().SHA1)}");
        return b.ToString();
    }

    private static void Reset()
    {
        Assert.Null(Sc.Create(new SessionConfig { Name = Sc.DefaultSessionName }, true));
        Assert.Null(Sc.Delete(Sc.DefaultSessionName));
    }

    private static string Result(GoError? err) => err is null ? "result ok" : "result " + Hex(err.Message);

    [Fact]
    public void ConfigScripts()
    {
        // The oracle registers linux/amd64 syscall points; use them on every host.
        Assert.True(Sc.Initialize(arm64: false), "the seccheck point registry holds arm64 points");
        Reset();
        string[] lines = Golden.Lines(Dir, "config.txt");
        var got = new List<string>();
        foreach (string line in lines)
        {
            string[] p = line.Split(' ');
            switch (p[0])
            {
                case "script":
                    got.Add(line);
                    break;
                case "end":
                    Reset();
                    got.Add(line);
                    break;
                case "create":
                {
                    got.Add(line);
                    bool force = p[1] == "true";
                    bool fd = p[2] == "true";
                    byte[] json = Convert.FromHexString(p.Length > 3 ? p[3] : "");
                    if (SessionConfig.Decode(json, out SessionConfig conf) is not null)
                    {
                        got.Add("decode error");
                        break;
                    }
                    got.Add("decoded " + DumpConfig(conf));
                    if (fd)
                    {
                        foreach (SinkConfig s in conf.Sinks ?? [])
                        {
                            if (s.Name == "remote")
                            {
                                s.FD = new FakeSinkEndpoint();
                            }
                        }
                    }
                    got.Add(Result(Sc.Create(conf, force)));
                    got.Add("state " + DumpState());
                    break;
                }
                case "delete":
                    got.Add(line);
                    got.Add(Result(Sc.Delete(Unhex(p[1]))));
                    got.Add("state " + DumpState());
                    break;
                case "setup":
                {
                    got.Add(line);
                    Assert.Null(SessionConfig.DecodeSinks(Convert.FromHexString(p[1]), out List<SinkConfig>? sinks));
                    GoError? err = Sc.SetupSinks(sinks, out List<ISinkEndpoint?>? files);
                    if (err is not null)
                    {
                        got.Add(Result(err));
                        break;
                    }
                    var nils = files!.Select(f => B(f is null)).Append("");
                    got.Add($"result ok {files!.Count} {string.Join(",", nils)}");
                    foreach (ISinkEndpoint? f in files)
                    {
                        f?.Dispose();
                    }
                    break;
                }
            }
        }
        if (!OperatingSystem.IsLinux())
        {
            // The golden connects the remote sink on Linux. Go builds that sink
            // only for Linux; elsewhere the port fails at socket(2), as
            // docs/port/divergences.md records.
            const string enoent = "connect(\"/nonexistent-gvx-seccheck/sock\"): no such file or directory";
            const string nosys = "socket(AF_UNIX, SOCK_SEQPACKET, 0): function not implemented";
            int i = Array.IndexOf(lines, "result " + Hex(enoent));
            Assert.True(i > 0, "the golden has no remote connect result");
            lines[i] = "result " + Hex(nosys);
        }
        Assert.Equal(lines, got);
    }

    // ------------------------------------------------------------ setup

    [Fact]
    public void SetupHandshake()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        string dir = Directory.CreateTempSubdirectory("seccheck").FullName;
        try
        {
            string sock = Path.Combine(dir, "s");
            string[] lines = Golden.Lines(Dir, "setup.txt");
            for (int i = 0; i < lines.Length; i += 3)
            {
                string[] c = lines[i].Split(' ');
                Assert.Equal("case", c[0]);
                byte[]? reply = c[2] switch
                {
                    "close" => null,
                    "len10240" => new byte[10240],
                    "len10239" => [0x08, 0x01, 0x1a, 0xfa, 0x4f, .. new byte[10234]],
                    _ => Convert.FromHexString(c[2]),
                };
                File.Delete(sock);
                using var ln = new NetSocket(AddressFamily.Unix, SocketType.Seqpacket, ProtocolType.Unspecified);
                ln.Bind(new UnixDomainSocketEndPoint(sock));
                ln.Listen(1);
                byte[] sent = [];
                var server = new Thread(() =>
                {
                    using NetSocket s = ln.Accept();
                    byte[] buf = new byte[65536];
                    int n = s.Receive(buf);
                    sent = buf[..n];
                    if (reply is not null)
                    {
                        s.Send(reply);
                    }
                });
                server.Start();
                var config = new Dictionary<string, object?> { ["endpoint"] = sock };
                GoError? err = Sc.SetupSinks([new SinkConfig { Name = "remote", Config = config }], out List<ISinkEndpoint?>? files);
                server.Join();
                Assert.Equal(lines[i + 1], "sent " + Convert.ToHexStringLower(sent));
                string result;
                if (err is not null)
                {
                    string msg = err.Message;
                    const string Unm = "unmarshalling handshake message: ";
                    if (msg.StartsWith(Unm, StringComparison.Ordinal))
                    {
                        msg = Unm;
                    }
                    result = "result " + Hex(msg);
                }
                else
                {
                    var ep = (UnixSeqpacketEndpoint)files![0]!;
                    result = $"result ok nonblock={B(!ep.Socket.Blocking)}";
                    ep.Dispose();
                }
                Assert.Equal(lines[i + 2], result);
            }
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    // ------------------------------------------------------------ frames

    private static readonly Dictionary<string, MessageDescriptor> s_messages = BuildMessages();

    private static Dictionary<string, MessageDescriptor> BuildMessages()
    {
        var m = new Dictionary<string, MessageDescriptor>();
        foreach (FileDescriptor f in new[] { CommonReflection.Descriptor, ContainerReflection.Descriptor, SentryReflection.Descriptor, SyscallReflection.Descriptor })
        {
            foreach (MessageDescriptor d in f.MessageTypes)
            {
                m[d.FullName] = d;
            }
        }
        return m;
    }

    [Fact]
    public void RemoteFrames()
    {
        string[] lines = Golden.Lines(Dir, "frames.txt");
        var ep = new FakeSinkEndpoint();
        ISink? sink = null;
        int frame = 0;
        var got = new List<string>();
        foreach (string line in lines)
        {
            string[] p = line.Split(' ');
            switch (p[0])
            {
                case "sink":
                    Assert.Null(RemoteSink.Create(new Dictionary<string, object?> { ["retries"] = double.Parse(p[1], CultureInfo.InvariantCulture) }, ep, out sink));
                    got.Add(line);
                    break;
                case "call":
                {
                    got.Add(line);
                    IMessage msg = s_messages[p[3]].Parser.ParseFrom(Convert.FromHexString(p.Length > 4 ? p[4] : ""));
                    var typ = (MessageType)int.Parse(p[2], CultureInfo.InvariantCulture);
                    GoError? err = p[1] switch
                    {
                        "Clone" => sink!.Clone(null, default, (CloneInfo)msg),
                        "Execve" => sink!.Execve(null, default, (ExecveInfo)msg),
                        "ExitNotifyParent" => sink!.ExitNotifyParent(null, default, (ExitNotifyParentInfo)msg),
                        "TaskExit" => sink!.TaskExit(null, default, (TaskExit)msg),
                        "Mmap" => sink!.Mmap(null, default, (MmapInfo)msg),
                        "ContainerStart" => sink!.ContainerStart(null, default, (Start)msg),
                        "RawSyscall" => sink!.RawSyscall(null, default, (PbSyscall)msg),
                        "Syscall" => sink!.Syscall(null, default, null, typ, msg),
                        _ => throw new InvalidOperationException(p[1]),
                    };
                    Assert.Null(err);
                    for (; frame < ep.Sent.Count; frame++)
                    {
                        got.Add("frame " + Convert.ToHexStringLower(ep.Sent[frame]));
                    }
                    break;
                }
                case "frame":
                    break;
                case "status":
                    got.Add($"status {sink!.Status().DroppedCount}");
                    break;
                case "fill":
                    ep.Full = true;
                    got.Add(line);
                    break;
                case "drain":
                    ep.Full = false;
                    got.Add(line);
                    break;
                default:
                    throw new InvalidOperationException(line);
            }
        }
        Assert.Equal(lines, got);
    }

    [Fact]
    public void RemoteRetriesWithBackoff()
    {
        var ep = new FakeSinkEndpoint { Full = true };
        var config = new Dictionary<string, object?> { ["retries"] = 3.0, ["backoff"] = "1ms", ["backoff_max"] = "3ms" };
        Assert.Null(RemoteSink.Create(config, ep, out ISink? sink));
        var r = (RemoteSink)sink!;
        var sleeps = new List<long>();
        r.Sleep = sleeps.Add;
        r.TaskExit(null, default, new TaskExit());
        // One try plus three retries, doubling the backoff up to its maximum.
        Assert.Equal(4, ep.Attempts);
        Assert.Equal([1_000_000L, 2_000_000L, 3_000_000L], sleeps);
        Assert.Equal(1UL, r.Status().DroppedCount);
        r.Stop();
        Assert.True(ep.Disposed);
    }

    [Fact]
    public void RemoteWriteDoesNotAllocate()
    {
        var ep = new FakeSinkEndpoint { Record = false };
        Assert.Null(RemoteSink.Create(null, ep, out ISink? sink));
        var info = new CloneInfo { CreatedThreadId = 7, CreatedThreadGroupId = 8, CreatedThreadStartTimeNs = 123456789 };
        var open = new Open { Fd = 3, Pathname = "/etc/passwd", Flags = 2, Mode = 0x1ff };
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                sink!.Clone(null, default, info);
                sink.Syscall(null, default, null, MessageType.MessageSyscallOpen, open);
            }
        });
        Assert.Equal(0, bytes);
    }

    [Fact]
    public void EnabledDoesNotAllocate()
    {
        var st = new ScState();
        st.AppendSink(new Gvx.Sentry.Seccheck.Sinks.Null.NullSink(), [new PointReq(Point.Execve, default), new PointReq(Sc.GetPointForSyscall(SyscallType.Enter, 59), default)]);
        Assert.True(st.Enabled(Point.Execve));
        Assert.False(st.Enabled(Point.Clone));
        Assert.True(st.SyscallEnabled(SyscallType.Enter, 59));
        Assert.False(st.SyscallEnabled(SyscallType.Exit, 59));
        Assert.False(st.SyscallEnabled(SyscallType.Enter, 2000));
        Assert.False(st.Enabled((Point)ulong.MaxValue));
        bool sink = false;
        long bytes = Alloc.Min(() =>
        {
            for (ulong i = 0; i < 1000; i++)
            {
                sink ^= st.Enabled((Point)i) | st.SyscallEnabled(SyscallType.Enter, i);
            }
        });
        Assert.Equal(0, bytes);
    }

    [Fact]
    public void WireHeaderRoundTrip()
    {
        var h = new Gvx.Sentry.Seccheck.Sinks.Remote.Wire.Header { HeaderSize = 8, MessageType = 0x1234, DroppedCount = 0xdeadbeef };
        byte[] b = new byte[8];
        h.MarshalBytes(b);
        Assert.Equal("08003412efbeadde", Convert.ToHexStringLower(b));
        var h2 = default(Gvx.Sentry.Seccheck.Sinks.Remote.Wire.Header);
        h2.UnmarshalUnsafe(b);
        Assert.Equal(h, h2);
    }
}
