// Replays tests/golden/gvxctl, written by oracle/golden_gvxctl.go from
// pkg/gvx/control: policy and endpoint parsing (pure.txt), the unexported
// runtimeSocketDirFor through a shadow build (sockdir.txt), the frame codec
// (frames.txt), the JSON message types (json.txt), the Unix errno mapping
// (errno.txt), client and server conversations through a logging relay
// (conv.txt), and endpoint binding on a real filesystem (endpoint.txt).
// On Windows and macOS, oracle/hostgolden reruns the errno, endpoint, and
// conversation drivers on the host.

using System.Reflection;
using System.Text;
using Gvx.GvxControl;
using Gvx.Runsc;
using Gvx.Specs;

namespace Gvx.Tests;

[CollectionDefinition("GvxControlEnv", DisableParallelization = true)]
public sealed class GvxControlEnvCollection;

[Collection("GvxControlEnv")]
public sealed class GvxControlGoldenTests
{
    private static string Q(string s) => GoText.Quote(s);

    private static string QList(IEnumerable<string>? l) => "[" + string.Join(" ", (l ?? []).Select(Q)) + "]";

    private static string Err(Exception? e) => e is null ? "ok" : "err " + e.Message;

    private static string GoBool(bool b) => b ? "true" : "false";

    private static void AssertLines(string[] want, List<string> got)
    {
        for (int i = 0; i < Math.Min(want.Length, got.Count); i++)
        {
            Assert.Equal(want[i], got[i]);
        }
        Assert.Equal(want.Length, got.Count);
    }

    [Fact]
    public void Pure()
    {
        var w = new List<string>();
        foreach (string input in new[] { "", "default", " ReadOnly ", "checkpoint-only", "bogus", "CHECKPOINT-ONLY\t", "read only" })
        {
            string p = "";
            Exception? e = GvxControlDrive.Try(() => p = ControlProtocol.ParsePolicy(input));
            w.Add($"policy {Q(input)} {Q(p)} {Err(e)}");
        }
        foreach (string[]? input in new[] { null, ["exec"], ["EXEC.tty"], ["port"], [""], [" "], ["bogus"], ["exec", "nope.x"], ["net"], ["net.dial"], ["mount."], ["resource.memory.x"], ["system"], new[] { "\u212aernel.log" } })
        {
            w.Add($"disable {QList(input)} {Err(GvxControlDrive.Try(() => ControlProtocol.ValidateDisableList(input)))}");
        }
        List<string> all = [.. GvxControlDrive.ServerCaps(), "debug", "zzz", "exec", "system.ping"];
        foreach (string policy in new[] { "", Policy.Default, Policy.ReadOnly, Policy.CheckpointOnly, "weird" })
        {
            foreach (string[]? dis in new[] { null, ["exec"], ["port", "MOUNT"], ["net.policy"], ["system.ping", "debug"], new[] { " kernel " } })
            {
                w.Add($"filter {Q(policy)} {QList(dis)} {QList(ControlProtocol.FilterCapabilities(all, policy, dis))}");
            }
        }
        string[] methods =
        [
            Method.Ping, Method.Inspect, Method.Stats, Method.Events, Method.Pause, Method.Unpause, Method.Stop, Method.Checkpoint,
            Method.CheckpointStream, Method.ExecStart, Method.FSStat, Method.FSExport, Method.FSImport, Method.ResourceUpdate,
            Method.PortList, Method.PortAdd, Method.PortRemove, Method.NetDial, Method.NATPolicyGet, Method.NATPolicySet,
            Method.UnixForward, Method.UnixAccept, Method.MountList, Method.MountAdd, Method.MountRemount, Method.MountRemove,
            Method.MountServe, Method.ProcList, Method.ProcSignal, Method.KernelLog, Method.DebugLogLevel, "bogus",
        ];
        List<string>?[] capSets =
        [
            GvxControlDrive.ServerCaps(), ControlProtocol.FilterCapabilities(all, Policy.ReadOnly, null), ["resource.cpu"], ["port.any_bind"],
            ["mount.bind"], ["mount.volume_attach", "resource.tuning"], null,
        ];
        for (int i = 0; i < capSets.Length; i++)
        {
            List<string>? allowed = methods.Where(m => ControlProtocol.MethodAllowed(m, capSets[i])).ToList();
            w.Add($"allowed {i} {QList(allowed)}");
        }
        foreach (ProtoError pe in new[] { new ProtoError { Code = ErrorCode.Busy }, new ProtoError { Code = ErrorCode.Internal, Message = "x: y" }, new ProtoError { Message = "m" } })
        {
            w.Add($"proto {Q(pe.Error())}");
        }
        var wrapped = new RunscException("outer: NOT_FOUND: id 7", ProtoException.New(ErrorCode.NotFound, "id 7"));
        w.Add($"iscode {GoBool(ControlErrors.IsCode(wrapped, ErrorCode.NotFound))} {GoBool(ControlErrors.IsCode(wrapped, ErrorCode.Busy))} {GoBool(ControlErrors.IsCode(new RunscException("x"), ErrorCode.Busy))} {Q(wrapped.Message)}");
        foreach (string input in new[]
        {
            "", "  ", "tcp://127.0.0.1:7", "tcp://localhost:9", "tcp://[::1]:1", "tcp://10.0.0.1:5", "tcp://127.0.0.1", "tcp://host:1",
            "unix:///run/x.sock", "unix:rel.sock", "127.0.0.1:80", "localhost:8", "[::1]:3", "10.1.1.1:4", "[::ffff:127.0.0.1]:5", "example.com:4",
            "/abs/path.sock", "rel.sock", "C:\\gvx\\x.sock", "host:", ":7", "127.0.0.1:", " 127.0.0.2:9 ", "[fe80::1%eth0]:1", "::1:5", "1.2.3:5", "0.0.0.0:1",
            "tcp://[::ffff:10.0.0.1]:2", "tcp://127.000.0.1:1",
        })
        {
            (string, string) r = ("", "");
            Exception? e = GvxControlDrive.Try(() => r = Gvx.GvxControl.Endpoint.ParseEndpoint(input));
            w.Add($"endpoint {Q(input)} {Q(r.Item1)} {Q(r.Item2)} {Err(e)}");
        }
        foreach ((string a, string b) in new[] { ("", ""), ("", "x"), ("a", "a"), ("a", "b"), ("abc", "ab"), ("tok", "tok ") })
        {
            w.Add($"token {Q(a)} {Q(b)} {GoBool(Gvx.GvxControl.Endpoint.TokenMatches(a, b))}");
        }
        AssertLines(Golden.Lines("gvxctl", "pure.txt"), w);
    }

    [Fact]
    public void RuntimeSocketDir()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "the oracle ran runtimeSocketDirFor with Linux path rules");
        var w = new List<string>();
        Dictionary<string, string>[] envs =
        [
            [],
            new() { ["XDG_RUNTIME_DIR"] = "/run/user/1000" },
            new() { ["XDG_RUNTIME_DIR"] = "  /run/user/7  " },
            new() { ["XDG_RUNTIME_DIR"] = "/very/long/runtime/directory/path/that/does/not/fit/in/sun/path/x" },
            new() { ["TMPDIR"] = "/data/user/0/app/cache" },
            new() { ["TMPDIR"] = "/tmp" },
            new() { ["TMPDIR"] = "/tmp/" },
            new() { ["TMPDIR"] = "relative/tmp" },
            new() { ["TMPDIR"] = "/data/user/0/com.example.with.a.very.long.package.name.indeed/cache/x" },
            new() { ["XDG_RUNTIME_DIR"] = "/run/user/5", ["TMPDIR"] = "/data/t" },
        ];
        (string Dir, bool Err)[] caches = [("", true), ("", false), ("/home/u/.cache", false), ("  /data/cache  ", false), ("relative", false)];
        string[] temps = ["/tmp", "/data/local/tmp", "relative", "/tmp/", "  /var/tmp  "];
        string[] gooses = ["linux", "android", "darwin", "windows", "freebsd"];
        foreach (string goos in gooses)
        {
            for (int ei = 0; ei < envs.Length; ei++)
            {
                for (int ci = 0; ci < caches.Length; ci++)
                {
                    for (int ti = 0; ti < temps.Length; ti++)
                    {
                        Dictionary<string, string> env = envs[ei];
                        (string Dir, bool Err) c = caches[ci];
                        string t = temps[ti];
                        string dir = Gvx.GvxControl.Endpoint.RuntimeSocketDirFor(goos, k => env.GetValueOrDefault(k, ""),
                            () => c.Err ? throw new RunscException("no cache") : c.Dir, () => t, () => 501);
                        w.Add($"dir {goos} {ei} {ci} {ti} {Q(dir)} <nil>");
                    }
                }
            }
        }
        foreach (string goos in gooses)
        {
            w.Add($"fds {goos} {GoBool(Server.SupportsControlFDs(goos))}");
        }
        AssertLines(Golden.Lines("gvxctl", "sockdir.txt"), w);
    }

    private static string Hex(byte[]? b) =>
        b is null ? "-" : b.Length > 64 ? $"len{b.Length}:{GvxControlDrive.Hex(b.AsSpan(0, 16))}" : "x" + GvxControlDrive.Hex(b);

    [Fact]
    public void Frames()
    {
        var w = new List<string>();
        byte[] big = GvxControlDrive.Compressible(5000);
        (FrameType T, FrameFlags F, Channel Ch, uint Id, byte[]? Data, int Max)[] cases =
        [
            (FrameType.Hello, 0, 0, 0, "{\"version\":2}"u8.ToArray(), 0),
            (FrameType.Data, FrameFlags.EndStream, Channel.Stderr, 0xfffffffe, null, 0),
            (FrameType.Data, 0, (Channel)0x1234, 1, [1, 2, 3], 0),
            (FrameType.Ping, (FrameFlags)(0xff & ~(int)FrameFlags.CompressedZstd), 0, 5, [9, 9], 0),
            (FrameType.Data, 0, 0, 1, new byte[11], 10),
            (FrameType.Data, 0, 0, 1, new byte[10], 10),
            (FrameType.Data, 0, 0, 1, new byte[300 << 10], -1),
            (FrameType.Data, 0, 0, 1, new byte[300 << 10], 5 << 20),
            (FrameType.Response, FrameFlags.CompressedZstd, 0, 1, "x"u8.ToArray(), 0),
            (FrameType.Data, FrameFlags.CompressedZstd, 0, 1, null, 0),
            (FrameType.Data, FrameFlags.CompressedZstd | FrameFlags.EndStream, (Channel)2, 3, "ab"u8.ToArray(), 0),
            (FrameType.Data, FrameFlags.CompressedZstd, (Channel)1, 7, big, 0),
            (FrameType.Data, FrameFlags.CompressedZstd, (Channel)1, 7, big, 100),
        ];
        foreach (var c in cases)
        {
            var ms = new MemoryStream();
            Exception? e = GvxControlDrive.Try(() => ControlProtocol.WriteFrame(ms, new Frame { Type = c.T, Flags = c.F, Channel = c.Ch, StreamID = c.Id, Payload = c.Data }, c.Max));
            string desc = $"w {(byte)c.T:x2} {(byte)c.F:x2} {(ushort)c.Ch} {c.Id} {Hex(c.Data)} {c.Max}";
            byte[] o = ms.ToArray();
            if (e is not null)
            {
                w.Add($"{desc} -> err {e.Message}");
            }
            else if ((o[1] & (byte)FrameFlags.CompressedZstd) != 0)
            {
                w.Add($"{desc} -> zstd {o[1]:x2}");
                // The port's compressed payload must decode to the input.
                Assert.Equal(c.Data, GvxControlDrive.Unzstd(o[12..]));
            }
            else
            {
                w.Add($"{desc} -> {Hex(o)}");
            }
        }
        string[] golden = Golden.Lines("gvxctl", "frames.txt");
        foreach (string line in golden.Where(l => l.StartsWith("r ", StringComparison.Ordinal)))
        {
            string[] f = line.Split(' ');
            byte[] data = Convert.FromHexString(f[1][1..]);
            int max = int.Parse(f[2], System.Globalization.CultureInfo.InvariantCulture);
            Frame fr = default;
            Exception? e = GvxControlDrive.Try(() => fr = ControlProtocol.ReadFrame(new MemoryStream(data), max));
            string desc = $"r {f[1]} {max}";
            w.Add(e is not null
                ? $"{desc} -> err {e.Message}"
                : $"{desc} -> {(byte)fr.Type:x2} {(byte)fr.Flags:x2} {(ushort)fr.Channel} {fr.StreamID} {Hex(fr.Payload.Length == 0 ? null : fr.Payload.ToArray())}");
        }
        AssertLines(golden, w);
    }

    private static Type ControlType(string name) =>
        typeof(ControlProtocol).Assembly.GetType("Gvx.GvxControl." + name) ?? throw new InvalidOperationException(name);

    [Fact]
    public void Json()
    {
        foreach (string line in Golden.Lines("gvxctl", "json.txt"))
        {
            string[] f = line.Split(' ', 3);
            switch (f[0])
            {
                case "zero":
                {
                    var v = (GoStruct)Activator.CreateInstance(ControlType(f[1]))!;
                    Assert.Equal(f[2], Encoding.UTF8.GetString(ControlJson.Marshal(v)));
                    break;
                }
                case "full":
                {
                    var v = (GoStruct)Activator.CreateInstance(ControlType(f[1]))!;
                    byte[] input = Encoding.UTF8.GetBytes(f[2]);
                    Assert.Null(ControlJson.Unmarshal(input, v));
                    Assert.Equal(f[2], Encoding.UTF8.GetString(ControlJson.Marshal(v)));
                    break;
                }
                case "decode":
                {
                    // decode <Type> <quoted input> <ok|err text> <re-marshal>
                    string rest = f[2];
                    int end = GoQuotedEnd(rest);
                    string input = GoJsonSyntax.Unquote(Encoding.UTF8.GetBytes(rest[..end]));
                    string tail = rest[(end + 1)..];
                    var v = (GoStruct)Activator.CreateInstance(ControlType(f[1]))!;
                    string? err = ControlJson.Unmarshal(Encoding.UTF8.GetBytes(input), v);
                    string got = (err is null ? "ok" : "err " + err) + " " + Encoding.UTF8.GetString(ControlJson.Marshal(v));
                    Assert.Equal(tail, got);
                    break;
                }
            }
        }
    }

    // The index just past a Go double-quoted literal at the start of s.
    private static int GoQuotedEnd(string s)
    {
        for (int i = 1; i < s.Length; i++)
        {
            if (s[i] == '\\')
            {
                i++;
                continue;
            }
            if (s[i] == '"')
            {
                return i + 1;
            }
        }
        throw new FormatException(s);
    }

    [Fact]
    public void Errno()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the oracle mapped Linux errnos");
        var w = new List<string>();
        GvxControlDrive.Errno(w);
        AssertLines(Golden.Lines("gvxctl", "errno.txt"), w);
    }

    [Fact]
    public void Conversations()
    {
        string[] want = Golden.Lines("gvxctl", "conv.txt");
        string dir = Directory.CreateTempSubdirectory("gvxctl_").FullName;
        try
        {
            var w = new List<string>();
            GvxControlDrive.Conversations(w, dir);
            GvxControlDrive.FDScenario(w, dir);
            if (OperatingSystem.IsWindows())
            {
                want = want.TakeWhile(l => l != "== fds").ToArray();
            }
            AssertLines(want, w);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void EndpointScenarios()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the oracle ran the endpoint scenarios on Linux");
        string dir = Directory.CreateTempSubdirectory("gvxctl_ep_").FullName;
        try
        {
            var w = new List<string>();
            GvxControlDrive.Endpoint(w, dir);
            AssertLines(Golden.Lines("gvxctl", "endpoint.txt"), w);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    [Trait("Category", HostGolden.Category)]
    public void Host()
    {
        string[] lines = HostGolden.Lines("gvxctl");
        Assert.SkipWhen(lines.Length == 0, "Linux hosts are covered by the oracle golden");
        var sections = new Dictionary<string, string[]>();
        string? name = null;
        var cur = new List<string>();
        foreach (string l in lines.Append("### end"))
        {
            if (l.StartsWith("### ", StringComparison.Ordinal))
            {
                if (name is not null)
                {
                    sections[name] = [.. cur];
                }
                name = l[4..];
                cur.Clear();
                continue;
            }
            cur.Add(l);
        }
        var w = new List<string>();
        GvxControlDrive.Errno(w);
        AssertLines(sections["errno"], w);
        string dir = Directory.CreateTempSubdirectory("gvxctl_").FullName;
        try
        {
            w = [];
            GvxControlDrive.Endpoint(w, Path.Combine(dir));
            AssertLines(sections["endpoint"], w);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
        dir = Directory.CreateTempSubdirectory("gvxctl_").FullName;
        try
        {
            w = [];
            GvxControlDrive.Conversations(w, dir);
            GvxControlDrive.FDScenario(w, dir);
            AssertLines(sections["conv"], w);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void HostErrorMapping()
    {
        Assert.Equal(0, HostErrors.HostErrorToLinuxErrno(null));
        Assert.Equal(LinuxWire.ENOTEMPTY, HostErrors.FromWindows(145));
        Assert.Equal(LinuxWire.ENOTDIR, HostErrors.FromWindows(3));
        Assert.Equal(LinuxWire.EEXIST, HostErrors.FromWindows(183));
        Assert.Equal(LinuxWire.EIO, HostErrors.FromWindows(-1));
    }

    [Fact]
    public void FrameRoundTripDoesNotAllocateMuch()
    {
        // WriteFrame of an uncompressed frame allocates nothing; ReadFrame
        // allocates only the payload array, as Go does.
        var ms = new MemoryStream(new byte[8192], true);
        byte[] payload = new byte[4096];
        var f = new Frame { Type = FrameType.Data, StreamID = 3, Payload = payload };
        ControlProtocol.WriteFrame(ms, f, 0);
        ms.Position = 0;
        ControlProtocol.ReadFrame(ms, 0);
        long allocated = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                ms.Position = 0;
                ControlProtocol.WriteFrame(ms, f, 0);
            }
        });
        Assert.Equal(0, allocated);
    }

    [Fact]
    public void MarshalAnyStringMap()
    {
        // pkg/gvx sends map[string]string event data (rpcfs.detached);
        // encoding/json sorts the keys. The port threw on the map, which
        // left a checkpoint with a served rpcfs mount paused for good.
        var data = new Dictionary<string, string> { ["target"] = "/mnt/rpc", ["reason"] = "checkpoint" };
        Assert.Equal("""{"reason":"checkpoint","target":"/mnt/rpc"}""", Encoding.UTF8.GetString(ControlJson.MarshalAny(data)));
    }
}
