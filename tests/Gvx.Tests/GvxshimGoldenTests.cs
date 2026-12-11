// Replays tests/golden/gvxshim, written by oracle/golden_gvxshim.go: the
// host-independent core of internal/gvxshim run in shadow builds with
// platform_unix.go (unix.txt) and platform_windows.go (windows.txt).
// Both use Linux path rules for the bundle, so the test runs on Unix hosts.

using System.Buffers.Binary;
using System.Text;
using Gvx.Internal.Gvxshim;
using Gvx.Runsc;
using Gvx.Specs;

namespace Gvx.Tests;

public sealed class GvxshimGoldenTests
{
    private static string Q(string s) => GoText.Quote(s);

    private static string E(Exception? e) => e is null ? "ok" : "err " + e.Message.Replace("\n", "|", StringComparison.Ordinal);

    private static Exception? Try(Action f)
    {
        try
        {
            f();
            return null;
        }
        catch (RunscException e)
        {
            return e;
        }
    }

    private static FileIdentity Fid(ulong v, byte b)
    {
        var f = new FileIdentity { Volume = v };
        f.Object[0] = b;
        f.Object[15] = (byte)(b ^ 0xff);
        return f;
    }

    private static string B(bool b) => b ? "true" : "false";

    [Fact]
    public void Unix()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "the shadow checks bundles with Unix path rules");
        Replay(Golden.Lines("gvxshim", "unix.txt"), windows: false);
    }

    [Fact]
    public void Windows()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "the shadow checks bundles with Unix path rules");
        Replay(Golden.Lines("gvxshim", "windows.txt"), windows: true);
    }

    private static void Replay(string[] want, bool windows)
    {
        var w = new List<string>();
        foreach (string s in new[] { "", "a", "a.b-c_d", "-a", "a-", "a..b", "a.-b", "A9", new string('x', 76), new string('x', 77), "a b", "é", "a/b" })
        {
            w.Add($"ident {Q(s)} {E(Gvxshim.ValidateIdentifier(s))}");
        }
        foreach (string s in new[] { "", "x", "a.", "a ", ".", "..", "a:b", "a/b", "a\\b", "a\0", "ok-name", " a" })
        {
            w.Add($"component {Q(s)} {B(Gvxshim.ValidComponent(s))}");
        }
        foreach (string a in new[]
        {
            "/run/containerd/containerd.sock", "unix:///run/c.sock", "unix:///run//x/../c.sock", "rel.sock", "unix://rel", "/a\0b", "/a://b",
            "\\\\.\\pipe\\containerd-containerd", "npipe:////./pipe/containerd", "\\\\.\\PIPE\\x", "\\\\.\\pipe\\", "\\\\.\\pipe\\a\\b",
            "\\\\.\\pipe\\a.", "\\\\.\\pipe\\..", "//./pipe/c", "c:/x",
        })
        {
            string n = "";
            Exception? e = Try(() => n = Gvxshim.NormalizeContainerdAddress(a, windows));
            w.Add($"normalize {Q(a)} {Q(n)} {E(e)}");
        }
        InstanceIdentity Id(string owner, string addr, string ns, string id, string bundle) =>
            new() { Owner = owner, ContainerdAddress = addr, Namespace = ns, ID = id, Bundle = bundle };
        InstanceIdentity[] ids =
        [
            Id("1000", "unix:///run/containerd/containerd.sock", "k8s.io", "abc", "/run/b"),
            Id("S-1-5-21-1", "\\\\.\\pipe\\containerd-containerd", "default", "x-1", "/b"),
            Id("", "unix:///c", "n", "i", "/b"),
            Id("0", "unix:///c", "n", "i", "b"),
            Id("0", "unix:///c", "n", "i", "/b/"),
            Id("0", "unix:///c", "", "i", "/b"),
            Id("0", "unix:///c", "n", "-i", "/b"),
            Id("0", "/c", "n", "i", "/b"),
            Id("0", "unix:///c/../d", "n", "i", "/b"),
            Id("0<&>", "unix:///\u2028c", "n", "i", "/b"),
        ];
        for (int i = 0; i < ids.Length; i++)
        {
            w.Add($"identity {i} {E(Try(() => Gvxshim.ValidateIdentity(ids[i], windows)))}");
            string key = Gvxshim.EndpointKey(ids[i]);
            w.Add($"key {i} {key}");
            (string, string) ad = ("", "");
            Exception? e = Try(() => ad = Gvxshim.PlatformAddresses(ids[i], key, windows));
            w.Add($"addresses {i} {Q(ad.Item1)} {Q(ad.Item2)} {E(e)}");
        }
        InstanceIdentity lid = ids[0].Copy<InstanceIdentity>();
        lid.Owner = new string('9', 40);
        (string, string) la = ("", "");
        Exception? le = Try(() => la = Gvxshim.PlatformAddresses(lid, Gvxshim.EndpointKey(lid), windows));
        w.Add($"addresses-long {Q(la.Item1)} {Q(la.Item2)} {E(le)}");
        foreach (string g in new[]
        {
            string.Concat(Enumerable.Repeat("ab", 32)), string.Concat(Enumerable.Repeat("AB", 32)), new string('a', 63),
            new string('a', 62) + "g0", "0g" + new string('a', 62), new string('0', 64),
        })
        {
            byte[] tok = Gvxshim.DecodeGeneration(g, out RunscException? ge);
            w.Add($"generation {Q(g)} {Convert.ToHexStringLower(tok.AsSpan(0, 4))} {E(ge)}");
        }

        string gen = string.Concat(Enumerable.Repeat("0f", 32));
        (InstancePaths P, StateRecord R) Base(bool unix)
        {
            InstanceIdentity id = ids[0];
            PathSnapshot Snap() => new() { BundleParent = Fid(1, 1), Bundle = Fid(1, 2), State = Fid(1, 3), CommandLock = Fid(1, 4), Lease = Fid(1, 5) };
            var paths = new InstancePaths { Identity = id, Snapshot = Snap(), TaskAddress = "unix:///tmp/t/task", StopAddress = "unix:///tmp/t/stop" };
            var rec = new StateRecord
            {
                Version = 1, Phase = RecordPhase.Ready, Identity = id.Copy<InstanceIdentity>(), Generation = gen, ShimPID = 77, Paths = Snap(),
                Task = new EndpointRef { Address = paths.TaskAddress }, Stop = new EndpointRef { Address = paths.StopAddress },
                Log = new OwnedEntry { Name = "diagnostics.log", Kind = EntryKind.Regular, Identity = Fid(2, 9) },
            };
            if (unix)
            {
                rec.Paths.UnixEndpointRoot = Fid(3, 1);
                rec.Paths.UnixEndpointDir = Fid(3, 2);
                paths.Snapshot.UnixEndpointRoot = Fid(3, 1);
                paths.Snapshot.UnixEndpointDir = Fid(3, 2);
                paths.UnixEndpointRoot = Fid(3, 1);
                paths.UnixEndpointDir = Fid(3, 2);
                rec.Task.Socket = new OwnedEntry { Name = "task", Kind = EntryKind.Socket, Identity = Fid(4, 1) };
                rec.Stop.Socket = new OwnedEntry { Name = "stop", Kind = EntryKind.Socket, Identity = Fid(4, 2) };
            }
            else
            {
                paths.TaskAddress = "\\\\.\\pipe\\t";
                paths.StopAddress = "\\\\.\\pipe\\s";
                rec.Task.Address = paths.TaskAddress;
                rec.Stop.Address = paths.StopAddress;
            }
            return (paths, rec);
        }
        var muts = new (string Name, Action<InstancePaths, StateRecord> Fn)[]
        {
            ("none", (p, r) => { }),
            ("version", (p, r) => r.Version = 2),
            ("identity", (p, r) => r.Identity.ID = "other"),
            ("generation", (p, r) => r.Generation = "x"),
            ("task-address", (p, r) => r.Task.Address = "unix:///x"),
            ("bundle-changed", (p, r) => r.Paths.Bundle = Fid(9, 9)),
            ("bundle-zero", (p, r) => { r.Paths.Bundle = new FileIdentity(); p.Snapshot.Bundle = new FileIdentity(); }),
            ("parent-zero", (p, r) => { r.Paths.BundleParent = new FileIdentity(); p.Snapshot.BundleParent = new FileIdentity(); }),
            ("log-name", (p, r) => r.Log.Name = "x.log"),
            ("log-kind", (p, r) => r.Log.Kind = EntryKind.Directory),
            ("log-zero", (p, r) => r.Log.Identity = new FileIdentity()),
            ("root-only", (p, r) => r.Paths.UnixEndpointDir = null),
            ("root-mismatch", (p, r) => { r.Paths.UnixEndpointRoot = Fid(7, 7); p.Snapshot.UnixEndpointRoot = Fid(7, 7); }),
            ("prepared", (p, r) => r.Phase = RecordPhase.Prepared),
            ("prepared-clean", (p, r) => { r.Phase = RecordPhase.Prepared; r.ShimPID = 0; r.Task.Socket = null; r.Stop.Socket = null; }),
            ("ready-nopid", (p, r) => r.ShimPID = 0),
            ("socket-name", (p, r) =>
            {
                if (r.Task.Socket is not null)
                {
                    r.Task.Socket.Name = "stop";
                }
                else
                {
                    r.Task.Socket = new OwnedEntry { Name = "task", Kind = EntryKind.Socket };
                }
            }),
            ("phase", (p, r) => r.Phase = "weird"),
        };
        foreach (bool unix in new[] { true, false })
        {
            foreach ((string name, Action<InstancePaths, StateRecord> fn) in muts)
            {
                (InstancePaths p, StateRecord r) = Base(unix);
                fn(p, r);
                w.Add($"record {B(unix)} {name} {E(Try(() => Gvxshim.ValidateRecord(p, r, windows)))}");
            }
        }
        (_, StateRecord ready) = Base(true);
        string readyJson = Encoding.UTF8.GetString(SpecJson.Marshal(ready));
        w.Add("marshal " + readyJson);
        foreach (string input in new[]
        {
            readyJson, readyJson + "  \n", readyJson + "{}", readyJson + " x", "{\"version\":1,\"extra\":2}", "{\"version\":\"1\"}",
            "{\"paths\":{\"bundle\":{\"volume\":1,\"object\":[1,2,3]}}}", "{\"paths\":{\"bundle\":{\"object\":\"AAAA\"}}}", "{\"log\":{\"kind\":300}}",
            "", "{", "{\"version\":1}[",
        })
        {
            var r = new StateRecord();
            Exception? e = Try(() => Gvxshim.DecodeJson(Encoding.UTF8.GetBytes(input), r));
            w.Add($"decode {Q(input)} {E(e)} {Encoding.UTF8.GetString(SpecJson.Marshal(r))}");
        }

        DateTime now = DateTime.UtcNow;
        var ops = new Dictionary<string, Func<ControlState, string>>
        {
            ["attach"] = s => E(Try(s.Attach)),
            ["stop"] = s =>
            {
                s.RequestStop();
                return "ok";
            },
            ["begin"] = s => E(Try(s.BeginRPCStop)),
            ["reply"] = s => E(s.ReplyWritten()),
            ["expire"] = s =>
            {
                s.ExpireHandoff();
                return "ok";
            },
            ["stopping"] = s => B(s.Stopping),
            ["attached"] = s => B(s.IsAttached),
            ["seal"] = s => s.WaitAndSeal(new CancellationToken(true)) ? "ok" : "err context canceled",
        };
        (bool Future, string Ops)[] scripts =
        [
            (true, "attached attach attached attach stopping"),
            (false, "attach stopping attached attach"),
            (true, "expire stopping attach"),
            (false, "expire stopping"),
            (true, "begin stopping attached reply reply"),
            (false, "begin stopping"),
            (true, "attach begin begin seal reply seal reply seal begin"),
            (true, "stop begin attach reply seal begin"),
            (true, "reply"),
        ];
        for (int i = 0; i < scripts.Length; i++)
        {
            var s = new ControlState(scripts[i].Future ? now.AddHours(1) : now.AddHours(-1), TimeSpan.FromSeconds(1));
            IEnumerable<string> outs = scripts[i].Ops.Split(' ').Select(o => o + "=" + ops[o](s));
            w.Add($"state {i} {B(scripts[i].Future)} {string.Join(" ", outs)}");
        }

        static byte[] Frame(uint length, uint id, byte typ, byte flags)
        {
            byte[] f = new byte[10 + length];
            BinaryPrimitives.WriteUInt32BigEndian(f, length);
            BinaryPrimitives.WriteUInt32BigEndian(f.AsSpan(4), id);
            f[8] = typ;
            f[9] = flags;
            f.AsSpan(10).Fill(0xaa);
            return f;
        }
        static byte[] Cat(params byte[][] parts) => [.. parts.SelectMany(x => x)];
        (int Replies, byte[] Data, int[] Chunks)[] observes =
        [
            (1, Frame(0, 1, 2, 0), []),
            (1, Frame(0, 1, 2, 0), [3, 3, 4]),
            (2, Cat(Frame(5, 3, 2, 0), Frame(0, 5, 2, 0), Frame(0, 7, 2, 0)), [1, 14, 2]),
            (1, Frame(0, 2, 2, 0), []),
            (1, Frame(0, 1, 1, 0), []),
            (1, Frame(0, 1, 2, 1), []),
            (0, Frame(0, 1, 2, 0), []),
            (1, Cat(Frame(0, 1, 2, 0), Frame(0, 3, 2, 0), Frame(0, 5, 2, 0)), []),
            (1, Frame((4 << 20) + 1, 1, 2, 0)[..10], []),
            (3, Cat(Frame(4 << 20, 1, 2, 0), Frame(0, 9, 2, 0)), [10, 4 << 20, 5, 5]),
        ];
        for (int i = 0; i < observes.Length; i++)
        {
            var s = new ControlState(now.AddHours(1), TimeSpan.FromSeconds(1));
            for (int j = 0; j < observes[i].Replies; j++)
            {
                Try(s.BeginRPCStop);
            }
            var c = new TaskFrameObserver(s);
            byte[] data = observes[i].Data;
            var res = new List<string>();
            foreach (int chunk in observes[i].Chunks.Append(data.Length))
            {
                int n = Math.Min(chunk, data.Length);
                res.Add(E(c.Observe(data.AsSpan(0, n))));
                data = data[n..];
                if (data.Length == 0)
                {
                    break;
                }
            }
            int left = 0;
            while (s.ReplyWritten() is null)
            {
                left++;
            }
            w.Add($"observe {i} {string.Join(",", res)} left={left}");
        }

        for (int i = 0; i < Math.Min(want.Length, w.Count); i++)
        {
            Assert.Equal(want[i], w[i]);
        }
        Assert.Equal(want.Length, w.Count);
    }

    [Fact]
    public void PrivateFrameRoundTrip()
    {
        var ms = new MemoryStream();
        var report = new BoundReport { PID = 7, Task = new EndpointRef { Address = "unix:///t" }, Error = "x" };
        Gvxshim.WritePrivateFrame(ms, report);
        Assert.Equal((uint)(ms.Length - 4), BinaryPrimitives.ReadUInt32BigEndian(ms.ToArray()));
        ms.Position = 0;
        var back = new BoundReport();
        Gvxshim.ReadPrivateFrame(ms, back);
        Assert.True(back.DeepEquals(report));
        var empty = new MemoryStream(new byte[] { 0, 0, 0, 0 });
        Assert.Equal("invalid shim state", Assert.Throws<RunscException>(() => Gvxshim.ReadPrivateFrame(empty, new BoundReport())).Message);
    }

    private sealed class ListSink : ILogSink
    {
        public readonly List<string> Records = [];
        public readonly ManualResetEventSlim Gate = new(true);

        public int Write(ReadOnlySpan<byte> data)
        {
            Gate.Wait();
            lock (Records)
            {
                Records.Add(Encoding.UTF8.GetString(data));
            }
            return data.Length;
        }

        public void Close() => Gate.Set();
    }

    [Fact]
    public void BoundedLogQueuesAndCloses()
    {
        var sink = new ListSink();
        sink.Gate.Reset();
        var log = new BoundedLog(CancellationToken.None, sink);
        Assert.Equal("log record exceeds 4096 bytes", Assert.Throws<RunscException>(() => log.Write(new byte[4097])).Message);
        // The worker holds one record while the sink blocks; 64 more fill the queue.
        int accepted = 0;
        RunscException? full = null;
        for (int i = 0; i < 70 && full is null; i++)
        {
            try
            {
                log.Write(Encoding.UTF8.GetBytes("r" + i));
                accepted++;
            }
            catch (RunscException e)
            {
                full = e;
            }
        }
        Assert.Equal("log queue contains 64 records", full?.Message);
        Assert.InRange(accepted, 64, 65);
        Assert.Null(log.Close(CancellationToken.None));
        Assert.Equal("file already closed", Assert.Throws<RunscException>(() => log.Write("x"u8)).Message);
    }
}
