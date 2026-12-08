// Differential tests for pkg/sentry/blockdev (oracle/golden_blockdev.go),
// plus unit tests for the VFS binding, which the golden step does not cover.

using System.Globalization;
using Gvx.Errors;
using Gvx.Sentry.Blockdev;
using Gvx.Sentry.Vfs;
using BlockdevPkg = Gvx.Sentry.Blockdev.Blockdev;

namespace Gvx.Tests;

public class BlockdevGoldenTests
{
    private static readonly SectorsHandlerID s_handler = new(7);

    static BlockdevGoldenTests() =>
        BlockdevPkg.RegisterSectorsHandler(s_handler, d => (ulong)d.Minor * 1000);

    private static long L(string s) => long.Parse(s, CultureInfo.InvariantCulture);

    private static ulong U(string s) => ulong.Parse(s, CultureInfo.InvariantCulture);

    private static int I(string s) => int.Parse(s, CultureInfo.InvariantCulture);

    private static string B(bool b) => b ? "true" : "false";

    private static string Snap(Snapshot s) =>
        string.Join(' ', s.Fields().Select(v => v.ToString(CultureInfo.InvariantCulture)));

    [Fact]
    public void Stats()
    {
        string[] lines = Golden.Lines("blockdev", "stats.txt");
        Assert.True(lines.Length > 4000);
        long now = 0;
        Stats? s = null;
        var slots = new Request?[4];
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            string got = line;
            switch (f[0])
            {
                case "new":
                    now = L(f[1]);
                    s = BlockdevPkg.NewStats(() => now);
                    Array.Clear(slots);
                    break;
                case "adv":
                    now += L(f[1]);
                    break;
                case "begin":
                    slots[I(f[1])] = s!.Begin();
                    break;
                case "end":
                    s!.End((Op)L(f[2]), slots[I(f[1])]!.Value, L(f[3]));
                    slots[I(f[1])] = null;
                    break;
                case "add":
                    s!.Add((Op)L(f[1]), L(f[2]));
                    break;
                case "setclock":
                    s!.SetClock(() => now);
                    break;
                case "snap":
                    got = "snap => " + Snap(s!.Snapshot());
                    break;
                case "skip":
                    break;
                default:
                    throw new InvalidDataException(line);
            }
            Assert.Equal(line, got);
        }
    }

    [Fact]
    public void FirstTouch()
    {
        string[] lines = Golden.Lines("blockdev", "firsttouch.txt");
        FirstTouch? ft = null;
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            if (f[0] == "new")
            {
                ft = BlockdevPkg.NewFirstTouch(U(f[1]));
                continue;
            }
            ulong got = ft!.Claim(U(f[1]), U(f[2]));
            Assert.Equal(line, $"claim {f[1]} {f[2]} => {got.ToString(CultureInfo.InvariantCulture)}");
        }
    }

    private static string Dev(Device? d) =>
        d is null ? "nil" : $"{d.Name} {d.Major}:{d.Minor} ro={B(d.ReadOnly)} sectors={d.Sectors()}";

    [Fact]
    public void Registry()
    {
        string[] lines = Golden.Lines("blockdev", "registry.txt");
        Registry reg = new();
        var live = new List<Device>();
        int i = 0;
        // The name table comes first, from one registry.
        for (; lines[i].StartsWith("name ", StringComparison.Ordinal); i++)
        {
            Assert.True(reg.TryAdd(default, out Device? d));
            Assert.Equal(lines[i], $"name {i} {d!.Name} {d.Minor}");
        }
        for (; i < lines.Length; i++)
        {
            string line = lines[i];
            string[] f = line.Split(' ');
            string got = line;
            switch (f[0])
            {
                case "new":
                    reg = new Registry();
                    live.Clear();
                    break;
                case "add":
                {
                    var opts = new Options { ReadOnly = f[1] == "true" };
                    int arrow = Array.IndexOf(f, "=>");
                    switch (f[2])
                    {
                        case "count":
                            opts.SectorsCount = U(f[3]);
                            break;
                        case "handler":
                            opts.SectorsHandler = s_handler;
                            break;
                        case "func":
                            ulong v = U(f[3]);
                            opts.Sectors = () => v;
                            break;
                    }
                    Assert.True(reg.TryAdd(opts, out Device? d));
                    live.Add(d!);
                    got = string.Join(' ', f[..(arrow + 1)]) + " " + Dev(d);
                    break;
                }
                case "remove":
                {
                    int idx = I(f[1]);
                    Device d = live[idx];
                    reg.Remove(d);
                    if (f[3] == "true")
                    {
                        live.RemoveAt(idx);
                    }
                    got = $"remove {f[1]} {d.Name} {f[3]}";
                    break;
                }
                case "find":
                    got = $"find {f[1]} => {Dev(reg.Find(f[1]))}";
                    break;
                case "setsectors":
                {
                    Device d = live[I(f[1])];
                    var h = new SectorsHandlerID(uint.Parse(f[4], CultureInfo.InvariantCulture));
                    d.SetSectors(U(f[3]), h);
                    got = $"setsectors {f[1]} {d.Name} {f[3]} {f[4]} => {d.Sectors()}";
                    break;
                }
                case "devices":
                    got = "devices => [" + string.Join(", ", reg.Devices().Select(Dev)) + "]";
                    break;
                case "skip":
                    break;
                default:
                    throw new InvalidDataException(line);
            }
            Assert.Equal(line, got);
        }
    }

    [Fact]
    public void DiskNames()
    {
        foreach (var (index, want) in new (long, string)[] { (0, "vda"), (1, "vdb"), (25, "vdz"), (26, "vdaa"), (27, "vdab"), (51, "vdaz"), (52, "vdba"), (701, "vdzz"), (702, "vdaaa"), (65535, "vdcrxp") })
        {
            Assert.Equal(want, BlockdevPkg.DiskName(index));
        }
    }

    private sealed class CountingAccountant : IIOAccountant
    {
        public ulong Bytes;
        public ulong Ios;
        public uint Major;
        public uint Minor;

        public void AccountIO(IContext ctx, uint major, uint minor, Op op, ulong bytes, ulong ios)
        {
            Major = major;
            Minor = minor;
            Bytes += bytes;
            Ios += ios;
        }
    }

    [Fact]
    public void OfRegistersOnePerVfsAndAccountsIO()
    {
        var v = new VirtualFilesystem();
        Registry r = BlockdevPkg.Of(v);
        Assert.Same(r, BlockdevPkg.Of(v));
        Assert.NotSame(r, BlockdevPkg.Of(new VirtualFilesystem()));
        Assert.True(v.IsDeviceRegistered(DeviceKind.BlockDevice, BlockdevPkg.Major, uint.MaxValue));
        Assert.Equal(Errno.ENXIO, r.Open(Context.Background(), null!, null!, default, out FileDescription? fd));
        Assert.Null(fd);

        var acc = new CountingAccountant();
        r.SetIOAccountant(acc);
        Stats stats = BlockdevPkg.NewStats(null);
        Assert.True(r.TryAdd(new Options { Stats = stats }, out Device? d));
        Assert.True(r.TryAdd(new Options(), out Device? d2));
        IContext ctx = Context.Background();
        stats.AccountIO(ctx, Op.Read, 4096, 1);
        d2!.AccountIO(ctx, Op.Write, 512, 1);
        BlockdevPkg.AccountIO(ctx, v, 254, 99, Op.Read, 10, 0);
        stats.AccountIO(ctx, Op.Read, 0, 0);
        stats.AccountIO(null, Op.Read, 1, 1);
        Assert.Equal(4096UL + 512 + 10, acc.Bytes);
        Assert.Equal(2UL, acc.Ios);
        Assert.Equal(99U, acc.Minor);

        // Bind carries the accountant over to a restored registry.
        var restored = new Registry();
        BlockdevPkg.Bind(v, restored);
        Assert.Same(restored, BlockdevPkg.Of(v));
        Assert.Same(acc, restored.Accountant);
        Assert.Equal("vda", d!.Name);
    }

    [Fact]
    public void RegisterSectorsHandlerRejectsZeroAndNull()
    {
        var e = Assert.Throws<InvalidOperationException>(() => BlockdevPkg.RegisterSectorsHandler(SectorsHandlerID.SectorsStatic, _ => 0));
        Assert.Equal("blockdev: cannot register SectorsStatic handler ID 0", e.Message);
        e = Assert.Throws<InvalidOperationException>(() => BlockdevPkg.RegisterSectorsHandler(new SectorsHandlerID(9), null!));
        Assert.Equal("blockdev: nil sectors handler", e.Message);
    }

    [Fact]
    public void ParallelRequestsLoseNoCount()
    {
        Stats s = BlockdevPkg.NewStats(null);
        const int workers = 4, per = 20000;
        Parallel.For(0, workers, _ =>
        {
            for (int i = 0; i < per; i++)
            {
                Request r = s.Begin();
                s.End(Op.Write, r, 4096);
                s.Add(Op.Read, 1);
            }
        });
        Snapshot snap = s.Snapshot();
        Assert.Equal((ulong)(workers * per), snap.WritesCompleted);
        Assert.Equal((ulong)(workers * per * 8), snap.SectorsWritten);
        Assert.Equal((ulong)(workers * per), snap.ReadsCompleted);
        Assert.Equal(0UL, snap.InFlight);
    }

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        long now = 0;
        Stats s = BlockdevPkg.NewStats(() => now);
        FirstTouch ft = BlockdevPkg.NewFirstTouch(1 << 24);
        ulong sink = 0;
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 1000; i++)
            {
                now += 100_000;
                Request r = s.Begin();
                s.End(Op.Read, r, 4096);
                sink += ft.Claim((ulong)i * 4096, 8192);
            }
            sink += s.Snapshot().ReadsCompleted;
        });
        Assert.Equal(0, bytes);
        Assert.NotEqual(0UL, sink);
    }
}
