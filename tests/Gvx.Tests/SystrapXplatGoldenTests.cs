// Replays tests/golden/systrap/viewmap.txt, islands.txt, and small.txt
// (oracle/systrapshadow/emit_small.go) for viewmap_xplat.go,
// islandarena_xplat.go, islandslot_xplat.go, windowlayout_xplat.go,
// stubimage_xplat.go, fault_access_xplat.go, and the sysmsg budget files of
// pkg/sentry/platform/systrap.

using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Sentry.Platform.Systrap;

namespace Gvx.Tests;

public sealed class SystrapXplatGoldenTests
{
    private static int B(bool b) => b ? 1 : 0;

    private static ulong H(string s) => ulong.Parse(s.TrimEnd(':'), NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    private sealed class LogHost(StringBuilder sb, int failAt) : IViewHost
    {
        private int _n;

        private void Call(string s)
        {
            _n++;
            sb.Append(' ').Append(s);
            if (_n == failAt)
            {
                sb.Append('!');
                throw new InvalidOperationException("host failure");
            }
        }

        public void SplitPlaceholder(ulong addr, ulong size) => Call($"S{addr:x}+{size:x}");

        public void CoalescePlaceholders(ulong addr, ulong size) => Call($"C{addr:x}+{size:x}");

        public void MapView(ulong addr, ulong size, object? backing, ulong off, ViewProt prot) =>
            Call($"M{addr:x}+{size:x}:{backing}:{off:x}:{(byte)prot}");

        public void UnmapView(ulong addr) => Call($"U{addr:x}");

        public void ProtectView(ulong addr, ulong size, ViewProt prot) => Call($"P{addr:x}+{size:x}:{(byte)prot}");
    }

    private static string Extents(WindowMap m)
    {
        var sb = new StringBuilder("e");
        foreach (var (addr, size, v) in m.Extents)
        {
            sb.Append(v is null ? $",{addr:x}+{size:x}" : $",{addr:x}+{size:x}:{v.Backing}:{v.Off:x}:{(byte)v.Prot}");
        }
        return sb.ToString();
    }

    [Fact]
    public void ViewMap()
    {
        string[] lines = Golden.Lines("systrap", "viewmap.txt");
        var o = new List<string>();
        GuestWindows? g = null;
        WindowMap? lo = null, hi = null;
        StringBuilder sb = new();
        const ulong @base = 0x10000, limit = 0x10000 + (64 * 0x1000);
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "seq":
                    {
                        o.Add(line);
                        var host = new LogHost(sb, int.Parse(f[2], CultureInfo.InvariantCulture));
                        lo = new WindowMap(host, @base, limit);
                        hi = new WindowMap(host, limit + 0x10000, limit + 0x10000 + (16 * 0x1000));
                        g = new GuestWindows(lo, hi);
                        break;
                    }
                case "map":
                case "unmap":
                case "protect":
                    {
                        sb.Clear();
                        ulong addr = H(f[1]), size = H(f[2]);
                        string err = "ok";
                        try
                        {
                            if (f[0] == "map")
                            {
                                sb.Append($"map {f[1]} {f[2]} {f[3]} {f[4]} {f[5]}");
                                g!.Map(addr, size, f[3], H(f[4]), (ViewProt)byte.Parse(f[5].TrimEnd(':'), CultureInfo.InvariantCulture));
                            }
                            else if (f[0] == "unmap")
                            {
                                sb.Append($"unmap {f[1]} {f[2]}");
                                g!.Unmap(addr, size);
                            }
                            else
                            {
                                sb.Append($"protect {f[1]} {f[2]} {f[3]}");
                                g!.Protect(addr, size, (ViewProt)byte.Parse(f[3].TrimEnd(':'), CultureInfo.InvariantCulture));
                            }
                        }
                        catch (ViewMapException e)
                        {
                            err = $"{GoText.Quote(e.Message)}:{B(e.IsBroken)}";
                        }
                        sb.Append($" => {err} {Extents(lo!)} {Extents(hi!)} {g!.Generation()}");
                        o.Add(sb.ToString());
                        break;
                    }
                case "lookup":
                    {
                        ulong a = H(f[1]);
                        bool ok = g!.Lookup(a, out ViewInfo? v, out ulong start);
                        o.Add($"lookup {f[1]} {B(ok)} {(v is null ? "<nil>" : v.Backing)} {(v?.Off ?? 0):x} {(byte)(v?.Prot ?? 0)} {start:x}");
                        break;
                    }
                default:
                    Assert.Fail(line);
                    break;
            }
        }
        GoldenAssert.Lines(lines, o);
    }

    private static string GoU64s(IEnumerable<ulong> v, bool hex) =>
        "[" + string.Join(' ', v.Select(x => hex ? x.ToString("x", CultureInfo.InvariantCulture) : x.ToString(CultureInfo.InvariantCulture))) + "]";

    [Fact]
    public void Islands()
    {
        string[] lines = Golden.Lines("systrap", "islands.txt");
        var o = new List<string>();
        const ulong islandBase = 0x47b0000;
        SlotArena a = new();
        SlotEpochs eps = new();
        EpochReader[] readers = [];
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            string res;
            switch (f[0])
            {
                case "seq":
                    o.Add(line);
                    a = new SlotArena();
                    eps = new SlotEpochs();
                    readers = [eps.NewReader(), eps.NewReader(), eps.NewReader()];
                    continue;
                case "alloc":
                    {
                        uint size = uint.Parse(f[1], CultureInfo.InvariantCulture);
                        bool ok = a.Alloc(size, out uint off);
                        res = $"alloc {size} {off} {B(ok)}";
                        if (f[4] == "rec")
                        {
                            var rec = new IslandSlot { Site = H(f[5]), Size = size, JmpVA = H(f[6]), Resume = H(f[7]) };
                            a.Record(off, rec);
                            res += $" rec {f[5]} {f[6]} {f[7]}";
                        }
                        break;
                    }
                case "discard":
                    a.Discard(uint.Parse(f[1], CultureInfo.InvariantCulture), uint.Parse(f[2], CultureInfo.InvariantCulture));
                    res = $"discard {f[1]} {f[2]}";
                    break;
                case "retire":
                    {
                        ulong at = eps.Retire();
                        a.Retire(uint.Parse(f[1], CultureInfo.InvariantCulture), uint.Parse(f[2], CultureInfo.InvariantCulture), at);
                        res = $"retire {f[1]} {f[2]} {at}";
                        break;
                    }
                case "none":
                    res = "none";
                    break;
                case "reader":
                    {
                        EpochReader rd = readers[int.Parse(f[1], CultureInfo.InvariantCulture)];
                        ulong pin = H(f[3]);
                        switch (f[2])
                        {
                            case "0":
                                rd.GoOnline();
                                break;
                            case "1":
                                rd.GoOffline(pin);
                                break;
                            case "2":
                                rd.SetPin(pin);
                                break;
                            default:
                                rd.ClearPin();
                                break;
                        }
                        res = $"reader {f[1]} {f[2]} {f[3]} => {rd.Epoch} {rd.Pin:x}";
                        break;
                    }
                case "reclaim":
                    {
                        EpochSnapshot snap = eps.Snapshot();
                        int freed = a.Reclaim(islandBase, snap);
                        res = $"reclaim {snap.Oldest:x} {GoU64s(snap.Pins, false)} {freed}";
                        break;
                    }
                case "contain":
                    {
                        uint rel = uint.Parse(f[1], CultureInfo.InvariantCulture);
                        bool ok = a.Containing(rel, out IslandSlot s, out uint off);
                        bool lok = a.Lookup(rel & ~15u, out IslandSlot ls);
                        res = $"contain {rel} {B(ok)} {off} {s.Site:x} {B(lok)} {ls.Site:x}";
                        break;
                    }
                case "slot":
                    {
                        byte[] insn = Convert.FromHexString(f[4]);
                        var s = new IslandSlot { Site = H(f[1]), Size = uint.Parse(f[2], CultureInfo.InvariantCulture), JmpVA = H(f[3]), Insn = insn.Length == 0 ? null : insn };
                        ulong slotVA = H(f[5]), pc = H(f[6]);
                        bool ok = s.GuestPC(slotVA, pc, out ulong gpc);
                        IslandSlot p = IslandSlot.Plain(s.Site, s.Size);
                        o.Add($"slot {f[1]} {f[2]} {f[3]} {f[4]} {f[5]} {f[6]} {B(s.Contains(slotVA, pc))} {gpc:x} {B(ok)} {p.Size} {p.JmpVA:x} {SlotArena.SlotUnits(s.Size)}");
                        continue;
                    }
                default:
                    Assert.Fail(line);
                    return;
            }
            var resumes = new List<ulong>();
            a.Resumes(resumes.Add);
            resumes.Sort();
            o.Add($"{res} | {GoU64s(a.Used.ToArray(), true)} {a.QuarantineUnits} {a.Quarantine?.Count ?? 0} {GoU64s(resumes, true)}");
        }
        GoldenAssert.Lines(lines, o);
    }

    [Fact]
    public void Small()
    {
        string[] lines = Golden.Lines("systrap", "small.txt");
        var o = new List<string>();
        var layout = new WindowLayout(
        [
            new("low", 0x10000, 0x7fff0000),
            new("mid", 0x100000000, 0x200000000),
            new("high", 0x200000000, 0x300000000),
            new("top", 0x400000000, 0x7ffffffff000),
        ]);
        var fi = default(FaultAccessInferrer);
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "min":
                    o.Add($"min {layout.Min():x} holes" + string.Concat(layout.Holes().Select(h => $" {h.Start.Value:x}-{h.End.Value:x}")));
                    break;
                case "contains":
                    o.Add($"contains {f[1]} {f[2]} {B(layout.Contains(H(f[1]), H(f[2])))}");
                    break;
                case "image":
                    o.Add($"image {f[1]} {Convert.ToHexStringLower(StubImage.Build((ushort)H(f[1])))}");
                    break;
                case "infer":
                    {
                        int code = int.Parse(f[1], CultureInfo.InvariantCulture);
                        ulong sigErr = ulong.Parse(f[2], CultureInfo.InvariantCulture);
                        ulong ip = H(f[3]), addr = H(f[4]);
                        var reported = new AccessType(f[5][0] == '1', f[5][1] == '1', f[5][2] == '1');
                        var info = new SignalInfo { Signo = (int)Linux.SIGSEGV, Code = code };
                        info.SetAddr(addr);
                        AccessType got = fi.Infer(reported, ref sigErr, ip, info);
                        string s = $"infer {code} {f[2]} {f[3]} {f[4]} {f[5]} {B(got.Read)}{B(got.Write)}{B(got.Execute)} {sigErr} {B(fi.Pending)}";
                        if (f.Length > 9 && f[9] == "reset")
                        {
                            fi.Reset();
                            s += " reset";
                        }
                        o.Add(s);
                        break;
                    }
                case "budget":
                    {
                        long[] n = [.. f.Skip(1).Take(4).Select(long.Parse)];
                        o.Add($"budget {n[0]} {n[1]} {n[2]} {n[3]} {B(SysmsgBudget.CanCreateSysmsgThread(n[0], n[1], n[2], n[3]))} {SysmsgBudget.SysmsgThreadLimitLinux(n[3])}");
                        break;
                    }
                default:
                    Assert.Fail(line);
                    break;
            }
        }
        GoldenAssert.Lines(lines, o);
        Assert.Equal(2, SysmsgBudget.SysmsgThreadLimitAndroid(8));
    }
}
