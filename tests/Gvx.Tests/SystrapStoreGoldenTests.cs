// Replays tests/golden/systrap/store_arm64.txt and unmap.txt
// (oracle/systrapshadow/emit_store.go and emit_unmap.go) for
// substore_xplat_arm64.go and unmap_regions_xplat.go of
// pkg/sentry/platform/systrap.

using System.Globalization;
using System.Text;
using Gvx.Errors;
using Gvx.Sentry.Platform.Systrap;

namespace Gvx.Tests;

public sealed class SystrapStoreGoldenTests
{
    private static int B(bool b) => b ? 1 : 0;

    private static ulong H(string s) => ulong.Parse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    // storeRegsOf of emit_store.go.
    private static StoreRegsArm64 RegsOf(ulong seed)
    {
        var regs = new ulong[31];
        for (int i = 0; i < 31; i++)
        {
            regs[i] = (seed * 0x9E3779B97F4A7C15) ^ ((ulong)i * 0xBF58476D1CE4E5B9);
            if ((seed + (ulong)i) % 5 == 0)
            {
                regs[i] = 0x10000 + ((ulong)i * 0x100) + (seed % 0x40);
            }
        }
        var fp = new byte[8 + (32 * 16)];
        for (int j = 0; j < fp.Length; j++)
        {
            fp[j] = (byte)((seed * 31) + ((ulong)j * 7));
        }
        return new StoreRegsArm64(regs, 0x7fff0000 + (seed % 0x1000), fp);
    }

    private static byte MemByte(ulong addr) => (byte)((addr * 13) + (addr >> 8));

    private static string Regs(StoreRegsArm64 r, ulong seed)
    {
        StoreRegsArm64 init = RegsOf(seed);
        var sb = new StringBuilder("g");
        for (int i = 0; i < 31; i++)
        {
            if (r.Regs[i] != init.Regs[i])
            {
                sb.Append(CultureInfo.InvariantCulture, $",{i}:{r.Regs[i]:x}");
            }
        }
        if (r.Sp != init.Sp)
        {
            sb.Append(CultureInfo.InvariantCulture, $",sp:{r.Sp:x}");
        }
        return sb.ToString();
    }

    [Fact]
    public void Store()
    {
        string[] lines = Golden.Lines("systrap", "store_arm64.txt");
        var o = new List<string>();
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "insn":
                    {
                        uint insn = (uint)H(f[1]);
                        ulong seed = ulong.Parse(f[2], CultureInfo.InvariantCulture);
                        var sb = new StringBuilder($"insn {f[1]} {f[2]}");
                        bool ok = StoreArm64.DecodeStore(insn, out StoreInsnArm64 s);
                        sb.Append(ok
                            ? $" d {s.Base} {s.Rt} {s.Rt2} {s.Size} {B(s.Pair)} {B(s.Vector)} {(byte)s.Mode} {s.Imm} {s.Index} {s.Extend} {s.Shift} {B(s.Exclusive)} {s.Status}"
                            : " d-");
                        if (StoreArm64.DecodeSIMDStructMultiple(insn, out var m))
                        {
                            sb.Append(CultureInfo.InvariantCulture, $" m {m.Nregs} {m.Selem} {m.RegBytes} {m.Esize} {B(m.Post)} {B(m.Load)} {m.Rn} {m.Rm} {m.Rt}");
                        }
                        if (StoreArm64.DecodeSIMDStructSingle(insn, out var sg))
                        {
                            sb.Append(CultureInfo.InvariantCulture, $" s {sg.Selem} {sg.Esize} {sg.Index} {sg.RegBytes} {B(sg.Replicate)} {B(sg.Post)} {B(sg.Load)} {sg.Rn} {sg.Rm} {sg.Rt}");
                        }
                        StoreRegsArm64 r = RegsOf(seed);
                        var writes = new StringBuilder();
                        bool Check(ulong a, int n) => (a + (ulong)n + seed) % 7 != 0;
                        bool Stale(ulong a, int n) => ((a ^ seed) & 16) != 0;
                        byte[] Read(ulong a, int n)
                        {
                            var b = new byte[n];
                            for (int k = 0; k < n; k++)
                            {
                                b[k] = MemByte(a + (ulong)k);
                            }
                            return b;
                        }
                        void Write(ulong a, byte[] b) => writes.Append(CultureInfo.InvariantCulture, $",{a:x}:{Convert.ToHexStringLower(b)}");
                        ulong addr;
                        if (ok)
                        {
                            ok = s.Execute(r, Check, Stale, Write, out addr);
                            sb.Append(CultureInfo.InvariantCulture, $" x {B(ok)} {addr:x}");
                        }
                        else
                        {
                            ok = StoreArm64.EmulateAtomicOrCacheOp(insn, r, Check, Read, Write, out addr);
                            sb.Append(CultureInfo.InvariantCulture, $" a {B(ok)} {addr:x}");
                        }
                        sb.Append(CultureInfo.InvariantCulture, $" w{writes} r {Regs(r, seed)}");
                        o.Add(sb.ToString());
                        break;
                    }
                case "dczid":
                    o.Add($"dczid {f[1]} {StoreArm64.ComputeDCZVABlockSize(H(f[1]))}");
                    break;
                case "cmo":
                    o.Add($"cmo {f[1]} {B(StoreArm64.IsCacheMaintenanceByAddress((uint)H(f[1])))}");
                    break;
                default:
                    Assert.Fail(line);
                    break;
            }
        }
        GoldenAssert.Lines(lines, o);
    }

    private static List<MapsRegion> ParseRanges(string s) =>
        [.. s.Split(',').Skip(1).Select(e => e.Split('-')).Select(p => new MapsRegion(H(p[0]), H(p[1])))];

    private static string Ranges(IEnumerable<MapsRegion> rs) => "r" + string.Concat(rs.Select(r => $",{r.Start:x}-{r.End:x}"));

    [Fact]
    public void Unmap()
    {
        string[] lines = Golden.Lines("systrap", "unmap.txt");
        var o = new List<string>();
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "seg":
                    {
                        ulong start = H(f[1]), end = H(f[2]);
                        int mode = int.Parse(f[3], CultureInfo.InvariantCulture);
                        int close = line.IndexOf(']', StringComparison.Ordinal);
                        int open = line.IndexOf('[', StringComparison.Ordinal);
                        string sealedText = line[(open + 1)..close];
                        ulong[] sealedPages = sealedText.Length == 0 ? [] : [.. sealedText.Split(' ').Select(H)];
                        var sb = new StringBuilder(line[..(close + 2)]);
                        try
                        {
                            UnmapRegions.UnmapSegmentWith(new MapsRegion(start, end), 0x1000, (s, l) =>
                            {
                                sb.Append(CultureInfo.InvariantCulture, $" u{s:x}+{l:x}");
                                if (mode == 0)
                                {
                                    return UnmapRegions.DeadSubprocess;
                                }
                                if (mode == 1 && l < 4 * 0x1000)
                                {
                                    return Errno.EINVAL;
                                }
                                foreach (ulong p in sealedPages)
                                {
                                    if (p >= s && p < s + l)
                                    {
                                        return Errno.EPERM;
                                    }
                                }
                                return Errno.NOERRNO;
                            }, h => sb.Append(CultureInfo.InvariantCulture, $" h{h.Start:x}-{h.End:x}"));
                        }
                        catch (InvalidOperationException e)
                        {
                            sb.Append(" panic ").Append(GoText.Quote(e.Message));
                        }
                        o.Add(sb.ToString());
                        break;
                    }
                case "add":
                    {
                        var ranges = new List<MapsRegion>();
                        foreach (MapsRegion r in ParseRanges(f[1]))
                        {
                            ranges = UnmapRegions.AddRange(ranges, r);
                        }
                        string[] sub = f[5].Split('-');
                        var reg = new MapsRegion(H(sub[0]), H(sub[1]));
                        o.Add($"add {f[1]} => {Ranges(ranges)} sub {f[5]} {Ranges(UnmapRegions.SubtractRanges(reg, ranges))}");
                        break;
                    }
                default:
                    Assert.Fail(line);
                    break;
            }
        }
        GoldenAssert.Lines(lines, o);
        Assert.True(UnmapRegions.IsForkStubSealedSweep([0x7f0000000000, 0x1000], Errno.EPERM, 0x7f0000000000, 0x7f0000001000));
        Assert.False(UnmapRegions.IsForkStubSealedSweep([0x7f0000000000], Errno.EPERM, 0x7f0000000000, 0x7f0000001000));
    }
}
