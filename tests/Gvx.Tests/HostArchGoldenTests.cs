namespace Gvx.Tests;

/// <summary>Replays pkg/hostarch vectors (amd64, 4 KiB pages) from tests/golden/hostarch.</summary>
public sealed class HostArchGoldenTests
{
    [Fact]
    public void MatchesGoVectors()
    {
        Assert.SkipUnless(HostArch.PageShift == 12 && HostArch.HugePageShift == 21, "vectors assume 4 KiB pages");
        foreach (string line in Golden.Lines("hostarch", "vectors.txt"))
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "p":
                {
                    ulong x = ulong.Parse(f[1]);
                    ulong up = HostArch.PageRoundUp(x, out bool ok);
                    ulong pages = HostArch.ToPagesRoundUp(x, out bool pok);
                    ulong hup = HostArch.HugePageRoundUp(x, out bool hok);
                    string got = $"p {x} {HostArch.PageRoundDown(x)} {up} {B(ok)} {HostArch.PageOffset(x)} {B(HostArch.IsPageAligned(x))} {pages} {B(pok)} {HostArch.HugePageRoundDown(x)} {hup} {B(hok)}";
                    Assert.Equal(line, got);
                    break;
                }
                case "a":
                {
                    ulong s = ulong.Parse(f[1]), l = ulong.Parse(f[2]);
                    Addr end = new Addr(s).AddLength(l, out bool ok);
                    Assert.Equal(line, $"a {s} {l} {end.Value} {B(ok)}");
                    break;
                }
                case "r":
                {
                    var r1 = new AddrRange(ulong.Parse(f[1]), ulong.Parse(f[2]));
                    var r2 = new AddrRange(ulong.Parse(f[3]), ulong.Parse(f[4]));
                    var i = r1.Intersect(r2);
                    string got = $"r {r1.Start.Value} {r1.End.Value} {r2.Start.Value} {r2.End.Value} {B(r1.Overlaps(r2))} {B(r1.IsSupersetOf(r2))} {i.Start.Value} {i.End.Value} {B(r1.CanSplitAt(r2.Start))}";
                    Assert.Equal(line, got);
                    break;
                }
                case "q":
                {
                    int cnt = int.Parse(f[1]);
                    var ars = new AddrRange[cnt];
                    for (int j = 0; j < cnt; j++)
                    {
                        ars[j] = new AddrRange(ulong.Parse(f[2 + 2 * j]), ulong.Parse(f[3 + 2 * j]));
                    }
                    int k = 2 + 2 * cnt;
                    // The oracle uses AddrRangeSeqOf for every other single-range line; both forms agree.
                    var seq = AddrRangeSeq.FromSlice(ars);
                    static string S(AddrRangeSeq q) => q.ToString().Replace(' ', '_');
                    string got = string.Join(' ', f[..k]) + $" : {seq.NumRanges} {seq.NumBytes} {S(seq)}";
                    for (int j = k + 4; j < f.Length; j++)
                    {
                        string op = f[j][..f[j].IndexOf('=')];
                        long n = long.Parse(op[1..]);
                        seq = op[0] == 'd' ? seq.DropFirst(n) : seq.TakeFirst(n);
                        got += $" {op}={seq.NumRanges}/{seq.NumBytes}/{S(seq)}";
                    }
                    Assert.Equal(line, got);
                    if (cnt == 1)
                    {
                        Assert.Equal(S(AddrRangeSeq.FromSlice(ars)), S(AddrRangeSeq.Of(ars[0])));
                    }
                    break;
                }
                case "t":
                {
                    int bits = int.Parse(f[1]);
                    var a = new AccessType((bits & 1) != 0, (bits & 2) != 0, (bits & 4) != 0);
                    Assert.Equal(line, $"t {bits} {a} {a.Effective()} {a.Prot()}");
                    break;
                }
                default:
                    Assert.Fail($"unknown line {line}");
                    break;
            }
        }
    }

    private static string B(bool b) => b ? "true" : "false";

    [Theory]
    [InlineData("darwin", 16384, 12, false)]
    [InlineData("linux", 16384, 12, false)]
    [InlineData("android", 16384, 12, false)]
    [InlineData("linux", 65536, 16, false)]
    [InlineData("linux", 4096, 12, false)]
    [InlineData("windows", 8192, 12, true)]
    public void HostPageShiftForMatchesArm64Rules(string goos, long size, int shift, bool warn)
    {
        Assert.Equal(shift, HostArch.HostPageShiftFor(goos, size, out bool w));
        Assert.Equal(warn, w);
    }

    [Fact]
    public void EsrAccessTypeDecodesAborts()
    {
        Assert.Equal(AccessType.ExecuteOnly, HostArch.EsrAccessType(0x20UL << 26));
        Assert.Equal(AccessType.WriteOnly, HostArch.EsrAccessType((0x24UL << 26) | (1 << 6)));
        Assert.Equal(AccessType.ReadOnly, HostArch.EsrAccessType((0x24UL << 26) | (1 << 6) | (1 << 8)));
        Assert.Equal(AccessType.NoAccess, HostArch.EsrAccessType(0x15UL << 26));
    }

    [Fact]
    public void MaskOfFollowsGoShiftSemantics()
    {
        Assert.Equal(0UL, Bits.MaskOf<ulong>(64));
        Assert.Equal(0U, Bits.MaskOf<uint>(40));
        Assert.Equal(1UL << 63, Bits.MaskOf<ulong>(63));
        Assert.Equal(0b1011UL, Bits.Mask<ulong>(0, 1, 3));
        Assert.Equal(64, Bits.TrailingZeros64(0));
        Assert.Equal(64, Bits.MostSignificantOne64(0));
        Assert.Equal(63, Bits.MostSignificantOne64(ulong.MaxValue));
        int[] got = [.. EnumerateBits(0x8000_0000_0000_0005UL)];
        Assert.Equal([0, 2, 63], got);
    }

    private static List<int> EnumerateBits(ulong x)
    {
        var l = new List<int>();
        foreach (int i in Bits.ForEachSetBit64(x))
        {
            l.Add(i);
        }
        return l;
    }
}
