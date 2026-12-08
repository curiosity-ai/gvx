// Replays tests/golden/systrap/patcher_amd64.txt (oracle/systrapshadow/emit_amd.go)
// for patcher_amd64_xplat.go and sites_amd64_xplat.go of
// pkg/sentry/platform/systrap.

using System.Globalization;
using System.Text;
using Gvx.Sentry.Platform.Systrap;

namespace Gvx.Tests;

public sealed class SystrapPatcherGoldenTests
{
    private static int B(bool b) => b ? 1 : 0;

    internal static string Sites(IEnumerable<Amd64Site> sites)
    {
        var sb = new StringBuilder("s");
        foreach (Amd64Site s in sites)
        {
            sb.Append(CultureInfo.InvariantCulture, $",{s.Offset}:{s.Len}:{(byte)s.Kind}:{s.Reg}:{B(s.Wide)}");
        }
        return sb.ToString();
    }

    private static string Hidden(IEnumerable<Amd64HiddenExit> hs)
    {
        var sb = new StringBuilder("h");
        foreach (Amd64HiddenExit h in hs)
        {
            sb.Append(CultureInfo.InvariantCulture, $",{h.ExitOffset}:{(byte)h.ExitKind}:{B(h.HasOuter)}:{h.OuterOffset}:{h.OuterLen}");
        }
        return sb.ToString();
    }

    internal static string Diff(ReadOnlySpan<byte> orig, ReadOnlySpan<byte> b)
    {
        var sb = new StringBuilder("w");
        for (int i = 0; i < b.Length; i++)
        {
            if (b[i] != orig[i])
            {
                sb.Append(CultureInfo.InvariantCulture, $",{i}:{b[i]:x}");
            }
        }
        return sb.ToString();
    }

    private static List<Amd64Site> ParseSites(string s)
    {
        var o = new List<Amd64Site>();
        foreach (string e in s.Split(',').Skip(1))
        {
            int[] f = [.. e.Split(':').Select(int.Parse)];
            o.Add(new Amd64Site(f[0], f[1], (Amd64SiteKind)f[2], (byte)f[3], f[4] != 0));
        }
        return o;
    }

    private static void PatchCase(List<string> o, byte[] before, byte[] page, byte[] after)
    {
        foreach (bool gs in new[] { false, true })
        {
            List<Amd64Site> sites = PatcherAmd64.ScanGS(before, page, after, gs);
            o.Add($"scan {B(gs)} {Sites(sites)}");
            if (!gs)
            {
                continue;
            }
            byte[] patched = (byte[])page.Clone();
            int spill;
            try
            {
                spill = PatcherAmd64.Patch(patched, sites);
            }
            catch (ArgumentException e)
            {
                o.Add($"patch err {e.Message}");
                continue;
            }
            o.Add($"patch {spill} {Diff(page, patched)}");
            o.Add($"remain {B(PatcherAmd64.HasRemainingKernelExit(before, patched, after))} {B(PatcherAmd64.HasRemainingKernelExit(before, page, after))}");
            List<Amd64HiddenExit> hidden = PatcherAmd64.ScanHiddenExits(before, page, after, patched);
            o.Add($"hidden {Hidden(hidden)}");
            o.Add($"hiddennil {Hidden(PatcherAmd64.ScanHiddenExits(before, page, after, null))}");
            byte[] p2 = (byte[])patched.Clone();
            var (added, prev) = PatcherAmd64.ApplyHiddenExits(p2, page, hidden);
            o.Add($"apply {Sites(added)} t[{string.Join(' ', prev)}] {Diff(patched, p2)}");
        }
    }

    [Fact]
    public void Patcher()
    {
        string[] lines = Golden.Lines("systrap", "patcher_amd64.txt");
        byte[] corpus = X86asmGoldenTests.CodeCorpus();
        var o = new List<string>();
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "case":
                    {
                        o.Add(line);
                        PatchCase(o, Convert.FromHexString(f[1]), Convert.FromHexString(f[2]), Convert.FromHexString(f[3]));
                        break;
                    }
                case "corpus":
                    {
                        o.Add(line);
                        int[] n = [.. f.Skip(1).Select(int.Parse)];
                        PatchCase(o, corpus[n[0]..n[1]], corpus[n[1]..n[2]], corpus[n[2]..n[3]]);
                        break;
                    }
                case "perr":
                    {
                        byte[] page = Convert.FromHexString(f[1]);
                        byte[] p = (byte[])page.Clone();
                        List<Amd64Site> sites = ParseSites(f[2]);
                        string res;
                        try
                        {
                            res = $"{PatcherAmd64.Patch(p, sites)} <nil>";
                        }
                        catch (ArgumentException e)
                        {
                            res = $"0 {e.Message}";
                        }
                        o.Add($"perr {f[1]} {f[2]} {res} {Diff(page, p)}");
                        break;
                    }
                case "island":
                    {
                        ulong site = ulong.Parse(f[1], NumberStyles.HexNumber);
                        ulong b = ulong.Parse(f[2], NumberStyles.HexNumber);
                        o.Add($"island {f[1]} {f[2]} {B(PatcherAmd64.IslandBaseSafe(site, b))} {B(PatcherAmd64.IslandBaseSafeForPage(site, b))}");
                        break;
                    }
                case "rel32":
                    o.Add($"rel32 {f[1]} {f[2]} {B(PatcherAmd64.Rel32UpperHalfPoisoned(long.Parse(f[1]), long.Parse(f[2])))}");
                    break;
                case "gsfault":
                    {
                        ulong hw = ulong.Parse(f[1], NumberStyles.HexNumber);
                        ulong start = ulong.Parse(f[2], NumberStyles.HexNumber);
                        o.Add($"gsfault {f[1]} {f[2]} {f[3]} {PatcherAmd64.GsFaultAddr(hw, start, ulong.Parse(f[3])):x}");
                        break;
                    }
                case "prewin":
                    {
                        int start = int.Parse(f[1]);
                        ulong slot = ulong.Parse(f[2], NumberStyles.HexNumber);
                        byte[] insn = Convert.FromHexString(f[3]);
                        Amd64Site s = ParseSites(f[4])[0];
                        Dictionary<ushort, SiteInfo> m = PatcherAmd64.PreWindowSites(start, slot, insn, s);
                        var sb = new StringBuilder($"prewin {f[1]} {f[2]} {f[3]} {f[4]}");
                        foreach (var kv in m.OrderBy(kv => kv.Key))
                        {
                            SiteInfo si = kv.Value;
                            sb.Append(CultureInfo.InvariantCulture, $" {kv.Key}:{(byte)si.Kind}:{si.Reg}:{si.Scratch}:{B(si.Wide)}:{B(si.Store)}:{si.Length}:{si.Disp}:{si.Tail:x}:{si.Entry:x}");
                        }
                        sb.Append(CultureInfo.InvariantCulture, $" {new SiteInfo(0, Wide: s.Wide).GsAccessSize()}");
                        o.Add(sb.ToString());
                        break;
                    }
                case "scan":
                case "patch":
                case "remain":
                case "hidden":
                case "hiddennil":
                case "apply":
                    // Results of the preceding case.
                    break;
                default:
                    o.Add(line);
                    break;
            }
        }
        GoldenAssert.Lines(lines, o);
    }
}

/// <summary>Compares golden lines and reports the first difference with its index.</summary>
internal static class GoldenAssert
{
    public static void Lines(IReadOnlyList<string> want, IReadOnlyList<string> got)
    {
        for (int i = 0; i < Math.Min(want.Count, got.Count); i++)
        {
            if (want[i] != got[i])
            {
                Assert.Fail($"line {i + 1}:\nwant {want[i]}\ngot  {got[i]}\nprev {(i > 0 ? want[i - 1] : "")}");
            }
        }
        Assert.Equal(want.Count, got.Count);
    }
}
