// Replays tests/golden/whpx/whpx.txt, produced by oracle/golden_whpx.go from
// pkg/sentry/platform/whpx through oracle/whpxshadow. Part one rebuilds each
// pure-logic line from its inputs; part two reruns the engine scenarios over
// WhpxEmBackend and compares the whole log of each scenario.

using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Gvx.Sentry.Platform.Hvcommon;
using Gvx.Sentry.Platform.Whpx;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;
using W = Gvx.Sentry.Platform.Whpx.Whpx;

namespace Gvx.Tests;

// Shares the amd64 page table globals with the ring0 tests.
[Collection(Ring0Collection.Name)]
public sealed class WhpxGoldenTests
{
    internal static string X(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    internal static string D(long v) => v.ToString(CultureInfo.InvariantCulture);

    internal static string D(ulong v) => v.ToString(CultureInfo.InvariantCulture);

    internal static int B(bool b) => b ? 1 : 0;

    internal static string Q(Exception? e) => e is null ? "nil" : GoText.Quote(e.Message);

    internal static string Acc(AccessType at) => $"{(at.Read ? 'r' : '-')}{(at.Write ? 'w' : '-')}{(at.Execute ? 'x' : '-')}";

    internal static string Sha(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(SHA256.HashData(b));

    internal static ulong U(string s) =>
        s.StartsWith("0x", StringComparison.Ordinal)
            ? ulong.Parse(s.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture)
            : ulong.Parse(s, CultureInfo.InvariantCulture);

    internal static void Fill(Span<byte> buf, byte a, byte b)
    {
        for (int i = 0; i < buf.Length; i++)
        {
            buf[i] = (byte)(a + (byte)(i * b));
        }
    }

    private static string Trap(Trap t, Exception? err) =>
        err is not null ? "err " + Q(err) : $"{(int)t.Kind} {t.Signo} {t.Code} {X(t.Addr)} {Acc(t.Access)} {B(t.HasAddr)}";

    private static string Exit(ExitInfo e, Exception? err) =>
        err is not null
            ? "err " + Q(err)
            : $"{(int)e.Kind} {X(e.Reason)} {X(e.PC)} {e.Cpl} {X(e.Gpa)} {X(e.Gva)} {B(e.GvaValid)} {B(e.GpaUnmapped)} {B(e.Write)} {B(e.Execute)} {X(e.Cpsr)} {GoText.Quote(e.ToString())} {B(e.InKernel(false))}{B(e.InKernel(true))}";

    private static readonly Dictionary<string, XsaveLayout> s_layouts = [];

    [Fact]
    public void LogicMatchesGo()
    {
        int n = 0;
        foreach (string line in Golden.Lines("whpx", "whpx.txt"))
        {
            string[] f = line.Split(' ');
            if (f[0] == "scenario")
            {
                break;
            }
            string? got = Replay(f, line);
            if (got is not null)
            {
                Assert.Equal(line, got);
                n++;
            }
        }
        Assert.True(n > 900, $"only {n} lines");
    }

    private static string? Replay(string[] f, string line)
    {
        switch (f[0])
        {
            case "x64stubs":
            {
                Exception? err = W.BuildX64StubsWithOptions(U(f[1]), f[2] == "1", out X64Stubs? s);
                if (err is not null)
                {
                    return $"x64stubs {f[1]} {f[2]} err {Q(err)}";
                }
                return $"x64stubs {f[1]} {f[2]} {Sha(s!.Code)} {Sha(s.Sys)} {s.Entry} {s.EntryEnd} {s.Reload} {s.ReloadEnd} {s.Common} {s.CommonEnd} {s.ExcStubs} {s.ExcJump} {s.ExcJumpEnd} {s.ProbeHalt} {s.HltSyscall} {s.HltException} {s.HltKernel}";
            }
            case "a64stubs":
            {
                A64Stubs s = W.BuildA64Stubs();
                return $"a64stubs {Sha(s.Code)} {s.Vectors} {s.Common} {s.Exit} {s.Reload} {s.ReloadEnd}";
            }
            case "tss":
            {
                using Gvx.Interop.HostBuffer page = Gvx.Interop.HostBuffer.Allocate(4096);
                page.Span(0, 4096).Clear();
                CommPage c = new(page.Address);
                W.X64InitTSS(c, U(f[1]));
                return $"tss {f[1]} {Convert.ToHexStringLower(c.TSS)}";
            }
            case "layout":
            {
                KernelLayout l = KernelLayout.New(f[1] == "1");
                return $"layout {f[1]} {X(l.Base)} {X(l.Code())} {X(l.Sys())} {X(l.Comm(0))} {X(l.Comm(63))}";
            }
            case "commsize":
                return $"commsize {System.Runtime.CompilerServices.Unsafe.SizeOf<CommPageData>()}";
            case "tcr":
                return $"tcr {f[1]} {X(W.A64TCRForBits((uint)U(f[1])))}";
            case "ex64" or "exa64":
            {
                byte[] hex = Convert.FromHexString(f[1]);
                int len = (int)U(f[2]);
                byte[] buf = new byte[len];
                hex.AsSpan(0, Math.Min(hex.Length, len)).CopyTo(buf);
                Exception? err = f[0] == "ex64" ? W.DecodeExitX64(buf, out ExitInfo e) : W.DecodeExitA64(buf, out e);
                return $"{f[0]} {f[1]} {f[2]} {Exit(e, err)}";
            }
            case "cx86":
            {
                Exception? err = W.ClassifyX86(U(f[1]), U(f[2]), U(f[3]), U(f[4]), out Trap t);
                return $"cx86 {f[1]} {f[2]} {f[3]} {f[4]} {Trap(t, err)}";
            }
            case "ca64":
            {
                Exception? err = W.ClassifyA64(U(f[1]), U(f[2]), U(f[3]), U(f[4]), U(f[5]), out Trap t);
                return $"ca64 {f[1]} {f[2]} {f[3]} {f[4]} {f[5]} {Trap(t, err)}";
            }
            case "emu":
            {
                using Gvx.Interop.HostBuffer page = Gvx.Interop.HostBuffer.Allocate(4096);
                page.Span(0, 4096).Clear();
                CommPage c = new(page.Address);
                c.D.Vector = U(f[1]);
                c.D.ESR = U(f[2]);
                IDRegisters ids = HV.DefaultIDRegisters();
                bool ok = W.EmulateA64SysReg(c, in ids);
                ulong rt = (U(f[2]) >> 5) & 31;
                ulong val = rt < 31 ? c.D.Regs[(int)rt] : 0;
                return $"emu {f[1]} {f[2]} {B(ok)} {X(val)}";
            }
            case "xlayout":
            {
                XsaveLayout l = new();
                foreach (string part in f[2].Split(','))
                {
                    string[] a = part.Split(':');
                    l[(int)U(a[0])] = new XsaveArea((uint)U(a[1]), (uint)U(a[2]), a[3] == "1", a[4] == "1");
                }
                s_layouts[f[1]] = l;
                return line;
            }
            case "sgv":
            {
                GuestVector v = W.SelectGuestVector(U(f[2]), s_layouts[f[1]], (int)U(f[3]));
                return $"sgv {f[1]} {f[2]} {f[3]} {X(v.XsaveFeatures)} {X(v.ClearProcFeatures)} {X(v.Xcr0)} {v.ImageSize}";
            }
            case "ss":
                return $"ss {f[1]} {f[2]} {s_layouts[f[1]].StandardSize(U(f[2]))}";
            case "co":
            {
                ulong bv = U(f[2]);
                uint[] offs = new uint[W.XsaveComponents];
                Exception? err = s_layouts[f[1]].CompactedOffsets(bv, offs, out int end);
                List<string> os = [];
                for (int j = 2; j < W.XsaveComponents; j++)
                {
                    if ((bv & (1UL << j)) != 0 && err is null)
                    {
                        os.Add(D(offs[j]));
                    }
                }
                return $"co {f[1]} {f[2]} {end} {string.Join(',', os)} {Q(err)}";
            }
            case "mf":
                return $"mf {f[1]} {f[2]} {X(W.MissingFeatures(U(f[1]), U(f[2])))}";
            case "hf":
                return $"hf {f[1]} {f[2]} {string.Join(',', W.HiddenFeatures(U(f[1]), U(f[2])).Select(x => D((long)x)))}";
            case "s2c" or "c2s":
                return FpLine(f);
            case "a64fp":
            {
                int n = (int)U(f[1]);
                byte[] img = new byte[n];
                Fill(img, (byte)U(f[2]), (byte)U(f[3]));
                RegBatch b = new(W.RegBatchCap);
                Exception? err = W.A64FPToRegs(b, img);
                byte[] vals = b.ViewValues.ToArray();
                int count = b.N;
                byte[] outImg = new byte[n];
                Exception? err2 = W.A64FPFromRegs(outImg, b, 0);
                return $"a64fp {f[1]} {f[2]} {f[3]} {Q(err)} {count} {Sha(vals)} {Q(err2)} {Sha(outImg)}";
            }
            case "rb":
                return $"rb {f[1]} {RegBatchOps(f[1])}";
            case "seg":
            {
                ushort sel = (ushort)U(f[1]);
                bool ok1 = W.X64UserCSValue(sel, out SegmentValue cs);
                bool ok2 = W.X64UserDataValue(sel, 0x1234000, out SegmentValue ds);
                return $"seg {f[1]} {B(ok1)} {X(cs.Base)} {X(cs.Limit)} {X(cs.Selector)} {X(cs.Attr)} {B(ok2)} {X(ds.Base)} {X(ds.Limit)} {X(ds.Selector)} {X(ds.Attr)}";
            }
            case "flags":
            {
                ulong v = U(f[1]);
                return $"flags {f[1]} {X(W.X64UserFlags(v))} {B(W.X64UserRIPValid(v))} {B(W.IsCanonicalX64(v))}";
            }
            case "gpabits":
            {
                uint c = (uint)U(f[1]), cpu = (uint)U(f[2]);
                return $"gpabits {f[1]} {f[2]} {W.SelectGPABits(false, c, cpu)} {W.SelectGPABits(true, c, cpu)}";
            }
            case "host":
            {
                HostFeatures hf = new(f[1] == "1", f[2] == "1", (uint)U(f[3]), (uint)U(f[4]), 40, U(f[5]), false);
                return $"host {f[1]} {f[2]} {f[3]} {f[4]} {f[5]} {Q(W.CheckHost(false, hf))} {Q(W.CheckHost(true, hf))}";
            }
            case "pagesize":
                return $"pagesize {f[1]} {Q(W.CheckPageSize(U(f[1])))}";
            case "pflags":
                return $"pflags {W.PartitionFlags(false)} {W.PartitionFlags(true)}";
            case "gpa":
                return GpaLine(f[1]);
            default:
                throw new InvalidDataException("unknown golden line: " + line);
        }
    }

    private static string FpLine(string[] f)
    {
        XsaveLayout l = s_layouts[f[1]];
        ulong xcr0 = U(f[2]), xcomp = U(f[3]);
        int srcLen = (int)U(f[4]), dstLen = (int)U(f[5]);
        byte fa = (byte)U(f[6]), fb = (byte)U(f[7]), ga = (byte)U(f[8]), gb = (byte)U(f[9]);
        ulong xbv = U(f[10]);
        uint mask = (uint)U(f[11]);
        ulong compacted = f[12] == "1" ? 1UL << 63 : 0;
        byte[] src = new byte[Math.Max(srcLen, 0)];
        Fill(src, fa, fb);
        if (src.Length >= W.XsaveHeaderEnd)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(src.AsSpan(W.XsaveOffXstateBV), xbv);
            BinaryPrimitives.WriteUInt64LittleEndian(src.AsSpan(W.XsaveOffXcompBV), xcomp | compacted);
            BinaryPrimitives.WriteUInt32LittleEndian(src.AsSpan(W.FxOffMXCSRMask), mask);
        }
        byte[] dst = new byte[dstLen];
        Fill(dst, ga, gb);
        if (dst.Length >= W.XsaveHeaderEnd)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(dst.AsSpan(W.XsaveOffXstateBV), xbv ^ 0x5);
        }
        string head = string.Join(' ', f[..13]);
        if (f[0] == "s2c")
        {
            Exception? err = W.X86StandardFromCompacted(dst, src, xcr0, l);
            return $"{head} {Q(err)} {Sha(dst)}";
        }
        Exception? err2 = W.X86CompactedFromStandard(src, dst, xcr0, l);
        return $"{head} {Q(err2)} {Sha(src)}";
    }

    private static string RegBatchOps(string ops)
    {
        RegBatch b = new(8);
        try
        {
            foreach (string op in ops.Split(';', StringSplitOptions.RemoveEmptyEntries))
            {
                string[] a = op[1..].Split(':');
                uint name = a.Length > 0 && a[0].Length > 0 ? (uint)U(a[0]) : 0;
                switch (op[0])
                {
                    case 'w':
                        b.Want(name);
                        break;
                    case 'a':
                        b.Add64(name, U(a[1]));
                        break;
                    case 'q':
                        b.Add128(name, U(a[1]), U(a[2]));
                        break;
                    case 's':
                        b.AddSegment(name, new SegmentValue(U(a[1]), (uint)U(a[2]), (ushort)U(a[3]), (ushort)U(a[4])));
                        break;
                    case 't':
                        b.AddTable(name, U(a[1]), (ushort)U(a[2]));
                        break;
                    case 'r':
                        b.Remove(name);
                        break;
                    case 'z':
                        b.Reset();
                        break;
                }
            }
        }
        catch (InvalidOperationException e)
        {
            return "panic " + GoText.Quote(e.Message);
        }
        SegmentValue seg = b.N > 0 ? b.Segment(0) : default;
        return $"{string.Join(',', b.ViewNames.ToArray())} {Convert.ToHexStringLower(b.ViewValues)} {seg.Base}:{seg.Limit}:{seg.Selector}:{seg.Attr}";
    }

    private static string GpaLine(string opsField)
    {
        GpaAllocator a = new(W.GpaWindowBase, W.GpaWindowBase + 64 * (ulong)W.PageSize);
        List<string> ops = [];
        foreach (string op in opsField.Split(','))
        {
            if (op[0] == 'p')
            {
                Exception? err = a.AllocPage(out ulong g);
                ops.Add($"p={X(g)}/{B(err is not null)}");
            }
            else
            {
                string[] nal = op[1..op.IndexOf('=')].Split(':');
                int n = (int)U(nal[0]), al = (int)U(nal[1]);
                Exception? err = a.AllocRunAligned(n, al, out ulong g);
                ops.Add($"r{n}:{al}={X(g)}/{B(err is not null)}");
            }
        }
        (ulong next, ulong[] free) = a.StateForTest();
        return $"gpa {string.Join(',', ops)} next={X(next)} free={free.Length}";
    }

    [Fact]
    public void EngineMatchesGo()
    {
        string[] lines = Golden.Lines("whpx", "whpx.txt");
        Dictionary<string, string> want = [];
        string? name = null;
        StringBuilder sb = new();
        foreach (string line in lines)
        {
            if (line.StartsWith("scenario ", StringComparison.Ordinal))
            {
                if (name is not null)
                {
                    want[name] = sb.ToString();
                }
                name = line[9..];
                sb.Clear();
                continue;
            }
            if (name is not null)
            {
                sb.Append(line).Append('\n');
            }
        }
        want[name!] = sb.ToString();
        Assert.Equal(13, want.Count);
        foreach ((string scenario, string text) in want)
        {
            string got = WhpxEmScenarios.Run(scenario);
            AssertLog(scenario, text, got);
        }
    }

    private static void AssertLog(string scenario, string want, string got)
    {
        string[] w = want.Split('\n');
        string[] g = got.Split('\n');
        for (int i = 0; i < Math.Min(w.Length, g.Length); i++)
        {
            Assert.True(w[i] == g[i], $"scenario {scenario} line {i}:\nwant {w[i]}\ngot  {g[i]}");
        }
        Assert.True(w.Length == g.Length, $"scenario {scenario}: {g.Length} lines, want {w.Length}");
    }
}
