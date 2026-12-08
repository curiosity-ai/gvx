// Replays tests/golden/systrap/stubcode_amd64.txt
// (oracle/systrapshadow/emit_stub.go) for stubcode_amd64_xplat.go and the
// layout of winsysmsg_amd64_xplat.go of pkg/sentry/platform/systrap. The
// spill routine and the slots are compared byte for byte with the Go
// generator.

using System.Globalization;
using Gvx.Sentry.Platform.Systrap;
using Gvx.X86asm;

namespace Gvx.Tests;

public sealed class SystrapStubCodeGoldenTests
{
    private static int B(bool b) => b ? 1 : 0;

    private static ulong H(string s) => ulong.Parse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    private static int I(string s) => int.Parse(s, CultureInfo.InvariantCulture);

    private static string Hx(byte[]? b) => b is null ? "" : Convert.ToHexStringLower(b);

    private static string Err(Action a)
    {
        try
        {
            a();
            return "ok";
        }
        catch (ArgumentException e)
        {
            return GoText.Quote(e.Message);
        }
    }

    [Fact]
    public void StubCode()
    {
        string[] lines = Golden.Lines("systrap", "stubcode_amd64.txt");
        byte[] corpus = X86asmGoldenTests.CodeCorpus();
        var o = new List<string>();
        JmpPlanner? planner = null;
        byte[] before = [], page = [];
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "layout":
                    o.Add($"layout {WinLayoutAmd64.OffXsave + WinLayoutAmd64.XsaveSize} {WinLayout.OffRegs} {WinLayoutAmd64.OffSleepHint} {WinLayoutAmd64.OffXsave} {WinLayoutAmd64.OffRflags} {WinLayoutAmd64.OffGsMemBase} {WinLayoutAmd64.RegOffset(15)} {WinLayoutAmd64.XsaveMask:x} {WinLayoutAmd64.SiteReturn(0x1000)}");
                    break;
                case "spill":
                    {
                        WinSpillCode c = StubCodeAmd64.BuildSpillWith(new SpillOptions(f[1] == "1", f[2] == "1"));
                        o.Add($"spill {f[1]} {f[2]} ok {c.ColdExit} {Hx(c.Code)}");
                        break;
                    }
                case "probe":
                    o.Add($"probe {f[1]} {Hx(StubCodeAmd64.ProbeProgram(I(f[1])))}");
                    break;
                case "pool":
                    o.Add(line);
                    break;
                case "class":
                    {
                        byte[] insn = Convert.FromHexString(f[1]);
                        X86Decode.Decode(insn, out Inst inst);
                        o.Add($"class {f[1]} {(byte)StubCodeAmd64.ClassifyReloc(inst, insn)} {(byte)StubCodeAmd64.ClassifyBranch(inst, insn)} {B(StubCodeAmd64.NoReturnSyscallSetup(inst))}");
                        break;
                    }
                case "reloc":
                    {
                        byte[] run = Convert.FromHexString(f[1]);
                        byte[]? outb = null;
                        string err = Err(() => outb = StubCodeAmd64.RelocateInstructions(run, H(f[2]), H(f[3]), f[4] == "1"));
                        byte[]? offs = StubCodeAmd64.InsnOffsets(run);
                        o.Add($"reloc {f[1]} {f[2]} {f[3]} {f[4]} {err} {Hx(outb)} {Hx(offs)} {B(offs is not null)}");
                        break;
                    }
                case "slot":
                    {
                        byte[] run = Convert.FromHexString(f[6]);
                        byte[] buf = new byte[I(f[2])];
                        ulong slotVA = H(f[3]), site = H(f[4]), spill = H(f[5]);
                        string err = Err(() =>
                        {
                            if (f[1] == "0")
                            {
                                StubCodeAmd64.EncodeWinSlot(buf, slotVA, site, spill, run);
                            }
                            else
                            {
                                StubCodeAmd64.EncodeWinPreSlot(buf, slotVA, site, spill, run);
                            }
                        });
                        o.Add($"{string.Join(' ', f.Take(7))} {err} {Hx(buf)}");
                        break;
                    }
                case "tls":
                    {
                        byte[] buf = new byte[I(f[1])];
                        string err = Err(() => StubCodeAmd64.EncodeWinTLSBaseSlot(buf, H(f[2]), H(f[3]), I(f[4]), byte.Parse(f[5], CultureInfo.InvariantCulture), f[6] == "1", f[7] == "1"));
                        o.Add($"{string.Join(' ', f.Take(8))} {err} {Hx(buf)}");
                        break;
                    }
                case "gsmov":
                    {
                        byte[] code = Convert.FromHexString(f[1]);
                        bool ok = StubCodeAmd64.PlanGSMov(code, out GsMovPlan p);
                        byte[] buf = new byte[48];
                        ulong slotVA = H(f[8]), site = H(f[9]);
                        string err = Err(() => StubCodeAmd64.EncodeWinGSMovSlot(buf, slotVA, site, code.Length, p));
                        o.Add($"gsmov {f[1]} {B(ok)} {p.Reg} {p.Scratch} {B(p.Wide)} {B(p.Store)} {p.Disp} {f[8]} {f[9]} {err} {Hx(buf)}");
                        break;
                    }
                case "jmp":
                    {
                        byte[] pg = Convert.FromHexString(f[1]);
                        byte[] p2 = (byte[])pg.Clone();
                        string err = Err(() => StubCodeAmd64.PatchJmpSite(p2, I(f[2]), I(f[3]), H(f[4]), H(f[5])));
                        o.Add($"jmp {f[1]} {f[2]} {f[3]} {f[4]} {f[5]} {err} {SystrapPatcherGoldenTests.Diff(pg, p2)}");
                        break;
                    }
                case "rel32":
                    {
                        uint v = 0;
                        string err = Err(() => v = StubCodeAmd64.Rel32(H(f[1]), H(f[2])));
                        o.Add($"rel32 {f[1]} {f[2]} {v:x} {err}");
                        break;
                    }
                case "page":
                    o.Add(line);
                    before = Convert.FromHexString(f[1]);
                    page = Convert.FromHexString(f[2]);
                    planner = new JmpPlanner(before, page, Convert.FromHexString(f[3]));
                    break;
                case "corpus":
                    {
                        o.Add(line);
                        int[] n = [.. f.Skip(1).Select(I)];
                        before = corpus[n[0]..n[1]];
                        page = corpus[n[1]..n[2]];
                        planner = new JmpPlanner(before, page, corpus[n[2]..n[3]]);
                        break;
                    }
                case "restart":
                    o.Add(line);
                    planner!.RestartAt(I(f[1]));
                    break;
                case "site":
                    {
                        int off = I(f[1]), floor = I(f[2]);
                        int siteLen = I(f[^3]);
                        SitePlan sp = planner!.PlanSite(off, floor);
                        var (reloc, rej) = planner.Plan(off);
                        bool ok = planner.PlanBefore(off, out int start, out byte[]? pre);
                        o.Add($"site {off} {floor} {(byte)sp.Kind} {(byte)sp.Reject} {Hx(sp.Reloc)} {sp.Start} | {Hx(reloc)} {(byte)rej} | {start} {Hx(pre)} {B(ok)} | {siteLen} {B(planner.CanReplaceInPlace(off, siteLen))} {B(StubCodeAmd64.HasPrefixBefore(before, page, Math.Max(off, 0)))}");
                        break;
                    }
                case "planjmp":
                    {
                        byte[]? r = StubCodeAmd64.PlanJmpPatch([], [0x0f, 0x05, 0x48, 0x89, 0xc7, 0xc3], [], 0);
                        o.Add($"planjmp {Hx(r)} {B(r is not null)}");
                        break;
                    }
                case "reject":
                    o.Add($"reject {f[1]} {StubCodeAmd64.Name((PlanReject)byte.Parse(f[1], CultureInfo.InvariantCulture))}");
                    break;
                case "kind":
                    o.Add($"kind {f[1]} {StubCodeAmd64.Name((PlanKind)byte.Parse(f[1], CultureInfo.InvariantCulture))}");
                    break;
                default:
                    Assert.Fail(line);
                    break;
            }
        }
        GoldenAssert.Lines(lines, o);
    }
}
