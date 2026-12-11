// Replays tests/golden/systrapwin (oracle/golden_systrapwin.go with the
// emitters oracle/systrapshadow/emit_systrapwin_*.go) for the pure logic of
// the Windows and macOS host files of pkg/sentry/platform/systrap:
// segmem_emul_amd64_xplat.go, hostctx_*.go, the register copies of
// winsysmsg_*_xplat.go, the helpers of arch_windows_*.go, and the
// bookkeeping of nt, debug, spin, fastpath, alias, residency, and section.

using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform.Systrap;
using Gvx.Sentry.Platform.Systrap.Windows;
using Gvx.X86asm;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using Arm64Context = Gvx.Sentry.Arch.Arm64.Context64;
using Amd64Fpu = Gvx.Sentry.Arch.Fpu.Amd64.State;
using Arm64Fpu = Gvx.Sentry.Arch.Fpu.Arm64.State;

namespace Gvx.Tests;

public sealed class SystrapWinGoldenTests
{
    private static int B(bool b) => b ? 1 : 0;

    private static ulong H(string s) => s.Length == 0 ? 0 : ulong.Parse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    private static byte[] Hex(string s) => Convert.FromHexString(s);

    private static string X(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    private static string Xu(ulong v) => v.ToString("x", CultureInfo.InvariantCulture);

    private static void Same(List<string> got, string[] want, string what)
    {
        for (int i = 0; i < Math.Min(got.Count, want.Length); i++)
        {
            if (got[i] != want[i])
            {
                Assert.Fail($"{what}: line {i + 1}\nwant {want[i]}\ngot  {got[i]}");
            }
        }
        Assert.Equal(want.Length, got.Count);
    }

    // ---- The guest memory model of emit_systrapwin_amd.go ----

    private static byte MemByte(ulong a) => (byte)((a * 0x9E3779B97F4A7C15) >> 56);

    private static bool MemOK(ulong a, int n, ulong mod, ulong bad)
    {
        for (int i = 0; i < n; i++)
        {
            if (((a + (ulong)i) >> 12) % mod == bad)
            {
                return false;
            }
        }
        return true;
    }

    private sealed class MemLog
    {
        public readonly List<string> Writes = [];

        public bool Read(ulong a, Span<byte> buf)
        {
            if (!MemOK(a, buf.Length, 5, 3))
            {
                return false;
            }
            for (int i = 0; i < buf.Length; i++)
            {
                buf[i] = MemByte(a + (ulong)i);
            }
            return true;
        }

        public bool Write(ulong a, ReadOnlySpan<byte> buf)
        {
            if (!MemOK(a, buf.Length, 7, 2))
            {
                Writes.Add("x" + Xu(a));
                return false;
            }
            Writes.Add(Xu(a) + ":" + X(buf));
            return true;
        }
    }

    private static string Regs(ReadOnlySpan<ulong> r)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < r.Length; i++)
        {
            if (i > 0)
            {
                sb.Append(',');
            }
            sb.Append(Xu(r[i]));
        }
        return sb.ToString();
    }

    private static string Out(SegEmulOutcome o) => $"o{B(o.Ok)}i{B(o.Illegal)}f{B(o.Fault)}a{Xu(o.FaultAddr)}w{B(o.FaultWrite)}";

    [Fact]
    public void SegmentAndGuardedEmulation()
    {
        string[] lines = Golden.Lines("systrapwin", "winamd.txt").Where(l => l.StartsWith("seg ", StringComparison.Ordinal)).ToArray();
        Assert.True(lines.Length > 1000);
        var got = new List<string>(lines.Length);
        foreach (string line in lines)
        {
            string[] f = line[..line.IndexOf('|', StringComparison.Ordinal)].Split(' ');
            byte[] code = Hex(f[1]);
            ulong pc = H(f[2]), fs = H(f[3]), gs = H(f[4]);
            bool isGS = f[5] == "1";
            uint eflags = (uint)H(f[6]);
            ulong[] regs = f[7].Split(',').Select(H).ToArray();
            var sb = new StringBuilder();
            sb.Append(CultureInfo.InvariantCulture, $"seg {X(code)} {Xu(pc)} {Xu(fs)} {Xu(gs)} {B(isGS)} {Xu(eflags)} {Regs(regs)} |");

            ulong[] r1 = (ulong[])regs.Clone();
            uint e1 = eflags;
            var m1 = new MemLog();
            SegEmulOutcome o1 = SegMemEmul.EmulateSegMemInsn(code, isGS ? Reg.GS : Reg.FS, isGS ? gs : fs, r1, ref e1, m1.Read, m1.Write);
            sb.Append(CultureInfo.InvariantCulture, $" {Out(o1)} {Xu(e1)} {Regs(r1)} W{string.Join(';', m1.Writes)} |");

            ulong[] r2 = (ulong[])regs.Clone();
            uint e2 = eflags;
            ulong next = 0;
            var m2 = new MemLog();
            SegEmulOutcome o2 = SegMemEmul.EmulateGuardedX86Insn(code, pc, fs, gs, r2, ref e2, ref next, m2.Read, m2.Write);
            sb.Append(CultureInfo.InvariantCulture, $" {Out(o2)} {Xu(e2)} {Regs(r2)} n{Xu(next)} W{string.Join(';', m2.Writes)} |");

            bool ok = SegMemEmul.PlanGuardedScratchInsn(code, pc, fs, gs, regs, out GuardedScratchPlan plan);
            sb.Append(CultureInfo.InvariantCulture, $" p{B(ok)}:{X(plan.Insn ?? [])}:{B(plan.UseScratch)}:{plan.ScratchReg}:{Xu(plan.EffAddr)}");
            if (X86Decode.Decode(code, out Inst inst) == DecodeError.None)
            {
                sb.Append(CultureInfo.InvariantCulture, $" g{SegMemEmul.GuardedMemBytes(in inst)}:{B(SegMemEmul.IsAtomicMemInsn(in inst))}");
            }
            else
            {
                sb.Append(" g-");
            }
            got.Add(sb.ToString());
        }
        Same(got, lines, "seg");
    }

    // ---- hostctx_xplat_amd64.go and winsysmsg_amd64_xplat.go ----

    private static Amd64Context Amd64Ctx(string regs, string fp)
    {
        Amd64Context ac = new Amd64Context();
        ulong[] v = regs.Split(',').Select(H).ToArray();
        ref Gvx.Abi.Amd64.PtraceRegs g = ref ac.StateData().Regs;
        g.R15 = v[0]; g.R14 = v[1]; g.R13 = v[2]; g.R12 = v[3]; g.Rbp = v[4]; g.Rbx = v[5]; g.R11 = v[6]; g.R10 = v[7];
        g.R9 = v[8]; g.R8 = v[9]; g.Rax = v[10]; g.Rcx = v[11]; g.Rdx = v[12]; g.Rsi = v[13]; g.Rdi = v[14]; g.Orig_rax = v[15];
        g.Rip = v[16]; g.Cs = v[17]; g.Eflags = v[18]; g.Rsp = v[19]; g.Ss = v[20]; g.Fs_base = v[21]; g.Gs_base = v[22];
        g.Ds = v[23]; g.Es = v[24]; g.Fs = v[25]; g.Gs = v[26];
        ac.FloatingPointData() = new Amd64Fpu(Hex(fp));
        return ac;
    }

    private static string Ptrace(Amd64Context ac)
    {
        ref Gvx.Abi.Amd64.PtraceRegs g = ref ac.StateData().Regs;
        return Regs([g.R15, g.R14, g.R13, g.R12, g.Rbp, g.Rbx, g.R11, g.R10, g.R9, g.R8, g.Rax, g.Rcx, g.Rdx, g.Rsi, g.Rdi,
            g.Orig_rax, g.Rip, g.Cs, g.Eflags, g.Rsp, g.Ss, g.Fs_base, g.Gs_base, g.Ds, g.Es, g.Fs, g.Gs]);
    }

    private static string Fp(Amd64Context ac) => X(ac.FloatingPointData().Bytes);

    [Fact]
    public void HostContextAmd64()
    {
        string[] all = Golden.Lines("systrapwin", "winamd.txt");
        string[] want = all.Where(l => l.Split(' ')[0] is "ctx" or "load" or "into" or "store").ToArray();
        var got = new List<string>();
        int i = 0;
        for (int k = 0; k < want.Length; k += 4, i++)
        {
            string[] c = want[k].Split(' ');
            bool fp = c[3] == "1";
            Amd64Context ac = Amd64Ctx(c[4], c.Length > 5 ? c[5] : "");
            var hc = new HostContextAmd64();
            Hex(c[^1]).CopyTo(hc.Buf);
            got.Add(want[k]);
            hc.LoadFrom(ac, fp);
            got.Add($"load {X(hc.Buf)} {Xu(hc.PC())} {Xu(hc.SP())} {Xu(hc.GprFlags())} {Xu(hc.GuestFlags())} {Xu(hc.FpFlags())} {Xu(hc.RegisterSum())}");
            string[] into = want[k + 2].Split(' ');
            byte[] intoBuf = Hex(into[^1]);
            // The emitter set the single-step flag, then random PC, SP, and FXSAVE bytes.
            hc.SetSingleStep(i % 2 == 0);
            hc.SetPC(BinaryPrimitives.ReadUInt64LittleEndian(intoBuf.AsSpan(Gvx.Sentry.Platform.Systrap.HostContextAmd64.OffRip)));
            hc.SetSP(BinaryPrimitives.ReadUInt64LittleEndian(intoBuf.AsSpan(Gvx.Sentry.Platform.Systrap.HostContextAmd64.OffRsp)));
            intoBuf.AsSpan(Gvx.Sentry.Platform.Systrap.HostContextAmd64.OffFlt, 512).CopyTo(hc.Buf[Gvx.Sentry.Platform.Systrap.HostContextAmd64.OffFlt..]);
            Assert.Equal(into[^1], X(hc.Buf));
            Amd64Context ac2 = Amd64Ctx(into[1], into.Length > 3 ? into[2] : "");
            got.Add(want[k + 2]);
            hc.StoreTo(ac2);
            hc.StoreFP(ac2);
            got.Add($"store {Ptrace(ac2)} {Fp(ac2)}");
        }
        Same(got, want, "hostctx amd64");
    }

    private static nint NewPage(int size, out byte[] keep)
    {
        keep = GC.AllocateArray<byte>(size, pinned: true);
        return Marshal.UnsafeAddrOfPinnedArrayElement(keep, 0);
    }

    [Fact]
    public void WinSysmsgXsave()
    {
        string[] want = Golden.Lines("systrapwin", "winamd.txt").Where(l => l.Split(' ')[0] is "xload" or "xstore" or "xstored").ToArray();
        var got = new List<string>();
        nint addr = NewPage(WinLayoutAmd64.OffXsave + WinLayoutAmd64.XsaveSize, out byte[] keep);
        var m = new WinSysmsgPage(addr);
        for (int k = 0; k < want.Length; k += 3)
        {
            string[] l = want[k].Split(' ');
            byte[] fp = Hex(l[1]);
            ulong enabled = H(l[2]);
            m.Bytes(WinLayoutAmd64.OffXsave, WinLayoutAmd64.XsaveSize).Fill(0x5a);
            WinSysmsgAmd64.LoadXsave(m, fp, enabled);
            got.Add($"xload {X(fp)} {Xu(enabled)} {X(m.Bytes(WinLayoutAmd64.OffXsave, WinLayoutAmd64.XsaveSize))}");
            string[] s = want[k + 1].Split(' ');
            Hex(s[1]).CopyTo(m.Bytes(WinLayoutAmd64.OffXsave, WinLayoutAmd64.XsaveSize));
            byte[] fp2 = Hex(s.Length > 2 ? s[2] : "");
            got.Add(want[k + 1]);
            WinSysmsgAmd64.StoreXsave(m, fp2);
            got.Add($"xstored {X(fp2)}");
        }
        GC.KeepAlive(keep);
        Same(got, want, "xsave");
    }

    [Fact]
    public void WinSysmsgRegsAmd64()
    {
        string[] want = Golden.Lines("systrapwin", "winamd.txt").Where(l => l.Split(' ')[0] is "regs" or "rload" or "rinto" or "rstore" or "trap").ToArray();
        var got = new List<string>();
        nint addr = NewPage(WinLayoutAmd64.OffXsave + WinLayoutAmd64.XsaveSize, out byte[] keep);
        var m = new WinSysmsgPage(addr);
        int i = 0;
        for (int k = 0; k < want.Length; k += 5, i++)
        {
            keep.AsSpan().Clear();
            string[] r = want[k].Split(' ');
            Amd64Context ac = Amd64Ctx(r[1], "");
            got.Add(want[k]);
            WinSysmsgAmd64.LoadFrom(m, ac);
            WinRegsAmd64 snap = WinSysmsgAmd64.Snapshot(m);
            got.Add($"rload {Regs(snap)}");
            string[] into = want[k + 2].Split(' ');
            Amd64Context ac2 = Amd64Ctx(into[1], "");
            ulong ret = H(into[2]);
            got.Add(want[k + 2]);
            WinSysmsgAmd64.StoreTo(m, ac2, ret);
            got.Add($"rstore {Ptrace(ac2)}");
            string[] t = want[k + 4].Split(' ');
            ulong site = H(t[1]);
            WinTrap trap = WinSysmsgAmd64.NewTrap(site);
            if (i % 2 == 0)
            {
                ac2.StateData().Regs.Rip = trap.Ret;
            }
            got.Add($"trap {Xu(site)} {Xu(trap.Site)} {Xu(trap.Ret)} {WinSysmsgAmd64.ResumeState(trap, ac2)}");
        }
        GC.KeepAlive(keep);
        Same(got, want, "winregs amd64");
    }

    private static List<int> Sparse(string hex)
    {
        byte[] b = Hex(hex);
        var l = new List<int>();
        for (int i = 0; i + 3 <= b.Length; i += 3)
        {
            l.Add(BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(i)));
            l.Add(b[i + 2]);
        }
        return l;
    }

    [Fact]
    public void ArchHelpersAmd64()
    {
        string[] lines = Golden.Lines("systrapwin", "winamd.txt");
        var want = new List<string>();
        var got = new List<string>();
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i];
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "internal":
                {
                    byte[] page = new byte[WinStubLayout.CodeSize];
                    WinArch.WriteInternalCodeAmd64(page);
                    want.Add(line);
                    got.Add($"internal {X(SHA256.HashData(page))} {X(page.AsSpan(0, 64))}");
                    break;
                }
                case "tramp":
                {
                    int s = int.Parse(f[1], CultureInfo.InvariantCulture);
                    want.Add(line);
                    got.Add($"tramp {s} {Xu(WinArch.TrampAddr(s))} {Xu(WinArch.GuardCodeAddr(s))}");
                    break;
                }
                case "layout":
                    want.Add(line);
                    got.Add($"layout {Xu(WinStubLayout.WinBase)} {Xu(WinStubLayout.WinLimit)} {Xu(WinStubLayout.InternalSize)} {Xu(WinStubLayout.InternalBase)} {Xu(WinStubLayout.LowBase)} {Xu(WinStubLayout.LowLimit)} {Xu(WinStubLayout.MidBase)} {Xu(WinStubLayout.MidLimit)} {Xu(WinStubLayout.HotSpotSize)} {Xu(WinStubLayout.CodeSize)}");
                    break;
                case "slots":
                    want.Add(line);
                    got.Add($"slots {WinArch.MaxSlots} {WinArch.TrampStride} {WinArch.FsRepairLimit} {WinArch.SlotBase} {WinArch.SlotStride} {WinArch.GuardCodeBase} {WinArch.GuardCodeStride} {WinArch.GuardDataBase} {WinArch.GuardDataStride}");
                    break;
                case "taken":
                    want.Add(line);
                    got.Add($"taken {GoText.Quote(new WindowTakenError(WinStubLayout.WindowMid, WinStubLayout.ErrStubDead).Message)}");
                    break;
                case "addr":
                {
                    ulong a = H(f[1]);
                    want.Add(line);
                    got.Add($"addr {Xu(a)} {B(WinArch.InGuardCode(a))} {B(WinArch.NearZeroBase(a, 0x10000))} {B(WinArch.NearZeroBase(a, 1UL << 30))}");
                    break;
                }
                case "fspre":
                {
                    byte[] b = Hex(f.Length > 1 ? f[1] : "");
                    want.Add(line);
                    got.Add($"fspre {X(b)} {B(WinArch.HasFSPrefix(b))}");
                    break;
                }
                case "gpr":
                {
                    byte reg = byte.Parse(f[1], CultureInfo.InvariantCulture);
                    Gvx.Abi.Amd64.PtraceRegs g = default;
                    WinArch.PutArchGPR(ref g, reg, 0x1000 + (ulong)reg);
                    var ac = new Amd64Context();
                    ac.StateData().Regs = g;
                    want.Add(line);
                    got.Add($"gpr {reg} {Ptrace(ac)}");
                    break;
                }
                case "edge":
                {
                    byte[] p = new byte[4096];
                    p.AsSpan().Fill(0x90);
                    List<int> sp = Sparse(lines[i + 1].Split(' ').ElementAtOrDefault(1) ?? "");
                    for (int j = 0; j < sp.Count; j += 2)
                    {
                        p[sp[j]] = (byte)sp[j + 1];
                    }
                    uint off = uint.Parse(f[4], CultureInfo.InvariantCulture), size = uint.Parse(f[5], CultureInfo.InvariantCulture);
                    want.Add(line);
                    got.Add($"edge {X(SHA256.HashData(p))} {B(WinArch.EdgeHasPatchByte(p.AsSpan(0, 15)))} {B(WinArch.CleanBoundarySafe(p))} {off} {size} {B(WinArch.SlotSeamSafeAmd64(p, off, size))}");
                    break;
                }
                case "align":
                {
                    ulong a = H(f[1]), n = H(f[2]);
                    string s = WinEngine.CheckAligned("map", a, n)?.Message ?? "<nil>";
                    want.Add(line);
                    got.Add($"align {Xu(a)} {Xu(n)} {GoText.Quote(s)} {Xu(WinEngine.BlockRound(a))} {Xu(WinEngine.AbsDiff(a, n))}");
                    break;
                }
                case "island":
                {
                    ulong site = H(f[1]), isl = H(f[3]);
                    want.Add(line);
                    got.Add($"island {Xu(site)} {Xu(WinSysmsgAmd64.NewTrap(site).Ret)} {Xu(isl)} {B(PatcherAmd64.IslandBaseSafe(site, isl))} {B(PatcherAmd64.IslandBaseSafeForPage(site & ~0xfffUL, isl))}");
                    break;
                }
                case "init":
                {
                    byte[] b = new byte[40];
                    WinArch.InitIslandBytesAmd64(b);
                    want.Add(line);
                    got.Add($"init {X(b)} {WinEngine.IslandReach} {WinEngine.IslandMinOffset}");
                    break;
                }
            }
        }
        var windows = lines.Where(l => l.StartsWith("window ", StringComparison.Ordinal)).ToArray();
        Same([.. WinStubLayout.OptionalWindows.Select(g => $"window {g.Name} {Xu(g.Base)} {Xu(g.Limit)}")], windows, "windows");
        Same(got, [.. want], "arch amd64");
    }

    // ---- winarm.txt ----

    private static Arm64Context Arm64Ctx(string regs, string fp)
    {
        Arm64Context ac = new Arm64Context();
        ulong[] v = regs.Split(',').Select(H).ToArray();
        ref Gvx.Sentry.Arch.Arm64.Registers g = ref ac.StateData().Regs;
        for (int i = 0; i < 31; i++)
        {
            g.Regs[i] = v[i];
        }
        g.Sp = v[31];
        g.Pc = v[32];
        g.Pstate = v[33];
        g.TPIDR_EL0 = v[34];
        ac.StateData().OrigR0 = v[35];
        ac.FloatingPointData() = new Arm64Fpu(Hex(fp));
        return ac;
    }

    private static string Arm(Arm64Context ac)
    {
        ref Gvx.Sentry.Arch.Arm64.Registers g = ref ac.StateData().Regs;
        var v = new List<ulong>();
        for (int i = 0; i < 31; i++)
        {
            v.Add(g.Regs[i]);
        }
        v.AddRange([g.Sp, g.Pc, g.Pstate, g.TPIDR_EL0, ac.StateData().OrigR0]);
        return Regs([.. v]) + " " + X(ac.FloatingPointData().Bytes);
    }

    private static string WinArm(WinSysmsgPage m)
    {
        WinRegsArm64 r = WinSysmsgArm64.Snapshot(m);
        return $"{Regs(r)} {X(m.Bytes(WinLayoutArm64.OffVec, 512))} {Xu(m.Load(WinLayoutArm64.OffFpsr))} {Xu(m.Load(WinLayoutArm64.OffFpcr))} {m.Header.FPDirty}";
    }

    private static void SetWinArm(WinSysmsgPage m, string[] f, int at)
    {
        ulong[] r = f[at].Split(',').Select(H).ToArray();
        for (int i = 0; i < 33; i++)
        {
            m.Word(WinLayoutArm64.OffX + (8 * i)) = r[i];
        }
        Hex(f[at + 1]).CopyTo(m.Bytes(WinLayoutArm64.OffVec, 512));
        m.Word(WinLayoutArm64.OffFpsr) = H(f[at + 2]);
        m.Word(WinLayoutArm64.OffFpcr) = H(f[at + 3]);
        m.Header.FPDirty = uint.Parse(f[at + 4], CultureInfo.InvariantCulture);
    }

    [Fact]
    public void Arm64Copies()
    {
        string[] lines = Golden.Lines("systrapwin", "winarm.txt");
        var got = new List<string>();
        int ci = 0, ri = 0;
        nint addr = NewPage(WinLayoutArm64.OffFpcr + 8, out byte[] keep);
        var m = new WinSysmsgPage(addr);
        for (int k = 0; k < lines.Length; k++)
        {
            string[] f = lines[k].Split(' ');
            switch (f[0])
            {
                case "actx":
                {
                    bool fp = f[2] == "1";
                    Arm64Context ac = Arm64Ctx(f[3], f[4]);
                    var hc = new HostContextArm64();
                    Hex(f[5]).CopyTo(hc.Buf);
                    got.Add(lines[k]);
                    hc.LoadFrom(ac, fp);
                    got.Add($"aload {X(hc.Buf)} {Xu(hc.PC())} {Xu(hc.SP())} {Xu(hc.GprFlags())} {Xu(hc.GuestFlags())} {Xu(hc.FpFlags())} {Xu(hc.Reg(ci % 31))}");
                    string[] into = lines[k + 2].Split(' ');
                    byte[] intoBuf = Hex(into[^1]);
                    hc.SetSingleStep(ci % 2 == 0);
                    Assert.Equal(BinaryPrimitives.ReadUInt32LittleEndian(intoBuf.AsSpan(HostContextArm64.OffCpsr)), hc.U32(HostContextArm64.OffCpsr));
                    intoBuf.CopyTo(hc.Buf);
                    Arm64Context ac2 = Arm64Ctx(into[1], into[2]);
                    got.Add(lines[k + 2]);
                    hc.StoreTo(ac2);
                    hc.StoreFP(ac2);
                    got.Add($"astore {Arm(ac2)}");
                    k += 3;
                    ci++;
                    break;
                }
                case "aregs":
                {
                    keep.AsSpan().Clear();
                    Arm64Context ac = Arm64Ctx(f[1], f[2]);
                    SetWinArm(m, f, 3);
                    got.Add(lines[k]);
                    WinSysmsgArm64.LoadFrom(m, ac);
                    WinSysmsgArm64.LoadVector(m, ac);
                    got.Add($"arload {WinArm(m)}");
                    string[] into = lines[k + 2].Split(' ');
                    Arm64Context ac2 = Arm64Ctx(into[1], into[2]);
                    SetWinArm(m, into, 3);
                    ulong ret = H(into[8]);
                    got.Add(lines[k + 2]);
                    WinSysmsgArm64.StoreTo(m, ac2, ret);
                    WinSysmsgArm64.StoreVector(m, ac2);
                    got.Add($"arstore {Arm(ac2)}");
                    string[] t = lines[k + 4].Split(' ');
                    ulong site = H(t[1]);
                    WinTrap trap = WinSysmsgArm64.NewTrap(site, WinSysmsgArm64.Snapshot(m)[WinRegsArm64.SP]);
                    switch (ri % 3)
                    {
                        case 0:
                            ac2.StateData().Regs.Pc = trap.Ret;
                            break;
                        case 1:
                            ac2.StateData().Regs.Pc = trap.Ret;
                            ac2.StateData().Regs.Sp = trap.Sp;
                            break;
                    }
                    got.Add($"atrap {Xu(site)} {Xu(trap.Site)} {Xu(trap.Ret)} {Xu(trap.Sp)} {WinSysmsgArm64.ResumeState(trap, ac2)}");
                    k += 4;
                    ri++;
                    break;
                }
                case "ainternal":
                {
                    byte[] page = new byte[WinStubLayout.CodeSize];
                    WinArch.WriteInternalCodeArm64(page);
                    got.Add($"ainternal {X(SHA256.HashData(page))} {X(page.AsSpan(0, 16))}");
                    break;
                }
                case "brk":
                {
                    uint imm = (uint)H(f[1]);
                    got.Add($"brk {Xu(imm)} {Xu(WinArch.BrkWord(imm))}");
                    break;
                }
                case "aconst":
                    got.Add($"aconst {Xu(WinArch.Arm64BRK)} {Xu(WinArch.Arm64ICIVAU)} {WinArch.FetchWindowArm64} {Xu(WinStubLayout.InternalBase)} {Xu(WinLayoutArm64.SiteLen)}");
                    break;
                case "aisland":
                {
                    ulong a = H(f[1]), b = H(f[2]);
                    got.Add($"aisland {Xu(a)} {Xu(b)} {B(WinArch.IslandBaseSafe(a, b, arm64: true))} {B(WinArch.IslandBaseSafeForPage(a, b, arm64: true))} {B(WinArch.SlotSeamSafe([], 0, 0, arm64: true))}");
                    break;
                }
                case "ainit":
                {
                    byte[] b = [1, 2, 3];
                    WinArch.InitIslandBytes(b, arm64: true);
                    got.Add($"ainit {X(b)}");
                    break;
                }
                default:
                    got.Add(lines[k]);
                    break;
            }
        }
        GC.KeepAlive(keep);
        Same(got, lines, "arm64");
    }

    // ---- winpure.txt ----

    private sealed class FakeOwner(int id) : IAliasOwner, IResidencyOwner
    {
        public readonly int Id = id;
        public readonly List<FrameKey> Drops = [];

        public Exception? DropExecCopy(CopyEntry e)
        {
            Drops.Add(e.Key);
            return null;
        }

        public void ResidencyAdd()
        {
        }

        public void ResidencyDone()
        {
        }

        public void ScanResidency(ulong file, FileRange fr, Span<byte> resident)
        {
        }
    }

    private static readonly double[] s_rates = [0, 2.5, 24, 3000.7];

    [Fact]
    public void PureBookkeeping()
    {
        string[] lines = Golden.Lines("systrapwin", "winpure.txt");
        var got = new List<string>();
        var alias = new AliasIndex();
        FakeOwner[] owners = [new(0), new(1), new(2)];
        var entries = new List<CopyEntry>();
        var views = new List<WriteView>();
        var residency = new ResidencyIndex();
        var mviews = new List<MemView>();
        var sections = new SectionCache();
        var refs = new List<SectionRef>();
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "consts":
                    got.Add($"consts {Xu(WinNt.DbgContinue)} {Xu(WinNt.DbgNotHandled)} {Xu(WinNt.StatusTimeout)} {Xu(WinNt.StatusAlerted)} {Xu(WinNt.StatusUserAPC)} {Xu(WinNt.StatusBreakpoint)} {Xu(WinNt.StatusSingleStep)} {Xu(WinNt.StatusAccessViol)} {Xu(WinNt.StatusInPageError)} {Xu(WinNt.ThreadAllAccess)} {Xu(WinNt.DebugAllAccess)} {WinNt.DebugRecordSize} {WinEngine.ExecRetryLimit} {WinEngine.StaleRetryLimit} {WinEngine.StoreFaultLimit} {WinEngine.StoreRepeatLimit}");
                    break;
                case "debug":
                {
                    byte[] rec = new byte[WinNt.DebugRecordSize];
                    Hex(f[1]).CopyTo(rec, 0);
                    DebugEvent ev = WinNt.ParseDebugEvent(rec);
                    StopKind k = WinDebugTrace.KindOf(ev);
                    got.Add($"debug {f[1]} {ev.State} {ev.PID} {ev.TID} {Xu(ev.Code)} {Xu(ev.Addr)} {Xu(ev.Info0)},{Xu(ev.Info1)},{Xu(ev.Info2)} {ev.FirstChance} {(int)k} {WinDebugTrace.StopKindNames[(int)k]}");
                    break;
                }
                case "spinparse":
                {
                    string env = GoUnquote(f, 1, out int next);
                    bool ok = WinSpinWindows.ParseSpinEnv(env, out double s, out double se, out string? err);
                    _ = ok;
                    got.Add($"spinparse {GoText.Quote(env)} {GoText.FormatFloatV(s)} {GoText.FormatFloatV(se)} {GoText.Quote(err ?? "<nil>")}");
                    _ = next;
                    break;
                }
                case "spin":
                {
                    string env = GoUnquote(f, 1, out int next);
                    int ri = int.Parse(f[next], CultureInfo.InvariantCulture);
                    int cpus = int.Parse(f[next + 1], CultureInfo.InvariantCulture);
                    WinSpinWindows.NewForCPUs(s_rates[ri], cpus, env, out SpinWindows w, out string? err);
                    got.Add($"spin {GoText.Quote(env)} {ri} {cpus} {w.Stub} {w.Sentry} {w.Yield} {GoText.Quote(err ?? "<nil>")}");
                    break;
                }
                case "fastpath":
                {
                    string v = GoUnquote(f, 1, out _);
                    got.Add($"fastpath {GoText.Quote(v)} {(long)WinSpinWindows.ParseFastPathMode(v)}");
                    break;
                }
                case "begin":
                {
                    FakeOwner o = owners[int.Parse(f[2], CultureInfo.InvariantCulture)];
                    var e = new CopyEntry(o, H(f[3]), new FrameKey(ulong.Parse(f[4], CultureInfo.InvariantCulture), H(f[5])));
                    entries.Add(e);
                    List<ViewHit> hits = alias.Begin(e);
                    got.Add($"begin {entries.Count - 1} {o.Id} {Xu(e.Base)} {e.Key.File} {Xu(e.Key.Off)} [{string.Join(' ', hits.Select(h => $"{((FakeOwner)h.As).Id}:{Xu(h.VA)}"))}]");
                    break;
                }
                case "install":
                {
                    int i = int.Parse(f[1], CultureInfo.InvariantCulture);
                    got.Add($"install {i} {B(alias.Install(entries[i]))}");
                    break;
                }
                case "remove":
                    alias.Remove(entries[int.Parse(f[1], CultureInfo.InvariantCulture)]);
                    got.Add(line);
                    break;
                case "invalidate":
                {
                    var key = new FrameKey(ulong.Parse(f[1], CultureInfo.InvariantCulture), H(f[2]));
                    List<int> ids = [.. alias.Invalidate(key).Select(e => entries.IndexOf(e)).Order()];
                    got.Add($"invalidate {key.File} {Xu(key.Off)} [{string.Join(' ', ids)}]");
                    break;
                }
                case "dropall":
                {
                    var key = new FrameKey(ulong.Parse(f[1], CultureInfo.InvariantCulture), H(f[2]));
                    Exception? err = alias.DropAll(key);
                    var ds = new List<string>();
                    foreach (FakeOwner o in owners)
                    {
                        ds.AddRange(o.Drops.Select(k => $"{o.Id}:{k.File}:{Xu(k.Off)}"));
                        o.Drops.Clear();
                    }
                    ds.Sort(StringComparer.Ordinal);
                    got.Add($"dropall {key.File} {Xu(key.Off)} {err?.Message ?? "<nil>"} [{string.Join(' ', ds)}]");
                    break;
                }
                case "other":
                {
                    var key = new FrameKey(ulong.Parse(f[1], CultureInfo.InvariantCulture), H(f[2]));
                    FakeOwner o = owners[int.Parse(f[3], CultureInfo.InvariantCulture)];
                    ulong va = H(f[4]);
                    got.Add($"other {key.File} {Xu(key.Off)} {o.Id} {Xu(va)} {B(alias.OtherCopy(key, o, va))}");
                    break;
                }
                case "copies":
                {
                    ulong file = ulong.Parse(f[1], CultureInfo.InvariantCulture), off = H(f[2]), len = H(f[3]);
                    var ps = alias.CopiesIn(file, off, len).Select(e => (e.Key.Off, entries.IndexOf(e))).OrderBy(p => p.Off).ThenBy(p => p.Item2);
                    got.Add($"copies {file} {Xu(off)} {Xu(len)} [{string.Join(' ', ps.Select(p => $"{{{p.Off} {p.Item2}}}"))}]");
                    break;
                }
                case "frames":
                {
                    ulong file = ulong.Parse(f[1], CultureInfo.InvariantCulture), off = H(f[2]), len = H(f[3]);
                    got.Add($"frames {file} {Xu(off)} {Xu(len)} [{string.Join(' ', alias.FramesIn(file, off, len).Select(k => $"{k.File}:{Xu(k.Off)}"))}]");
                    break;
                }
                case "addview":
                {
                    var v = new WriteView(owners[int.Parse(f[2], CultureInfo.InvariantCulture)], H(f[3]), ulong.Parse(f[4], CultureInfo.InvariantCulture), H(f[5]), H(f[6]));
                    views.Add(v);
                    alias.AddView(v);
                    got.Add(line);
                    break;
                }
                case "removeview":
                    alias.RemoveView(views[int.Parse(f[1], CultureInfo.InvariantCulture)]);
                    got.Add(line);
                    break;
                case "count":
                {
                    ulong file = ulong.Parse(f[1], CultureInfo.InvariantCulture);
                    got.Add($"count {file} {alias.CopyCount(file).Value} {alias.BucketCount}");
                    break;
                }
                case "radd" or "rreplace":
                {
                    var v = new MemView(null, null, ulong.Parse(f[2], CultureInfo.InvariantCulture), H(f[3]), H(f[4]), H(f[5]));
                    mviews.Add(v);
                    if (f[0] == "radd")
                    {
                        residency.AddView(v);
                    }
                    else
                    {
                        string ids = line[(line.IndexOf('[', StringComparison.Ordinal) + 1)..^1];
                        MemView[] rm = ids.Length == 0 ? [] : [.. ids.Split(' ').Select(s => mviews[int.Parse(s, CultureInfo.InvariantCulture)])];
                        residency.ReplaceViews(v, rm);
                    }
                    got.Add(line);
                    break;
                }
                case "rremove":
                    residency.RemoveView(mviews[int.Parse(f[1], CultureInfo.InvariantCulture)]);
                    got.Add(line);
                    break;
                case "buckets":
                {
                    var parts = residency.Buckets.OrderBy(kv => kv.Key.File).ThenBy(kv => kv.Key.N)
                        .Select(kv => $"{kv.Key.File}.{kv.Key.N}={string.Join('.', kv.Value.Select(v => mviews.IndexOf(v)))}");
                    got.Add($"buckets {string.Join(' ', parts)}");
                    break;
                }
                case "bits":
                {
                    byte[] b = Hex(f.Length > 1 ? f[1] : "");
                    got.Add($"bits {X(b)} {B(ResidencyIndex.AllResidentBitsSet(b))} {B(ResidencyIndex.AnyResidentBitSet(b))}");
                    break;
                }
                case "chunk":
                {
                    nint h = (nint)H(f[1]);
                    ulong ext = H(f[2]), bas = H(f[3]), size = H(f[4]);
                    SectionRef r = sections.ForChunk(h, ext, bas, size);
                    int idx = refs.IndexOf(r);
                    if (idx < 0)
                    {
                        refs.Add(r);
                        idx = refs.Count - 1;
                    }
                    got.Add($"chunk {Xu((ulong)h)} {Xu(ext)} {Xu(bas)} {Xu(size)} {idx} {Xu((ulong)r.H)} {r.File} {Xu(r.FileBase)} {Xu(r.Size)} {B(r.Owned)}");
                    break;
                }
                default:
                    got.Add("unknown " + line);
                    break;
            }
        }
        Same(got, lines, "pure");
    }

    // GoUnquote reads a %q string that starts at field i of a space-split line.
    private static string GoUnquote(string[] f, int i, out int next)
    {
        var sb = new StringBuilder(f[i]);
        int j = i;
        while (!(sb.Length >= 2 && sb[^1] == '"' && sb[^2] != '\\'))
        {
            j++;
            sb.Append(' ').Append(f[j]);
        }
        next = j + 1;
        string q = sb.ToString();
        return q[1..^1].Replace("\\\"", "\"", StringComparison.Ordinal).Replace("\\\\", "\\", StringComparison.Ordinal);
    }
}
