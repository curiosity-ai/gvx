// Port of pkg/sentry/platform/systrap/stubcode_arm64_xplat.go: the arm64
// spill routine of the Windows fast path, generated in code, and the slots
// that a patched `svc #0` and `mrs xN, tpidr_el0` enter.

using System.Buffers.Binary;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;
using L = Gvx.Sentry.Platform.Systrap.WinLayout;
using LA = Gvx.Sentry.Platform.Systrap.WinLayoutArm64;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>The changes of a spill routine for a measurement (Go: spillOptions).</summary>
public readonly record struct SpillOptions(bool NoVector = false, bool AlwaysRestore = false);

/// <summary>The generated spill routine and the offset of its cold exit (Go: winSpillCode).</summary>
public sealed record WinSpillCode(byte[] Code, int ColdExit);

/// <summary>The arm64 stub code generator (Go: stubcode_arm64_xplat.go).</summary>
public static class StubCodeArm64
{
    public const uint MRSNZCV = 0xd53b4200;
    public const uint MSRNZCV = 0xd51b4200;
    public const uint MRSCNTVCT = 0xd53be040;
    public const uint DMBISH = 0xd5033bbf;
    public const uint YIELD = 0xd503203f;

    public const uint CondHS = 2;
    public const uint CondLO = 3;
    public const uint CondEQ = 0;

    public const uint SP = 31;
    public const uint XZR = 31;

    /// <summary>The BRK immediate of a cold resume (Go: brkFastExit).</summary>
    public const ushort BrkFastExit = 0x5c5;

    /// <summary>The size of the slot that replaces `mrs xN, tpidr_el0` (Go: winTLSSlotSize).</summary>
    public const int WinTLSSlotSize = PatcherArm64.LoadSlotSize;

    public static uint LdarW(uint rt, uint rn) => 0x88dffc00 | (rn << 5) | rt;

    public static uint StlrW(uint rt, uint rn) => 0x889ffc00 | (rn << 5) | rt;

    public static uint MovFromSP(uint rd) => 0x91000000 | (SP << 5) | rd;

    public static uint MovToSP(uint rn) => 0x91000000 | (rn << 5) | SP;

    public static uint AddSPShifted(uint rn, uint imm) => 0x91400000 | (imm << 10) | (rn << 5) | SP;

    public static uint CmpW(uint rn, uint imm) => 0x7100001f | (imm << 10) | (rn << 5);

    public static uint AddX(uint rd, uint rn, uint rm) => 0x8b000000 | (rm << 16) | (rn << 5) | rd;

    public static uint CmpX(uint rn, uint rm) => 0xeb00001f | (rm << 16) | (rn << 5);

    /// <summary>STUR Xt, [Xn, #off] with an unscaled signed offset.</summary>
    public static uint SturX(uint rt, uint rn, int off) => 0xf8000000 | (((uint)off & 0x1ff) << 12) | (rn << 5) | rt;

    /// <summary>LDUR Xt, [Xn, #off] with an unscaled signed offset.</summary>
    public static uint LdurX(uint rt, uint rn, int off) => 0xf8400000 | (((uint)off & 0x1ff) << 12) | (rn << 5) | rt;

    // a64Asm collects words and resolves branches to labels.
    private sealed class Asm
    {
        public readonly List<uint> Words = [];
        private readonly Dictionary<string, int> _labels = [];
        private readonly List<(int At, string Label)> _fixes = [];

        public void Emit(params ReadOnlySpan<uint> w) => Words.AddRange(w);

        public void Label(string name) => _labels[name] = Words.Count;

        public void CbzW(uint rt, string label)
        {
            _fixes.Add((Words.Count, label));
            Emit(0x34000000 | rt);
        }

        public void CbnzW(uint rt, string label)
        {
            _fixes.Add((Words.Count, label));
            Emit(0x35000000 | rt);
        }

        public void BCond(uint cond, string label)
        {
            _fixes.Add((Words.Count, label));
            Emit(0x54000000 | cond);
        }

        public byte[] Finish()
        {
            foreach (var (at, label) in _fixes)
            {
                if (!_labels.TryGetValue(label, out int to))
                {
                    throw new InvalidOperationException($"undefined label {GoText.Quote(label)}");
                }
                int delta = to - at;
                if (delta < -(1 << 18) || delta >= 1 << 18)
                {
                    throw new InvalidOperationException($"branch to {GoText.Quote(label)} is out of range");
                }
                Words[at] |= ((uint)delta & 0x7ffff) << 5;
            }
            var o = new byte[4 * Words.Count];
            for (int i = 0; i < Words.Count; i++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(o.AsSpan(4 * i), Words[i]);
            }
            return o;
        }
    }

    /// <summary>The instructions that store V0 to V31, FPSR, and FPCR in the sysmsg at base (Go: saveVector).</summary>
    public static List<uint> SaveVector(int @base)
    {
        var w = new List<uint>();
        for (int i = 0; i < 32; i += 2)
        {
            w.Add(HV.STPQ(@base, i, i + 1, LA.OffVec + (16 * i)));
        }
        w.Add(HV.MRS(0, HV.SysRegFPSR));
        w.Add(HV.STRX(@base, 0, LA.OffFpsr));
        w.Add(HV.MRS(0, HV.SysRegFPCR));
        w.Add(HV.STRX(@base, 0, LA.OffFpcr));
        return w;
    }

    /// <summary>The instructions that load V0 to V31, FPSR, and FPCR from the sysmsg at base (Go: restoreVector).</summary>
    public static List<uint> RestoreVector(int @base)
    {
        var w = new List<uint>();
        for (int i = 0; i < 32; i += 2)
        {
            w.Add(HV.LDPQ(@base, i, i + 1, LA.OffVec + (16 * i)));
        }
        w.Add(HV.LDRX(@base, 0, LA.OffFpsr));
        w.Add(HV.MSR(HV.SysRegFPSR, 0));
        w.Add(HV.LDRX(@base, 0, LA.OffFpcr));
        w.Add(HV.MSR(HV.SysRegFPCR, 0));
        return w;
    }

    /// <summary>
    /// The instructions that load the flags and the registers that both
    /// resumes load the same way (Go: restoreCommon).
    /// </summary>
    public static List<uint> RestoreCommon(int @base)
    {
        var w = new List<uint>
        {
            HV.LDRX(@base, 0, LA.OffNZCV),
            MSRNZCV | 0,
        };
        for (int i = 2; i < 16; i += 2)
        {
            w.Add(HV.LDPX(@base, i, i + 1, LA.OffX + (8 * i)));
        }
        w.Add(HV.LDRX(@base, 18, LA.OffX + (8 * 18)));
        for (int i = 20; i < 30; i += 2)
        {
            w.Add(HV.LDPX(@base, i, i + 1, LA.OffX + (8 * i)));
        }
        w.Add(HV.LDRX(@base, 30, LA.OffX + (8 * 30)));
        return w;
    }

    /// <summary>Generates the spill routine (Go: buildSpill).</summary>
    public static WinSpillCode BuildSpill() => BuildSpillWith(default);

    /// <summary>Generates the spill routine with the changes of opts (Go: buildSpillWith).</summary>
    public static WinSpillCode BuildSpillWith(SpillOptions opts)
    {
        var a = new Asm();
        const int @base = 19;
        const uint cnt = 20;
        const uint flag = 21;
        const int tmp = 9;
        // The real TPIDR_EL0 of the thread holds the address of its sysmsg.
        a.Emit(PatcherArm64.MRSTPIDR | 16);
        // Save x0 to x15, then the guest x16 and x17 from the sysmsg scratch words.
        for (int i = 0; i < 16; i += 2)
        {
            a.Emit(HV.STPX(16, i, i + 1, LA.OffX + (8 * i)));
        }
        a.Emit(
            HV.LDPX(16, 0, 1, LA.OffScratch),
            HV.STPX(16, 0, 1, LA.OffX + (8 * 16)));
        for (int i = 18; i < 30; i += 2)
        {
            a.Emit(HV.STPX(16, i, i + 1, LA.OffX + (8 * i)));
        }
        if (!opts.NoVector)
        {
            a.Emit([.. SaveVector(16)]);
        }
        a.Emit(
            HV.MOVZW(flag, 0),
            HV.STRX(16, 30, LA.OffX + (8 * 30)),
            MovFromSP(0),
            HV.STRX(16, 0, LA.OffSP),
            MRSNZCV | 0,
            HV.STRX(16, 0, LA.OffNZCV),
            HV.STRX(16, 17, L.OffTail),
            // Switch to the stack of the stub and keep the base in x19.
            HV.MOVReg(@base, 16),
            AddSPShifted(@base, L.ThreadMapSize >> 12),
            // Publish Trapped, then wake a sleeping Sentry.
            HV.MOVZW(0, (ushort)L.StateTrapped),
            StlrW(0, @base),
            DMBISH,
            HV.LDRW(@base, 0, L.OffSentryWaiter));
        a.CbzW(0, "spin");
        a.Emit(
            HV.LDRX(@base, 0, L.OffGuestEvent),
            HV.MOVZ(1, 0),
            HV.LDRX(@base, tmp, L.OffNtSetEvent),
            HV.MOVZW(flag, 1),
            HV.BLR(tmp));
        // Spin for SpinTicks ticks of CNTVCT_EL0. x20 holds the end of the window.
        a.Label("spin");
        a.Emit(
            MRSCNTVCT | 1,
            HV.LDRX(@base, 2, L.OffSpinTicks),
            AddX(cnt, 1, 2));
        a.Label("poll");
        a.Emit(
            LdarW(0, @base),
            CmpW(0, L.StateRunHot));
        a.BCond(CondHS, "run");
        a.Emit(HV.LDRW(@base, 0, LA.OffSleepHint));
        a.CbnzW(0, "sleep");
        a.Emit(
            YIELD,
            MRSCNTVCT | 1,
            CmpX(1, cnt));
        a.BCond(CondLO, "poll");
        // Sleep until the Sentry sets HostEvent.
        a.Label("sleep");
        a.Emit(
            HV.STRW(@base, XZR, LA.OffSleepHint),
            HV.MOVZW(0, 1),
            HV.STRW(@base, 0, L.OffStubWaiter),
            DMBISH,
            LdarW(0, @base),
            CmpW(0, L.StateRunHot));
        a.BCond(CondHS, "runclear");
        a.Emit(
            HV.LDRX(@base, 0, L.OffHostEvent),
            HV.MOVZW(1, 0),
            HV.MOVZ(2, 0),
            HV.LDRX(@base, tmp, L.OffNtWait),
            HV.MOVZW(flag, 1),
            HV.BLR(tmp),
            LdarW(0, @base),
            CmpW(0, L.StateRunHot));
        a.BCond(CondLO, "sleep");
        a.Label("runclear");
        a.Emit(HV.STRW(@base, XZR, L.OffStubWaiter));
        a.Label("run");
        a.Emit(CmpW(0, L.StateRunCold));
        a.BCond(CondEQ, "cold");

        // Hot resume.
        a.Emit(
            HV.LDPX(@base, 0, 1, LA.OffX + (8 * 16)),
            HV.STPX(@base, 0, 1, LA.OffScratch),
            HV.LDRX(@base, 0, LA.OffX + (8 * 18)),
            HV.STRX(@base, 0, LA.OffX18));
        if (opts.NoVector)
        {
        }
        else if (opts.AlwaysRestore)
        {
            a.Emit([.. RestoreVector(@base)]);
            a.Emit(HV.STRW(@base, XZR, L.OffFPDirty));
        }
        else
        {
            a.CbnzW(flag, "hotload");
            a.Emit(HV.LDRW(@base, 0, L.OffFPDirty));
            a.CbzW(0, "hotskip");
            a.Label("hotload");
            a.Emit([.. RestoreVector(@base)]);
            a.Emit(HV.STRW(@base, XZR, L.OffFPDirty));
            a.Label("hotskip");
        }
        a.Emit([.. RestoreCommon(@base)]);
        a.Emit(
            HV.LDRX(@base, 17, L.OffTail),
            HV.LDRX(@base, 16, LA.OffSP),
            MovToSP(16),
            HV.LDPX(@base, 0, 1, LA.OffX),
            HV.LDRX(@base, @base, LA.OffX + (8 * @base)),
            HV.BR(17));

        // Cold resume.
        a.Label("cold");
        if (!opts.NoVector)
        {
            a.Emit([.. RestoreVector(@base)]);
            a.Emit(HV.STRW(@base, XZR, L.OffFPDirty));
        }
        a.Emit([.. RestoreCommon(@base)]);
        a.Emit(
            HV.LDPX(@base, 16, 17, LA.OffX + (8 * 16)),
            HV.LDRX(@base, 0, LA.OffSP),
            MovToSP(0),
            HV.LDPX(@base, 0, 1, LA.OffX),
            HV.LDRX(@base, @base, LA.OffX + (8 * @base)));
        int coldBrk = a.Words.Count * 4;
        a.Emit(HV.BRK(BrkFastExit));
        return new WinSpillCode(a.Finish(), coldBrk);
    }

    /// <summary>Encodes the trap slot for a patched `svc #0` at site (Go: encodeWinSlot).</summary>
    public static void EncodeWinSlot(Span<byte> buf, ulong slotVA, ulong site, ulong spill)
    {
        ReadOnlySpan<uint> save =
        [
            SturX(18, SP, -LA.SlotSpillOffset),
            PatcherArm64.MRSTPIDR | 18,
            HV.STPX(18, 16, 17, LA.OffScratch),
            LdurX(16, SP, -LA.SlotSpillOffset),
            HV.STRX(18, 16, LA.OffX18),
            HV.MOVReg(18, 16),
        ];
        ReadOnlySpan<uint> restore =
        [
            PatcherArm64.MRSTPIDR | 18,
            HV.LDPX(18, 16, 17, LA.OffScratch),
            HV.LDRX(18, 18, LA.OffX18),
        ];
        PatcherArm64.EncodeTrapSysmsgSlot(buf, slotVA, LA.SiteReturn(site), spill, save, restore);
    }

    /// <summary>Writes the slot that replaces `mrs xN, tpidr_el0` at site (Go: encodeWinTLSSlot).</summary>
    public static void EncodeWinTLSSlot(Span<byte> buf, ulong slotVA, ulong site, byte reg) =>
        PatcherArm64.EncodeLoadSysmsgSlot(buf, slotVA, LA.SiteReturn(site), reg, PatcherArm64.MRSTPIDR, false, L.OffTLS);

    /// <summary>The guest code of Probe: calls system call 5 calls times, then 6 (Go: probeProgram).</summary>
    public static byte[] ProbeProgram(int calls)
    {
        ReadOnlySpan<uint> words =
        [
            HV.MOVZ(1, (ushort)calls), HV.MOVZ(8, 5),
            PatcherArm64.SVC0, 0xf1000400 | (1 << 5) | 1, 0x54ffffc1, // svc; subs x1, x1, #1; b.ne -8
            HV.MOVZ(8, 6), PatcherArm64.SVC0,
        ];
        var code = new byte[4 * words.Length];
        for (int i = 0; i < words.Length; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(code.AsSpan(4 * i), words[i]);
        }
        return code;
    }
}
