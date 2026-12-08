// Port of pkg/sentry/platform/systrap/stubcode_amd64_xplat.go: the amd64
// spill routine of the Windows fast path, generated in code, the slots of
// the patched SYSCALL, RDFSBASE/RDGSBASE, and GS-segment MOV sites, the
// relocation of the instructions that a JMP overwrites, and the planner
// that decides which sites become a JMP. Go errors become
// ArgumentException with Go's message.

using System.Buffers.Binary;
using System.Text;
using Gvx.X86asm;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;
using L = Gvx.Sentry.Platform.Systrap.WinLayout;
using LA = Gvx.Sentry.Platform.Systrap.WinLayoutAmd64;
using P = Gvx.Sentry.Platform.Systrap.PatcherAmd64;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>How an instruction moves into a slot (Go: relocClass).</summary>
public enum RelocClass : byte
{
    /// <summary>The instruction cannot move.</summary>
    None,

    /// <summary>The bytes keep their meaning at another address.</summary>
    Copy,

    /// <summary>The instruction has a RIP-relative operand.</summary>
    RIP,

    /// <summary>A conditional branch, re-encoded as `0F 8x rel32`.</summary>
    Jcc,

    /// <summary>An unconditional JMP, re-encoded as `E9 rel32`.</summary>
    Jmp,
}

/// <summary>Why a SYSCALL keeps its INT3 trap (Go: planReject).</summary>
public enum PlanReject : byte
{
    OK,
    PageEdge,
    NotRelocatable,
    NoReturn,
    BranchTarget,
    Prefix,
}

/// <summary>How patchPage patches a SYSCALL site (Go: planKind).</summary>
public enum PlanKind : byte
{
    Trap,
    Post,
    Pre,
}

/// <summary>The result of planSite (Go: sitePlan).</summary>
public readonly record struct SitePlan(PlanKind Kind, PlanReject Reject, byte[]? Reloc, int Start);

/// <summary>A MOV between a register and gs:[disp32] (Go: gsMovPlan).</summary>
public readonly record struct GsMovPlan(byte Reg, byte Scratch, bool Wide, bool Store, int Disp);

/// <summary>The amd64 stub code generator (Go: stubcode_amd64_xplat.go).</summary>
public static class StubCodeAmd64
{
    public const int SlotLiteralOffset = 32;
    public const int SlotTailOffset = 40;
    public const int SlotEntryLen = 31;
    public const int PreSlotLiteralOffset = 48;
    public const int PreMaxRelocated = SlotTailOffset - SlotEntryLen;
    public const int PreSweeps = 16;
    public const int PreAgree = 12;
    public const int PreSweepBack = 40;
    public const int MaxRelocated = LA.SlotSize - SlotTailOffset - 5;
    public const int JmpLen = 5;
    public const int MinRelocated = JmpLen - 2;
    public const int JmpNeighborLen = 256;

    public const int RAX = 0, RCX = 1, RDX = 2, RBX = 3, RSP = 4, RBP = 5, RSI = 6, RDI = 7;
    public const int R8 = 8, R9 = 9, R10 = 10, R11 = 11, R12 = 12, R13 = 13, R14 = 14, R15 = 15;

    private const byte CCB = 0x2, CCAE = 0x3, CCE = 0x4, CCNE = 0x5;

    /// <summary>The names of the plan rejects (Go: planRejectNames).</summary>
    public static string Name(PlanReject r) => r switch
    {
        PlanReject.OK => "ok",
        PlanReject.PageEdge => "page edge",
        PlanReject.NotRelocatable => "not relocatable",
        PlanReject.NoReturn => "no-return call",
        PlanReject.BranchTarget => "branch target",
        _ => "prefix",
    };

    /// <summary>The names of the plan kinds (Go: planKind.String).</summary>
    public static string Name(PlanKind k) => k switch
    {
        PlanKind.Trap => "trap",
        PlanKind.Post => "post",
        _ => "pre",
    };

    private static string Hex(ulong v) => PatcherArm64.Hex(v);

    private static string Bytes(ReadOnlySpan<byte> b)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < b.Length; i++)
        {
            if (i > 0)
            {
                sb.Append(' ');
            }
            sb.Append(b[i].ToString("x2"));
        }
        return sb.ToString();
    }

    // x86Asm collects bytes and resolves jumps to labels.
    private sealed class Asm
    {
        public readonly List<byte> B = [];
        private readonly Dictionary<string, int> _labels = [];
        private readonly List<(int At, int Size, string Label)> _fixes = [];

        public void Emit(params ReadOnlySpan<byte> b) => B.AddRange(b);

        public void Imm32(uint v)
        {
            Span<byte> d = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(d, v);
            B.AddRange(d);
        }

        public void Label(string name) => _labels[name] = B.Count;

        public void MemOp(bool w, ReadOnlySpan<byte> op, int reg, int @base, int disp)
        {
            byte r = Rex(w, reg, @base);
            if (r != 0x40)
            {
                Emit(r);
            }
            Emit(op);
            Emit((byte)(0x80 | ((reg & 7) << 3) | (@base & 7)));
            if ((@base & 7) == 4)
            {
                Emit(0x24);
            }
            Imm32((uint)disp);
        }

        public void MovLoad(int reg, int @base, int disp) => MemOp(true, [0x8B], reg, @base, disp);

        public void MovStore(int @base, int disp, int reg) => MemOp(true, [0x89], reg, @base, disp);

        public void MovLoad32(int reg, int @base, int disp) => MemOp(false, [0x8B], reg, @base, disp);

        public void MovStore32(int @base, int disp, int reg) => MemOp(false, [0x89], reg, @base, disp);

        public void MovStoreImm32(int @base, int disp, uint v)
        {
            MemOp(false, [0xC7], 0, @base, disp);
            Imm32(v);
        }

        public void CmpMemImm8(int @base, int disp, sbyte v)
        {
            MemOp(false, [0x83], 7, @base, disp);
            Emit((byte)v);
        }

        public void PushMem(int @base, int disp) => MemOp(false, [0xFF], 6, @base, disp);

        public void PopMem(int @base, int disp) => MemOp(false, [0x8F], 0, @base, disp);

        public void CallMem(int @base, int disp) => MemOp(false, [0xFF], 2, @base, disp);

        public void LeaBase(int reg, int @base, int disp) => MemOp(true, [0x8D], reg, @base, disp);

        public void LoadXsaveMask()
        {
            Emit(0xB8);
            Imm32(LA.XsaveMask);
            Emit(0x31, 0xD2);
        }

        public void Xsave64(int @base, int disp) => MemOp(true, [0x0F, 0xAE], 4, @base, disp);

        public void Xrstor64(int @base, int disp) => MemOp(true, [0x0F, 0xAE], 5, @base, disp);

        public void MovLoadGS(int reg, uint abs) => HV.AppendMovFromGS(B, reg, abs);

        public void MovStoreGS(uint abs, int reg) => HV.AppendMovToGS(B, reg, abs);

        public void JmpGS(uint abs)
        {
            Emit(0x65, 0xFF, 0x24, 0x25);
            Imm32(abs);
        }

        public void Rdtsc()
        {
            Emit(0x0F, 0x31);
            Emit(0x48, 0xC1, 0xE2, 0x20);
            Emit(0x48, 0x09, 0xD0);
        }

        public void MovRegReg(int dst, int src) => Emit(Rex(true, src, dst), 0x89, (byte)(0xC0 | ((src & 7) << 3) | (dst & 7)));

        public void Jcc8(byte cc, string label)
        {
            Emit((byte)(0x70 | cc));
            _fixes.Add((B.Count, 1, label));
            Emit(0);
        }

        public void Jcc32(byte cc, string label)
        {
            Emit(0x0F, (byte)(0x80 | cc));
            _fixes.Add((B.Count, 4, label));
            Imm32(0);
        }

        // slotEntry emits the entry code of a slot at the current position.
        public void SlotEntry(int tailOffset, int literalOffset)
        {
            int at = B.Count;
            MovStoreGS(L.TEBScratchA, RAX);
            // lea rax, [rip+tail]: the instruction ends 16 bytes after the entry start.
            Emit(0x48, 0x8D, 0x05);
            Imm32((uint)(tailOffset - (at + 16)));
            MovStoreGS(L.TEBScratchB, RAX);
            // jmp [rip+literal]: the instruction ends at the end of the entry code.
            Emit(0xFF, 0x25);
            Imm32((uint)(literalOffset - (at + SlotEntryLen)));
        }

        public byte[] Finish()
        {
            foreach (var (at, size, label) in _fixes)
            {
                if (!_labels.TryGetValue(label, out int to))
                {
                    throw new ArgumentException($"undefined label {GoText.Quote(label)}");
                }
                int delta = to - (at + size);
                if (size == 1)
                {
                    if (delta < -128 || delta > 127)
                    {
                        throw new ArgumentException($"short jump to {GoText.Quote(label)} is out of range ({delta})");
                    }
                    B[at] = (byte)(sbyte)delta;
                }
                else
                {
                    uint u = (uint)delta;
                    B[at] = (byte)u;
                    B[at + 1] = (byte)(u >> 8);
                    B[at + 2] = (byte)(u >> 16);
                    B[at + 3] = (byte)(u >> 24);
                }
            }
            return [.. B];
        }
    }

    /// <summary>The REX prefix for an operation; reg extends ModRM.reg and base ModRM.rm (Go: x86Rex).</summary>
    public static byte Rex(bool w, int reg, int @base)
    {
        byte r = 0x40;
        if (w)
        {
            r |= 8;
        }
        if (reg >= 8)
        {
            r |= 4;
        }
        if (@base >= 8)
        {
            r |= 1;
        }
        return r;
    }

    /// <summary>Generates the spill routine (Go: buildSpill).</summary>
    public static WinSpillCode BuildSpill() => BuildSpillWith(default);

    /// <summary>Generates the spill routine with the changes of opts (Go: buildSpillWith).</summary>
    public static WinSpillCode BuildSpillWith(SpillOptions opts)
    {
        var a = new Asm();
        const int @base = R15;

        // Find the sysmsg, then save the registers.
        a.MovLoadGS(RAX, L.TEBSysmsg);
        foreach (int r in (ReadOnlySpan<int>)[RCX, RDX, RBX, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15])
        {
            a.MovStore(RAX, LA.RegOffset(r), r);
        }
        a.MovStore(RAX, LA.RegOffset(RSP), RSP);
        a.MovLoadGS(RBX, L.TEBScratchA);
        a.MovStore(RAX, LA.RegOffset(RAX), RBX);
        a.MovLoadGS(RBX, L.TEBScratchB);
        a.MovStore(RAX, L.OffTail, RBX);
        a.MovRegReg(@base, RAX);
        a.LeaBase(RSP, @base, L.StubStackTop);
        a.Emit(0x9C); // pushfq
        a.PopMem(@base, LA.OffRflags);

        // Save the vector state before the first call.
        if (!opts.NoVector)
        {
            a.LoadXsaveMask();
            a.Xsave64(@base, LA.OffXsave);
        }
        a.Emit(0x45, 0x31, 0xF6); // xor r14d, r14d: no call yet

        // Publish Trapped. The fence orders the store before the load of the Sentry flag.
        a.MovStoreImm32(@base, L.OffState, L.StateTrapped);
        a.Emit(0x0F, 0xAE, 0xF0); // mfence
        a.CmpMemImm8(@base, L.OffSentryWaiter, 0);
        a.Jcc8(CCE, "spin");
        a.MovLoad(RCX, @base, L.OffGuestEvent);
        a.Emit(0x31, 0xD2); // xor edx, edx
        a.Emit(0x41, 0xBE); // mov r14d, 1
        a.Imm32(1);
        a.CallMem(@base, L.OffNtSetEvent);

        // Spin for SpinTicks ticks of the TSC. RBX holds the end of the window.
        a.Label("spin");
        a.Rdtsc();
        a.MemOp(true, [0x03], RAX, @base, L.OffSpinTicks); // add rax, [r15+SpinTicks]
        a.MovRegReg(RBX, RAX);
        a.Label("poll");
        a.MovLoad32(RAX, @base, L.OffState);
        a.Emit(0x83, 0xF8, (byte)L.StateRunHot); // cmp eax, RunHot
        a.Jcc8(CCAE, "run");
        a.CmpMemImm8(@base, LA.OffSleepHint, 0);
        a.Jcc8(CCNE, "sleep");
        a.Emit(0xF3, 0x90); // pause
        a.Rdtsc();
        a.Emit(0x48, 0x39, 0xD8); // cmp rax, rbx
        a.Jcc8(CCB, "poll");

        a.Label("sleep");
        a.MovStoreImm32(@base, LA.OffSleepHint, 0);
        a.MovStoreImm32(@base, L.OffStubWaiter, 1);
        a.Emit(0x0F, 0xAE, 0xF0); // mfence
        a.MovLoad32(RAX, @base, L.OffState);
        a.Emit(0x83, 0xF8, (byte)L.StateRunHot);
        a.Jcc8(CCAE, "runclear");
        a.MovLoad(RCX, @base, L.OffHostEvent);
        a.Emit(0x31, 0xD2); // xor edx, edx
        a.Emit(0x45, 0x31, 0xC0); // xor r8d, r8d
        a.Emit(0x41, 0xBE); // mov r14d, 1
        a.Imm32(1);
        a.CallMem(@base, L.OffNtWait);
        a.MovLoad32(RAX, @base, L.OffState);
        a.Emit(0x83, 0xF8, (byte)L.StateRunHot);
        a.Jcc8(CCB, "sleep");
        a.Label("runclear");
        a.MovStoreImm32(@base, L.OffStubWaiter, 0);
        a.Label("run");
        a.Emit(0x83, 0xF8, (byte)L.StateRunCold); // cmp eax, RunCold
        a.Jcc32(CCE, "cold");

        // Hot resume.
        if (opts.NoVector)
        {
        }
        else if (opts.AlwaysRestore)
        {
            a.LoadXsaveMask();
            a.Xrstor64(@base, LA.OffXsave);
            a.MovStoreImm32(@base, L.OffFPDirty, 0);
        }
        else
        {
            a.Emit(0x41, 0x83, 0xFE, 0x00); // cmp r14d, 0
            a.Jcc8(CCNE, "hotload");
            a.CmpMemImm8(@base, L.OffFPDirty, 0);
            a.Jcc8(CCE, "hotskip");
            a.Label("hotload");
            a.LoadXsaveMask();
            a.Xrstor64(@base, LA.OffXsave);
            a.MovStoreImm32(@base, L.OffFPDirty, 0);
            a.Label("hotskip");
        }
        a.MovLoad(RAX, @base, LA.OffFsBase);
        a.Emit(0xF3, 0x48, 0x0F, 0xAE, 0xD0); // wrfsbase rax
        a.PushMem(@base, LA.OffRflags);
        a.Emit(0x9D); // popfq
        a.MovLoad(RAX, @base, L.OffTail);
        a.MovStoreGS(L.TEBScratchB, RAX);
        LoadAll(a, @base);
        a.JmpGS(L.TEBScratchB);

        // Cold resume.
        a.Label("cold");
        if (!opts.NoVector)
        {
            a.LoadXsaveMask();
            a.Xrstor64(@base, LA.OffXsave);
            a.MovStoreImm32(@base, L.OffFPDirty, 0);
        }
        a.PushMem(@base, LA.OffRflags);
        a.Emit(0x9D);
        LoadAll(a, @base);
        int coldTrap = a.B.Count;
        a.Emit(0xCC); // int3
        return new WinSpillCode(a.Finish(), coldTrap);
    }

    // loadAll loads every register, the stack pointer and then the base last.
    private static void LoadAll(Asm a, int @base)
    {
        foreach (int r in (ReadOnlySpan<int>)[RAX, RCX, RDX, RBX, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14])
        {
            a.MovLoad(r, @base, LA.RegOffset(r));
        }
        a.MovLoad(RSP, @base, LA.RegOffset(RSP));
        a.MovLoad(@base, @base, LA.RegOffset(@base));
    }

    private static void FillTo(Asm a, int n)
    {
        while (a.B.Count < n)
        {
            a.Emit(0xCC);
        }
    }

    private static void AppendU64(Asm a, ulong v)
    {
        Span<byte> d = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(d, v);
        a.B.AddRange(d);
    }

    /// <summary>Writes the slot for a patched SYSCALL at site (Go: encodeWinSlot).</summary>
    public static void EncodeWinSlot(Span<byte> buf, ulong slotVA, ulong site, ulong spill, ReadOnlySpan<byte> reloc)
    {
        if (buf.Length < LA.SlotSize)
        {
            throw new ArgumentException($"slot buffer has {buf.Length} bytes");
        }
        if (reloc.Length < MinRelocated)
        {
            throw new ArgumentException($"slot with {reloc.Length} relocated bytes");
        }
        byte[] moved = RelocateInstructions(reloc, site + LA.SiteLen, slotVA + SlotTailOffset, true);
        if (moved.Length > MaxRelocated)
        {
            throw new ArgumentException($"slot with {moved.Length} relocated bytes after the move");
        }
        var a = new Asm();
        a.SlotEntry(SlotTailOffset, SlotLiteralOffset);
        FillTo(a, SlotLiteralOffset);
        AppendU64(a, spill);
        a.Emit(moved);
        ulong back = slotVA + (ulong)a.B.Count + 5;
        uint rel = Rel32(back, site + LA.SiteLen + (ulong)reloc.Length);
        a.Emit(0xE9);
        a.Imm32(rel);
        FillTo(a, LA.SlotSize);
        byte[] code = [.. a.B];
        if (P.HasRawKernelExit(code))
        {
            throw new ArgumentException($"slot at {Hex(slotVA)} contains a raw kernel opcode");
        }
        code.CopyTo(buf);
    }

    /// <summary>Writes the slot for a SYSCALL that a JMP in front of it reaches (Go: encodeWinPreSlot).</summary>
    public static void EncodeWinPreSlot(Span<byte> buf, ulong slotVA, ulong site, ulong spill, ReadOnlySpan<byte> reloc)
    {
        if (buf.Length < LA.SlotSize)
        {
            throw new ArgumentException($"slot buffer has {buf.Length} bytes");
        }
        if (reloc.Length < JmpLen || reloc.Length > PreMaxRelocated)
        {
            throw new ArgumentException($"pre-window slot with {reloc.Length} relocated bytes");
        }
        byte[] moved = RelocateInstructions(reloc, site - (ulong)reloc.Length, slotVA, false);
        if (moved.Length != reloc.Length)
        {
            throw new ArgumentException($"the move changed {reloc.Length} relocated bytes to {moved.Length}");
        }
        var a = new Asm();
        a.Emit(moved);
        a.SlotEntry(SlotTailOffset, PreSlotLiteralOffset);
        if (a.B.Count != reloc.Length + SlotEntryLen)
        {
            throw new ArgumentException($"slot entry code has {a.B.Count - reloc.Length} bytes, want {SlotEntryLen}");
        }
        FillTo(a, SlotTailOffset);
        uint rel = Rel32(slotVA + SlotTailOffset + JmpLen, site + LA.SiteLen);
        a.Emit(0xE9);
        a.Imm32(rel);
        FillTo(a, PreSlotLiteralOffset);
        AppendU64(a, spill);
        FillTo(a, LA.SlotSize);
        byte[] code = [.. a.B];
        if (P.HasRawKernelExit(code))
        {
            throw new ArgumentException($"slot at {Hex(slotVA)} contains a raw kernel opcode");
        }
        code.CopyTo(buf);
    }

    /// <summary>The offset of each instruction in code, or null when it is not whole instructions (Go: insnOffsets).</summary>
    public static byte[]? InsnOffsets(ReadOnlySpan<byte> code)
    {
        var offs = new List<byte>();
        for (int pos = 0; pos < code.Length;)
        {
            DecodeError err = X86Decode.Decode(code[pos..], out Inst inst);
            if (err != DecodeError.None || inst.Op == 0 || inst.Len == 0 || pos + inst.Len > code.Length)
            {
                return null;
            }
            offs.Add((byte)pos);
            pos += inst.Len;
        }
        return [.. offs];
    }

    /// <summary>The displacement of a rel32 jump from the next instruction at from to to (Go: rel32).</summary>
    public static uint Rel32(ulong from, ulong to)
    {
        long d = (long)to - (long)from;
        if (d <= -P.IslandReach32 || d >= P.IslandReach32)
        {
            throw new ArgumentException($"jump {Hex(from)} to {Hex(to)} exceeds the rel32 range");
        }
        return (uint)(int)d;
    }

    /// <summary>Writes `jmp rel32` to slotVA over the SYSCALL at page[off] (Go: patchJmp).</summary>
    public static void PatchJmp(Span<byte> page, int off, ulong siteVA, ulong slotVA) => PatchJmpSite(page, off, JmpLen, siteVA, slotVA);

    /// <summary>Encodes and validates `jmp rel32` to slotVA over an instruction at page[off] (Go: encodeJmpSite).</summary>
    public static byte[] EncodeJmpSite(ReadOnlySpan<byte> page, int off, int siteLen, ulong siteVA, ulong slotVA)
    {
        var jmp = new byte[JmpLen];
        if (siteLen < JmpLen || off < 0 || off + siteLen > page.Length)
        {
            throw new ArgumentException($"jump at {off} (len {siteLen}) does not fit in a page of {page.Length} bytes");
        }
        uint rel = Rel32(siteVA + JmpLen, slotVA);
        jmp[0] = 0xE9;
        BinaryPrimitives.WriteUInt32LittleEndian(jmp.AsSpan(1), rel);
        if (P.HasRawKernelExit(jmp))
        {
            throw new ArgumentException($"jump displacement at {Hex(siteVA)} forms a raw kernel opcode");
        }
        if (siteLen == JmpLen)
        {
            if (off + JmpLen < page.Length && P.IsRawKernelExitPair(jmp[JmpLen - 1], page[off + JmpLen]))
            {
                throw new ArgumentException($"jump boundary at {Hex(siteVA)} forms a raw kernel opcode");
            }
            if (off + JmpLen == page.Length && (jmp[JmpLen - 1] == 0x0F || jmp[JmpLen - 1] == 0xCD))
            {
                throw new ArgumentException($"page-end jump at {Hex(siteVA)} ends with a kernel-exit lead byte");
            }
        }
        return jmp;
    }

    /// <summary>Writes `jmp rel32` over a siteLen-byte instruction and fills the rest with INT3 (Go: patchJmpSite).</summary>
    public static void PatchJmpSite(Span<byte> page, int off, int siteLen, ulong siteVA, ulong slotVA)
    {
        byte[] jmp = EncodeJmpSite(page, off, siteLen, siteVA, slotVA);
        jmp.CopyTo(page[off..]);
        for (int i = JmpLen; i < siteLen; i++)
        {
            page[off + i] = 0xCC;
        }
    }

    /// <summary>Writes the slot of a patched RDFSBASE or RDGSBASE (Go: encodeWinTLSBaseSlot).</summary>
    public static void EncodeWinTLSBaseSlot(Span<byte> buf, ulong slotVA, ulong site, int siteLen, byte reg, bool wide, bool isGS)
    {
        if (buf.Length < LA.TLSSlotSize)
        {
            throw new ArgumentException($"TLS slot buffer has {buf.Length} bytes");
        }
        var a = new Asm();
        a.MovLoadGS(reg, L.TEBSysmsg);
        int disp = isGS ? LA.OffGsBase : LA.OffFsBase;
        if (wide)
        {
            a.MovLoad(reg, reg, disp);
        }
        else
        {
            a.MovLoad32(reg, reg, disp);
        }
        ulong back = slotVA + (ulong)a.B.Count + 5;
        uint rel = Rel32(back, site + (ulong)siteLen);
        a.Emit(0xE9);
        a.Imm32(rel);
        FillTo(a, LA.TLSSlotSize);
        byte[] code = [.. a.B];
        if (P.HasRawKernelExit(code))
        {
            throw new ArgumentException($"TLS slot at {Hex(slotVA)} contains a raw kernel opcode");
        }
        code.AsSpan(0, LA.TLSSlotSize).CopyTo(buf);
    }

    // gsMovReg maps a 32-bit or 64-bit register to its number and width.
    private static bool GsMovReg(Gvx.X86asm.Reg r, out byte n, out bool wide)
    {
        if (r >= Gvx.X86asm.Reg.RAX && r <= Gvx.X86asm.Reg.R15)
        {
            n = (byte)(r - Gvx.X86asm.Reg.RAX);
            wide = true;
            return true;
        }
        if (r >= Gvx.X86asm.Reg.EAX && r <= Gvx.X86asm.Reg.R15L)
        {
            n = (byte)(r - Gvx.X86asm.Reg.EAX);
            wide = false;
            return true;
        }
        n = 0;
        wide = false;
        return false;
    }

    /// <summary>
    /// Reports whether code is a 32-bit or 64-bit MOV between a register and
    /// gs:[disp32] (Go: planGSMov).
    /// </summary>
    public static bool PlanGSMov(ReadOnlySpan<byte> code, out GsMovPlan plan)
    {
        plan = default;
        if (code.Length < JmpLen)
        {
            return false;
        }
        DecodeError err = X86Decode.Decode(code, out Inst inst);
        if (err != DecodeError.None || inst.Len != code.Length || inst.Op != Op.MOV)
        {
            return false;
        }
        for (int i = 0; i < 14; i++)
        {
            ushort p = inst.Prefix[i];
            if (p == 0)
            {
                break;
            }
            byte b = (byte)(p & 0xFF);
            if (b != 0x65 && (b < 0x40 || b > 0x4F))
            {
                return false;
            }
        }
        if (inst.Args[0].Kind == ArgKind.Reg)
        {
            bool memOK = inst.Args[1].Kind == ArgKind.Mem;
            Mem mem = inst.Args[1].Mem;
            bool regOK = GsMovReg(inst.Args[0].Reg, out byte reg, out bool wide);
            if (!memOK || !regOK || mem.Segment != Gvx.X86asm.Reg.GS || mem.Base != 0 || mem.Index != 0 || (int)mem.Disp != mem.Disp)
            {
                return false;
            }
            byte scratch = reg == RSP ? (byte)RAX : reg;
            plan = new GsMovPlan(reg, scratch, wide, false, (int)mem.Disp);
            return true;
        }
        if (inst.Args[1].Kind == ArgKind.Reg)
        {
            bool memOK = inst.Args[0].Kind == ArgKind.Mem;
            Mem mem = inst.Args[0].Mem;
            bool regOK = GsMovReg(inst.Args[1].Reg, out byte reg, out bool wide);
            if (!memOK || !regOK || mem.Segment != Gvx.X86asm.Reg.GS || mem.Base != 0 || mem.Index != 0 || (int)mem.Disp != mem.Disp)
            {
                return false;
            }
            byte scratch = reg == RAX ? (byte)RCX : (byte)RAX;
            plan = new GsMovPlan(reg, scratch, wide, true, (int)mem.Disp);
            return true;
        }
        return false;
    }

    /// <summary>Writes the slot of a patched GS-segment MOV (Go: encodeWinGSMovSlot).</summary>
    public static void EncodeWinGSMovSlot(Span<byte> buf, ulong slotVA, ulong site, int siteLen, GsMovPlan p)
    {
        if (buf.Length < LA.GSMovSlotSize)
        {
            throw new ArgumentException($"GS MOV slot buffer has {buf.Length} bytes");
        }
        var a = new Asm();
        a.MovStoreGS(L.TEBScratchA, p.Scratch);
        a.MovLoadGS(p.Scratch, L.TEBSysmsg);
        a.MovLoad(p.Scratch, p.Scratch, LA.OffGsMemBase);
        if (p.Store && p.Wide)
        {
            a.MovStore(p.Scratch, p.Disp, p.Reg);
        }
        else if (p.Store)
        {
            a.MovStore32(p.Scratch, p.Disp, p.Reg);
        }
        else if (p.Wide)
        {
            a.MovLoad(p.Reg, p.Scratch, p.Disp);
        }
        else
        {
            a.MovLoad32(p.Reg, p.Scratch, p.Disp);
        }
        if (p.Store || p.Scratch != p.Reg)
        {
            a.MovLoadGS(p.Scratch, L.TEBScratchA);
        }
        ulong back = slotVA + (ulong)a.B.Count + 5;
        uint rel = Rel32(back, site + (ulong)siteLen);
        a.Emit(0xE9);
        a.Imm32(rel);
        FillTo(a, LA.GSMovSlotSize);
        byte[] code = [.. a.B];
        if (P.HasRawKernelExit(code))
        {
            throw new ArgumentException($"GS MOV slot at {Hex(slotVA)} contains a raw kernel opcode");
        }
        code.AsSpan(0, LA.GSMovSlotSize).CopyTo(buf);
    }

    /// <summary>Reports whether the class can move to a pre-window slot (Go: movesBeforeSyscall).</summary>
    public static bool MovesBeforeSyscall(RelocClass c) => c is RelocClass.Copy or RelocClass.RIP;

    /// <summary>The length of an instruction of origLen bytes after the move (Go: relocClass.size).</summary>
    public static int Size(RelocClass c, int origLen) => c switch
    {
        RelocClass.Jcc => 6,
        RelocClass.Jmp => JmpLen,
        _ => origLen,
    };

    private static readonly string[] s_noMove =
        ["J", "CALL", "LCALL", "LJMP", "RET", "LRET", "IRET", "INT", "SYSCALL", "SYSENTER", "SYSEXIT", "SYSRET", "LOOP", "XBEGIN", "HLT", "UD", "RDFSBASE", "RDGSBASE", "WRFSBASE", "WRGSBASE"];

    private static readonly bool[] s_noMoveOp = BuildNoMove();

    private static bool[] BuildNoMove()
    {
        var t = new bool[Tables.MaxOp + 1];
        foreach (Op op in Enum.GetValues<Op>())
        {
            string name = op.ToString();
            foreach (string p in s_noMove)
            {
                if (name.StartsWith(p, StringComparison.Ordinal))
                {
                    t[(int)op] = true;
                }
            }
        }
        return t;
    }

    /// <summary>Decides how an instruction moves to another address (Go: classifyReloc).</summary>
    public static RelocClass ClassifyReloc(in Inst inst, ReadOnlySpan<byte> code)
    {
        RelocClass br = ClassifyBranch(inst, code);
        if (br != RelocClass.None)
        {
            return br;
        }
        // Op(0) prints as "Op(0)", which no prefix matches.
        if ((uint)inst.Op < (uint)s_noMoveOp.Length && s_noMoveOp[(int)inst.Op])
        {
            return RelocClass.None;
        }
        RelocClass cls = RelocClass.Copy;
        for (int i = 0; i < 6; i++)
        {
            Arg arg = inst.Args[i];
            if (arg.Kind == ArgKind.Rel)
            {
                return RelocClass.None;
            }
            if (arg.Kind != ArgKind.Mem)
            {
                continue;
            }
            Mem a = arg.Mem;
            if (a.Segment != 0)
            {
                return RelocClass.None;
            }
            if (a.Base == Gvx.X86asm.Reg.RIP)
            {
                if (inst.PCRel != 4 || inst.PCRelOff + inst.PCRel > inst.Len)
                {
                    return RelocClass.None;
                }
                cls = RelocClass.RIP;
            }
            else if (a.Base == Gvx.X86asm.Reg.EIP || a.Base == Gvx.X86asm.Reg.IP)
            {
                return RelocClass.None;
            }
            else if (a.Base == 0 && a.Index == 0 && HasVEXOpcode(code))
            {
                return RelocClass.None;
            }
        }
        if (cls == RelocClass.Copy && P.HasRawKernelExit(code))
        {
            return RelocClass.None;
        }
        return cls;
    }

    /// <summary>Returns Jcc or Jmp for a branch with a rel32 encoding and no prefix (Go: classifyBranch).</summary>
    public static RelocClass ClassifyBranch(in Inst inst, ReadOnlySpan<byte> code)
    {
        if (code.Length != inst.Len)
        {
            return RelocClass.None;
        }
        if (inst.Args[0].Kind != ArgKind.Rel)
        {
            return RelocClass.None;
        }
        if ((inst.Len == 2 && code[0] >= 0x70 && code[0] <= 0x7F) ||
            (inst.Len == 6 && code[0] == 0x0F && code[1] >= 0x80 && code[1] <= 0x8F))
        {
            return RelocClass.Jcc;
        }
        if ((inst.Len == 2 && code[0] == 0xEB) || (inst.Len == JmpLen && code[0] == 0xE9))
        {
            return RelocClass.Jmp;
        }
        return RelocClass.None;
    }

    /// <summary>Reports whether code has a VEX or EVEX prefix after its legacy prefixes (Go: hasVEXOpcode).</summary>
    public static bool HasVEXOpcode(ReadOnlySpan<byte> code)
    {
        foreach (byte b in code)
        {
            if (b is 0xC4 or 0xC5 or 0x62)
            {
                return true;
            }
            if (!X86Decode.IsX86Prefix(b))
            {
                return false;
            }
        }
        return false;
    }

    // appendRelocated appends the instruction as it must read at newVA.
    private static void AppendRelocated(List<byte> dst, ReadOnlySpan<byte> code, in Inst inst, RelocClass cls, ulong origVA, ulong newVA)
    {
        long origNext = (long)origVA + inst.Len;
        switch (cls)
        {
            case RelocClass.Copy:
                dst.AddRange(code);
                return;
            case RelocClass.RIP:
                {
                    int start = dst.Count;
                    dst.AddRange(code);
                    long disp = BinaryPrimitives.ReadInt32LittleEndian(code[inst.PCRelOff..]);
                    long moved = disp + origNext - ((long)newVA + inst.Len);
                    if (moved != (int)moved)
                    {
                        throw new ArgumentException($"RIP-relative displacement {GoHexSigned(disp)} of the instruction at {Hex(origVA)} does not fit at {Hex(newVA)}");
                    }
                    uint u = (uint)(int)moved;
                    for (int i = 0; i < 4; i++)
                    {
                        dst[start + inst.PCRelOff + i] = (byte)(u >> (8 * i));
                    }
                    return;
                }
            case RelocClass.Jcc:
            case RelocClass.Jmp:
                {
                    long target = origNext + inst.Args[0].Rel;
                    int size = Size(cls, inst.Len);
                    long moved = target - ((long)newVA + size);
                    if (moved != (int)moved)
                    {
                        throw new ArgumentException($"branch at {Hex(origVA)} to {Hex((ulong)target)} does not reach from {Hex(newVA)}");
                    }
                    if (cls == RelocClass.Jmp)
                    {
                        dst.Add(0xE9);
                    }
                    else
                    {
                        byte cc = (byte)(code[0] & 0x0F);
                        if (code[0] == 0x0F)
                        {
                            cc = (byte)(code[1] & 0x0F);
                        }
                        dst.Add(0x0F);
                        dst.Add((byte)(0x80 | cc));
                    }
                    uint u = (uint)(int)moved;
                    dst.AddRange([(byte)u, (byte)(u >> 8), (byte)(u >> 16), (byte)(u >> 24)]);
                    return;
                }
        }
        throw new ArgumentException($"instruction at {Hex(origVA)} cannot move");
    }

    // GoHexSigned formats as Go's %#x does for a signed value.
    private static string GoHexSigned(long v) => v < 0 ? "-0x" + ((ulong)(-v)).ToString("x") : Hex((ulong)v);

    /// <summary>
    /// Returns the whole instructions of code at origVA as they must read at
    /// newVA (Go: relocateInstructions). Without branches, a branch cannot move.
    /// </summary>
    public static byte[] RelocateInstructions(ReadOnlySpan<byte> code, ulong origVA, ulong newVA, bool branches)
    {
        var o = new List<byte>();
        for (int pos = 0; pos < code.Length;)
        {
            DecodeError err = X86Decode.Decode(code[pos..], out Inst inst);
            if (err != DecodeError.None || inst.Op == 0 || inst.Len == 0 || pos + inst.Len > code.Length)
            {
                throw new ArgumentException($"bytes {Bytes(code[pos..])} at {Hex(origVA + (ulong)pos)} are not a whole instruction");
            }
            ReadOnlySpan<byte> raw = code.Slice(pos, inst.Len);
            RelocClass cls = ClassifyReloc(inst, raw);
            if (cls == RelocClass.None || (!branches && !MovesBeforeSyscall(cls)))
            {
                throw new ArgumentException($"instruction {Bytes(raw)} at {Hex(origVA + (ulong)pos)} cannot move into the slot");
            }
            AppendRelocated(o, raw, inst, cls, origVA + (ulong)pos, newVA + (ulong)o.Count);
            pos += inst.Len;
        }
        byte[] outb = [.. o];
        if (P.HasRawKernelExit(outb))
        {
            throw new ArgumentException($"relocated instructions at {Hex(origVA)} form a raw kernel opcode");
        }
        return outb;
    }

    /// <summary>Reports whether the byte in front of page[off] is a prefix (Go: hasPrefixBefore).</summary>
    public static bool HasPrefixBefore(ReadOnlySpan<byte> before, ReadOnlySpan<byte> page, int off)
    {
        if (off > 0)
        {
            return X86Decode.IsX86Prefix(page[off - 1]);
        }
        if (before.Length > 0)
        {
            return X86Decode.IsX86Prefix(before[^1]);
        }
        return false;
    }

    /// <summary>
    /// Reports whether inst loads the number of rt_sigreturn, exit, or
    /// exit_group, which never return (Go: noReturnSyscallSetup).
    /// </summary>
    public static bool NoReturnSyscallSetup(in Inst inst)
    {
        if (inst.Op != Op.MOV)
        {
            return false;
        }
        if (inst.Args[0].Kind != ArgKind.Reg)
        {
            return false;
        }
        Gvx.X86asm.Reg reg = inst.Args[0].Reg;
        if (reg != Gvx.X86asm.Reg.AL && reg != Gvx.X86asm.Reg.EAX && reg != Gvx.X86asm.Reg.RAX)
        {
            return false;
        }
        if (inst.Args[1].Kind != ArgKind.Imm)
        {
            return false;
        }
        return inst.Args[1].Imm is 15 or 60 or 231;
    }

    /// <summary>The guest code of Probe (Go: probeProgram).</summary>
    public static byte[] ProbeProgram(int calls)
    {
        uint n = (uint)calls;
        return
        [
            0x41, 0xBC, (byte)n, (byte)(n >> 8), (byte)(n >> 16), (byte)(n >> 24), // mov r12d, calls
            0xB8, 5, 0, 0, 0, // loop: mov eax, 5
            0x0F, 0x05, // syscall
            0x41, 0xFF, 0xCC, // dec r12d
            0x75, 0xF4, // jnz loop
            0xB8, 6, 0, 0, 0, // mov eax, 6
            0x0F, 0x05, // syscall
        ];
    }

    /// <summary>Plans one site (Go: planJmpPatch).</summary>
    public static byte[]? PlanJmpPatch(byte[] before, byte[] page, byte[] after, int off)
    {
        var (reloc, reject) = new JmpPlanner(before, page, after).Plan(off);
        return reject == PlanReject.OK ? reloc : null;
    }
}

/// <summary>Decides which SYSCALL sites of one page can become a JMP rel32 (Go: jmpPlanner).</summary>
public sealed class JmpPlanner(byte[] before, byte[] page, byte[] after)
{
    private const int SiteLen = WinLayoutAmd64.SiteLen;
    private byte[] _buf = [];
    private bool[]? _target;
    private readonly List<int> _restarts = [];

    /// <summary>Marks the page offset off as the address where a thread continues (Go: restartAt).</summary>
    public void RestartAt(int off) => _restarts.Add(off);

    // scan fills the target marks on first use.
    private void Scan()
    {
        if (_target is not null)
        {
            return;
        }
        _buf = [.. before, .. page, .. after];
        _target = new bool[_buf.Length];
        foreach (int off in _restarts)
        {
            int pos = before.Length + off;
            if (pos >= 0 && pos < _buf.Length)
            {
                _target[pos] = true;
            }
        }
        for (int pos = 0; pos < _buf.Length; pos++)
        {
            DecodeError err = X86Decode.Decode(_buf.AsSpan(pos), out Inst inst);
            if (err != DecodeError.None || inst.Op == 0 || inst.Len == 0)
            {
                continue;
            }
            for (int i = 0; i < 6; i++)
            {
                if (inst.Args[i].Kind == ArgKind.Rel)
                {
                    long t = pos + inst.Len + (long)inst.Args[i].Rel;
                    if (t >= 0 && t < _buf.Length)
                    {
                        _target[t] = true;
                    }
                }
            }
        }
    }

    // precededByNoReturn reports whether an instruction that ends at buf[end]
    // loads a system call number that never returns.
    private bool PrecededByNoReturn(int end)
    {
        for (int back = 1; back <= PatcherAmd64.MaxInsnLen && back <= end; back++)
        {
            DecodeError err = X86Decode.Decode(_buf.AsSpan(end - back, back), out Inst inst);
            if (err == DecodeError.None && inst.Len == back && StubCodeAmd64.NoReturnSyscallSetup(inst))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Decides whether the SYSCALL at page[off] can become a JMP rel32 (Go: plan).</summary>
    public (byte[]? Reloc, PlanReject Reject) Plan(int off)
    {
        if (off < 0 || off + StubCodeAmd64.JmpLen > page.Length)
        {
            return (null, PlanReject.PageEdge);
        }
        var reloc = new List<byte>();
        int moved = 0;
        int pos = off + SiteLen;
        while (reloc.Count < StubCodeAmd64.MinRelocated)
        {
            if (pos >= page.Length)
            {
                return (null, PlanReject.PageEdge);
            }
            DecodeError err = X86Decode.Decode(page.AsSpan(pos), out Inst inst);
            if (err != DecodeError.None || inst.Op == 0 || inst.Len == 0 || pos + inst.Len > page.Length)
            {
                return (null, PlanReject.NotRelocatable);
            }
            RelocClass cls = StubCodeAmd64.ClassifyReloc(inst, page.AsSpan(pos, inst.Len));
            switch (cls)
            {
                case RelocClass.None:
                    return (null, PlanReject.NotRelocatable);
                case RelocClass.Jcc:
                case RelocClass.Jmp:
                    {
                        long target = pos + inst.Len + (long)inst.Args[0].Rel;
                        if (target > off && target < off + StubCodeAmd64.JmpLen)
                        {
                            return (null, PlanReject.BranchTarget);
                        }
                        if (cls == RelocClass.Jmp && reloc.Count + inst.Len < StubCodeAmd64.MinRelocated)
                        {
                            return (null, PlanReject.NotRelocatable);
                        }
                        break;
                    }
            }
            moved += StubCodeAmd64.Size(cls, inst.Len);
            reloc.AddRange(page.AsSpan(pos, inst.Len));
            pos += inst.Len;
        }
        if (moved > StubCodeAmd64.MaxRelocated)
        {
            return (null, PlanReject.NotRelocatable);
        }
        Scan();
        int start = before.Length + off;
        if (PrecededByNoReturn(start))
        {
            return (null, PlanReject.NoReturn);
        }
        for (int t = start + 1; t < start + StubCodeAmd64.JmpLen; t++)
        {
            if (_target![t])
            {
                return (null, PlanReject.BranchTarget);
            }
        }
        return ([.. reloc], PlanReject.OK);
    }

    // preWindowStart returns the buffer position of the first instruction of
    // the window that ends at the buffer position site.
    private bool PreWindowStart(int site, out int start)
    {
        Span<int> voteStart = stackalloc int[StubCodeAmd64.PreSweeps];
        Span<int> voteN = stackalloc int[StubCodeAmd64.PreSweeps];
        voteN.Clear();
        int nvotes = 0;
        Span<sbyte> lens = stackalloc sbyte[StubCodeAmd64.PreSweepBack];
        lens.Clear();
        int first = site - StubCodeAmd64.PreSweepBack;
        int prev = -1;
        for (int k = 0; k < StubCodeAmd64.PreSweeps; k++)
        {
            int from = Math.Max(first + k, 0);
            if (from == prev)
            {
                continue;
            }
            prev = from;
            int cand = -1;
            int pos = from;
            while (pos < site)
            {
                if (pos <= site - StubCodeAmd64.JmpLen)
                {
                    cand = pos;
                }
                ref sbyte l = ref lens[pos - first];
                if (l == 0)
                {
                    DecodeError err = X86Decode.Decode(_buf.AsSpan(pos), out Inst inst);
                    l = err != DecodeError.None || inst.Op == 0 || inst.Len == 0 ? (sbyte)-1 : (sbyte)inst.Len;
                }
                pos += Math.Max((int)l, 1);
            }
            if (pos != site || cand < 0)
            {
                continue;
            }
            int i = 0;
            while (i < nvotes && voteStart[i] != cand)
            {
                i++;
            }
            if (i == nvotes)
            {
                voteStart[i] = cand;
                nvotes++;
            }
            voteN[i]++;
        }
        for (int i = 0; i < nvotes; i++)
        {
            if (voteN[i] >= StubCodeAmd64.PreAgree)
            {
                start = voteStart[i];
                return true;
            }
        }
        start = 0;
        return false;
    }

    /// <summary>
    /// Decides whether a JMP can replace the instructions in front of the
    /// SYSCALL at page[off] (Go: planBefore).
    /// </summary>
    public bool PlanBefore(int off, out int start, out byte[]? reloc)
    {
        start = 0;
        reloc = null;
        if (off < 0 || off + SiteLen >= page.Length)
        {
            return false;
        }
        Scan();
        int site = before.Length + off;
        if (!PreWindowStart(site, out int s) || s < before.Length || site - s < StubCodeAmd64.JmpLen || site - s > StubCodeAmd64.PreMaxRelocated)
        {
            return false;
        }
        for (int pos = s; pos < site;)
        {
            DecodeError err = X86Decode.Decode(_buf.AsSpan(pos, site - pos), out Inst inst);
            if (err != DecodeError.None || inst.Op == 0 || inst.Len == 0 ||
                !StubCodeAmd64.MovesBeforeSyscall(StubCodeAmd64.ClassifyReloc(inst, _buf.AsSpan(pos, inst.Len))))
            {
                return false;
            }
            pos += inst.Len;
        }
        for (int t = s + 1; t < site; t++)
        {
            if (_target![t])
            {
                return false;
            }
        }
        start = s - before.Length;
        reloc = _buf[s..site];
        return true;
    }

    /// <summary>Decides how to patch the SYSCALL at page[off] (Go: planSite).</summary>
    public SitePlan PlanSite(int off, int floor)
    {
        if (StubCodeAmd64.HasPrefixBefore(before, page, off))
        {
            return new SitePlan(PlanKind.Trap, PlanReject.Prefix, null, 0);
        }
        var (reloc, reject) = Plan(off);
        if (reject == PlanReject.OK)
        {
            return new SitePlan(PlanKind.Post, PlanReject.OK, reloc, 0);
        }
        if (PlanBefore(off, out int start, out byte[]? pre) && start >= floor)
        {
            return new SitePlan(PlanKind.Pre, reject, pre, start);
        }
        return new SitePlan(PlanKind.Trap, reject, null, 0);
    }

    /// <summary>
    /// Reports whether a siteLen-byte instruction at off can be overwritten
    /// with a JMP without relocation (Go: canReplaceInPlace).
    /// </summary>
    public bool CanReplaceInPlace(int off, int siteLen)
    {
        if (siteLen < StubCodeAmd64.JmpLen || off < 0 || off + siteLen > page.Length)
        {
            return false;
        }
        Scan();
        int start = before.Length + off;
        if (PrecededByNoReturn(start))
        {
            return false;
        }
        for (int t = start + 1; t < start + siteLen; t++)
        {
            if (_target![t])
            {
                return false;
            }
        }
        return true;
    }
}
