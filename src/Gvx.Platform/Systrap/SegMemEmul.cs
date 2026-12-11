// Port of pkg/sentry/platform/systrap/segmem_emul_amd64_xplat.go: the x86
// emulators that the Windows engine uses for FS and GS memory instructions
// and for guarded instructions, and the plan that runs a guarded
// instruction from an engine scratch slot.

using System.Buffers.Binary;
using System.Numerics;
using Gvx.X86asm;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>Reads guest memory into buf; false on a fault.</summary>
public delegate bool GuestMemReader(ulong addr, Span<byte> buf);

/// <summary>Writes buf to guest memory; false on a fault.</summary>
public delegate bool GuestMemWriter(ulong addr, ReadOnlySpan<byte> buf);

/// <summary>The result of emulating a segment-prefixed or guarded instruction (Go: segEmulOutcome).</summary>
public readonly record struct SegEmulOutcome(bool Ok, bool Illegal = false, bool Fault = false, ulong FaultAddr = 0, bool FaultWrite = false)
{
    internal static readonly SegEmulOutcome None = default;
    internal static readonly SegEmulOutcome Done = new(true);
    internal static readonly SegEmulOutcome Ill = new(false, Illegal: true);

    internal static SegEmulOutcome ReadFault(ulong addr) => new(false, Fault: true, FaultAddr: addr);

    internal static SegEmulOutcome WriteFault(ulong addr) => new(false, Fault: true, FaultAddr: addr, FaultWrite: true);
}

/// <summary>How to run a guarded instruction from a scratch slot (Go: guardedScratchPlan).</summary>
public readonly record struct GuardedScratchPlan(byte[]? Insn, bool UseScratch, byte ScratchReg, ulong EffAddr);

/// <summary>The x86 instruction emulators of the Windows engine (Go: segmem_emul_amd64_xplat.go).</summary>
public static class SegMemEmul
{
    public const uint EflagCF = 1 << 0;
    public const uint EflagPF = 1 << 2;
    public const uint EflagAF = 1 << 4;
    public const uint EflagZF = 1 << 6;
    public const uint EflagSF = 1 << 7;
    public const uint EflagOF = 1 << 11;
    public const uint EflagsArithMask = EflagCF | EflagPF | EflagAF | EflagZF | EflagSF | EflagOF;

    private static bool IsReg(in Arg a, out Reg r)
    {
        r = a.Reg;
        return a.Kind == ArgKind.Reg;
    }

    private static bool IsMem(in Arg a, out Mem m)
    {
        m = a.Kind == ArgKind.Mem ? a.Mem : default;
        return a.Kind == ArgKind.Mem;
    }

    private static ulong ReadVal(GuestMemReader readMem, ulong addr, int n, out bool ok)
    {
        Span<byte> buf = stackalloc byte[8];
        if (!readMem(addr, buf[..n]))
        {
            ok = false;
            return 0;
        }
        ok = true;
        return DecodeLittleUint(buf[..n]);
    }

    private static bool WriteVal(GuestMemWriter writeMem, ulong addr, int n, ulong v)
    {
        Span<byte> buf = stackalloc byte[8];
        EncodeLittleUint(buf[..n], v);
        return writeMem(addr, buf[..n]);
    }

    /// <summary>
    /// Emulates the memory instruction at the start of code that addresses
    /// memory through segment seg with base segBase (Go: emulateSegMemInsn).
    /// regs holds the 16 general registers in hardware order.
    /// </summary>
    public static SegEmulOutcome EmulateSegMemInsn(
        ReadOnlySpan<byte> code, Reg seg, ulong segBase, Span<ulong> regs, ref uint eflags,
        GuestMemReader readMem, GuestMemWriter writeMem)
    {
        if (X86Decode.Decode(code, out Inst inst) != DecodeError.None || inst.Len == 0)
        {
            return SegEmulOutcome.None;
        }
        int memIdx = -1;
        Mem memArg = default;
        for (int i = 0; i < 6; i++)
        {
            if (IsMem(inst.Args[i], out Mem m) && m.Segment == seg)
            {
                memIdx = i;
                memArg = m;
                break;
            }
        }
        if (memIdx < 0)
        {
            return SegEmulOutcome.None;
        }
        if (HasInvalidLockPrefix(in inst, true))
        {
            return SegEmulOutcome.Ill;
        }
        if (!EvalSegMemAddr(memArg, segBase, regs, inst.AddrSize == 32, out ulong addr))
        {
            return SegEmulOutcome.None;
        }
        int memBytes = inst.MemBytes;
        if (memBytes == 0)
        {
            memBytes = InferMemBytes(in inst);
        }
        if (memBytes != 1 && memBytes != 2 && memBytes != 4 && memBytes != 8)
        {
            return SegEmulOutcome.None;
        }

        switch (inst.Op)
        {
            case Op.MOV:
                if (memIdx == 1)
                {
                    if (!IsReg(inst.Args[0], out Reg dstReg))
                    {
                        return SegEmulOutcome.None;
                    }
                    ulong v = ReadVal(readMem, addr, memBytes, out bool ok);
                    if (!ok)
                    {
                        return SegEmulOutcome.ReadFault(addr);
                    }
                    return WriteX86Reg(regs, dstReg, v) ? SegEmulOutcome.Done : SegEmulOutcome.None;
                }
                if (memIdx == 0)
                {
                    if (!EvalX86Src(inst.Args[1], memBytes, regs, out ulong srcVal))
                    {
                        return SegEmulOutcome.None;
                    }
                    if (!WriteVal(writeMem, addr, memBytes, srcVal))
                    {
                        return SegEmulOutcome.WriteFault(addr);
                    }
                    return SegEmulOutcome.Done;
                }
                break;

            case Op.MOVZX:
            {
                if (memIdx != 1 || !IsReg(inst.Args[0], out Reg dstReg))
                {
                    return SegEmulOutcome.None;
                }
                ulong v = ReadVal(readMem, addr, memBytes, out bool ok);
                if (!ok)
                {
                    return SegEmulOutcome.ReadFault(addr);
                }
                return WriteX86Reg(regs, dstReg, v) ? SegEmulOutcome.Done : SegEmulOutcome.None;
            }

            case Op.MOVSX:
            case Op.MOVSXD:
            {
                if (memIdx != 1 || !IsReg(inst.Args[0], out Reg dstReg))
                {
                    return SegEmulOutcome.None;
                }
                int srcW = memBytes;
                if (inst.Op == Op.MOVSXD && RegWidth(dstReg) == 2)
                {
                    srcW = 2;
                }
                ulong v = ReadVal(readMem, addr, srcW, out bool ok);
                if (!ok)
                {
                    return SegEmulOutcome.ReadFault(addr);
                }
                ulong ext = (ulong)SignExtendTo64(v, srcW);
                return WriteX86Reg(regs, dstReg, ext) ? SegEmulOutcome.Done : SegEmulOutcome.None;
            }

            case Op.ADD:
            case Op.SUB:
            case Op.AND:
            case Op.OR:
            case Op.XOR:
            case Op.CMP:
            case Op.TEST:
                if (memIdx == 1)
                {
                    if (!IsReg(inst.Args[0], out Reg dstReg))
                    {
                        return SegEmulOutcome.None;
                    }
                    if (!ReadX86Reg(regs, dstReg, out ulong lhs, out int width) || width != memBytes)
                    {
                        return SegEmulOutcome.None;
                    }
                    ulong rhs = ReadVal(readMem, addr, memBytes, out bool ok);
                    if (!ok)
                    {
                        return SegEmulOutcome.ReadFault(addr);
                    }
                    ulong res = EvalX86ALU(inst.Op, lhs, rhs, memBytes, ref eflags, out bool writeBack);
                    if (writeBack && !WriteX86Reg(regs, dstReg, res))
                    {
                        return SegEmulOutcome.None;
                    }
                    return SegEmulOutcome.Done;
                }
                if (memIdx == 0)
                {
                    if (!EvalX86Src(inst.Args[1], memBytes, regs, out ulong rhs))
                    {
                        return SegEmulOutcome.None;
                    }
                    ulong lhs = ReadVal(readMem, addr, memBytes, out bool ok);
                    if (!ok)
                    {
                        return SegEmulOutcome.ReadFault(addr);
                    }
                    ulong res = EvalX86ALU(inst.Op, lhs, rhs, memBytes, ref eflags, out bool writeBack);
                    if (writeBack && !WriteVal(writeMem, addr, memBytes, res))
                    {
                        return SegEmulOutcome.WriteFault(addr);
                    }
                    return SegEmulOutcome.Done;
                }
                break;

            case Op.INC:
            case Op.DEC:
            {
                if (memIdx != 0)
                {
                    return SegEmulOutcome.None;
                }
                ulong lhs = ReadVal(readMem, addr, memBytes, out bool ok);
                if (!ok)
                {
                    return SegEmulOutcome.ReadFault(addr);
                }
                uint oldCF = eflags & EflagCF;
                Op op = inst.Op == Op.DEC ? Op.SUB : Op.ADD;
                ulong res = EvalX86ALU(op, lhs, 1, memBytes, ref eflags, out _);
                eflags = (eflags & ~EflagCF) | oldCF;
                if (!WriteVal(writeMem, addr, memBytes, res))
                {
                    return SegEmulOutcome.WriteFault(addr);
                }
                return SegEmulOutcome.Done;
            }

            case Op.XCHG:
            {
                int otherIdx = 1 - memIdx;
                if (otherIdx < 0 || !IsReg(inst.Args[otherIdx], out Reg regArg))
                {
                    return SegEmulOutcome.None;
                }
                if (!ReadX86Reg(regs, regArg, out ulong regVal, out int width) || width != memBytes)
                {
                    return SegEmulOutcome.None;
                }
                ulong memVal = ReadVal(readMem, addr, memBytes, out bool ok);
                if (!ok)
                {
                    return SegEmulOutcome.ReadFault(addr);
                }
                if (!WriteVal(writeMem, addr, memBytes, regVal))
                {
                    return SegEmulOutcome.WriteFault(addr);
                }
                return WriteX86Reg(regs, regArg, memVal) ? SegEmulOutcome.Done : SegEmulOutcome.None;
            }

            case Op.CMPXCHG:
            {
                if (memIdx != 0 || !IsReg(inst.Args[1], out Reg srcReg))
                {
                    return SegEmulOutcome.None;
                }
                if (!ReadX86Reg(regs, srcReg, out ulong srcVal, out int width) || width != memBytes)
                {
                    return SegEmulOutcome.None;
                }
                ulong memVal = ReadVal(readMem, addr, memBytes, out bool ok);
                if (!ok)
                {
                    return SegEmulOutcome.ReadFault(addr);
                }
                ulong mask = WidthMask(memBytes);
                ulong acc = regs[0] & mask;
                EvalX86ALU(Op.CMP, acc, memVal, memBytes, ref eflags, out _);
                if (acc == (memVal & mask))
                {
                    if (!WriteVal(writeMem, addr, memBytes, srcVal))
                    {
                        return SegEmulOutcome.WriteFault(addr);
                    }
                }
                else
                {
                    WriteX86Acc(regs, memBytes, memVal);
                }
                return SegEmulOutcome.Done;
            }
        }
        return SegEmulOutcome.None;
    }

    private static int RegWidth(Reg r)
    {
        X86RegIndexWidth(r, out int w, out _);
        return w;
    }

    /// <summary>Reports whether inst carries a LOCK prefix (Go: hasLockPrefix).</summary>
    public static bool HasLockPrefix(in Inst inst)
    {
        for (int i = 0; i < 14; i++)
        {
            ushort p = inst.Prefix[i];
            if (p == 0)
            {
                break;
            }
            if ((p & 0xFF) == PrefixBits.LOCK)
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Reports whether inst has a LOCK prefix that hardware rejects (Go: hasInvalidLockPrefix).</summary>
    public static bool HasInvalidLockPrefix(in Inst inst, bool hasMem)
    {
        for (int i = 0; i < 14; i++)
        {
            ushort p = inst.Prefix[i];
            if (p == 0)
            {
                break;
            }
            if ((p & 0xFF) == PrefixBits.LOCK && (!hasMem || (p & PrefixBits.Invalid) != 0))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Reports whether inst changes memory atomically (Go: isAtomicMemInsn).</summary>
    public static bool IsAtomicMemInsn(in Inst inst) => inst.Op switch
    {
        Op.XCHG or Op.CMPXCHG or Op.CMPXCHG8B or Op.CMPXCHG16B or Op.XADD => true,
        _ => HasLockPrefix(in inst),
    };

    private static bool EvalSegMemAddr(Mem m, ulong segBase, ReadOnlySpan<ulong> regs, bool addr32, out ulong addr)
    {
        addr = 0;
        ulong off = (ulong)m.Disp;
        if (m.Base != 0)
        {
            if (m.Base is Reg.RIP or Reg.EIP)
            {
                return false;
            }
            if (!ReadX86Reg(regs, m.Base, out ulong v, out int w) || (w != 8 && w != 4))
            {
                return false;
            }
            if (w == 4)
            {
                addr32 = true;
            }
            off += v;
        }
        if (m.Index != 0)
        {
            if (!ReadX86Reg(regs, m.Index, out ulong v, out int w) || (w != 8 && w != 4))
            {
                return false;
            }
            if (w == 4)
            {
                addr32 = true;
            }
            ulong scale = m.Scale == 0 ? 1UL : m.Scale;
            off += v * scale;
        }
        if (addr32)
        {
            off &= 0xffffffff;
        }
        addr = segBase + off;
        return true;
    }

    private static int InferMemBytes(in Inst inst)
    {
        for (int i = 0; i < 6; i++)
        {
            if (IsReg(inst.Args[i], out Reg r) && X86RegIndexWidth(r, out int w, out _) >= 0)
            {
                return w;
            }
        }
        return inst.DataSize / 8;
    }

    private static bool EvalX86Src(in Arg arg, int memBytes, ReadOnlySpan<ulong> regs, out ulong v)
    {
        switch (arg.Kind)
        {
            case ArgKind.Reg:
                if (!ReadX86Reg(regs, arg.Reg, out v, out int w) || w != memBytes)
                {
                    v = 0;
                    return false;
                }
                return true;
            case ArgKind.Imm:
                v = (ulong)arg.Imm & WidthMask(memBytes);
                return true;
        }
        v = 0;
        return false;
    }

    /// <summary>The register file index, width, and high-byte flag of r; -1 if r is not a general register (Go: x86RegIndexWidth).</summary>
    public static int X86RegIndexWidth(Reg r, out int width, out bool highByte)
    {
        highByte = false;
        if (r >= Reg.RAX && r <= Reg.R15)
        {
            width = 8;
            return r - Reg.RAX;
        }
        if (r >= Reg.EAX && r <= Reg.R15L)
        {
            width = 4;
            return r - Reg.EAX;
        }
        if (r >= Reg.AX && r <= Reg.R15W)
        {
            width = 2;
            return r - Reg.AX;
        }
        if (r >= Reg.AL && r <= Reg.BL)
        {
            width = 1;
            return r - Reg.AL;
        }
        if (r >= Reg.AH && r <= Reg.BH)
        {
            width = 1;
            highByte = true;
            return r - Reg.AH;
        }
        if (r >= Reg.SPB && r <= Reg.R15B)
        {
            width = 1;
            return r - Reg.SPB + 4;
        }
        width = 0;
        return -1;
    }

    private static bool ReadX86Reg(ReadOnlySpan<ulong> regs, Reg r, out ulong v, out int w)
    {
        int idx = X86RegIndexWidth(r, out w, out bool high);
        if (idx < 0)
        {
            v = 0;
            return false;
        }
        v = high ? (regs[idx] >> 8) & 0xff : regs[idx] & WidthMask(w);
        return true;
    }

    private static bool WriteX86Reg(Span<ulong> regs, Reg r, ulong val)
    {
        int idx = X86RegIndexWidth(r, out int w, out bool high);
        if (idx < 0)
        {
            return false;
        }
        if (w == 8)
        {
            regs[idx] = val;
        }
        else if (w == 4)
        {
            regs[idx] = val & 0xffffffff;
        }
        else if (w == 2)
        {
            regs[idx] = (regs[idx] & ~0xffffUL) | (val & 0xffff);
        }
        else if (high)
        {
            regs[idx] = (regs[idx] & ~0xff00UL) | ((val & 0xff) << 8);
        }
        else
        {
            regs[idx] = (regs[idx] & ~0xffUL) | (val & 0xff);
        }
        return true;
    }

    private static void WriteX86Acc(Span<ulong> regs, int width, ulong val)
    {
        switch (width)
        {
            case 8:
                regs[0] = val;
                break;
            case 4:
                regs[0] = val & 0xffffffff;
                break;
            case 2:
                regs[0] = (regs[0] & ~0xffffUL) | (val & 0xffff);
                break;
            case 1:
                regs[0] = (regs[0] & ~0xffUL) | (val & 0xff);
                break;
        }
    }

    private static ulong WidthMask(int n) => n switch
    {
        1 => 0xff,
        2 => 0xffff,
        4 => 0xffffffff,
        _ => ulong.MaxValue,
    };

    private static long SignExtendTo64(ulong v, int n) => n switch
    {
        1 => (sbyte)v,
        2 => (short)v,
        4 => (int)v,
        _ => (long)v,
    };

    private static ulong DecodeLittleUint(ReadOnlySpan<byte> b) => b.Length switch
    {
        1 => b[0],
        2 => BinaryPrimitives.ReadUInt16LittleEndian(b),
        4 => BinaryPrimitives.ReadUInt32LittleEndian(b),
        _ => BinaryPrimitives.ReadUInt64LittleEndian(b),
    };

    private static void EncodeLittleUint(Span<byte> b, ulong v)
    {
        switch (b.Length)
        {
            case 1:
                b[0] = (byte)v;
                break;
            case 2:
                BinaryPrimitives.WriteUInt16LittleEndian(b, (ushort)v);
                break;
            case 4:
                BinaryPrimitives.WriteUInt32LittleEndian(b, (uint)v);
                break;
            default:
                BinaryPrimitives.WriteUInt64LittleEndian(b, v);
                break;
        }
    }

    private static uint ResultFlags(uint eflags, bool cf, bool af, bool of, ulong res, ulong signBit)
    {
        uint f = eflags & ~EflagsArithMask;
        if (cf)
        {
            f |= EflagCF;
        }
        if (af)
        {
            f |= EflagAF;
        }
        if (of)
        {
            f |= EflagOF;
        }
        if (res == 0)
        {
            f |= EflagZF;
        }
        if ((res & signBit) != 0)
        {
            f |= EflagSF;
        }
        if (BitOperations.PopCount((byte)res) % 2 == 0)
        {
            f |= EflagPF;
        }
        return f;
    }

    private static ulong EvalX86ALU(Op op, ulong a, ulong b, int width, ref uint eflags, out bool writeBack)
    {
        ulong mask = WidthMask(width);
        ulong signBit = 1UL << ((width * 8) - 1);
        a &= mask;
        b &= mask;
        bool cf = false, af = false, of = false;
        ulong res = 0;
        writeBack = false;
        switch (op)
        {
            case Op.ADD:
                res = (a + b) & mask;
                cf = res < a;
                af = ((a ^ b ^ res) & 0x10) != 0;
                of = (~(a ^ b) & (a ^ res) & signBit) != 0;
                writeBack = true;
                break;
            case Op.SUB:
            case Op.CMP:
                res = (a - b) & mask;
                cf = a < b;
                af = ((a ^ b ^ res) & 0x10) != 0;
                of = ((a ^ b) & (a ^ res) & signBit) != 0;
                writeBack = op == Op.SUB;
                break;
            case Op.AND:
            case Op.TEST:
                res = a & b;
                writeBack = op == Op.AND;
                break;
            case Op.OR:
                res = a | b;
                writeBack = true;
                break;
            case Op.XOR:
                res = a ^ b;
                writeBack = true;
                break;
        }
        eflags = ResultFlags(eflags, cf, af, of, res, signBit);
        return res;
    }

    // evalX86Cond evaluates a condition code suffix against eflags.
    private static bool EvalX86Cond(ReadOnlySpan<char> cc, uint eflags, out bool cond)
    {
        bool cf = (eflags & EflagCF) != 0;
        bool pf = (eflags & EflagPF) != 0;
        bool zf = (eflags & EflagZF) != 0;
        bool sf = (eflags & EflagSF) != 0;
        bool of = (eflags & EflagOF) != 0;
        switch (cc)
        {
            case "O": cond = of; return true;
            case "NO": cond = !of; return true;
            case "B" or "C" or "NAE": cond = cf; return true;
            case "AE" or "NB" or "NC": cond = !cf; return true;
            case "E" or "Z": cond = zf; return true;
            case "NE" or "NZ": cond = !zf; return true;
            case "BE" or "NA": cond = cf || zf; return true;
            case "A" or "NBE": cond = !cf && !zf; return true;
            case "S": cond = sf; return true;
            case "NS": cond = !sf; return true;
            case "P" or "PE": cond = pf; return true;
            case "NP" or "PO": cond = !pf; return true;
            case "L" or "NGE": cond = sf != of; return true;
            case "GE" or "NL": cond = sf == of; return true;
            case "LE" or "NG": cond = zf || (sf != of); return true;
            case "G" or "NLE": cond = !zf && (sf == of); return true;
        }
        cond = false;
        return false;
    }

    private static bool EvalX86MemAddr(Mem m, ulong pc, int insnLen, ulong fsBase, ulong gsBase, ReadOnlySpan<ulong> regs, bool withSeg, bool addr32, out ulong addr)
    {
        addr = 0;
        ulong seg = 0;
        if (withSeg)
        {
            switch (m.Segment)
            {
                case 0:
                case Reg.CS:
                case Reg.DS:
                case Reg.ES:
                case Reg.SS:
                    break;
                case Reg.FS:
                    seg = fsBase;
                    break;
                case Reg.GS:
                    seg = gsBase;
                    break;
                default:
                    return false;
            }
        }
        ulong off = (ulong)m.Disp;
        switch (m.Base)
        {
            case 0:
                break;
            case Reg.RIP:
                off += pc + (ulong)insnLen;
                break;
            case Reg.EIP:
                off += (uint)(pc + (ulong)insnLen);
                addr32 = true;
                break;
            default:
                if (!ReadX86Reg(regs, m.Base, out ulong v, out int w) || (w != 8 && w != 4))
                {
                    return false;
                }
                if (w == 4)
                {
                    addr32 = true;
                }
                off += v;
                break;
        }
        if (m.Index != 0)
        {
            if (!ReadX86Reg(regs, m.Index, out ulong v, out int w) || (w != 8 && w != 4))
            {
                return false;
            }
            if (w == 4)
            {
                addr32 = true;
            }
            ulong scale = m.Scale == 0 ? 1UL : m.Scale;
            off += v * scale;
        }
        if (addr32)
        {
            off &= 0xffffffff;
        }
        addr = seg + off;
        return true;
    }

    private static ulong EvalX86ALUCarry(Op op, ulong a, ulong b, int width, ref uint eflags, out bool writeBack)
    {
        if (op != Op.ADC && op != Op.SBB)
        {
            return EvalX86ALU(op, a, b, width, ref eflags, out writeBack);
        }
        ulong mask = WidthMask(width);
        ulong signBit = 1UL << ((width * 8) - 1);
        a &= mask;
        b &= mask;
        ulong cIn = (eflags & EflagCF) != 0 ? 1UL : 0;
        bool cf, af, of;
        ulong res;
        if (op == Op.ADC)
        {
            ulong s1 = (a + b) & mask;
            bool c1 = s1 < a;
            res = (s1 + cIn) & mask;
            bool c2 = res < s1;
            cf = c1 || c2;
            af = ((a & 0xf) + (b & 0xf) + cIn) > 0xf;
            of = (~(a ^ b) & (a ^ res) & signBit) != 0;
        }
        else
        {
            ulong d1 = (a - b) & mask;
            bool b1 = a < b;
            res = (d1 - cIn) & mask;
            bool b2 = d1 < cIn;
            cf = b1 || b2;
            af = (a & 0xf) < ((b & 0xf) + cIn);
            of = ((a ^ b) & (a ^ res) & signBit) != 0;
        }
        eflags = ResultFlags(eflags, cf, af, of, res, signBit);
        writeBack = true;
        return res;
    }

    private static bool EvalX86Shift(Op op, ulong v, byte count, int width, ref uint eflags, out ulong result)
    {
        byte shiftMask = width == 8 ? (byte)0x3f : (byte)0x1f;
        byte c = (byte)(count & shiftMask);
        ulong mask = WidthMask(width);
        uint bitsW = (uint)(width * 8);
        v &= mask;
        if (c == 0)
        {
            result = v;
            return true;
        }
        switch (op)
        {
            case Op.SHL:
            case Op.SHR:
            case Op.SAR:
            {
                ulong res = 0;
                bool cf = false, of = false;
                switch (op)
                {
                    case Op.SHL:
                        if (c <= bitsW)
                        {
                            cf = c == bitsW ? (v & 1) != 0 : ((v >> (int)(bitsW - c)) & 1) != 0;
                            res = Shl(v, c) & mask;
                        }
                        if (c == 1)
                        {
                            ulong msb = (res >> (int)(bitsW - 1)) & 1;
                            of = (msb != 0) != cf;
                        }
                        break;
                    case Op.SHR:
                        if (c <= bitsW)
                        {
                            cf = ((v >> (c - 1)) & 1) != 0;
                            if (c < bitsW)
                            {
                                res = (v >> c) & mask;
                            }
                        }
                        if (c == 1)
                        {
                            of = ((v >> (int)(bitsW - 1)) & 1) != 0;
                        }
                        break;
                    case Op.SAR:
                    {
                        long sv = SignExtendTo64(v, width);
                        if (c >= bitsW)
                        {
                            cf = sv < 0;
                            if (sv < 0)
                            {
                                res = mask;
                            }
                        }
                        else
                        {
                            cf = (((ulong)sv >> (c - 1)) & 1) != 0;
                            res = (ulong)(sv >> c) & mask;
                        }
                        break;
                    }
                }
                uint f = eflags & ~(EflagCF | EflagZF | EflagSF | EflagPF);
                if (cf)
                {
                    f |= EflagCF;
                }
                if (c == 1)
                {
                    f &= ~EflagOF;
                    if (of)
                    {
                        f |= EflagOF;
                    }
                }
                if (res == 0)
                {
                    f |= EflagZF;
                }
                if (((res >> (int)(bitsW - 1)) & 1) != 0)
                {
                    f |= EflagSF;
                }
                if (BitOperations.PopCount((byte)res) % 2 == 0)
                {
                    f |= EflagPF;
                }
                eflags = f;
                result = res;
                return true;
            }
            case Op.ROL:
            case Op.ROR:
            {
                uint mod = c % bitsW;
                ulong res = v;
                if (mod != 0)
                {
                    res = op == Op.ROL
                        ? ((v << (int)mod) | (v >> (int)(bitsW - mod))) & mask
                        : ((v >> (int)mod) | (v << (int)(bitsW - mod))) & mask;
                }
                bool cf = op == Op.ROL ? (res & 1) != 0 : ((res >> (int)(bitsW - 1)) & 1) != 0;
                uint f = eflags & ~EflagCF;
                if (cf)
                {
                    f |= EflagCF;
                }
                if (c == 1)
                {
                    f &= ~EflagOF;
                    ulong msb = (res >> (int)(bitsW - 1)) & 1;
                    if (op == Op.ROL)
                    {
                        if ((msb != 0) != cf)
                        {
                            f |= EflagOF;
                        }
                    }
                    else
                    {
                        ulong nextMsb = (res >> (int)(bitsW - 2)) & 1;
                        if (msb != nextMsb)
                        {
                            f |= EflagOF;
                        }
                    }
                }
                eflags = f;
                result = res;
                return true;
            }
        }
        result = 0;
        return false;
    }

    // Shl is Go's << on uint64: a count of 64 or more gives 0.
    private static ulong Shl(ulong v, int c) => c >= 64 ? 0 : v << c;

    // readOperand reads a register, immediate, or memory operand of width bytes.
    private static bool ReadOperand(
        in Arg arg, int width, ulong pc, int insnLen, bool addr32, ulong fsBase, ulong gsBase, ReadOnlySpan<ulong> regs,
        GuestMemReader readMem, out ulong val, out bool fault, out ulong faultAddr)
    {
        val = 0;
        fault = false;
        faultAddr = 0;
        switch (arg.Kind)
        {
            case ArgKind.Reg:
                if (!ReadX86Reg(regs, arg.Reg, out ulong v, out int w) || (width != 0 && w != width))
                {
                    return false;
                }
                val = v;
                return true;
            case ArgKind.Imm:
                val = (ulong)arg.Imm & WidthMask(width);
                return true;
            case ArgKind.Mem:
            {
                if (width != 1 && width != 2 && width != 4 && width != 8)
                {
                    return false;
                }
                if (!EvalX86MemAddr(arg.Mem, pc, insnLen, fsBase, gsBase, regs, true, addr32, out ulong addr))
                {
                    return false;
                }
                ulong m = ReadVal(readMem, addr, width, out bool ok);
                if (!ok)
                {
                    fault = true;
                    faultAddr = addr;
                    return false;
                }
                val = m;
                return true;
            }
        }
        return false;
    }

    private static int MemWidth(in Inst inst) => inst.MemBytes != 0 ? inst.MemBytes : InferMemBytes(in inst);

    private static bool ValidWidth(int w) => w is 1 or 2 or 4 or 8;

    private static string OpString(Op op) => Enum.IsDefined(op) ? op.ToString() : $"Op({(uint)op})";

    /// <summary>
    /// Emulates a general-purpose or control-flow instruction at guest address
    /// pc and updates regs, eflags, and nextPC (Go: emulateGuardedX86Insn).
    /// Atomic memory instructions return a failed outcome without a fault.
    /// </summary>
    public static SegEmulOutcome EmulateGuardedX86Insn(
        ReadOnlySpan<byte> code, ulong pc, ulong fsBase, ulong gsBase, Span<ulong> regs, ref uint eflags, ref ulong nextPC,
        GuestMemReader readMem, GuestMemWriter writeMem)
    {
        if (X86Decode.Decode(code, out Inst inst) != DecodeError.None || inst.Len == 0)
        {
            return SegEmulOutcome.None;
        }
        bool hasMem = false;
        for (int i = 0; i < 6; i++)
        {
            if (inst.Args[i].Kind == ArgKind.Mem)
            {
                hasMem = true;
                break;
            }
        }
        if (HasInvalidLockPrefix(in inst, hasMem))
        {
            return SegEmulOutcome.Ill;
        }
        if (hasMem && IsAtomicMemInsn(in inst))
        {
            return SegEmulOutcome.None;
        }
        ulong fallthroughPC = pc + (ulong)inst.Len;
        bool addr32 = inst.AddrSize == 32;
        int len = inst.Len;
        string opStr = OpString(inst.Op);
        Arg a0 = inst.Args[0];
        Arg a1 = inst.Args[1];
        Arg a2 = inst.Args[2];

        if (inst.Op == Op.NOP)
        {
            nextPC = fallthroughPC;
            return SegEmulOutcome.Done;
        }
        if (inst.Op == Op.LEA)
        {
            if (!IsReg(a0, out Reg dstReg) || !IsMem(a1, out Mem memArg))
            {
                return SegEmulOutcome.None;
            }
            int dstIdx = X86RegIndexWidth(dstReg, out int dstW, out _);
            if (dstIdx < 0 || (dstW != 2 && dstW != 4 && dstW != 8))
            {
                return SegEmulOutcome.None;
            }
            if (!EvalX86MemAddr(memArg, pc, len, 0, 0, regs, false, addr32, out ulong addr) || !WriteX86Reg(regs, dstReg, addr))
            {
                return SegEmulOutcome.None;
            }
            nextPC = fallthroughPC;
            return SegEmulOutcome.Done;
        }
        if (inst.Op == Op.MOV)
        {
            if (IsReg(a0, out Reg dst))
            {
                if (X86RegIndexWidth(dst, out int dstW, out _) < 0)
                {
                    return SegEmulOutcome.None;
                }
                bool ok = ReadOperand(a1, dstW, pc, len, addr32, fsBase, gsBase, regs, readMem, out ulong v, out bool fault, out ulong fAddr);
                if (fault)
                {
                    return SegEmulOutcome.ReadFault(fAddr);
                }
                if (!ok || !WriteX86Reg(regs, dst, v))
                {
                    return SegEmulOutcome.None;
                }
                nextPC = fallthroughPC;
                return SegEmulOutcome.Done;
            }
            if (IsMem(a0, out Mem dm))
            {
                int w = MemWidth(in inst);
                if (!ValidWidth(w) || !EvalX86Src(a1, w, regs, out ulong v))
                {
                    return SegEmulOutcome.None;
                }
                if (!EvalX86MemAddr(dm, pc, len, fsBase, gsBase, regs, true, addr32, out ulong addr))
                {
                    return SegEmulOutcome.None;
                }
                if (!WriteVal(writeMem, addr, w, v))
                {
                    return SegEmulOutcome.WriteFault(addr);
                }
                nextPC = fallthroughPC;
                return SegEmulOutcome.Done;
            }
            return SegEmulOutcome.None;
        }
        if (inst.Op is Op.MOVZX or Op.MOVSX or Op.MOVSXD)
        {
            if (!IsReg(a0, out Reg dstReg))
            {
                return SegEmulOutcome.None;
            }
            X86RegIndexWidth(dstReg, out int dstW, out _);
            int srcW = 0;
            if (a1.Kind == ArgKind.Reg)
            {
                X86RegIndexWidth(a1.Reg, out srcW, out _);
            }
            else if (a1.Kind == ArgKind.Mem)
            {
                srcW = inst.MemBytes;
                if (inst.Op == Op.MOVSXD)
                {
                    if (dstW == 2)
                    {
                        srcW = 2;
                    }
                    else if (srcW == 0)
                    {
                        srcW = 4;
                    }
                }
            }
            if (srcW != 1 && srcW != 2 && srcW != 4)
            {
                return SegEmulOutcome.None;
            }
            bool rok = ReadOperand(a1, srcW, pc, len, addr32, fsBase, gsBase, regs, readMem, out ulong v, out bool fault, out ulong fAddr);
            if (fault)
            {
                return SegEmulOutcome.ReadFault(fAddr);
            }
            if (!rok)
            {
                return SegEmulOutcome.None;
            }
            if (inst.Op != Op.MOVZX)
            {
                v = (ulong)SignExtendTo64(v, srcW);
            }
            if (!WriteX86Reg(regs, dstReg, v))
            {
                return SegEmulOutcome.None;
            }
            nextPC = fallthroughPC;
            return SegEmulOutcome.Done;
        }
        if (opStr.Length > 4 && opStr.StartsWith("CMOV", StringComparison.Ordinal))
        {
            bool cok = EvalX86Cond(opStr.AsSpan(4), eflags, out bool cond);
            if (!cok || !IsReg(a0, out Reg dstReg))
            {
                return SegEmulOutcome.None;
            }
            int dstIdx = X86RegIndexWidth(dstReg, out int dstW, out _);
            if (dstIdx < 0 || (dstW != 2 && dstW != 4 && dstW != 8))
            {
                return SegEmulOutcome.None;
            }
            bool rok = ReadOperand(a1, dstW, pc, len, addr32, fsBase, gsBase, regs, readMem, out ulong v, out bool fault, out ulong fAddr);
            if (fault)
            {
                return SegEmulOutcome.ReadFault(fAddr);
            }
            if (!rok)
            {
                return SegEmulOutcome.None;
            }
            if (cond)
            {
                WriteX86Reg(regs, dstReg, v);
            }
            else if (dstW == 4)
            {
                regs[dstIdx] &= 0xffffffff;
            }
            nextPC = fallthroughPC;
            return SegEmulOutcome.Done;
        }
        if (opStr.Length > 3 && opStr.StartsWith("SET", StringComparison.Ordinal))
        {
            if (!EvalX86Cond(opStr.AsSpan(3), eflags, out bool cond))
            {
                return SegEmulOutcome.None;
            }
            ulong b = cond ? 1UL : 0;
            if (a0.Kind == ArgKind.Reg)
            {
                if (X86RegIndexWidth(a0.Reg, out int w, out _) < 0 || w != 1 || !WriteX86Reg(regs, a0.Reg, b))
                {
                    return SegEmulOutcome.None;
                }
            }
            else if (a0.Kind == ArgKind.Mem)
            {
                if (!EvalX86MemAddr(a0.Mem, pc, len, fsBase, gsBase, regs, true, addr32, out ulong addr))
                {
                    return SegEmulOutcome.None;
                }
                if (!WriteVal(writeMem, addr, 1, b))
                {
                    return SegEmulOutcome.WriteFault(addr);
                }
            }
            else
            {
                return SegEmulOutcome.None;
            }
            nextPC = fallthroughPC;
            return SegEmulOutcome.Done;
        }
        if (inst.Op is Op.ADD or Op.SUB or Op.ADC or Op.SBB or Op.AND or Op.OR or Op.XOR or Op.CMP or Op.TEST)
        {
            if (a0.Kind == ArgKind.Reg)
            {
                if (!ReadX86Reg(regs, a0.Reg, out ulong lhs, out int dstW))
                {
                    return SegEmulOutcome.None;
                }
                bool ok = ReadOperand(a1, dstW, pc, len, addr32, fsBase, gsBase, regs, readMem, out ulong rhs, out bool fault, out ulong fAddr);
                if (fault)
                {
                    return SegEmulOutcome.ReadFault(fAddr);
                }
                if (!ok)
                {
                    return SegEmulOutcome.None;
                }
                ulong res = EvalX86ALUCarry(inst.Op, lhs, rhs, dstW, ref eflags, out bool wb);
                if (wb && !WriteX86Reg(regs, a0.Reg, res))
                {
                    return SegEmulOutcome.None;
                }
                nextPC = fallthroughPC;
                return SegEmulOutcome.Done;
            }
            if (a0.Kind == ArgKind.Mem)
            {
                int w = MemWidth(in inst);
                if (!ValidWidth(w) || !EvalX86Src(a1, w, regs, out ulong rhs))
                {
                    return SegEmulOutcome.None;
                }
                if (!EvalX86MemAddr(a0.Mem, pc, len, fsBase, gsBase, regs, true, addr32, out ulong addr))
                {
                    return SegEmulOutcome.None;
                }
                ulong lhs = ReadVal(readMem, addr, w, out bool mok);
                if (!mok)
                {
                    return SegEmulOutcome.ReadFault(addr);
                }
                ulong res = EvalX86ALUCarry(inst.Op, lhs, rhs, w, ref eflags, out bool wb);
                if (wb && !WriteVal(writeMem, addr, w, res))
                {
                    return SegEmulOutcome.WriteFault(addr);
                }
                nextPC = fallthroughPC;
                return SegEmulOutcome.Done;
            }
            return SegEmulOutcome.None;
        }
        if (inst.Op is Op.INC or Op.DEC or Op.NEG or Op.NOT)
        {
            if (a0.Kind == ArgKind.Reg)
            {
                if (!ReadX86Reg(regs, a0.Reg, out ulong lhs, out int w) || !WriteX86Reg(regs, a0.Reg, RunUnary(inst.Op, lhs, w, ref eflags)))
                {
                    return SegEmulOutcome.None;
                }
                nextPC = fallthroughPC;
                return SegEmulOutcome.Done;
            }
            if (a0.Kind == ArgKind.Mem)
            {
                int w = MemWidth(in inst);
                if (!ValidWidth(w))
                {
                    return SegEmulOutcome.None;
                }
                if (!EvalX86MemAddr(a0.Mem, pc, len, fsBase, gsBase, regs, true, addr32, out ulong addr))
                {
                    return SegEmulOutcome.None;
                }
                ulong lhs = ReadVal(readMem, addr, w, out bool mok);
                if (!mok)
                {
                    return SegEmulOutcome.ReadFault(addr);
                }
                if (!WriteVal(writeMem, addr, w, RunUnary(inst.Op, lhs, w, ref eflags)))
                {
                    return SegEmulOutcome.WriteFault(addr);
                }
                nextPC = fallthroughPC;
                return SegEmulOutcome.Done;
            }
            return SegEmulOutcome.None;
        }
        if (inst.Op is Op.SHL or Op.SHR or Op.SAR or Op.ROL or Op.ROR)
        {
            byte cnt;
            if (a1.Kind == ArgKind.Imm)
            {
                cnt = (byte)a1.Imm;
            }
            else if (a1.Kind == ArgKind.Reg)
            {
                if (a1.Reg != Reg.CL)
                {
                    return SegEmulOutcome.None;
                }
                cnt = (byte)regs[1];
            }
            else
            {
                return SegEmulOutcome.None;
            }
            if (a0.Kind == ArgKind.Reg)
            {
                if (!ReadX86Reg(regs, a0.Reg, out ulong lhs, out int w))
                {
                    return SegEmulOutcome.None;
                }
                if (!EvalX86Shift(inst.Op, lhs, cnt, w, ref eflags, out ulong res) || !WriteX86Reg(regs, a0.Reg, res))
                {
                    return SegEmulOutcome.None;
                }
                nextPC = fallthroughPC;
                return SegEmulOutcome.Done;
            }
            if (a0.Kind == ArgKind.Mem)
            {
                int w = MemWidth(in inst);
                if (!ValidWidth(w))
                {
                    return SegEmulOutcome.None;
                }
                if (!EvalX86MemAddr(a0.Mem, pc, len, fsBase, gsBase, regs, true, addr32, out ulong addr))
                {
                    return SegEmulOutcome.None;
                }
                ulong lhs = ReadVal(readMem, addr, w, out bool mok);
                if (!mok)
                {
                    return SegEmulOutcome.ReadFault(addr);
                }
                if (!EvalX86Shift(inst.Op, lhs, cnt, w, ref eflags, out ulong res))
                {
                    return SegEmulOutcome.None;
                }
                if (!WriteVal(writeMem, addr, w, res))
                {
                    return SegEmulOutcome.WriteFault(addr);
                }
                nextPC = fallthroughPC;
                return SegEmulOutcome.Done;
            }
            return SegEmulOutcome.None;
        }
        if (inst.Op == Op.IMUL)
        {
            if (!IsReg(a0, out Reg dstReg) || a1.IsNone)
            {
                return SegEmulOutcome.None;
            }
            if (!ReadX86Reg(regs, dstReg, out ulong dstVal, out int w) || (w != 2 && w != 4 && w != 8))
            {
                return SegEmulOutcome.None;
            }
            long lhs, rhs;
            if (!a2.IsNone)
            {
                bool ok1 = ReadOperand(a1, w, pc, len, addr32, fsBase, gsBase, regs, readMem, out ulong v1, out bool fault, out ulong fAddr);
                if (fault)
                {
                    return SegEmulOutcome.ReadFault(fAddr);
                }
                if (!ok1 || a2.Kind != ArgKind.Imm)
                {
                    return SegEmulOutcome.None;
                }
                lhs = SignExtendTo64(v1, w);
                rhs = a2.Imm;
            }
            else
            {
                bool ok2 = ReadOperand(a1, w, pc, len, addr32, fsBase, gsBase, regs, readMem, out ulong v2, out bool fault, out ulong fAddr);
                if (fault)
                {
                    return SegEmulOutcome.ReadFault(fAddr);
                }
                if (!ok2)
                {
                    return SegEmulOutcome.None;
                }
                lhs = SignExtendTo64(dstVal, w);
                rhs = SignExtendTo64(v2, w);
            }
            ulong res;
            bool overflow;
            if (w == 8)
            {
                ulong hi = Math.BigMul((ulong)lhs, (ulong)rhs, out ulong lo);
                if ((lhs < 0) != (rhs < 0))
                {
                    hi -= lhs < 0 ? (ulong)rhs : (ulong)lhs;
                }
                else if (lhs < 0 && rhs < 0)
                {
                    hi -= (ulong)lhs + (ulong)rhs;
                }
                res = lo;
                ulong signExt = (ulong)((long)lo >> 63);
                overflow = hi != signExt;
            }
            else
            {
                long prod = lhs * rhs;
                res = (ulong)prod & WidthMask(w);
                overflow = SignExtendTo64(res, w) != prod;
            }
            if (!WriteX86Reg(regs, dstReg, res))
            {
                return SegEmulOutcome.None;
            }
            if (overflow)
            {
                eflags |= EflagCF | EflagOF;
            }
            else
            {
                eflags &= ~(EflagCF | EflagOF);
            }
            nextPC = fallthroughPC;
            return SegEmulOutcome.Done;
        }
        if (inst.Op is Op.BT or Op.BTS or Op.BTR or Op.BTC)
        {
            return EmulateBitTest(in inst, pc, fsBase, gsBase, regs, ref eflags, ref nextPC, readMem, writeMem);
        }
        if (inst.Op == Op.XCHG)
        {
            if (!IsReg(a0, out Reg r0) || !IsReg(a1, out Reg r1))
            {
                return SegEmulOutcome.None;
            }
            bool rok0 = ReadX86Reg(regs, r0, out ulong v0, out int w0);
            bool rok1 = ReadX86Reg(regs, r1, out ulong v1, out int w1);
            if (!rok0 || !rok1 || w0 != w1)
            {
                return SegEmulOutcome.None;
            }
            WriteX86Reg(regs, r0, v1);
            WriteX86Reg(regs, r1, v0);
            nextPC = fallthroughPC;
            return SegEmulOutcome.Done;
        }
        if (inst.Op == Op.PUSH)
        {
            if (HasOperandSize16(in inst, code[..len]))
            {
                return SegEmulOutcome.None;
            }
            ulong val;
            switch (a0.Kind)
            {
                case ArgKind.Reg:
                    if (!ReadX86Reg(regs, a0.Reg, out val, out int w) || w != 8)
                    {
                        return SegEmulOutcome.None;
                    }
                    break;
                case ArgKind.Imm:
                    val = (ulong)a0.Imm;
                    break;
                case ArgKind.Mem:
                {
                    bool ok = ReadOperand(a0, 8, pc, len, addr32, fsBase, gsBase, regs, readMem, out val, out bool fault, out ulong fAddr);
                    if (fault)
                    {
                        return SegEmulOutcome.ReadFault(fAddr);
                    }
                    if (!ok)
                    {
                        return SegEmulOutcome.None;
                    }
                    break;
                }
                default:
                    return SegEmulOutcome.None;
            }
            ulong newSP = regs[4] - 8;
            if (!WriteVal(writeMem, newSP, 8, val))
            {
                return SegEmulOutcome.WriteFault(newSP);
            }
            regs[4] = newSP;
            nextPC = fallthroughPC;
            return SegEmulOutcome.Done;
        }
        if (inst.Op == Op.POP)
        {
            if (HasOperandSize16(in inst, code[..len]))
            {
                return SegEmulOutcome.None;
            }
            ulong sp = regs[4];
            ulong val = ReadVal(readMem, sp, 8, out bool ok);
            if (!ok)
            {
                return SegEmulOutcome.ReadFault(sp);
            }
            switch (a0.Kind)
            {
                case ArgKind.Reg:
                {
                    int idx = X86RegIndexWidth(a0.Reg, out int w, out _);
                    if (idx < 0 || w != 8)
                    {
                        return SegEmulOutcome.None;
                    }
                    regs[4] = sp + 8;
                    regs[idx] = val;
                    break;
                }
                case ArgKind.Mem:
                {
                    // POP [rsp+...] evaluates the destination after incrementing RSP.
                    regs[4] = sp + 8;
                    if (!EvalX86MemAddr(a0.Mem, pc, len, fsBase, gsBase, regs, true, addr32, out ulong addr))
                    {
                        regs[4] = sp;
                        return SegEmulOutcome.None;
                    }
                    if (!WriteVal(writeMem, addr, 8, val))
                    {
                        regs[4] = sp;
                        return SegEmulOutcome.WriteFault(addr);
                    }
                    break;
                }
                default:
                    return SegEmulOutcome.None;
            }
            nextPC = fallthroughPC;
            return SegEmulOutcome.Done;
        }
        if (inst.Op is Op.JMP or Op.CALL)
        {
            if (HasOperandSize16(in inst, code[..len]))
            {
                return SegEmulOutcome.None;
            }
            ulong target;
            switch (a0.Kind)
            {
                case ArgKind.Rel:
                    target = (ulong)((long)fallthroughPC + a0.Rel);
                    break;
                case ArgKind.Reg:
                    if (!ReadX86Reg(regs, a0.Reg, out target, out int w) || w != 8)
                    {
                        return SegEmulOutcome.None;
                    }
                    break;
                case ArgKind.Mem:
                {
                    bool ok = ReadOperand(a0, 8, pc, len, addr32, fsBase, gsBase, regs, readMem, out target, out bool fault, out ulong fAddr);
                    if (fault)
                    {
                        return SegEmulOutcome.ReadFault(fAddr);
                    }
                    if (!ok)
                    {
                        return SegEmulOutcome.None;
                    }
                    break;
                }
                default:
                    return SegEmulOutcome.None;
            }
            if (inst.Op == Op.CALL)
            {
                ulong newSP = regs[4] - 8;
                if (!WriteVal(writeMem, newSP, 8, fallthroughPC))
                {
                    return SegEmulOutcome.WriteFault(newSP);
                }
                regs[4] = newSP;
            }
            nextPC = target;
            return SegEmulOutcome.Done;
        }
        if (inst.Op == Op.RET)
        {
            if (HasOperandSize16(in inst, code[..len]))
            {
                return SegEmulOutcome.None;
            }
            ulong popExtra = 0;
            if (!a0.IsNone)
            {
                if (a0.Kind != ArgKind.Imm)
                {
                    return SegEmulOutcome.None;
                }
                popExtra = (ushort)a0.Imm;
            }
            ulong sp = regs[4];
            ulong retAddr = ReadVal(readMem, sp, 8, out bool ok);
            if (!ok)
            {
                return SegEmulOutcome.ReadFault(sp);
            }
            regs[4] = sp + 8 + popExtra;
            nextPC = retAddr;
            return SegEmulOutcome.Done;
        }
        if (inst.Op is Op.JECXZ or Op.JRCXZ)
        {
            if (HasOperandSize16(in inst, code[..len]) || a0.Kind != ArgKind.Rel)
            {
                return SegEmulOutcome.None;
            }
            bool taken = inst.Op == Op.JECXZ ? (uint)regs[1] == 0 : regs[1] == 0;
            nextPC = taken ? (ulong)((long)fallthroughPC + a0.Rel) : fallthroughPC;
            return SegEmulOutcome.Done;
        }
        if (opStr.Length > 1 && opStr[0] == 'J')
        {
            if (HasOperandSize16(in inst, code[..len]))
            {
                return SegEmulOutcome.None;
            }
            bool cok = EvalX86Cond(opStr.AsSpan(1), eflags, out bool cond);
            if (!cok || a0.Kind != ArgKind.Rel)
            {
                return SegEmulOutcome.None;
            }
            nextPC = cond ? (ulong)((long)fallthroughPC + a0.Rel) : fallthroughPC;
            return SegEmulOutcome.Done;
        }
        return SegEmulOutcome.None;
    }

    private static ulong RunUnary(Op op, ulong v, int w, ref uint eflags)
    {
        switch (op)
        {
            case Op.INC:
            case Op.DEC:
            {
                uint oldCF = eflags & EflagCF;
                ulong res = EvalX86ALU(op == Op.DEC ? Op.SUB : Op.ADD, v, 1, w, ref eflags, out _);
                eflags = (eflags & ~EflagCF) | oldCF;
                return res;
            }
            case Op.NEG:
            {
                ulong res = EvalX86ALU(Op.SUB, 0, v, w, ref eflags, out _);
                if ((v & WidthMask(w)) != 0)
                {
                    eflags |= EflagCF;
                }
                else
                {
                    eflags &= ~EflagCF;
                }
                return res;
            }
            default:
                return ~v & WidthMask(w);
        }
    }

    private static SegEmulOutcome EmulateBitTest(
        in Inst inst, ulong pc, ulong fsBase, ulong gsBase, Span<ulong> regs, ref uint eflags, ref ulong nextPC,
        GuestMemReader readMem, GuestMemWriter writeMem)
    {
        ulong fallthroughPC = pc + (ulong)inst.Len;
        Arg a0 = inst.Args[0];
        Arg a1 = inst.Args[1];
        if (a0.Kind == ArgKind.Reg)
        {
            if (!ReadX86Reg(regs, a0.Reg, out ulong lhs, out int w) || (w != 2 && w != 4 && w != 8))
            {
                return SegEmulOutcome.None;
            }
            ulong bitIdx;
            if (a1.Kind == ArgKind.Imm)
            {
                bitIdx = (ulong)(byte)a1.Imm % (ulong)(w * 8);
            }
            else if (a1.Kind == ArgKind.Reg)
            {
                if (!ReadX86Reg(regs, a1.Reg, out ulong bv, out int bw) || bw != w)
                {
                    return SegEmulOutcome.None;
                }
                bitIdx = bv % (ulong)(w * 8);
            }
            else
            {
                return SegEmulOutcome.None;
            }
            ulong bitMask = 1UL << (int)bitIdx;
            if ((lhs & bitMask) != 0)
            {
                eflags |= EflagCF;
            }
            else
            {
                eflags &= ~EflagCF;
            }
            switch (inst.Op)
            {
                case Op.BTS:
                    WriteX86Reg(regs, a0.Reg, lhs | bitMask);
                    break;
                case Op.BTR:
                    WriteX86Reg(regs, a0.Reg, lhs & ~bitMask);
                    break;
                case Op.BTC:
                    WriteX86Reg(regs, a0.Reg, lhs ^ bitMask);
                    break;
            }
            nextPC = fallthroughPC;
            return SegEmulOutcome.Done;
        }
        if (a0.Kind == ArgKind.Mem)
        {
            int w = MemWidth(in inst);
            if (w != 2 && w != 4 && w != 8)
            {
                return SegEmulOutcome.None;
            }
            if (!EvalX86MemAddr(a0.Mem, pc, inst.Len, fsBase, gsBase, regs, true, inst.AddrSize == 32, out ulong addr))
            {
                return SegEmulOutcome.None;
            }
            ulong bitIdx;
            if (a1.Kind == ArgKind.Imm)
            {
                bitIdx = (ulong)(byte)a1.Imm % (ulong)(w * 8);
            }
            else if (a1.Kind == ArgKind.Reg)
            {
                if (!ReadX86Reg(regs, a1.Reg, out ulong bv, out int bw) || bw != w)
                {
                    return SegEmulOutcome.None;
                }
                long bitOff = SignExtendTo64(bv, w);
                int shift = w == 4 ? 5 : w == 8 ? 6 : 4;
                long wordOff = bitOff >> shift;
                addr += (ulong)wordOff * (ulong)w;
                bitIdx = (ulong)bitOff & (ulong)((w * 8) - 1);
            }
            else
            {
                return SegEmulOutcome.None;
            }
            ulong lhs = ReadVal(readMem, addr, w, out bool mok);
            if (!mok)
            {
                return SegEmulOutcome.ReadFault(addr);
            }
            ulong bitMask = 1UL << (int)bitIdx;
            if ((lhs & bitMask) != 0)
            {
                eflags |= EflagCF;
            }
            else
            {
                eflags &= ~EflagCF;
            }
            ulong res = 0;
            bool writeBack = false;
            switch (inst.Op)
            {
                case Op.BTS:
                    res = lhs | bitMask;
                    writeBack = true;
                    break;
                case Op.BTR:
                    res = lhs & ~bitMask;
                    writeBack = true;
                    break;
                case Op.BTC:
                    res = lhs ^ bitMask;
                    writeBack = true;
                    break;
            }
            if (writeBack && !WriteVal(writeMem, addr, w, res))
            {
                return SegEmulOutcome.WriteFault(addr);
            }
            nextPC = fallthroughPC;
            return SegEmulOutcome.Done;
        }
        return SegEmulOutcome.None;
    }

    private static bool HasOperandSize16(in Inst inst, ReadOnlySpan<byte> raw)
    {
        if (inst.DataSize == 16)
        {
            return true;
        }
        for (int i = 0; i < 14; i++)
        {
            ushort p = inst.Prefix[i];
            if (p == 0)
            {
                break;
            }
            if ((p & 0xFF) == 0x66)
            {
                return true;
            }
        }
        for (int i = 0; i < raw.Length && X86Decode.IsX86Prefix(raw[i]); i++)
        {
            if (raw[i] == 0x66)
            {
                return true;
            }
        }
        return false;
    }

    private static bool IsDisallowedScratchOp(in Inst inst)
    {
        switch (inst.Op)
        {
            case Op.MOVSB or Op.MOVSW or Op.MOVSQ or Op.CMPSB or Op.CMPSW or Op.CMPSQ
                or Op.STOSB or Op.STOSW or Op.STOSD or Op.STOSQ or Op.LODSB or Op.LODSW or Op.LODSD or Op.LODSQ
                or Op.SCASB or Op.SCASW or Op.SCASD or Op.SCASQ or Op.INSB or Op.INSW or Op.INSD
                or Op.OUTSB or Op.OUTSW or Op.OUTSD or Op.XLATB or Op.MASKMOVQ or Op.MASKMOVDQU or Op.VMASKMOVDQU
                or Op.ENTER or Op.LEAVE or Op.PUSH or Op.POP or Op.PUSHF or Op.PUSHFQ or Op.POPF or Op.POPFQ
                or Op.JMP or Op.LJMP or Op.CALL or Op.LCALL or Op.RET or Op.LRET or Op.IRET or Op.IRETD or Op.IRETQ
                or Op.SYSCALL or Op.SYSENTER or Op.SYSEXIT or Op.SYSRET or Op.INT or Op.INTO or Op.UD2 or Op.HLT
                or Op.RDFSBASE or Op.RDGSBASE or Op.WRFSBASE or Op.WRGSBASE:
                return true;
            case Op.BT or Op.BTS or Op.BTR or Op.BTC:
                // Register bit offsets on memory operands index outside the operand.
                if (inst.Args[0].Kind == ArgKind.Mem && inst.Args[1].Kind == ArgKind.Reg)
                {
                    return true;
                }
                break;
            case Op.MOVSD or Op.CMPSD:
            {
                bool hasXMM = false;
                for (int i = 0; i < 6; i++)
                {
                    if (IsReg(inst.Args[i], out Reg r) && r >= Reg.X0 && r <= Reg.X31)
                    {
                        hasXMM = true;
                        break;
                    }
                }
                if (!hasXMM)
                {
                    return true;
                }
                break;
            }
        }
        string opStr = OpString(inst.Op);
        return opStr.StartsWith("XSAVE", StringComparison.Ordinal) || opStr.StartsWith("XRSTOR", StringComparison.Ordinal) ||
            opStr.StartsWith("FXSAVE", StringComparison.Ordinal) || opStr.StartsWith("FXRSTOR", StringComparison.Ordinal);
    }

    /// <summary>The byte span that the memory operand of inst accesses (Go: guardedMemBytes).</summary>
    public static int GuardedMemBytes(in Inst inst)
    {
        if (inst.MemBytes > 0)
        {
            return inst.MemBytes;
        }
        switch (inst.Op)
        {
            case Op.FLD or Op.FSTP or Op.FBLD or Op.FBSTP:
                return 10;
            case Op.FLDENV or Op.FNSTENV:
                return 28;
            case Op.FRSTOR or Op.FNSAVE:
                return 108;
        }
        for (int i = 0; i < 6; i++)
        {
            if (IsReg(inst.Args[i], out Reg r))
            {
                if (r >= Reg.Z0 && r <= Reg.Z31)
                {
                    return 64;
                }
                if (r >= Reg.Y0 && r <= Reg.Y31)
                {
                    return 32;
                }
                if (r >= Reg.X0 && r <= Reg.X31)
                {
                    return 16;
                }
            }
        }
        int n = InferMemBytes(in inst);
        return n > 0 ? n : 1;
    }

    private static ReadOnlySpan<byte> ScratchCandidates => [6, 7, 8, 9, 10, 11, 14, 15];

    /// <summary>
    /// Builds a rewrite of the first instruction of code at guest address pc
    /// that holds no raw kernel-entry opcode and addresses memory through a
    /// scratch register (Go: planGuardedScratchInsn).
    /// </summary>
    public static bool PlanGuardedScratchInsn(ReadOnlySpan<byte> code, ulong pc, ulong fsBase, ulong gsBase, ReadOnlySpan<ulong> regs, out GuardedScratchPlan plan)
    {
        plan = default;
        if (X86Decode.Decode(code, out Inst inst) != DecodeError.None || inst.Op == 0 || inst.Len == 0 || inst.Len > code.Length)
        {
            return false;
        }
        if (inst.AddrSize == 32 || IsDisallowedScratchOp(in inst))
        {
            return false;
        }
        ReadOnlySpan<byte> raw = code[..inst.Len];
        Mem memArg = default;
        int memCount = 0;
        bool hasHighByteReg = false;
        Span<bool> usedGPR = stackalloc bool[16];
        // Reserve RAX, RCX, RDX, RBX, RSP, and RBP for implicit operands.
        for (int r = 0; r <= 5; r++)
        {
            usedGPR[r] = true;
        }
        for (int i = 0; i < 6; i++)
        {
            Arg arg = inst.Args[i];
            switch (arg.Kind)
            {
                case ArgKind.Rel:
                    return false;
                case ArgKind.Reg:
                {
                    int idx = X86RegIndexWidth(arg.Reg, out _, out bool high);
                    if (idx >= 0)
                    {
                        usedGPR[idx] = true;
                        if (high)
                        {
                            hasHighByteReg = true;
                        }
                    }
                    break;
                }
                case ArgKind.Mem:
                {
                    memCount++;
                    memArg = arg.Mem;
                    int bi = X86RegIndexWidth(memArg.Base, out _, out _);
                    if (bi >= 0)
                    {
                        usedGPR[bi] = true;
                    }
                    int ii = X86RegIndexWidth(memArg.Index, out _, out _);
                    if (ii >= 0)
                    {
                        usedGPR[ii] = true;
                    }
                    break;
                }
            }
        }
        if (memCount > 1 || HasInvalidLockPrefix(in inst, memCount > 0))
        {
            return false;
        }

        // Parse legacy and REX prefixes up to the opcode or VEX lead byte.
        int pIdx = 0;
        var cleanPrefixes = new List<byte>();
        int rexIdx = -1;
        Reg lastSeg = 0;
        while (pIdx < raw.Length && X86Decode.IsX86Prefix(raw[pIdx]))
        {
            byte b = raw[pIdx];
            pIdx++;
            switch (b)
            {
                case 0x64:
                    lastSeg = Reg.FS;
                    continue;
                case 0x65:
                    lastSeg = Reg.GS;
                    continue;
                case 0x26 or 0x2E or 0x36 or 0x3E:
                    continue;
                case 0x67:
                    return false;
            }
            if (b >= 0x40 && b <= 0x4F)
            {
                rexIdx = cleanPrefixes.Count;
            }
            cleanPrefixes.Add(b);
        }
        if (pIdx >= raw.Length)
        {
            return false;
        }
        // Reject 4-byte EVEX and XOP encodings.
        if (raw[pIdx] == 0x62 || (raw[pIdx] == 0x8F && pIdx + 1 < raw.Length && (raw[pIdx + 1] & 0x38) != 0))
        {
            return false;
        }

        if (memCount == 0)
        {
            if (lastSeg != 0 || PatcherAmd64.HasRawKernelExit(raw) || inst.PCRel != 0 || raw.Length > X86Decode.Amd64MaxInsnLen)
            {
                return false;
            }
            if (raw[pIdx] == 0xC5)
            {
                if (pIdx + 2 >= raw.Length)
                {
                    return false;
                }
                if (raw[pIdx + 2] != 0x77 && (pIdx + 3 >= raw.Length || (raw[pIdx + 3] >> 6) != 3))
                {
                    return false;
                }
            }
            else if (raw[pIdx] == 0xC4)
            {
                if (pIdx + 3 >= raw.Length)
                {
                    return false;
                }
                if (raw[pIdx + 3] != 0x77 && (pIdx + 4 >= raw.Length || (raw[pIdx + 4] >> 6) != 3))
                {
                    return false;
                }
            }
            plan = new GuardedScratchPlan(raw.ToArray(), false, 0, 0);
            return true;
        }

        if (inst.Op == Op.LEA)
        {
            return false;
        }

        var head = new List<byte>(cleanPrefixes);
        int modrmPos;
        bool isVEX2 = false;
        int vex1Idx = -1;
        int opcodeStartInHead = cleanPrefixes.Count;
        switch (raw[pIdx])
        {
            case 0xC5:
                if (pIdx + 3 >= raw.Length)
                {
                    return false;
                }
                isVEX2 = true;
                head.AddRange([raw[pIdx], raw[pIdx + 1], raw[pIdx + 2]]);
                modrmPos = pIdx + 3;
                break;
            case 0xC4:
            {
                if (pIdx + 4 >= raw.Length)
                {
                    return false;
                }
                vex1Idx = cleanPrefixes.Count + 1;
                byte vex1 = (byte)(raw[pIdx + 1] | 0x60);
                head.AddRange([raw[pIdx], vex1, raw[pIdx + 2], raw[pIdx + 3]]);
                modrmPos = pIdx + 4;
                break;
            }
            case 0x0F:
                if (pIdx + 2 >= raw.Length)
                {
                    return false;
                }
                if (raw[pIdx + 1] is 0x38 or 0x3A)
                {
                    if (pIdx + 3 >= raw.Length)
                    {
                        return false;
                    }
                    head.AddRange([raw[pIdx], raw[pIdx + 1], raw[pIdx + 2]]);
                    modrmPos = pIdx + 3;
                }
                else
                {
                    head.AddRange([raw[pIdx], raw[pIdx + 1]]);
                    modrmPos = pIdx + 2;
                }
                break;
            default:
                if (pIdx + 1 >= raw.Length)
                {
                    return false;
                }
                head.Add(raw[pIdx]);
                modrmPos = pIdx + 1;
                break;
        }
        if (rexIdx >= 0)
        {
            // Clear REX.X and REX.B before selecting a scratch base register.
            head[rexIdx] &= unchecked((byte)~0x03);
        }

        byte origModRM = raw[modrmPos];
        int mod = origModRM >> 6;
        int rm = origModRM & 7;
        if (mod == 3)
        {
            return false;
        }
        // x86asm omits Base=RIP and legacy segment overrides on VEX memory operands.
        if (mod == 0 && rm == 5 && memArg.Base == 0)
        {
            memArg = memArg with { Base = Reg.RIP };
        }
        if (lastSeg != 0 && memArg.Segment == 0)
        {
            memArg = memArg with { Segment = lastSeg };
        }
        if (!EvalX86MemAddr(memArg, pc, inst.Len, fsBase, gsBase, regs, true, false, out ulong effAddr))
        {
            return false;
        }
        int afterMem = modrmPos + 1;
        if (rm == 4)
        {
            if (afterMem >= raw.Length)
            {
                return false;
            }
            int sibBase = raw[afterMem] & 7;
            afterMem++;
            if (mod == 0 && sibBase == 5)
            {
                afterMem += 4;
            }
        }
        else if (mod == 0 && rm == 5)
        {
            afterMem += 4;
        }
        switch (mod)
        {
            case 1:
                afterMem++;
                break;
            case 2:
                afterMem += 4;
                break;
        }
        if (afterMem > raw.Length)
        {
            return false;
        }
        ReadOnlySpan<byte> tailImm = raw[afterMem..];

        foreach (byte cand in ScratchCandidates)
        {
            if (usedGPR[cand])
            {
                continue;
            }
            var candHead = new List<byte>(head);
            if (cand >= 8)
            {
                if (hasHighByteReg)
                {
                    continue;
                }
                if (isVEX2)
                {
                    // Promote 2-byte VEX to 3-byte VEX so R8 to R15 can be the base.
                    byte b1 = candHead[opcodeStartInHead + 1];
                    byte op = candHead[opcodeStartInHead + 2];
                    var promoted = new List<byte>(candHead.Count + 1);
                    promoted.AddRange(candHead.GetRange(0, opcodeStartInHead));
                    promoted.AddRange([0xC4, (byte)((b1 & 0x80) | 0x41), (byte)(b1 & 0x7F), op]);
                    candHead = promoted;
                }
                else if (vex1Idx >= 0)
                {
                    candHead[vex1Idx] &= unchecked((byte)~0x20);
                }
                else if (rexIdx >= 0)
                {
                    candHead[rexIdx] |= 0x01;
                }
                else
                {
                    candHead.Insert(opcodeStartInHead, 0x41);
                }
            }
            var rewritten = new byte[candHead.Count + 1 + tailImm.Length];
            candHead.CopyTo(rewritten);
            rewritten[candHead.Count] = (byte)((origModRM & 0x38) | (cand & 7));
            tailImm.CopyTo(rewritten.AsSpan(candHead.Count + 1));
            // Leave room in the 28-byte slot for the restore, the JMP, and an INT3.
            if (rewritten.Length > 14 || PatcherAmd64.HasRawKernelExit(rewritten))
            {
                continue;
            }
            if (X86Decode.Decode(rewritten, out Inst chk) != DecodeError.None || chk.Op != inst.Op || chk.Len != rewritten.Length)
            {
                continue;
            }
            plan = new GuardedScratchPlan(rewritten, true, cand, effAddr);
            return true;
        }
        return false;
    }
}
