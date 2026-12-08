// Port of golang.org/x/arch/x86/x86asm/decode.go (v0.32.0): the
// table-driven x86 decoder. The decoder program comes from
// X86asm.Tables.g.cs (oracle/x86asmgen.go). Errors are returned as a
// DecodeError instead of Go's error values; the Inst result matches Go's
// on every path, including the partial results of failing paths. The
// gnuCompat mode of Go's decode1 serves only the objdump comparison tests
// of x86asm and is not ported.

using System.Buffers.Binary;

namespace Gvx.X86asm;

/// <summary>The errors of <see cref="X86.Decode"/> (Go: ErrInvalidMode and friends).</summary>
public enum DecodeError : byte
{
    /// <summary>No error.</summary>
    None,

    /// <summary>"invalid x86 mode in Decode".</summary>
    InvalidMode,

    /// <summary>"truncated instruction".</summary>
    Truncated,

    /// <summary>"unrecognized instruction".</summary>
    Unrecognized,

    /// <summary>"internal error".</summary>
    Internal,

    /// <summary>"truncated", from the AVX decoder.</summary>
    AvxTruncated,

    /// <summary>"unknown AVX Opcode".</summary>
    AvxUnknownOpcode,

    /// <summary>"k0 mask not allowed".</summary>
    AvxK0Mask,
}

/// <summary>The x86 decoder (Go: package x86asm).</summary>
public static partial class X86
{
    private enum DecodeOp : ushort
    {
        xFail,
        xMatch,
        xJump,

        xCondByte,
        xCondSlashR,
        xCondPrefix,
        xCondIs64,
        xCondDataSize,
        xCondAddrSize,
        xCondIsMem,

        xSetOp,

        xReadSlashR,
        xReadIb,
        xReadIw,
        xReadId,
        xReadIo,
        xReadCb,
        xReadCw,
        xReadCd,
        xReadCp,
        xReadCm,

        xArg1,
        xArg3,
        xArgAL,
        xArgAX,
        xArgCL,
        xArgCR0dashCR7,
        xArgCS,
        xArgDR0dashDR7,
        xArgDS,
        xArgDX,
        xArgEAX,
        xArgEDX,
        xArgES,
        xArgFS,
        xArgGS,
        xArgImm16,
        xArgImm32,
        xArgImm64,
        xArgImm8,
        xArgImm8u,
        xArgImm16u,
        xArgM,
        xArgM128,
        xArgM256,
        xArgM1428byte,
        xArgM16,
        xArgM16and16,
        xArgM16and32,
        xArgM16and64,
        xArgM16colon16,
        xArgM16colon32,
        xArgM16colon64,
        xArgM16int,
        xArgM2byte,
        xArgM32,
        xArgM32and32,
        xArgM32fp,
        xArgM32int,
        xArgM512byte,
        xArgM64,
        xArgM64fp,
        xArgM64int,
        xArgM8,
        xArgM80bcd,
        xArgM80dec,
        xArgM80fp,
        xArgM94108byte,
        xArgMm,
        xArgMm1,
        xArgMm2,
        xArgMm2M64,
        xArgMmM32,
        xArgMmM64,
        xArgMem,
        xArgMoffs16,
        xArgMoffs32,
        xArgMoffs64,
        xArgMoffs8,
        xArgPtr16colon16,
        xArgPtr16colon32,
        xArgR16,
        xArgR16op,
        xArgR32,
        xArgR32M16,
        xArgR32M8,
        xArgR32op,
        xArgR64,
        xArgR64M16,
        xArgR64op,
        xArgR8,
        xArgR8op,
        xArgRAX,
        xArgRDX,
        xArgRM,
        xArgRM16,
        xArgRM32,
        xArgRM64,
        xArgRM8,
        xArgReg,
        xArgRegM16,
        xArgRegM32,
        xArgRegM8,
        xArgRel16,
        xArgRel32,
        xArgRel8,
        xArgSS,
        xArgST,
        xArgSTi,
        xArgSreg,
        xArgTR0dashTR7,
        xArgXmm,
        xArgXMM0,
        xArgXmm1,
        xArgXmm2,
        xArgXmm2M128,
        xArgYmm2M256,
        xArgXmm2M16,
        xArgXmm2M32,
        xArgXmm2M64,
        xArgXmmM128,
        xArgXmmM32,
        xArgXmmM64,
        xArgYmm1,
        xArgRmf16,
        xArgRmf32,
        xArgRmf64,
        xCount,
    }

    /// <summary>The message of Go's error value for e, or "" for none.</summary>
    public static string ErrorText(DecodeError e) => e switch
    {
        DecodeError.None => "",
        DecodeError.InvalidMode => "invalid x86 mode in Decode",
        DecodeError.Truncated => "truncated instruction",
        DecodeError.Unrecognized => "unrecognized instruction",
        DecodeError.Internal => "internal error",
        DecodeError.AvxTruncated => "truncated",
        DecodeError.AvxUnknownOpcode => "unknown AVX Opcode",
        _ => "k0 mask not allowed",
    };

    // The tables as arrays: a span over the generated data calls
    // RuntimeHelpers.CreateSpan, which allocates when the JIT does not expand it.
    private static readonly ushort[] s_decoder = Tables.Decoder.ToArray();
    private static readonly ushort[] s_avxIndex = Tables.AvxIndex.ToArray();

    // instPrefix returns an Inst describing just one prefix byte.
    private static DecodeError InstPrefix(byte b, int mode, out Inst inst)
    {
        ushort p = b;
        switch (p)
        {
            case PrefixBits.DataSize:
                p = mode == 16 ? PrefixBits.Data32 : PrefixBits.Data16;
                break;
            case PrefixBits.AddrSize:
                p = mode == 32 ? PrefixBits.Addr16 : PrefixBits.Addr32;
                break;
        }
        inst = default;
        inst.Len = 1;
        inst.Prefix[0] = p;
        return DecodeError.None;
    }

    // truncated reports a truncated instruction.
    private static DecodeError Truncated(ReadOnlySpan<byte> src, int mode, out Inst inst)
    {
        if (src.Length == 0)
        {
            inst = default;
            return DecodeError.Truncated;
        }
        return InstPrefix(src[0], mode, out inst);
    }

    private static DecodeError Internal(int pos, out Inst inst)
    {
        inst = default;
        inst.Len = pos;
        return DecodeError.Internal;
    }

    /// <summary>
    /// Decodes the leading bytes of src as one instruction (Go: x86asm.Decode).
    /// mode is 16, 32, or 64.
    /// </summary>
    public static DecodeError Decode(ReadOnlySpan<byte> src, int mode, out Inst inst)
    {
        switch (mode)
        {
            case 16:
            case 32:
            case 64:
                break;
            default:
                inst = default;
                return DecodeError.InvalidMode;
        }

        // Maximum instruction size is 15 bytes.
        if (src.Length > 15)
        {
            src = src[..15];
        }

        int pos = 0;
        int nprefix = 0;
        int lockIndex = -1;
        int repIndex = -1;
        int segIndex = -1;
        int dataSizeIndex = -1;
        int addrSizeIndex = -1;
        ushort rex = 0;
        ushort rexUsed = 0;
        int rexIndex = -1;
        ushort vex = 0;
        int vexIndex = -1;

        int addrMode = mode;
        int dataMode = mode;

        bool haveModrm = false;
        int modrm = 0;
        int mod = 0;
        int regop = 0;
        int rm = 0;

        Mem mem = default;
        bool haveMem = false;

        bool haveSIB = false;
        int sib;
        int scale;
        int index;
        int @base = 0;
        int displen = 0;
        int dispoff = 0;

        long imm = 0;
        sbyte imm8 = 0;
        long immc = 0;
        int immcpos = 0;

        int opshift;
        inst = default;
        int narg = 0;

        if (mode == 64)
        {
            dataMode = 32;
        }

        // Read non-REX prefixes.
        for (; pos < src.Length; pos++)
        {
            ushort p = src[pos];
            bool stop = false;
            switch (p)
            {
                default:
                    nprefix = pos;
                    stop = true;
                    break;

                // Group 1 - lock and repeat prefixes.
                case 0xF0:
                    if (lockIndex >= 0)
                    {
                        inst.Prefix[lockIndex] |= PrefixBits.Ignored;
                    }
                    lockIndex = pos;
                    break;
                case 0xF2:
                case 0xF3:
                    if (repIndex >= 0)
                    {
                        inst.Prefix[repIndex] |= PrefixBits.Ignored;
                    }
                    repIndex = pos;
                    break;

                // Group 2 - segment override / branch hints.
                case 0x26:
                case 0x2E:
                case 0x36:
                case 0x3E:
                    if (mode == 64)
                    {
                        p |= PrefixBits.Ignored;
                        break;
                    }
                    goto case 0x64;
                case 0x64:
                case 0x65:
                    if (segIndex >= 0)
                    {
                        inst.Prefix[segIndex] |= PrefixBits.Ignored;
                    }
                    segIndex = pos;
                    break;

                // Group 3 - operand size override.
                case 0x66:
                    if (mode == 16)
                    {
                        dataMode = 32;
                        p = PrefixBits.Data32;
                    }
                    else
                    {
                        dataMode = 16;
                        p = PrefixBits.Data16;
                    }
                    if (dataSizeIndex >= 0)
                    {
                        inst.Prefix[dataSizeIndex] |= PrefixBits.Ignored;
                    }
                    dataSizeIndex = pos;
                    break;

                // Group 4 - address size override.
                case 0x67:
                    if (mode == 32)
                    {
                        addrMode = 16;
                        p = PrefixBits.Addr16;
                    }
                    else
                    {
                        addrMode = 32;
                        p = PrefixBits.Addr32;
                    }
                    if (addrSizeIndex >= 0)
                    {
                        inst.Prefix[addrSizeIndex] |= PrefixBits.Ignored;
                    }
                    addrSizeIndex = pos;
                    break;

                // Group 5 - VEX encoding.
                case 0xC5:
                    if (pos == 0 && pos + 1 < src.Length && (mode == 64 || (mode == 32 && (src[pos + 1] & 0xc0) == 0xc0)))
                    {
                        vex = p;
                        vexIndex = pos;
                        inst.Prefix[pos] = p;
                        inst.Prefix[pos + 1] = src[pos + 1];
                        pos += 2;
                    }
                    nprefix = pos;
                    stop = true;
                    break;
                case 0xC4:
                    if (pos == 0 && pos + 2 < src.Length && (mode == 64 || (mode == 32 && (src[pos + 1] & 0xc0) == 0xc0)))
                    {
                        vex = p;
                        vexIndex = pos;
                        inst.Prefix[pos] = p;
                        inst.Prefix[pos + 1] = src[pos + 1];
                        inst.Prefix[pos + 2] = src[pos + 2];
                        pos += 3;
                    }
                    nprefix = pos;
                    stop = true;
                    break;

                // EVEX encoding.
                case 0x62:
                    if (pos == 0 && pos + 3 < src.Length && (mode == 64 || (mode == 32 && (src[pos + 1] & 0xc0) == 0xc0)))
                    {
                        vex = p;
                        vexIndex = pos;
                        inst.Prefix[pos] = p;
                        inst.Prefix[pos + 1] = src[pos + 1];
                        inst.Prefix[pos + 2] = src[pos + 2];
                        inst.Prefix[pos + 3] = src[pos + 3];
                        pos += 4;
                    }
                    nprefix = pos;
                    stop = true;
                    break;
            }
            if (stop)
            {
                break;
            }

            if (pos >= 14)
            {
                return InstPrefix(src[0], mode, out inst); // too long
            }

            inst.Prefix[pos] = p;
        }

        // Read REX prefix.
        if (pos < src.Length && mode == 64 && PrefixBits.IsREX(src[pos]) && vex == 0)
        {
            rex = src[pos];
            rexIndex = pos;
            if (pos >= 14)
            {
                return InstPrefix(src[0], mode, out inst); // too long
            }
            inst.Prefix[pos] = rex;
            pos++;
            if ((rex & PrefixBits.REXW) != 0)
            {
                dataMode = 64;
                if (dataSizeIndex >= 0)
                {
                    inst.Prefix[dataSizeIndex] |= PrefixBits.Ignored;
                }
            }
        }

        opshift = 24;

        if (vex != 0)
        {
            // The VEX.W bit selects 64 bit registers.
            switch (vex & 0xFF)
            {
                case PrefixBits.VEX3Bytes:
                case PrefixBits.EVEX:
                    if ((inst.Prefix[vexIndex + 2] & 0x80) != 0)
                    {
                        dataMode = 64;
                    }
                    break;
            }
            inst.DataSize = dataMode;
            return DecodeAVX(src, pos, vex, vexIndex, ref inst, mode);
        }

        ReadOnlySpan<ushort> decoder = s_decoder;
        int pc = 1;
        while (true)
        {
            ushort x = decoder[pc];
            pc++;

            // Read and decode ModR/M if needed by opcode.
            DecodeOp op = (DecodeOp)x;
            if (op == DecodeOp.xCondSlashR || op == DecodeOp.xReadSlashR)
            {
                if (haveModrm)
                {
                    return Internal(pos, out inst);
                }
                haveModrm = true;
                if (pos >= src.Length)
                {
                    return Truncated(src, mode, out inst);
                }
                modrm = src[pos];
                pos++;
                if (opshift >= 0)
                {
                    inst.Opcode |= (uint)modrm << opshift;
                    opshift -= 8;
                }
                mod = modrm >> 6;
                regop = (modrm >> 3) & 07;
                rm = modrm & 07;
                if ((rex & PrefixBits.REXR) != 0)
                {
                    rexUsed |= PrefixBits.REXR;
                    regop |= 8;
                }
                if (addrMode == 16)
                {
                    // 16-bit modrm form.
                    if (mod != 3)
                    {
                        haveMem = true;
                        mem = Addr16[rm];
                        if (rm == 6 && mod == 0)
                        {
                            mem.Base = 0;
                        }

                        // Consume disp16 if present.
                        if ((mod == 0 && rm == 6) || mod == 2)
                        {
                            if (pos + 2 > src.Length)
                            {
                                return Truncated(src, mode, out inst);
                            }
                            mem.Disp = BinaryPrimitives.ReadUInt16LittleEndian(src[pos..]);
                            pos += 2;
                        }

                        // Consume disp8 if present.
                        if (mod == 1)
                        {
                            if (pos >= src.Length)
                            {
                                return Truncated(src, mode, out inst);
                            }
                            mem.Disp = (sbyte)src[pos];
                            pos++;
                        }
                    }
                }
                else
                {
                    haveMem = mod != 3;

                    // 32-bit or 64-bit form. Consume SIB encoding if present.
                    if (rm == 4 && mod != 3)
                    {
                        haveSIB = true;
                        if (pos >= src.Length)
                        {
                            return Truncated(src, mode, out inst);
                        }
                        sib = src[pos];
                        pos++;
                        if (opshift >= 0)
                        {
                            inst.Opcode |= (uint)sib << opshift;
                            opshift -= 8;
                        }
                        scale = sib >> 6;
                        index = (sib >> 3) & 07;
                        @base = sib & 07;
                        if ((rex & PrefixBits.REXB) != 0 || (vex == 0xC4 && (inst.Prefix[vexIndex + 1] & 0x20) == 0))
                        {
                            rexUsed |= PrefixBits.REXB;
                            @base |= 8;
                        }
                        if ((rex & PrefixBits.REXX) != 0 || (vex == 0xC4 && (inst.Prefix[vexIndex + 1] & 0x40) == 0))
                        {
                            rexUsed |= PrefixBits.REXX;
                            index |= 8;
                        }

                        mem.Scale = (byte)(1 << scale);
                        if (index != 4)
                        {
                            mem.Index = BaseRegForBits(addrMode) + (byte)index;
                        }
                        if (!((@base & 7) == 5 && mod == 0))
                        {
                            mem.Base = BaseRegForBits(addrMode) + (byte)@base;
                        }
                    }
                    else
                    {
                        if ((rex & PrefixBits.REXB) != 0)
                        {
                            rexUsed |= PrefixBits.REXB;
                            rm |= 8;
                        }
                        if ((mod == 0 && (rm & 7) == 5) || (rm & 7) == 4)
                        {
                            // base omitted
                        }
                        else if (mod != 3)
                        {
                            mem.Base = BaseRegForBits(addrMode) + (byte)rm;
                        }
                    }

                    // Consume disp32 if present.
                    if ((mod == 0 && ((rm & 7) == 5 || (haveSIB && (@base & 7) == 5))) || mod == 2)
                    {
                        if (pos + 4 > src.Length)
                        {
                            return Truncated(src, mode, out inst);
                        }
                        dispoff = pos;
                        displen = 4;
                        mem.Disp = BinaryPrimitives.ReadUInt32LittleEndian(src[pos..]);
                        pos += 4;
                    }

                    // Consume disp8 if present.
                    if (mod == 1)
                    {
                        if (pos >= src.Length)
                        {
                            return Truncated(src, mode, out inst);
                        }
                        dispoff = pos;
                        displen = 1;
                        mem.Disp = (sbyte)src[pos];
                        pos++;
                    }

                    // In 64-bit, mod=0 rm=5 is PC-relative instead of just disp.
                    if (mode == 64 && mod == 0 && (rm & 7) == 5)
                    {
                        mem.Base = addrMode == 32 ? Reg.EIP : Reg.RIP;
                    }
                }

                if (segIndex >= 0)
                {
                    mem.Segment = PrefixToSegment(inst.Prefix[segIndex]);
                }
            }

            // Execute single opcode.
            switch (op)
            {
                default:
                    return Internal(pos, out inst);

                case DecodeOp.xFail:
                    inst.Op = 0;
                    goto Done;

                case DecodeOp.xMatch:
                    goto Done;

                case DecodeOp.xJump:
                    pc = decoder[pc];
                    break;

                case DecodeOp.xCondByte:
                    {
                        if (pos >= src.Length)
                        {
                            return Truncated(src, mode, out inst);
                        }
                        byte b = src[pos];
                        int n = decoder[pc];
                        pc++;
                        bool matched = false;
                        for (int i = 0; i < n; i++)
                        {
                            ushort xb = decoder[pc];
                            int xpc = decoder[pc + 1];
                            pc += 2;
                            if (b == (byte)xb)
                            {
                                pc = xpc;
                                pos++;
                                if (opshift >= 0)
                                {
                                    inst.Opcode |= (uint)b << opshift;
                                    opshift -= 8;
                                }
                                matched = true;
                                break;
                            }
                        }
                        if (matched)
                        {
                            break;
                        }
                        // xCondByte is the only conditional with a fall through.
                        if ((DecodeOp)decoder[pc] == DecodeOp.xJump)
                        {
                            pc = decoder[pc + 1];
                        }
                        if ((DecodeOp)decoder[pc] == DecodeOp.xFail)
                        {
                            pos++;
                        }
                        break;
                    }

                case DecodeOp.xCondIs64:
                    pc = mode == 64 ? decoder[pc + 1] : decoder[pc];
                    break;

                case DecodeOp.xCondIsMem:
                    {
                        bool isMem = haveMem;
                        if (!haveModrm)
                        {
                            if (pos >= src.Length)
                            {
                                return InstPrefix(src[0], mode, out inst); // too long
                            }
                            isMem = (src[pos] >> 6) != 3;
                        }
                        pc = isMem ? decoder[pc + 1] : decoder[pc];
                        break;
                    }

                case DecodeOp.xCondDataSize:
                    switch (dataMode)
                    {
                        case 16:
                            if (dataSizeIndex >= 0)
                            {
                                inst.Prefix[dataSizeIndex] |= PrefixBits.Implicit;
                            }
                            pc = decoder[pc];
                            break;
                        case 32:
                            if (dataSizeIndex >= 0)
                            {
                                inst.Prefix[dataSizeIndex] |= PrefixBits.Implicit;
                            }
                            pc = decoder[pc + 1];
                            break;
                        case 64:
                            rexUsed |= PrefixBits.REXW;
                            pc = decoder[pc + 2];
                            break;
                    }
                    break;

                case DecodeOp.xCondAddrSize:
                    switch (addrMode)
                    {
                        case 16:
                            if (addrSizeIndex >= 0)
                            {
                                inst.Prefix[addrSizeIndex] |= PrefixBits.Implicit;
                            }
                            pc = decoder[pc];
                            break;
                        case 32:
                            if (addrSizeIndex >= 0)
                            {
                                inst.Prefix[addrSizeIndex] |= PrefixBits.Implicit;
                            }
                            pc = decoder[pc + 1];
                            break;
                        case 64:
                            pc = decoder[pc + 2];
                            break;
                    }
                    break;

                case DecodeOp.xCondPrefix:
                    {
                        // Conditional branch based on presence or absence of prefixes.
                        // See decode.go for the long discussion of the conflict rules.
                        int n = decoder[pc];
                        pc++;
                        bool jumped = false;
                        for (int j = 0; j < n; j++)
                        {
                            ushort prefix = decoder[pc + (2 * j)];
                            if (PrefixBits.IsREX(prefix))
                            {
                                rexUsed |= prefix;
                                if ((rex & prefix) == prefix)
                                {
                                    pc = decoder[pc + (2 * j) + 1];
                                    jumped = true;
                                    break;
                                }
                                continue;
                            }
                            bool ok = false;
                            if (prefix == 0)
                            {
                                ok = true;
                            }
                            else if (prefix == 0xC5 || prefix == 0xC4)
                            {
                                if (vex == prefix)
                                {
                                    ok = true;
                                }
                            }
                            else if (vex != 0 && (prefix == 0x0F || prefix == 0x0F38 || prefix == 0x0F3A ||
                                prefix == 0x66 || prefix == 0xF2 || prefix == 0xF3))
                            {
                                ushort vexM, vexP;
                                if (vex == 0xC5)
                                {
                                    vexM = 1; // 2 byte vex always implies 0F
                                    vexP = inst.Prefix[vexIndex + 1];
                                }
                                else
                                {
                                    vexM = inst.Prefix[vexIndex + 1];
                                    vexP = inst.Prefix[vexIndex + 2];
                                }
                                switch (prefix)
                                {
                                    case 0x66:
                                        ok = (vexP & 3) == 1;
                                        break;
                                    case 0xF3:
                                        ok = (vexP & 3) == 2;
                                        break;
                                    case 0xF2:
                                        ok = (vexP & 3) == 3;
                                        break;
                                    case 0x0F:
                                        ok = (vexM & 3) == 1;
                                        break;
                                    case 0x0F38:
                                        ok = (vexM & 3) == 2;
                                        break;
                                    case 0x0F3A:
                                        ok = (vexM & 3) == 3;
                                        break;
                                }
                            }
                            else
                            {
                                switch (prefix)
                                {
                                    case PrefixBits.LOCK:
                                        if (lockIndex >= 0)
                                        {
                                            inst.Prefix[lockIndex] |= PrefixBits.Implicit;
                                            ok = true;
                                        }
                                        break;
                                    case PrefixBits.REP:
                                    case PrefixBits.REPN:
                                        if (repIndex >= 0 && (inst.Prefix[repIndex] & 0xFF) == prefix)
                                        {
                                            inst.Prefix[repIndex] |= PrefixBits.Implicit;
                                            ok = true;
                                        }
                                        break;
                                    case PrefixBits.CS:
                                    case PrefixBits.DS:
                                    case PrefixBits.ES:
                                    case PrefixBits.FS:
                                    case PrefixBits.GS:
                                    case PrefixBits.SS:
                                        if (segIndex >= 0 && (inst.Prefix[segIndex] & 0xFF) == prefix)
                                        {
                                            inst.Prefix[segIndex] |= PrefixBits.Implicit;
                                            ok = true;
                                        }
                                        break;
                                    case PrefixBits.DataSize:
                                        // The F2/F3 mandatory prefixes take priority when both are present.
                                        if (repIndex >= 0)
                                        {
                                            inst.Op = 0;
                                            goto Done;
                                        }
                                        if (dataSizeIndex >= 0)
                                        {
                                            inst.Prefix[dataSizeIndex] |= PrefixBits.Implicit;
                                            ok = true;
                                        }
                                        break;
                                    case PrefixBits.AddrSize:
                                        if (addrSizeIndex >= 0)
                                        {
                                            inst.Prefix[addrSizeIndex] |= PrefixBits.Implicit;
                                            ok = true;
                                        }
                                        break;
                                }
                            }
                            if (ok)
                            {
                                pc = decoder[pc + (2 * j) + 1];
                                jumped = true;
                                break;
                            }
                        }
                        if (jumped)
                        {
                            break;
                        }
                        inst.Op = 0;
                        goto Done;
                    }

                case DecodeOp.xCondSlashR:
                    pc = decoder[pc + (regop & 7)];
                    break;

                // Input.

                case DecodeOp.xReadSlashR:
                    // done above
                    break;

                case DecodeOp.xReadIb:
                    if (pos >= src.Length)
                    {
                        return Truncated(src, mode, out inst);
                    }
                    imm8 = (sbyte)src[pos];
                    pos++;
                    break;

                case DecodeOp.xReadIw:
                    if (pos + 2 > src.Length)
                    {
                        return Truncated(src, mode, out inst);
                    }
                    imm = BinaryPrimitives.ReadUInt16LittleEndian(src[pos..]);
                    pos += 2;
                    break;

                case DecodeOp.xReadId:
                    if (pos + 4 > src.Length)
                    {
                        return Truncated(src, mode, out inst);
                    }
                    imm = BinaryPrimitives.ReadUInt32LittleEndian(src[pos..]);
                    pos += 4;
                    break;

                case DecodeOp.xReadIo:
                    if (pos + 8 > src.Length)
                    {
                        return Truncated(src, mode, out inst);
                    }
                    imm = (long)BinaryPrimitives.ReadUInt64LittleEndian(src[pos..]);
                    pos += 8;
                    break;

                case DecodeOp.xReadCb:
                    if (pos >= src.Length)
                    {
                        return Truncated(src, mode, out inst);
                    }
                    immcpos = pos;
                    immc = src[pos];
                    pos++;
                    break;

                case DecodeOp.xReadCw:
                    if (pos + 2 > src.Length)
                    {
                        return Truncated(src, mode, out inst);
                    }
                    immcpos = pos;
                    immc = BinaryPrimitives.ReadUInt16LittleEndian(src[pos..]);
                    pos += 2;
                    break;

                case DecodeOp.xReadCm:
                    immcpos = pos;
                    if (addrMode == 16)
                    {
                        if (pos + 2 > src.Length)
                        {
                            return Truncated(src, mode, out inst);
                        }
                        immc = BinaryPrimitives.ReadUInt16LittleEndian(src[pos..]);
                        pos += 2;
                    }
                    else if (addrMode == 32)
                    {
                        if (pos + 4 > src.Length)
                        {
                            return Truncated(src, mode, out inst);
                        }
                        immc = BinaryPrimitives.ReadUInt32LittleEndian(src[pos..]);
                        pos += 4;
                    }
                    else
                    {
                        if (pos + 8 > src.Length)
                        {
                            return Truncated(src, mode, out inst);
                        }
                        immc = (long)BinaryPrimitives.ReadUInt64LittleEndian(src[pos..]);
                        pos += 8;
                    }
                    break;

                case DecodeOp.xReadCd:
                    immcpos = pos;
                    if (pos + 4 > src.Length)
                    {
                        return Truncated(src, mode, out inst);
                    }
                    immc = BinaryPrimitives.ReadUInt32LittleEndian(src[pos..]);
                    pos += 4;
                    break;

                case DecodeOp.xReadCp:
                    {
                        immcpos = pos;
                        if (pos + 6 > src.Length)
                        {
                            return Truncated(src, mode, out inst);
                        }
                        uint w = BinaryPrimitives.ReadUInt32LittleEndian(src[pos..]);
                        ushort w2 = BinaryPrimitives.ReadUInt16LittleEndian(src[(pos + 4)..]);
                        immc = ((long)w2 << 32) | w;
                        pos += 6;
                        break;
                    }

                // Output.

                case DecodeOp.xSetOp:
                    inst.Op = (Op)decoder[pc];
                    pc++;
                    break;

                case DecodeOp.xArg1:
                case DecodeOp.xArg3:
                case DecodeOp.xArgAL:
                case DecodeOp.xArgAX:
                case DecodeOp.xArgCL:
                case DecodeOp.xArgCS:
                case DecodeOp.xArgDS:
                case DecodeOp.xArgDX:
                case DecodeOp.xArgEAX:
                case DecodeOp.xArgEDX:
                case DecodeOp.xArgES:
                case DecodeOp.xArgFS:
                case DecodeOp.xArgGS:
                case DecodeOp.xArgRAX:
                case DecodeOp.xArgRDX:
                case DecodeOp.xArgSS:
                case DecodeOp.xArgST:
                case DecodeOp.xArgXMM0:
                    inst.Args[narg] = FixedArg(op);
                    narg++;
                    break;

                case DecodeOp.xArgImm8:
                    inst.Args[narg] = Arg.FromImm(imm8);
                    narg++;
                    break;

                case DecodeOp.xArgImm8u:
                    inst.Args[narg] = Arg.FromImm((byte)imm8);
                    narg++;
                    break;

                case DecodeOp.xArgImm16:
                    inst.Args[narg] = Arg.FromImm((short)imm);
                    narg++;
                    break;

                case DecodeOp.xArgImm16u:
                    inst.Args[narg] = Arg.FromImm((ushort)imm);
                    narg++;
                    break;

                case DecodeOp.xArgImm32:
                    inst.Args[narg] = Arg.FromImm((int)imm);
                    narg++;
                    break;

                case DecodeOp.xArgImm64:
                    inst.Args[narg] = Arg.FromImm(imm);
                    narg++;
                    break;

                case DecodeOp.xArgM:
                case DecodeOp.xArgM128:
                case DecodeOp.xArgM256:
                case DecodeOp.xArgM1428byte:
                case DecodeOp.xArgM16:
                case DecodeOp.xArgM16and16:
                case DecodeOp.xArgM16and32:
                case DecodeOp.xArgM16and64:
                case DecodeOp.xArgM16colon16:
                case DecodeOp.xArgM16colon32:
                case DecodeOp.xArgM16colon64:
                case DecodeOp.xArgM16int:
                case DecodeOp.xArgM2byte:
                case DecodeOp.xArgM32:
                case DecodeOp.xArgM32and32:
                case DecodeOp.xArgM32fp:
                case DecodeOp.xArgM32int:
                case DecodeOp.xArgM512byte:
                case DecodeOp.xArgM64:
                case DecodeOp.xArgM64fp:
                case DecodeOp.xArgM64int:
                case DecodeOp.xArgM8:
                case DecodeOp.xArgM80bcd:
                case DecodeOp.xArgM80dec:
                case DecodeOp.xArgM80fp:
                case DecodeOp.xArgM94108byte:
                case DecodeOp.xArgMem:
                    if (!haveMem)
                    {
                        inst.Op = 0;
                        goto Done;
                    }
                    inst.Args[narg] = Arg.FromMem(mem);
                    inst.MemBytes = MemBytes(op);
                    if (mem.Base == Reg.RIP)
                    {
                        inst.PCRel = displen;
                        inst.PCRelOff = dispoff;
                    }
                    narg++;
                    break;

                case DecodeOp.xArgPtr16colon16:
                    inst.Args[narg] = Arg.FromImm(immc >> 16);
                    inst.Args[narg + 1] = Arg.FromImm(immc & ((1 << 16) - 1));
                    narg += 2;
                    break;

                case DecodeOp.xArgPtr16colon32:
                    inst.Args[narg] = Arg.FromImm(immc >> 32);
                    inst.Args[narg + 1] = Arg.FromImm(immc & ((1L << 32) - 1));
                    narg += 2;
                    break;

                case DecodeOp.xArgMoffs8:
                case DecodeOp.xArgMoffs16:
                case DecodeOp.xArgMoffs32:
                case DecodeOp.xArgMoffs64:
                    mem = new Mem(0, 0, 0, 0, immc);
                    if (segIndex >= 0)
                    {
                        mem.Segment = PrefixToSegment(inst.Prefix[segIndex]);
                        inst.Prefix[segIndex] |= PrefixBits.Implicit;
                    }
                    inst.Args[narg] = Arg.FromMem(mem);
                    inst.MemBytes = MemBytes(op);
                    if (mem.Base == Reg.RIP)
                    {
                        inst.PCRel = displen;
                        inst.PCRelOff = dispoff;
                    }
                    narg++;
                    break;

                case DecodeOp.xArgYmm1:
                    {
                        Reg b = BaseReg(op);
                        int idx = regop;
                        if ((inst.Prefix[vexIndex + 1] & 0x80) == 0)
                        {
                            idx += 8;
                        }
                        inst.Args[narg] = Arg.FromReg(b + (byte)idx);
                        narg++;
                        break;
                    }

                case DecodeOp.xArgR8:
                case DecodeOp.xArgR16:
                case DecodeOp.xArgR32:
                case DecodeOp.xArgR64:
                case DecodeOp.xArgXmm:
                case DecodeOp.xArgXmm1:
                case DecodeOp.xArgDR0dashDR7:
                    {
                        Reg b = BaseReg(op);
                        int idx = regop;
                        if (rex != 0 && b == Reg.AL && idx >= 4)
                        {
                            rexUsed |= PrefixBits.REX;
                            idx -= 4;
                            b = Reg.SPB;
                        }
                        inst.Args[narg] = Arg.FromReg(b + (byte)idx);
                        narg++;
                        break;
                    }

                case DecodeOp.xArgMm:
                case DecodeOp.xArgMm1:
                case DecodeOp.xArgTR0dashTR7:
                    inst.Args[narg] = Arg.FromReg(BaseReg(op) + (byte)(regop & 7));
                    narg++;
                    break;

                case DecodeOp.xArgCR0dashCR7:
                    // AMD lets LOCK stand for REX to reach CR8 from 32-bit mode.
                    if (lockIndex >= 0)
                    {
                        inst.Prefix[lockIndex] |= PrefixBits.Implicit;
                        regop += 8;
                    }
                    inst.Args[narg] = Arg.FromReg(Reg.CR0 + (byte)regop);
                    narg++;
                    break;

                case DecodeOp.xArgSreg:
                    regop &= 7;
                    if (regop >= 6)
                    {
                        inst.Op = 0;
                        goto Done;
                    }
                    inst.Args[narg] = Arg.FromReg(Reg.ES + (byte)regop);
                    narg++;
                    break;

                case DecodeOp.xArgRmf16:
                case DecodeOp.xArgRmf32:
                case DecodeOp.xArgRmf64:
                    {
                        Reg b = BaseReg(op);
                        int idx = modrm & 07;
                        if ((rex & PrefixBits.REXB) != 0)
                        {
                            rexUsed |= PrefixBits.REXB;
                            idx += 8;
                        }
                        inst.Args[narg] = Arg.FromReg(b + (byte)idx);
                        narg++;
                        break;
                    }

                case DecodeOp.xArgR8op:
                case DecodeOp.xArgR16op:
                case DecodeOp.xArgR32op:
                case DecodeOp.xArgR64op:
                case DecodeOp.xArgSTi:
                    {
                        int n = (int)((inst.Opcode >> (opshift + 8)) & 07);
                        Reg b = BaseReg(op);
                        int idx = n;
                        if ((rex & PrefixBits.REXB) != 0 && op != DecodeOp.xArgSTi)
                        {
                            rexUsed |= PrefixBits.REXB;
                            idx += 8;
                        }
                        if (rex != 0 && b == Reg.AL && idx >= 4)
                        {
                            rexUsed |= PrefixBits.REX;
                            idx -= 4;
                            b = Reg.SPB;
                        }
                        inst.Args[narg] = Arg.FromReg(b + (byte)idx);
                        narg++;
                        break;
                    }

                case DecodeOp.xArgRM8:
                case DecodeOp.xArgRM16:
                case DecodeOp.xArgRM32:
                case DecodeOp.xArgRM64:
                case DecodeOp.xArgR32M16:
                case DecodeOp.xArgR32M8:
                case DecodeOp.xArgR64M16:
                case DecodeOp.xArgMmM32:
                case DecodeOp.xArgMmM64:
                case DecodeOp.xArgMm2M64:
                case DecodeOp.xArgXmm2M16:
                case DecodeOp.xArgXmm2M32:
                case DecodeOp.xArgXmm2M64:
                case DecodeOp.xArgXmmM64:
                case DecodeOp.xArgXmmM128:
                case DecodeOp.xArgXmmM32:
                case DecodeOp.xArgXmm2M128:
                case DecodeOp.xArgYmm2M256:
                    if (haveMem)
                    {
                        inst.Args[narg] = Arg.FromMem(mem);
                        inst.MemBytes = MemBytes(op);
                        if (mem.Base == Reg.RIP)
                        {
                            inst.PCRel = displen;
                            inst.PCRelOff = dispoff;
                        }
                    }
                    else
                    {
                        Reg b = BaseReg(op);
                        int idx = rm;
                        switch (op)
                        {
                            case DecodeOp.xArgMmM32:
                            case DecodeOp.xArgMmM64:
                            case DecodeOp.xArgMm2M64:
                                // There are only 8 MMX registers, so these ignore the REX.X bit.
                                idx &= 7;
                                break;
                            case DecodeOp.xArgRM8:
                                if (rex != 0 && idx >= 4)
                                {
                                    rexUsed |= PrefixBits.REX;
                                    idx -= 4;
                                    b = Reg.SPB;
                                }
                                break;
                            case DecodeOp.xArgYmm2M256:
                                if (vex == 0xC4 && (inst.Prefix[vexIndex + 1] & 0x40) == 0x40)
                                {
                                    idx += 8;
                                }
                                break;
                        }
                        inst.Args[narg] = Arg.FromReg(b + (byte)idx);
                    }
                    narg++;
                    break;

                case DecodeOp.xArgMm2:
                    if (haveMem)
                    {
                        inst.Op = 0;
                        goto Done;
                    }
                    inst.Args[narg] = Arg.FromReg(BaseReg(op) + (byte)(rm & 7));
                    narg++;
                    break;

                case DecodeOp.xArgXmm2:
                    if (haveMem)
                    {
                        inst.Op = 0;
                        goto Done;
                    }
                    inst.Args[narg] = Arg.FromReg(BaseReg(op) + (byte)rm);
                    narg++;
                    break;

                case DecodeOp.xArgRel8:
                    inst.PCRelOff = immcpos;
                    inst.PCRel = 1;
                    inst.Args[narg] = Arg.FromRel((sbyte)immc);
                    narg++;
                    break;

                case DecodeOp.xArgRel16:
                    inst.PCRelOff = immcpos;
                    inst.PCRel = 2;
                    inst.Args[narg] = Arg.FromRel((short)immc);
                    narg++;
                    break;

                case DecodeOp.xArgRel32:
                    inst.PCRelOff = immcpos;
                    inst.PCRel = 4;
                    inst.Args[narg] = Arg.FromRel((int)immc);
                    narg++;
                    break;
            }
        }

    Done:
        if (inst.Op == 0)
        {
            // Invalid instruction.
            if (nprefix > 0)
            {
                return InstPrefix(src[0], mode, out inst); // invalid instruction
            }
            inst = default;
            inst.Len = pos;
            return DecodeError.Unrecognized;
        }

        Finish(ref inst, mode, addrMode, dataMode, pos, nprefix, haveMem, lockIndex, repIndex, segIndex, dataSizeIndex, addrSizeIndex, rex, rexUsed, rexIndex);
        return DecodeError.None;
    }

    // Finish applies the post-match rules of decode1.
    private static void Finish(ref Inst inst, int mode, int addrMode, int dataMode, int pos, int nprefix, bool haveMem,
        int lockIndex, int repIndex, int segIndex, int dataSizeIndex, int addrSizeIndex, ushort rex, ushort rexUsed, int rexIndex)
    {
        // 90 decodes as XCHG EAX, EAX but is NOP; F3 90 is PAUSE.
        if (inst.Op == Op.XCHG && inst.Opcode >> 24 == 0x90)
        {
            if (inst.Args[0].IsReg(Reg.RAX) || inst.Args[0].IsReg(Reg.EAX) || inst.Args[0].IsReg(Reg.AX))
            {
                inst.Op = Op.NOP;
                if (dataSizeIndex >= 0)
                {
                    inst.Prefix[dataSizeIndex] &= unchecked((ushort)~PrefixBits.Implicit);
                }
                inst.Args[0] = default;
                inst.Args[1] = default;
            }
            if (repIndex >= 0 && inst.Prefix[repIndex] == 0xF3)
            {
                inst.Prefix[repIndex] |= PrefixBits.Implicit;
                inst.Op = Op.PAUSE;
                inst.Args[0] = default;
                inst.Args[1] = default;
            }
        }

        // Add implicit arguments not present in the tables.
        bool usedAddrSize = false;
        Reg bx = BaseRegForBits(addrMode);
        Reg di = bx + (byte)(Reg.DI - Reg.AX);
        Reg si = bx + (byte)(Reg.SI - Reg.AX);
        switch (inst.Op)
        {
            case Op.INSB:
            case Op.INSW:
            case Op.INSD:
                inst.Args[0] = Arg.FromMem(new Mem(Reg.ES, di, 0, 0, 0));
                inst.Args[1] = Arg.FromReg(Reg.DX);
                usedAddrSize = true;
                break;

            case Op.OUTSB:
            case Op.OUTSW:
            case Op.OUTSD:
                inst.Args[0] = Arg.FromReg(Reg.DX);
                inst.Args[1] = Arg.FromMem(new Mem(DefaultSeg(ref inst, segIndex), si, 0, 0, 0));
                usedAddrSize = true;
                break;

            case Op.MOVSB:
            case Op.MOVSW:
            case Op.MOVSD:
            case Op.MOVSQ:
                inst.Args[0] = Arg.FromMem(new Mem(Reg.ES, di, 0, 0, 0));
                inst.Args[1] = Arg.FromMem(new Mem(DefaultSeg(ref inst, segIndex), si, 0, 0, 0));
                usedAddrSize = true;
                break;

            case Op.CMPSB:
            case Op.CMPSW:
            case Op.CMPSD:
            case Op.CMPSQ:
                inst.Args[0] = Arg.FromMem(new Mem(DefaultSeg(ref inst, segIndex), si, 0, 0, 0));
                inst.Args[1] = Arg.FromMem(new Mem(Reg.ES, di, 0, 0, 0));
                usedAddrSize = true;
                break;

            case Op.LODSB:
            case Op.LODSW:
            case Op.LODSD:
            case Op.LODSQ:
                inst.Args[0] = Arg.FromReg(inst.Op switch
                {
                    Op.LODSB => Reg.AL,
                    Op.LODSW => Reg.AX,
                    Op.LODSD => Reg.EAX,
                    _ => Reg.RAX,
                });
                inst.Args[1] = Arg.FromMem(new Mem(DefaultSeg(ref inst, segIndex), si, 0, 0, 0));
                usedAddrSize = true;
                break;

            case Op.STOSB:
            case Op.STOSW:
            case Op.STOSD:
            case Op.STOSQ:
                inst.Args[0] = Arg.FromMem(new Mem(Reg.ES, di, 0, 0, 0));
                inst.Args[1] = Arg.FromReg(inst.Op switch
                {
                    Op.STOSB => Reg.AL,
                    Op.STOSW => Reg.AX,
                    Op.STOSD => Reg.EAX,
                    _ => Reg.RAX,
                });
                usedAddrSize = true;
                break;

            case Op.SCASB:
            case Op.SCASW:
            case Op.SCASD:
            case Op.SCASQ:
                inst.Args[1] = Arg.FromMem(new Mem(Reg.ES, di, 0, 0, 0));
                inst.Args[0] = Arg.FromReg(inst.Op switch
                {
                    Op.SCASB => Reg.AL,
                    Op.SCASW => Reg.AX,
                    Op.SCASD => Reg.EAX,
                    _ => Reg.RAX,
                });
                usedAddrSize = true;
                break;

            case Op.XLATB:
                inst.Args[0] = Arg.FromMem(new Mem(DefaultSeg(ref inst, segIndex), bx + (byte)(Reg.BX - Reg.AX), 0, 0, 0));
                usedAddrSize = true;
                break;
        }

        if (haveMem || usedAddrSize)
        {
            if (addrSizeIndex >= 0)
            {
                inst.Prefix[addrSizeIndex] |= PrefixBits.Implicit;
            }
        }

        if (haveMem)
        {
            if (segIndex >= 0)
            {
                inst.Prefix[segIndex] |= PrefixBits.Implicit;
            }
        }

        // Branch predict prefixes are overloaded segment prefixes.
        if (IsCondJmp(inst.Op) || IsLoop(inst.Op) || inst.Op == Op.JCXZ || inst.Op == Op.JECXZ || inst.Op == Op.JRCXZ)
        {
            for (int i = nprefix - 1; i >= 0; i--)
            {
                ushort p = inst.Prefix[i];
                if ((p & 0xFF) == PrefixBits.CS)
                {
                    inst.Prefix[i] = PrefixBits.PN;
                    break;
                }
                if ((p & 0xFF) == PrefixBits.DS)
                {
                    inst.Prefix[i] = PrefixBits.PT;
                    break;
                }
            }
        }

        // A REPN applied to certain control transfers is a BND prefix.
        if (IsCondJmp(inst.Op) || inst.Op == Op.JMP || inst.Op == Op.CALL || inst.Op == Op.RET)
        {
            for (int i = nprefix - 1; i >= 0; i--)
            {
                ushort p = inst.Prefix[i];
                if ((p & ~PrefixBits.Ignored) == PrefixBits.REPN)
                {
                    inst.Prefix[i] = PrefixBits.BND;
                    break;
                }
            }
        }

        // Mark invalid lock prefixes.
        bool hasLock = false;
        if (lockIndex >= 0 && (inst.Prefix[lockIndex] & PrefixBits.Implicit) == 0)
        {
            switch (inst.Op)
            {
                case Op.ADD:
                case Op.ADC:
                case Op.AND:
                case Op.BTC:
                case Op.BTR:
                case Op.BTS:
                case Op.CMPXCHG:
                case Op.CMPXCHG8B:
                case Op.CMPXCHG16B:
                case Op.DEC:
                case Op.INC:
                case Op.NEG:
                case Op.NOT:
                case Op.OR:
                case Op.SBB:
                case Op.SUB:
                case Op.XOR:
                case Op.XADD:
                case Op.XCHG:
                    if (inst.Args[0].IsMem)
                    {
                        hasLock = true;
                        break;
                    }
                    inst.Prefix[lockIndex] |= PrefixBits.Invalid;
                    break;
                default:
                    inst.Prefix[lockIndex] |= PrefixBits.Invalid;
                    break;
            }
        }

        // REPN and REP as XACQUIRE and XRELEASE with a memory destination.
        if (inst.Args[0].IsMem)
        {
            if (inst.Op == Op.XCHG)
            {
                hasLock = true;
            }

            for (int i = 13; i >= 0; i--)
            {
                ushort p = (ushort)(inst.Prefix[i] & ~PrefixBits.Ignored);
                switch (p)
                {
                    case PrefixBits.REPN:
                        if (hasLock)
                        {
                            inst.Prefix[i] = (ushort)((inst.Prefix[i] & PrefixBits.Ignored) | PrefixBits.XACQUIRE);
                        }
                        break;

                    case PrefixBits.REP:
                        if (hasLock)
                        {
                            inst.Prefix[i] = (ushort)((inst.Prefix[i] & PrefixBits.Ignored) | PrefixBits.XRELEASE);
                        }
                        if (inst.Op == Op.MOV)
                        {
                            uint opb = (inst.Opcode >> 24) & ~1u;
                            if (opb == 0x88 || opb == 0xC6)
                            {
                                inst.Prefix[i] = (ushort)((inst.Prefix[i] & PrefixBits.Ignored) | PrefixBits.XRELEASE);
                            }
                        }
                        break;
                }
            }
        }

        // If REP is used on a non-REP-able instruction, mark the prefix as ignored.
        if (repIndex >= 0)
        {
            ushort rp = inst.Prefix[repIndex];
            if (rp == PrefixBits.REP || rp == PrefixBits.REPN)
            {
                switch (inst.Op)
                {
                    case Op.INSB:
                    case Op.INSW:
                    case Op.INSD:
                    case Op.MOVSB:
                    case Op.MOVSW:
                    case Op.MOVSD:
                    case Op.MOVSQ:
                    case Op.OUTSB:
                    case Op.OUTSW:
                    case Op.OUTSD:
                    case Op.LODSB:
                    case Op.LODSW:
                    case Op.LODSD:
                    case Op.LODSQ:
                    case Op.CMPSB:
                    case Op.CMPSW:
                    case Op.CMPSD:
                    case Op.CMPSQ:
                    case Op.SCASB:
                    case Op.SCASW:
                    case Op.SCASD:
                    case Op.SCASQ:
                    case Op.STOSB:
                    case Op.STOSW:
                    case Op.STOSD:
                    case Op.STOSQ:
                        break;
                    default:
                        inst.Prefix[repIndex] |= PrefixBits.Ignored;
                        break;
                }
            }
        }

        // If REX was present, mark implicit if all the 1 bits were consumed.
        if (rexIndex >= 0)
        {
            if (rexUsed != 0)
            {
                rexUsed |= PrefixBits.REX;
            }
            if ((rex & ~rexUsed) == 0)
            {
                inst.Prefix[rexIndex] |= PrefixBits.Implicit;
            }
        }

        inst.DataSize = dataMode;
        inst.AddrSize = addrMode;
        inst.Mode = mode;
        inst.Len = pos;
    }

    // defaultSeg returns the default segment for an implicit memory
    // reference: the final override if present, or else DS.
    private static Reg DefaultSeg(ref Inst inst, int segIndex)
    {
        if (segIndex >= 0)
        {
            inst.Prefix[segIndex] |= PrefixBits.Implicit;
            return PrefixToSegment(inst.Prefix[segIndex]);
        }
        return Reg.DS;
    }

    private static readonly Mem[] Addr16 =
    [
        new(0, Reg.BX, 1, Reg.SI, 0),
        new(0, Reg.BX, 1, Reg.DI, 0),
        new(0, Reg.BP, 1, Reg.SI, 0),
        new(0, Reg.BP, 1, Reg.DI, 0),
        new(0, Reg.SI, 0, 0, 0),
        new(0, Reg.DI, 0, 0, 0),
        new(0, Reg.BP, 0, 0, 0),
        new(0, Reg.BX, 0, 0, 0),
    ];

    /// <summary>The base register for a register size in bits (Go: baseRegForBits).</summary>
    internal static Reg BaseRegForBits(int bits) => bits switch
    {
        8 => Reg.AL,
        16 => Reg.AX,
        32 => Reg.EAX,
        64 => Reg.RAX,
        _ => 0,
    };

    // baseReg records the base register for argument types that specify a
    // range of registers indexed by op, regop, or rm.
    private static Reg BaseReg(DecodeOp op) => op switch
    {
        DecodeOp.xArgDR0dashDR7 => Reg.DR0,
        DecodeOp.xArgMm1 or DecodeOp.xArgMm2 or DecodeOp.xArgMm2M64 or DecodeOp.xArgMm or DecodeOp.xArgMmM32 or DecodeOp.xArgMmM64 => Reg.M0,
        DecodeOp.xArgR16 or DecodeOp.xArgR16op or DecodeOp.xArgRM16 or DecodeOp.xArgRmf16 => Reg.AX,
        DecodeOp.xArgR32 or DecodeOp.xArgR32M16 or DecodeOp.xArgR32M8 or DecodeOp.xArgR32op or DecodeOp.xArgRM32 or DecodeOp.xArgRmf32 => Reg.EAX,
        DecodeOp.xArgR64 or DecodeOp.xArgR64M16 or DecodeOp.xArgR64op or DecodeOp.xArgRM64 or DecodeOp.xArgRmf64 => Reg.RAX,
        DecodeOp.xArgR8 or DecodeOp.xArgR8op or DecodeOp.xArgRM8 => Reg.AL,
        DecodeOp.xArgSTi => Reg.F0,
        DecodeOp.xArgTR0dashTR7 => Reg.TR0,
        DecodeOp.xArgXmm1 or DecodeOp.xArgYmm1 or DecodeOp.xArgXmm2 or DecodeOp.xArgXmm2M128 or DecodeOp.xArgYmm2M256
            or DecodeOp.xArgXmm2M16 or DecodeOp.xArgXmm2M32 or DecodeOp.xArgXmm2M64 or DecodeOp.xArgXmm
            or DecodeOp.xArgXmmM128 or DecodeOp.xArgXmmM32 or DecodeOp.xArgXmmM64 => Reg.X0,
        _ => 0,
    };

    /// <summary>The segment register of a segment prefix (Go: prefixToSegment).</summary>
    internal static Reg PrefixToSegment(ushort p) => (ushort)(p & ~PrefixBits.Implicit) switch
    {
        PrefixBits.CS => Reg.CS,
        PrefixBits.DS => Reg.DS,
        PrefixBits.ES => Reg.ES,
        PrefixBits.FS => Reg.FS,
        PrefixBits.GS => Reg.GS,
        PrefixBits.SS => Reg.SS,
        _ => 0,
    };

    // fixedArg records the fixed arguments of the given bytecodes.
    private static Arg FixedArg(DecodeOp op) => op switch
    {
        DecodeOp.xArg1 => Arg.FromImm(1),
        DecodeOp.xArg3 => Arg.FromImm(3),
        DecodeOp.xArgAL => Arg.FromReg(Reg.AL),
        DecodeOp.xArgAX => Arg.FromReg(Reg.AX),
        DecodeOp.xArgDX => Arg.FromReg(Reg.DX),
        DecodeOp.xArgEAX => Arg.FromReg(Reg.EAX),
        DecodeOp.xArgEDX => Arg.FromReg(Reg.EDX),
        DecodeOp.xArgRAX => Arg.FromReg(Reg.RAX),
        DecodeOp.xArgRDX => Arg.FromReg(Reg.RDX),
        DecodeOp.xArgCL => Arg.FromReg(Reg.CL),
        DecodeOp.xArgCS => Arg.FromReg(Reg.CS),
        DecodeOp.xArgDS => Arg.FromReg(Reg.DS),
        DecodeOp.xArgES => Arg.FromReg(Reg.ES),
        DecodeOp.xArgFS => Arg.FromReg(Reg.FS),
        DecodeOp.xArgGS => Arg.FromReg(Reg.GS),
        DecodeOp.xArgSS => Arg.FromReg(Reg.SS),
        DecodeOp.xArgST => Arg.FromReg(Reg.F0),
        DecodeOp.xArgXMM0 => Arg.FromReg(Reg.X0),
        _ => default,
    };

    // memBytes records the size of the memory of a memory argument form.
    private static int MemBytes(DecodeOp op) => op switch
    {
        DecodeOp.xArgM128 => 16,
        DecodeOp.xArgM256 => 32,
        DecodeOp.xArgM16 => 2,
        DecodeOp.xArgM16and16 => 4,
        DecodeOp.xArgM16colon16 => 4,
        DecodeOp.xArgM16colon32 => 6,
        DecodeOp.xArgM16int => 2,
        DecodeOp.xArgM2byte => 2,
        DecodeOp.xArgM32 => 4,
        DecodeOp.xArgM32and32 => 8,
        DecodeOp.xArgM32fp => 4,
        DecodeOp.xArgM32int => 4,
        DecodeOp.xArgM64 => 8,
        DecodeOp.xArgM64fp => 8,
        DecodeOp.xArgM64int => 8,
        DecodeOp.xArgMm2M64 => 8,
        DecodeOp.xArgMmM32 => 4,
        DecodeOp.xArgMmM64 => 8,
        DecodeOp.xArgMoffs16 => 2,
        DecodeOp.xArgMoffs32 => 4,
        DecodeOp.xArgMoffs64 => 8,
        DecodeOp.xArgMoffs8 => 1,
        DecodeOp.xArgR32M16 => 2,
        DecodeOp.xArgR32M8 => 1,
        DecodeOp.xArgR64M16 => 2,
        DecodeOp.xArgRM16 => 2,
        DecodeOp.xArgRM32 => 4,
        DecodeOp.xArgRM64 => 8,
        DecodeOp.xArgRM8 => 1,
        DecodeOp.xArgXmm2M128 => 16,
        DecodeOp.xArgYmm2M256 => 32,
        DecodeOp.xArgXmm2M16 => 2,
        DecodeOp.xArgXmm2M32 => 4,
        DecodeOp.xArgXmm2M64 => 8,
        DecodeOp.xArgXmm => 16,
        DecodeOp.xArgXmmM128 => 16,
        DecodeOp.xArgXmmM32 => 4,
        DecodeOp.xArgXmmM64 => 8,
        _ => 0,
    };

    // isCondJmp records the conditional jumps.
    private static bool IsCondJmp(Op op) => op is Op.JA or Op.JAE or Op.JB or Op.JBE or Op.JE or Op.JG or Op.JGE
        or Op.JL or Op.JLE or Op.JNE or Op.JNO or Op.JNP or Op.JNS or Op.JO or Op.JP or Op.JS;

    // isLoop records the loop operators.
    private static bool IsLoop(Op op) => op is Op.LOOP or Op.LOOPE or Op.LOOPNE or Op.JECXZ or Op.JRCXZ;
}
