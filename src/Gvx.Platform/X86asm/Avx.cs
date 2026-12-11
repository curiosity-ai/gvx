// Port of golang.org/x/arch/x86/x86asm/avx.go (v0.32.0): the AVX, AVX2,
// and AVX-512 decoder. The opcode tables are packed in
// X86asm.Tables.g.cs and unpacked once into AvxOptab structs.

using System.Buffers.Binary;

namespace Gvx.X86asm;

public static partial class X86
{
    // argType defines how to decode an AVX argument (Go: argType).
    private enum ArgType : byte
    {
        argNone,
        argImm8,
        argImm8u,
        argImm16,
        argImm32,
        argImm64,

        argGPR_R,
        argGPR_B,
        argGPR_N,
        argGPR32_R,
        argGPR32_B,
        argGPR32_N,
        argGPR64_R,
        argGPR64_B,
        argGPR64_N,

        argXmm_R,
        argXmm_B,
        argXmm_N,
        argXmmEvex_R,
        argXmmEvex_B,
        argXmmEvex_N,
        argXmm_SE,

        argYmm_R,
        argYmm_B,
        argYmm_N,
        argYmmEvex_R,
        argYmmEvex_B,
        argYmmEvex_N,
        argYmm_SE,

        argZmm_R,
        argZmm_B,
        argZmm_N,

        argK_R,
        argK_B,
        argK_N,

        argM,
        argKnot0,
        argKmask,
    }

    // avxOptab is one AVX table entry (Go: avxOptab).
    private struct AvxOptab
    {
        public Op Op;
        public ArgTypes Args;
        public byte VexP;
        public byte VexL;
        public byte VexW;
        public sbyte Opdigit;
        public sbyte Ismem;
        public bool Evex;
        public sbyte DispScale;
        public sbyte BcstScale;
        public byte MemBytes;
        public bool Vsib;
    }

    [System.Runtime.CompilerServices.InlineArray(6)]
    private struct ArgTypes
    {
        private ArgType _e0;
    }

    private const int AvxEntrySize = 18;

    private static readonly AvxOptab[] s_avx = UnpackAvx();

    private static AvxOptab[] UnpackAvx()
    {
        ReadOnlySpan<byte> d = Tables.AvxData;
        var t = new AvxOptab[Tables.AvxCount];
        for (int i = 0; i < t.Length; i++)
        {
            ReadOnlySpan<byte> e = d.Slice(i * AvxEntrySize, AvxEntrySize);
            ref AvxOptab o = ref t[i];
            o.Op = (Op)BinaryPrimitives.ReadUInt16LittleEndian(e);
            for (int a = 0; a < 6; a++)
            {
                o.Args[a] = (ArgType)e[2 + a];
            }
            o.VexP = e[8];
            o.VexL = e[9];
            o.VexW = e[10];
            o.Opdigit = (sbyte)e[11];
            o.Ismem = (sbyte)e[12];
            o.Evex = e[13] != 0;
            o.DispScale = (sbyte)e[14];
            o.BcstScale = (sbyte)e[15];
            o.MemBytes = e[16];
            o.Vsib = e[17] != 0;
        }
        return t;
    }

    // decodeAVX decodes AVX/AVX2/AVX-512 instructions after a VEX or EVEX prefix.
    private static DecodeError DecodeAVX(ReadOnlySpan<byte> src, int pos, ushort vex, int vexIndex, ref Inst inst, int mode)
    {
        byte vexP = 0, vexL = 0, vexW = 0;
        byte mapSelect = 0;
        byte vvvv = 0;
        byte vexR = 1, vexX = 1, vexB = 1; // Inverted from VEX/EVEX.
        bool evex = false;
        byte evexR_prime = 1, evexV_prime = 1; // Inverted.
        byte evex_aaa = 0, evex_z = 0;
        byte evex_b = 0;

        if (vex == 0xC5)
        {
            // 2-byte VEX.
            byte b1 = (byte)inst.Prefix[vexIndex + 1];
            vexR = (byte)((b1 >> 7) & 1);
            vvvv = (byte)((b1 >> 3) & 0xF);
            vexL = (byte)((b1 >> 2) & 1);
            vexP = (byte)(b1 & 3);
            mapSelect = 1; // 0F
        }
        else if (vex == 0xC4)
        {
            // 3-byte VEX.
            byte b1 = (byte)inst.Prefix[vexIndex + 1];
            byte b2 = (byte)inst.Prefix[vexIndex + 2];
            vexR = (byte)((b1 >> 7) & 1);
            vexX = (byte)((b1 >> 6) & 1);
            vexB = (byte)((b1 >> 5) & 1);
            mapSelect = (byte)(b1 & 0x1F);

            vexW = (byte)((b2 >> 7) & 1);
            vvvv = (byte)((b2 >> 3) & 0xF);
            vexL = (byte)((b2 >> 2) & 1);
            vexP = (byte)(b2 & 3);
        }
        else if (vex == 0x62)
        {
            // EVEX.
            evex = true;
            byte b1 = (byte)inst.Prefix[vexIndex + 1];
            byte b2 = (byte)inst.Prefix[vexIndex + 2];
            byte b3 = (byte)inst.Prefix[vexIndex + 3];

            vexR = (byte)((b1 >> 7) & 1);
            vexX = (byte)((b1 >> 6) & 1);
            vexB = (byte)((b1 >> 5) & 1);
            evexR_prime = (byte)((b1 >> 4) & 1);
            mapSelect = (byte)(b1 & 3);

            vexW = (byte)((b2 >> 7) & 1);
            vvvv = (byte)((b2 >> 3) & 0xF);
            vexP = (byte)(b2 & 3);

            evex_z = (byte)((b3 >> 7) & 1);
            vexL = (byte)((b3 >> 5) & 3);
            evex_b = (byte)((b3 >> 4) & 1);
            evexV_prime = (byte)((b3 >> 3) & 1);
            evex_aaa = (byte)(b3 & 7);
        }

        if (pos >= src.Length)
        {
            return DecodeError.AvxTruncated;
        }
        byte opbyte = src[pos];
        pos++;

        int first = 0, last = 0;
        if (mapSelect >= 1 && mapSelect <= 3)
        {
            ReadOnlySpan<ushort> index = s_avxIndex;
            int bi = ((mapSelect - 1) * 257) + opbyte;
            first = index[bi];
            last = index[bi + 1];
        }

        if (first == last)
        {
            return DecodeError.AvxUnknownOpcode;
        }

        byte modrm = 0;
        bool haveModRM = false;
        if (pos < src.Length)
        {
            modrm = src[pos];
            haveModRM = true;
        }

        AvxOptab[] table = s_avx;
        int match = -1;

        for (int i = first; i < last; i++)
        {
            ref readonly AvxOptab c = ref table[i];
            if (evex != c.Evex)
            {
                continue;
            }
            bool pMatch = c.VexP switch
            {
                0 => vexP == 0,
                1 => vexP == 1,
                2 => vexP == 3,
                3 => vexP == 2,
                _ => false,
            };
            if (!pMatch)
            {
                continue;
            }

            byte matchVexL = vexL;
            if (evex && evex_b != 0 && haveModRM && (modrm >> 6) == 3)
            {
                bool hasZmm = false;
                for (int j = first; j < last; j++)
                {
                    ref readonly AvxOptab cj = ref table[j];
                    if (cj.Evex == c.Evex && cj.VexP == c.VexP && cj.VexW == c.VexW && cj.VexL == 2)
                    {
                        hasZmm = true;
                        break;
                    }
                }
                matchVexL = hasZmm ? (byte)2 : (byte)0;
            }
            if (c.VexL != matchVexL)
            {
                continue;
            }
            if (c.VexW != vexW)
            {
                continue;
            }

            if (haveModRM)
            {
                int m = modrm >> 6;
                int r = (modrm >> 3) & 7;
                if (c.Opdigit != -1 && r != (byte)c.Opdigit)
                {
                    continue;
                }
                if (c.Ismem == 1 && m == 3)
                {
                    continue;
                }
                if (c.Ismem == 0 && m != 3)
                {
                    continue;
                }
            }
            match = i;
            break;
        }

        if (match < 0)
        {
            inst = default;
            inst.Len = 1;
            return DecodeError.Unrecognized;
        }
        ref readonly AvxOptab mt = ref table[match];

        inst.Op = mt.Op;

        byte mod = 0, reg = 0, rm = 0;
        byte sib = 0;
        bool haveSIB = false;
        Mem mem = default;
        int addrMode = mode;

        if (haveModRM)
        {
            mod = (byte)(modrm >> 6);
            reg = (byte)((modrm >> 3) & 7);
            rm = (byte)(modrm & 7);
            pos++;

            if (mod != 3 && rm == 4)
            {
                if (pos >= src.Length)
                {
                    return DecodeError.AvxTruncated;
                }
                sib = src[pos];
                haveSIB = true;
                pos++;
            }

            long disp = 0;
            if ((mod == 0 && (rm == 5 || (haveSIB && (sib & 7) == 5))) || mod == 2)
            {
                if (pos + 4 > src.Length)
                {
                    return DecodeError.AvxTruncated;
                }
                disp = BinaryPrimitives.ReadInt32LittleEndian(src[pos..]);
                pos += 4;
            }
            else if (mod == 1)
            {
                if (pos >= src.Length)
                {
                    return DecodeError.AvxTruncated;
                }
                disp = (sbyte)src[pos];
                pos++;
                if (evex && mt.DispScale > 0)
                {
                    sbyte scale = mt.DispScale;
                    if (evex_b != 0 && mt.BcstScale > 0)
                    {
                        scale = mt.BcstScale;
                    }
                    disp *= scale;
                }
            }
            mem.Disp = disp;

            if (haveSIB)
            {
                int scale = sib >> 6;
                int index = (sib >> 3) & 7;
                int @base = sib & 7;

                if (vexX == 0)
                {
                    index |= 8;
                }
                if (vexB == 0)
                {
                    @base |= 8;
                }

                mem.Scale = (byte)(1 << scale);
                if (index != 4)
                {
                    mem.Index = BaseRegForBits(addrMode) + (byte)index;
                }
                if ((@base & 7) != 5 || mod != 0)
                {
                    mem.Base = BaseRegForBits(addrMode) + (byte)@base;
                }
            }
            else
            {
                if (vexB == 0)
                {
                    rm |= 8;
                }

                if (mod != 3)
                {
                    if (!(mod == 0 && (rm & 7) == 5))
                    {
                        mem.Base = BaseRegForBits(addrMode) + rm;
                    }
                }
            }
        }

        // Decode the arguments.
        for (int i = 0; i < 6; i++)
        {
            ArgType argType = mt.Args[i];
            if (argType == ArgType.argNone)
            {
                continue;
            }
            Arg arg = default;

            switch (argType)
            {
                case ArgType.argImm8:
                case ArgType.argImm8u:
                    if (pos >= src.Length)
                    {
                        return DecodeError.AvxTruncated;
                    }
                    arg = Arg.FromImm(src[pos]);
                    pos++;
                    break;
                case ArgType.argXmm_SE:
                case ArgType.argYmm_SE:
                    {
                        if (pos >= src.Length)
                        {
                            return DecodeError.AvxTruncated;
                        }
                        byte idx = (byte)((src[pos] >> 4) & 0xF);
                        arg = Arg.FromReg((argType == ArgType.argXmm_SE ? Reg.X0 : Reg.Y0) + idx);
                        pos++;
                        break;
                    }
                case ArgType.argGPR_R:
                case ArgType.argGPR32_R:
                case ArgType.argGPR64_R:
                    {
                        byte idx = reg;
                        if (vexR == 0)
                        {
                            idx |= 8;
                        }
                        Reg b = BaseRegForBits(mode);
                        if (argType == ArgType.argGPR32_R)
                        {
                            b = Reg.EAX;
                        }
                        else if (argType == ArgType.argGPR64_R)
                        {
                            b = Reg.RAX;
                        }
                        arg = Arg.FromReg(b + idx);
                        break;
                    }
                case ArgType.argGPR_N:
                case ArgType.argGPR32_N:
                case ArgType.argGPR64_N:
                    {
                        byte idx = (byte)(~vvvv & 15);
                        Reg b = BaseRegForBits(mode);
                        if (argType == ArgType.argGPR32_N)
                        {
                            b = Reg.EAX;
                        }
                        else if (argType == ArgType.argGPR64_N)
                        {
                            b = Reg.RAX;
                        }
                        else if (vexW == 1)
                        {
                            b = Reg.RAX;
                        }
                        arg = Arg.FromReg(b + idx);
                        break;
                    }
                case ArgType.argGPR_B:
                case ArgType.argGPR32_B:
                case ArgType.argGPR64_B:
                    {
                        byte idx = rm;
                        if (vexB == 0)
                        {
                            idx |= 8;
                        }
                        Reg b = BaseRegForBits(mode);
                        if (argType == ArgType.argGPR32_B)
                        {
                            b = Reg.EAX;
                        }
                        else if (argType == ArgType.argGPR64_B)
                        {
                            b = Reg.RAX;
                        }
                        arg = Arg.FromReg(b + idx);
                        break;
                    }
                case ArgType.argXmm_R:
                case ArgType.argXmmEvex_R:
                case ArgType.argYmm_R:
                case ArgType.argYmmEvex_R:
                    {
                        byte idx = reg;
                        if (vexR == 0)
                        {
                            idx |= 8;
                        }
                        if (evex && evexR_prime == 0)
                        {
                            idx |= 16;
                        }
                        Reg b = argType is ArgType.argXmm_R or ArgType.argXmmEvex_R ? Reg.X0 : Reg.Y0;
                        arg = Arg.FromReg(b + idx);
                        break;
                    }
                case ArgType.argXmm_B:
                case ArgType.argXmmEvex_B:
                case ArgType.argYmm_B:
                case ArgType.argYmmEvex_B:
                    {
                        byte idx = rm;
                        if (vexB == 0)
                        {
                            idx |= 8;
                        }
                        if (evex && vexX == 0)
                        {
                            idx |= 16;
                        }
                        Reg b = argType is ArgType.argXmm_B or ArgType.argXmmEvex_B ? Reg.X0 : Reg.Y0;
                        arg = Arg.FromReg(b + idx);
                        break;
                    }
                case ArgType.argXmm_N:
                case ArgType.argXmmEvex_N:
                case ArgType.argYmm_N:
                case ArgType.argYmmEvex_N:
                    {
                        byte idx = (byte)(15 - vvvv);
                        if (evex && evexV_prime == 0)
                        {
                            idx |= 16;
                        }
                        Reg b = argType is ArgType.argXmm_N or ArgType.argXmmEvex_N ? Reg.X0 : Reg.Y0;
                        arg = Arg.FromReg(b + idx);
                        break;
                    }
                case ArgType.argZmm_R:
                    {
                        byte vl = vexL;
                        if (evex && evex_b != 0 && mt.Ismem == 0)
                        {
                            vl = 2; // RC / SAE implies 512-bit vector length
                        }
                        byte idx = reg;
                        if (vexR == 0)
                        {
                            idx |= 8;
                        }
                        if (evexR_prime == 0)
                        {
                            idx |= 16;
                        }
                        arg = Arg.FromReg(VecBase(vl) + idx);
                        break;
                    }
                case ArgType.argZmm_B:
                    {
                        byte vl = vexL;
                        if (evex && evex_b != 0 && mt.Ismem == 0)
                        {
                            vl = 2;
                        }
                        if (mt.Ismem != 0)
                        {
                            arg = Arg.FromMem(mem);
                        }
                        else
                        {
                            byte idx = rm;
                            if (vexB == 0)
                            {
                                idx |= 8;
                            }
                            if (vexX == 0)
                            {
                                idx |= 16;
                            }
                            arg = Arg.FromReg(VecBase(vl) + idx);
                        }
                        break;
                    }
                case ArgType.argZmm_N:
                    {
                        byte vl = vexL;
                        if (evex && evex_b != 0 && mt.Ismem == 0)
                        {
                            vl = 2;
                        }
                        byte idx = (byte)(15 - vvvv);
                        if (evexV_prime == 0)
                        {
                            idx |= 16;
                        }
                        arg = Arg.FromReg(VecBase(vl) + idx);
                        break;
                    }
                case ArgType.argK_R:
                    arg = Arg.FromReg(Reg.K0 + (byte)(reg & 7));
                    break;
                case ArgType.argK_B:
                    arg = Arg.FromReg(Reg.K0 + (byte)(rm & 7));
                    break;
                case ArgType.argK_N:
                    arg = Arg.FromReg(Reg.K0 + (byte)((15 - vvvv) & 7));
                    break;
                case ArgType.argKmask:
                    if (evex_aaa != 0)
                    {
                        arg = Arg.FromReg(Reg.K0 + evex_aaa);
                    }
                    break;
                case ArgType.argKnot0:
                    if (evex_aaa == 0)
                    {
                        return DecodeError.AvxK0Mask;
                    }
                    arg = Arg.FromReg(Reg.K0 + evex_aaa);
                    break;
                case ArgType.argM:
                    arg = Arg.FromMem(mem);
                    break;
            }

            if (!arg.IsNone)
            {
                inst.Args[i] = arg;
            }
        }

        int n = 0;
        for (int i = 0; i < 6; i++)
        {
            if (!inst.Args[i].IsNone)
            {
                if (n != i)
                {
                    inst.Args[n] = inst.Args[i];
                    inst.Args[i] = default;
                }
                n++;
            }
        }
        inst.MemBytes = mt.MemBytes;
        if (inst.MemBytes == 0 && mt.Ismem != 0 && mt.DispScale != 0)
        {
            inst.MemBytes = mt.DispScale;
        }
        if (evex)
        {
            inst.Zeroing = evex_z != 0;
            if (evex_b != 0)
            {
                if (mt.BcstScale > 0)
                {
                    inst.Broadcast = true;
                    inst.MemBytes = mt.BcstScale;
                }
                else if (mt.Ismem == 0)
                {
                    inst.SAE = true;
                    inst.Rounding = (sbyte)vexL;
                }
            }
        }
        inst.Len = pos;

        if (mt.Vsib && haveSIB)
        {
            FixVSIB(ref inst, vexL, evex, evexV_prime, vexX, sib);
        }

        return DecodeError.None;
    }

    private static Reg VecBase(byte vl) => vl == 0 ? Reg.X0 : vl == 1 ? Reg.Y0 : Reg.Z0;

    // fixVSIB calculates the vector register size from the data and index element sizes.
    private static void FixVSIB(ref Inst inst, byte vexL, bool evex, byte evexV_prime, byte vexX, byte sib)
    {
        int indexElemBits, dataElemBits;
        switch (inst.Op)
        {
            case Op.VPGATHERDD:
            case Op.VGATHERDPS:
            case Op.VPSCATTERDD:
            case Op.VSCATTERDPS:
            case Op.VGATHERPF0DPS:
            case Op.VGATHERPF1DPS:
            case Op.VSCATTERPF0DPS:
            case Op.VSCATTERPF1DPS:
                indexElemBits = 32;
                dataElemBits = 32;
                break;
            case Op.VPGATHERDQ:
            case Op.VGATHERDPD:
            case Op.VPSCATTERDQ:
            case Op.VSCATTERDPD:
            case Op.VGATHERPF0DPD:
            case Op.VGATHERPF1DPD:
            case Op.VSCATTERPF0DPD:
            case Op.VSCATTERPF1DPD:
                indexElemBits = 32;
                dataElemBits = 64;
                break;
            case Op.VPGATHERQD:
            case Op.VGATHERQPS:
            case Op.VPSCATTERQD:
            case Op.VSCATTERQPS:
            case Op.VGATHERPF0QPS:
            case Op.VGATHERPF1QPS:
            case Op.VSCATTERPF0QPS:
            case Op.VSCATTERPF1QPS:
                indexElemBits = 64;
                dataElemBits = 32;
                break;
            case Op.VPGATHERQQ:
            case Op.VGATHERQPD:
            case Op.VPSCATTERQQ:
            case Op.VSCATTERQPD:
            case Op.VGATHERPF0QPD:
            case Op.VGATHERPF1QPD:
            case Op.VSCATTERPF0QPD:
            case Op.VSCATTERPF1QPD:
                indexElemBits = 64;
                dataElemBits = 64;
                break;
            default:
                return;
        }

        int maxBits = 128 << vexL;

        int destBits, indexVectorBits;
        if (indexElemBits > dataElemBits)
        {
            indexVectorBits = maxBits;
            destBits = indexVectorBits / indexElemBits * dataElemBits;
        }
        else if (dataElemBits > indexElemBits)
        {
            destBits = maxBits;
            indexVectorBits = destBits / dataElemBits * indexElemBits;
        }
        else
        {
            indexVectorBits = maxBits;
            destBits = maxBits;
        }

        inst.MemBytes = destBits / 8;

        if (indexVectorBits < 128)
        {
            indexVectorBits = 128;
        }

        Reg baseReg = indexVectorBits switch
        {
            256 => Reg.Y0,
            512 => Reg.Z0,
            _ => Reg.X0,
        };

        for (int i = 0; i < 6; i++)
        {
            if (inst.Args[i].Kind == ArgKind.Mem)
            {
                Mem m = inst.Args[i].Mem;
                int idx = (sib >> 3) & 7;
                if (vexX == 0)
                {
                    idx |= 8;
                }
                if (evex && evexV_prime == 0)
                {
                    idx |= 16;
                }
                m.Index = baseReg + (byte)idx;
                inst.Args[i] = Arg.FromMem(m);
                break;
            }
        }
    }
}
