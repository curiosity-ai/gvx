// Port of pkg/sentry/platform/systrap/x86decode_xplat.go: decodeX86, the
// wrapper of x86asm.Decode that the amd64 patcher and the instruction
// emulators use.

using Gvx.X86asm;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>The x86 decode wrapper of the systrap engines (Go: x86decode_xplat.go).</summary>
internal static class X86Decode
{
    /// <summary>The longest amd64 instruction in bytes (Go: amd64MaxInsnLen).</summary>
    public const int Amd64MaxInsnLen = 15;

    /// <summary>
    /// Decodes the instruction at the start of b in 64-bit mode (Go:
    /// decodeX86). It returns the result of x86asm.Decode with three
    /// corrections: VZEROUPPER and VZEROALL have no ModRM byte; VEX and EVEX
    /// after legal segment or address-size prefixes decode with the
    /// prefixes restored; and 32-bit ModRM displacements of non-VEX
    /// instructions are sign-extended.
    /// </summary>
    public static DecodeError Decode(ReadOnlySpan<byte> b, out Inst inst)
    {
        int lead = 0;
        Reg lastSeg = 0;
        bool hasAddr32 = false;
        while (lead < b.Length && lead < Amd64MaxInsnLen)
        {
            byte c = b[lead];
            if (c is 0x26 or 0x2E or 0x36 or 0x3E)
            {
                lead++;
                continue;
            }
            if (c == 0x64)
            {
                lastSeg = Reg.FS;
                lead++;
                continue;
            }
            if (c == 0x65)
            {
                lastSeg = Reg.GS;
                lead++;
                continue;
            }
            if (c == 0x67)
            {
                hasAddr32 = true;
                lead++;
                continue;
            }
            break;
        }
        if (lead < b.Length)
        {
            Op vop = VzeroInsn(b[lead..], out int n);
            if (n > 0 && lead + n <= Amd64MaxInsnLen)
            {
                inst = default;
                inst.Op = vop;
                inst.Mode = 64;
                inst.Len = lead + n;
                inst.AddrSize = hasAddr32 ? 32 : 64;
                CopyLeadingPrefixes(ref inst, b[..lead]);
                return DecodeError.None;
            }
            if (lead > 0 && (b[lead] == 0xC5 || b[lead] == 0xC4 || b[lead] == 0x62))
            {
                DecodeError ierr = X86.Decode(b[lead..], 64, out Inst inner);
                if (ierr == DecodeError.None && inner.Op != 0 && inner.Len > 0 && lead + inner.Len <= Amd64MaxInsnLen)
                {
                    CopyLeadingPrefixes(ref inner, b[..lead]);
                    inner.Len += lead;
                    if (inner.PCRel > 0)
                    {
                        inner.PCRelOff += lead;
                    }
                    if (hasAddr32)
                    {
                        inner.AddrSize = 32;
                    }
                    else if (inner.AddrSize == 0)
                    {
                        inner.AddrSize = 64;
                    }
                    if (lastSeg != 0)
                    {
                        for (int i = 0; i < 6; i++)
                        {
                            if (inner.Args[i].Kind == ArgKind.Mem)
                            {
                                Mem m = inner.Args[i].Mem;
                                if (m.Segment == 0)
                                {
                                    m.Segment = lastSeg;
                                    inner.Args[i] = Arg.FromMem(m);
                                }
                            }
                        }
                    }
                    inst = inner;
                    return DecodeError.None;
                }
            }
        }
        DecodeError err = X86.Decode(b, 64, out inst);
        if (err != DecodeError.None || inst.Op == 0 || inst.Len == 0 || inst.Len > b.Length)
        {
            return err;
        }
        if (!IsMoffsInsn(b[..inst.Len]))
        {
            for (int i = 0; i < 6; i++)
            {
                if (inst.Args[i].Kind != ArgKind.Mem)
                {
                    continue;
                }
                Mem m = inst.Args[i].Mem;
                if (m.Disp > 0x7fffffff && m.Disp <= 0xffffffff)
                {
                    m.Disp = (int)m.Disp;
                    inst.Args[i] = Arg.FromMem(m);
                }
            }
        }
        return DecodeError.None;
    }

    // copyLeadingPrefixes prepends raw legacy prefix bytes into inst.Prefix.
    private static void CopyLeadingPrefixes(ref Inst inst, ReadOnlySpan<byte> raw)
    {
        if (raw.Length == 0)
        {
            return;
        }
        Prefixes merged = default;
        int n = 0;
        foreach (byte b in raw)
        {
            if (n >= 14)
            {
                break;
            }
            merged[n] = b;
            n++;
        }
        for (int i = 0; i < 14; i++)
        {
            ushort p = inst.Prefix[i];
            if (p == 0 || n >= 14)
            {
                break;
            }
            merged[n] = p;
            n++;
        }
        inst.Prefix = merged;
    }

    /// <summary>
    /// Reports whether raw starts with a direct-offset MOV, opcodes A0 to A3
    /// after legacy and REX prefixes (Go: isMoffsInsn).
    /// </summary>
    public static bool IsMoffsInsn(ReadOnlySpan<byte> raw)
    {
        int i = 0;
        while (i < raw.Length && IsX86Prefix(raw[i]))
        {
            i++;
        }
        return i < raw.Length && raw[i] >= 0xA0 && raw[i] <= 0xA3;
    }

    /// <summary>Reports whether b is a legacy instruction prefix or a REX prefix (Go: isX86Prefix).</summary>
    public static bool IsX86Prefix(byte b) =>
        (b >= 0x40 && b <= 0x4F) || b is 0x66 or 0x67 or 0xF0 or 0xF2 or 0xF3 or 0x2E or 0x36 or 0x3E or 0x26 or 0x64 or 0x65;

    /// <summary>
    /// Recognizes VZEROUPPER and VZEROALL at the start of b (Go: vzeroInsn).
    /// n is the length, or zero when b holds another instruction.
    /// </summary>
    public static Op VzeroInsn(ReadOnlySpan<byte> b, out int n)
    {
        byte payload;
        if (b.Length >= 3 && b[0] == 0xC5 && b[2] == 0x77)
        {
            payload = b[1];
            n = 3;
        }
        else if (b.Length >= 4 && b[0] == 0xC4 && (b[1] & 0x1F) == 1 && b[3] == 0x77)
        {
            payload = b[2];
            n = 4;
        }
        else
        {
            n = 0;
            return 0;
        }
        if ((payload & 0x7B) != 0x78)
        {
            // vvvv is not 1111, or pp is not 0.
            n = 0;
            return 0;
        }
        return (payload & 0x04) != 0 ? Op.VZEROALL : Op.VZEROUPPER;
    }
}
