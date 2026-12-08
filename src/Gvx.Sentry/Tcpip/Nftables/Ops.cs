// Port of pkg/tcpip/nftables/nft_immediate.go, nft_comparison.go,
// nft_ranged.go, nft_bitwise.go, nft_byteorder.go, nft_counter.go, and
// nft_last.go.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using static Gvx.Syserr;

namespace Gvx.Tcpip.Nftables;

/// <summary>Loads data or a verdict into a register (nftables.immediate).</summary>
public sealed class Immediate : Operation
{
    internal int DregIdx;
    internal uint DataType;
    internal byte[]? Data;
    internal Verdict VerdictValue;

    internal static AnnotatedError? New(byte dreg, uint dataType, byte[]? data, Verdict verdict, out Immediate? imm)
    {
        imm = null;
        if (dataType == Linux.NFT_DATA_VALUE)
        {
            AnnotatedError? err = Nft.RegNumToIdx(dreg, data?.Length ?? 0, out int idx);
            if (err is not null)
            {
                return err;
            }
            imm = new Immediate { DregIdx = idx, DataType = dataType, Data = data };
            return null;
        }
        if (dataType == Linux.NFT_DATA_VERDICT)
        {
            imm = new Immediate { DataType = dataType, VerdictValue = verdict };
            return null;
        }
        return NewAnnotatedError(ErrRange, "Nftables: NFTA_IMMEDIATE_DATA is not a valid data type");
    }

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        if (DataType == Linux.NFT_DATA_VALUE)
        {
            Data.AsSpan().CopyTo(regs.Bytes[DregIdx..]);
        }
        else if (DataType == Linux.NFT_DATA_VERDICT)
        {
            regs.Verdict = VerdictValue;
        }
    }

    public override string GetExprName() => OpType.OpTypeImmediate.String();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        var m = new NestedAttr();
        byte[]? regDump = null;
        uint reg = Nlmsg.PutU32(0);
        if (DataType == Linux.NFT_DATA_VERDICT)
        {
            regDump = Nft.DumpVerdictDataAttr(VerdictValue);
        }
        else if (DataType == Linux.NFT_DATA_VALUE)
        {
            reg = Nft.FormatRegIdxForDump(DregIdx);
            regDump = Nft.DumpDataAttr(Data);
        }
        m.PutAttr(Linux.NFTA_IMMEDIATE_DREG, reg);
        m.PutAttrBytes(Linux.NFTA_IMMEDIATE_DATA, regDump);
        data = Nft.Buf(m);
        return null;
    }

    internal static AnnotatedError? Init(Table tab, ExprInfo exprInfo, out Immediate? imm)
    {
        imm = null;
        if (!NftAttrs.NfParse(exprInfo.ExprData, out Dictionary<ushort, BytesView> attrs))
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: Failed to parse immediate expression data");
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_IMMEDIATE_DREG, attrs, out uint reg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: NFTA_IMMEDIATE_DREG attribute is not found");
        }
        if (!attrs.TryGetValue(Linux.NFTA_IMMEDIATE_DATA, out BytesView dataBytes))
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: NFTA_IMMEDIATE_DATA attribute is not found");
        }
        if (!NftAttrs.NfParse(new AttrsView(dataBytes.Memory), out Dictionary<ushort, BytesView> dataAttrs))
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: Failed to parse data bytes for nested expression data");
        }
        uint regType = ImmRegToType(reg);
        if (regType == Linux.NFT_DATA_VERDICT)
        {
            AnnotatedError? err = Nft.ParseVerdictAttrs(tab, dataAttrs, out Verdict verdict);
            return err ?? New((byte)Linux.NFT_REG_VERDICT, regType, null, verdict, out imm);
        }
        AnnotatedError? derr = Nft.ParseDataAttrs(dataAttrs, out byte[]? data);
        return derr ?? New((byte)reg, regType, data, default, out imm);
    }

    internal override Operation DeepCopy()
    {
        var c = (Immediate)MemberwiseClone();
        c.Data = Data?.ToArray();
        return c;
    }

    internal override void UpdateReferences(Table table, Table sourceTable, Operation sourceOp)
    {
        if (VerdictValue.Chain is not null)
        {
            VerdictValue.Chain = table.Chains!.GetValueOrDefault(((Immediate)sourceOp).VerdictValue.Chain!.Name);
        }
    }

    internal override void Destroy()
    {
        if (VerdictValue.Chain is null)
        {
            return;
        }
        VerdictValue.Chain.DecrementChainUse();
        VerdictValue.Chain = null;
    }

    internal static uint ImmRegToType(uint reg) => reg == Linux.NFT_REG_VERDICT ? Linux.NFT_DATA_VERDICT : Linux.NFT_DATA_VALUE;
}

/// <summary>Compares a register with data (nftables.comparison).</summary>
public sealed class Comparison : Operation
{
    internal byte[] Data = [];
    internal int SregIdx;
    internal int Cop;

    /// <summary>The operator symbol; throws for invalid operators (cmpOp.String).</summary>
    internal static string CmpOpString(int cop) => cop switch
    {
        Linux.NFT_CMP_EQ => "==",
        Linux.NFT_CMP_NEQ => "!=",
        Linux.NFT_CMP_LT => "<",
        Linux.NFT_CMP_LTE => "<=",
        Linux.NFT_CMP_GT => ">",
        Linux.NFT_CMP_GTE => ">=",
        _ => throw new InvalidOperationException($"invalid comparison operator: {cop}"),
    };

    internal static AnnotatedError? New(byte sreg, int op, byte[] data, out Comparison? cmp)
    {
        cmp = null;
        if (Nft.IsVerdictRegister(sreg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "comparison operation does not support verdict register as source register");
        }
        AnnotatedError? err = Nft.RegNumToIdx(sreg, data.Length, out int sregIdx);
        if (err is not null)
        {
            return err;
        }
        if (op is not (Linux.NFT_CMP_EQ or Linux.NFT_CMP_NEQ or Linux.NFT_CMP_LT or Linux.NFT_CMP_LTE or Linux.NFT_CMP_GT or Linux.NFT_CMP_GTE))
        {
            return NewAnnotatedError(ErrInvalidArgument, $"invalid comparison operator: {op}");
        }
        cmp = new Comparison { SregIdx = sregIdx, Cop = op, Data = data };
        return null;
    }

    internal override Operation DeepCopy()
    {
        var c = (Comparison)MemberwiseClone();
        c.Data = Data.ToArray();
        return c;
    }

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        byte[] data = Data;
        int dif = regs.Bytes.Slice(SregIdx, data.Length).SequenceCompareTo(data);
        bool result = Cop switch
        {
            Linux.NFT_CMP_EQ => dif == 0,
            Linux.NFT_CMP_NEQ => dif != 0,
            Linux.NFT_CMP_LT => dif < 0,
            Linux.NFT_CMP_LTE => dif <= 0,
            Linux.NFT_CMP_GT => dif > 0,
            Linux.NFT_CMP_GTE => dif >= 0,
            _ => false,
        };
        if (!result)
        {
            regs.Verdict = new Verdict(NftConsts.VC(Linux.NFT_BREAK));
        }
    }

    public override string GetExprName() => OpType.OpTypeComparison.String();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        var m = new NestedAttr();
        m.PutAttr(Linux.NFTA_CMP_SREG, Nft.FormatRegIdxForDump(SregIdx));
        m.PutAttr(Linux.NFTA_CMP_OP, Nlmsg.PutU32((uint)Cop));
        m.PutAttrBytes(Linux.NFTA_CMP_DATA, Nft.DumpDataAttr(Data));
        data = Nft.Buf(m);
        return null;
    }

    private static readonly NlaPolicy[] s_policy = NftAttrs.Policy(
        (Linux.NFTA_CMP_SREG, new NlaPolicy((byte)Linux.NLA_U32)),
        (Linux.NFTA_CMP_OP, new NlaPolicy((byte)Linux.NLA_U32)),
        (Linux.NFTA_CMP_DATA, new NlaPolicy((byte)Linux.NLA_NESTED)));

    internal static AnnotatedError? Init(Table tab, ExprInfo exprInfo, out Comparison? cmp)
    {
        cmp = null;
        AnnotatedError? err = NftAttrs.NfParseWithOpts(exprInfo.ExprData, new NfParseOpts { Policy = s_policy }, out Dictionary<ushort, BytesView>? attrs);
        if (err is not null)
        {
            return err;
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_CMP_SREG, attrs!, out uint sreg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: Failed to parse NFTA_CMP_SREG attribute");
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_CMP_OP, attrs!, out uint op))
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: Failed to parse NFTA_CMP_OP attribute");
        }
        if (!attrs!.TryGetValue(Linux.NFTA_CMP_DATA, out BytesView dataAttrBytes))
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: NFTA_CMP_DATA attribute is not found");
        }
        if (!NftAttrs.NfParse(new AttrsView(dataAttrBytes.Memory), out Dictionary<ushort, BytesView> dataAttrs))
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: Failed to parse NFTA_CMP_DATA attribute");
        }
        if (!dataAttrs.TryGetValue(Linux.NFTA_DATA_VALUE, out BytesView value))
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: NFTA_DATA_VALUE attribute is not found");
        }
        return New((byte)sreg, (int)op, value.Memory.ToArray(), out cmp);
    }
}

/// <summary>Checks that a register lies in a range (nftables.ranged).</summary>
public sealed class Ranged : Operation
{
    internal byte[] Low = [];
    internal byte[] High = [];
    internal int SregIdx;
    internal int Rop;

    internal static AnnotatedError? New(byte sreg, int op, byte[] low, byte[] high, out Ranged? r)
    {
        r = null;
        if (Nft.IsVerdictRegister(sreg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "ranged operation does not support verdict register as source register");
        }
        if (low.Length != high.Length)
        {
            return NewAnnotatedError(ErrInvalidArgument, "upper and lower bounds for ranged operation must be the same length");
        }
        AnnotatedError? err = Nft.RegNumToIdx(sreg, low.Length, out int sregIdx) ??
            Nft.ValidateDataRegister(sregIdx, Math.Max(low.Length, Linux.NFT_REG_SIZE));
        if (err is not null)
        {
            return err;
        }
        if (op is not (Linux.NFT_RANGE_EQ or Linux.NFT_RANGE_NEQ))
        {
            return NewAnnotatedError(ErrInvalidArgument, $"unknown range operator: {op}");
        }
        r = new Ranged { SregIdx = sregIdx, Rop = op, Low = low, High = high };
        return null;
    }

    internal override Operation DeepCopy()
    {
        var c = (Ranged)MemberwiseClone();
        c.Low = Low.ToArray();
        c.High = High.ToArray();
        return c;
    }

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        ReadOnlySpan<byte> reg = regs.Bytes.Slice(SregIdx, Low.Length);
        bool inRange = reg.SequenceCompareTo(Low) >= 0 && reg.SequenceCompareTo(High) <= 0;
        if (inRange != (Rop == Linux.NFT_RANGE_EQ))
        {
            regs.Verdict = new Verdict(NftConsts.VC(Linux.NFT_BREAK));
        }
    }

    public override string GetExprName() => OpType.OpTypeRanged.String();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        Log.Warningf($"Nftables: Dumping ranged operation is not implemented");
        data = null;
        return null;
    }
}

/// <summary>Bitwise boolean and shift operations (nftables.bitwise).</summary>
public sealed class Bitwise : Operation
{
    internal int SregIdx;
    internal int DregIdx;
    internal int Bop;
    internal int Blen;
    internal byte[]? Mask;
    internal byte[]? Xor;
    internal uint Shift;

    internal static AnnotatedError? NewBool(byte sreg, byte dreg, byte[] mask, byte[] xor, int blen, out Bitwise? b)
    {
        b = null;
        if (Nft.IsVerdictRegister(sreg) || Nft.IsVerdictRegister(dreg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "bitwise operation does not support verdict register as source or destination register");
        }
        int l = mask.Length;
        if (l != xor.Length)
        {
            return NewAnnotatedError(ErrInvalidArgument, "bitwise boolean operation mask and xor data lengths must be the same");
        }
        if (l != blen)
        {
            return NewAnnotatedError(ErrInvalidArgument, "bitwise boolean operation invalid length");
        }
        if (blen > Linux.NFT_REG_SIZE || (blen > Linux.NFT_REG32_SIZE && (Nft.Is4ByteRegister(sreg) || Nft.Is4ByteRegister(dreg))))
        {
            return NewAnnotatedError(ErrInvalidArgument, "bitwise boolean operation invalid length");
        }
        AnnotatedError? err = Nft.RegNumToIdx(sreg, blen, out int sregIdx) ?? Nft.RegNumToIdx(dreg, blen, out _);
        if (err is not null)
        {
            return err;
        }
        Nft.RegNumToIdx(dreg, blen, out int dregIdx);
        b = new Bitwise { SregIdx = sregIdx, DregIdx = dregIdx, Bop = Linux.NFT_BITWISE_BOOL, Blen = blen, Mask = mask[..blen], Xor = xor[..blen] };
        return null;
    }

    internal static AnnotatedError? NewShift(byte sreg, byte dreg, int blen, uint shift, bool right, out Bitwise? b)
    {
        b = null;
        if (Nft.IsVerdictRegister(sreg) || Nft.IsVerdictRegister(dreg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "bitwise shift operation does not support verdict register as source or destination register");
        }
        if (blen > Linux.NFT_REG_SIZE || (blen > Linux.NFT_REG32_SIZE && (Nft.Is4ByteRegister(sreg) || Nft.Is4ByteRegister(dreg))))
        {
            return NewAnnotatedError(ErrInvalidArgument, $"bitwise operation length {blen} is too long for source register {sreg}, destination register {dreg}");
        }
        if (shift >= NftConsts.BitshiftLimit)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"bitwise operation shift {shift} must be less than {NftConsts.BitshiftLimit}");
        }
        int bop = right ? Linux.NFT_BITWISE_RSHIFT : Linux.NFT_BITWISE_LSHIFT;
        AnnotatedError? err = Nft.RegNumToIdx(sreg, blen, out int sregIdx);
        if (err is not null)
        {
            return err;
        }
        err = Nft.RegNumToIdx(dreg, blen, out int dregIdx);
        if (err is not null)
        {
            return err;
        }
        b = new Bitwise { SregIdx = sregIdx, DregIdx = dregIdx, Blen = blen, Bop = bop, Shift = shift };
        return null;
    }

    internal override Operation DeepCopy()
    {
        var c = (Bitwise)MemberwiseClone();
        c.Mask = Mask?.ToArray();
        c.Xor = Xor?.ToArray();
        return c;
    }

    // Go shifts by 32 to zero; C# masks the count, so shift == 0 needs care.
    private static uint Shl(uint v, int n) => n >= 32 ? 0 : v << n;

    private static uint Shr(uint v, int n) => n >= 32 ? 0 : v >> n;

    private static void Lshift(Span<byte> regs, int sIdx, int dIdx, int blen, uint shift)
    {
        uint carry = 0;
        Span<byte> padded = stackalloc byte[4];
        for (int start = (blen - 1) & ~3; start >= 0; start -= 4)
        {
            uint chunk;
            if (start + 4 <= blen)
            {
                chunk = BinaryPrimitives.ReadUInt32LittleEndian(regs.Slice(sIdx + start, 4));
            }
            else
            {
                padded.Clear();
                regs.Slice(sIdx + start, blen - start).CopyTo(padded);
                chunk = BinaryPrimitives.ReadUInt32LittleEndian(padded);
            }
            uint res = Shl(chunk, (int)shift) | carry;
            carry = Shr(chunk, NftConsts.BitshiftLimit - (int)shift);
            if (start + 4 <= blen)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(regs.Slice(dIdx + start, 4), res);
            }
            else
            {
                BinaryPrimitives.WriteUInt32LittleEndian(padded, res);
                padded[..(blen - start)].CopyTo(regs.Slice(dIdx + start, blen - start));
            }
        }
    }

    private static void Rshift(Span<byte> regs, int sIdx, int dIdx, int blen, uint shift)
    {
        uint carry = 0;
        Span<byte> padded = stackalloc byte[4];
        for (int start = 0; start < blen; start += 4)
        {
            uint chunk;
            if (start + 4 <= blen)
            {
                chunk = BinaryPrimitives.ReadUInt32LittleEndian(regs.Slice(sIdx + start, 4));
            }
            else
            {
                padded.Clear();
                regs.Slice(sIdx + start, blen - start).CopyTo(padded);
                chunk = BinaryPrimitives.ReadUInt32LittleEndian(padded);
            }
            uint res = carry | Shr(chunk, (int)shift);
            carry = Shl(chunk, NftConsts.BitshiftLimit - (int)shift);
            if (start + 4 <= blen)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(regs.Slice(dIdx + start, 4), res);
            }
            else
            {
                BinaryPrimitives.WriteUInt32LittleEndian(padded, res);
                padded[..(blen - start)].CopyTo(regs.Slice(dIdx + start, blen - start));
            }
        }
    }

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        Span<byte> r = regs.Bytes;
        if (Bop == Linux.NFT_BITWISE_BOOL)
        {
            // Go indexes both slices per byte, so overlapping registers see earlier writes.
            byte[] mask = Mask!;
            byte[] xor = Xor!;
            for (int i = 0; i < mask.Length; i++)
            {
                r[DregIdx + i] = (byte)((r[SregIdx + i] & mask[i]) ^ xor[i]);
            }
            return;
        }
        if (Bop == Linux.NFT_BITWISE_LSHIFT)
        {
            Lshift(r, SregIdx, DregIdx, Blen, Shift);
        }
        else
        {
            Rshift(r, SregIdx, DregIdx, Blen, Shift);
        }
    }

    public override string GetExprName() => OpType.OpTypeBitwise.String();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        var m = new NestedAttr();
        m.PutAttr(Linux.NFTA_BITWISE_SREG, Nft.FormatRegIdxForDump(SregIdx));
        m.PutAttr(Linux.NFTA_BITWISE_DREG, Nft.FormatRegIdxForDump(DregIdx));
        m.PutAttr(Linux.NFTA_BITWISE_LEN, Nlmsg.PutU32((uint)Blen));
        m.PutAttr(Linux.NFTA_BITWISE_OP, Nlmsg.PutU32((uint)Bop));
        if (Bop == Linux.NFT_BITWISE_BOOL)
        {
            m.PutAttrBytes(Linux.NFTA_BITWISE_MASK, Nft.DumpDataAttr(Mask));
            m.PutAttrBytes(Linux.NFTA_BITWISE_XOR, Nft.DumpDataAttr(Xor));
        }
        else if (Bop is Linux.NFT_BITWISE_LSHIFT or Linux.NFT_BITWISE_RSHIFT)
        {
            Span<byte> shift = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(shift, Shift);
            m.PutAttrBytes(Linux.NFTA_BITWISE_DATA, Nft.DumpDataAttr(shift));
        }
        data = Nft.Buf(m);
        return null;
    }

    private static readonly NlaPolicy[] s_policy = NftAttrs.Policy(
        (Linux.NFTA_BITWISE_SREG, new NlaPolicy((byte)Linux.NLA_U32)),
        (Linux.NFTA_BITWISE_DREG, new NlaPolicy((byte)Linux.NLA_U32)),
        (Linux.NFTA_BITWISE_LEN, new NlaPolicy((byte)Linux.NLA_U32)),
        (Linux.NFTA_BITWISE_MASK, new NlaPolicy((byte)Linux.NLA_NESTED)),
        (Linux.NFTA_BITWISE_XOR, new NlaPolicy((byte)Linux.NLA_NESTED)),
        (Linux.NFTA_BITWISE_OP, new NlaPolicy((byte)Linux.NLA_BE32, NftAttrs.AttrMaxValidator<uint>(byte.MaxValue))),
        (Linux.NFTA_BITWISE_DATA, new NlaPolicy((byte)Linux.NLA_NESTED)));

    internal static AnnotatedError? Init(Table tab, ExprInfo exprInfo, out Bitwise? b)
    {
        b = null;
        AnnotatedError? err = NftAttrs.NfParseWithOpts(exprInfo.ExprData, new NfParseOpts { Policy = s_policy }, out Dictionary<ushort, BytesView>? attrs);
        if (err is not null)
        {
            return err;
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_BITWISE_LEN, attrs!, out uint blen))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse bitwise expression data length");
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_BITWISE_SREG, attrs!, out uint sreg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse bitwise expression source register");
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_BITWISE_DREG, attrs!, out uint dreg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse bitwise expression destination register");
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_BITWISE_OP, attrs!, out uint bitwiseOp))
        {
            bitwiseOp = Linux.NFT_BITWISE_BOOL;
        }
        else if ((int)bitwiseOp is not (Linux.NFT_BITWISE_BOOL or Linux.NFT_BITWISE_LSHIFT or Linux.NFT_BITWISE_RSHIFT))
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "unsupported bitwise operation");
        }
        bool dataOk = attrs!.TryGetValue(Linux.NFTA_BITWISE_DATA, out BytesView data);
        bool maskOk = attrs.TryGetValue(Linux.NFTA_BITWISE_MASK, out BytesView mask);
        bool xorOk = attrs.TryGetValue(Linux.NFTA_BITWISE_XOR, out BytesView xor);
        if (bitwiseOp == Linux.NFT_BITWISE_BOOL)
        {
            if (dataOk)
            {
                return NewAnnotatedError(ErrInvalidArgument, "bitwise boolean operation cannot use data attribute");
            }
            if (!maskOk)
            {
                return NewAnnotatedError(ErrInvalidArgument, "bitwise boolean operation mask attribute is missing");
            }
            if (!xorOk)
            {
                return NewAnnotatedError(ErrInvalidArgument, "bitwise boolean operation xor attribute is missing");
            }
            if (!NftAttrs.NfParse(new AttrsView(mask.Memory), out Dictionary<ushort, BytesView> maskAttrs))
            {
                return NewAnnotatedError(ErrInvalidArgument, "failed to parse bitwise boolean operation mask attribute");
            }
            err = Nft.ParseDataAttrs(maskAttrs, out byte[]? maskBytes);
            if (err is not null)
            {
                return err;
            }
            if (!NftAttrs.NfParse(new AttrsView(xor.Memory), out Dictionary<ushort, BytesView> xorAttrs))
            {
                return NewAnnotatedError(ErrInvalidArgument, "failed to parse bitwise boolean operation xor attribute");
            }
            err = Nft.ParseDataAttrs(xorAttrs, out byte[]? xorBytes);
            if (err is not null)
            {
                return err;
            }
            return NewBool((byte)sreg, (byte)dreg, maskBytes!, xorBytes!, (int)blen, out b);
        }
        if (maskOk || xorOk)
        {
            return NewAnnotatedError(ErrInvalidArgument, "bitwise shift operation cannot use mask or xor attribute");
        }
        if (!dataOk)
        {
            return NewAnnotatedError(ErrInvalidArgument, "bitwise shift operation data attribute is missing");
        }
        if (!NftAttrs.NfParse(new AttrsView(data.Memory), out Dictionary<ushort, BytesView> dataAttrs))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse bitwise shift operation data attribute");
        }
        err = Nft.ParseDataAttrs(dataAttrs, out byte[]? shiftData);
        if (err is not null)
        {
            return err;
        }
        if (shiftData!.Length != 4)
        {
            return NewAnnotatedError(ErrInvalidArgument, "bitwise shift operation data length must be 4 bytes");
        }
        uint shift = BinaryPrimitives.ReadUInt32LittleEndian(shiftData);
        return NewShift((byte)sreg, (byte)dreg, (int)blen, shift, bitwiseOp == Linux.NFT_BITWISE_RSHIFT, out b);
    }
}

/// <summary>Converts register data between byte orders (nftables.byteorder).</summary>
public sealed class Byteorder : Operation
{
    internal int SregIdx;
    internal int DregIdx;
    internal int Bop;
    internal int Blen;
    internal byte Size;

    internal static AnnotatedError? New(byte sreg, byte dreg, int bop, byte blen, byte size, out Byteorder? b)
    {
        b = null;
        if (Nft.IsVerdictRegister(sreg) || Nft.IsVerdictRegister(dreg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "byteorder operation does not support verdict register as source or destination register");
        }
        if (bop is not (Linux.NFT_BYTEORDER_NTOH or Linux.NFT_BYTEORDER_HTON))
        {
            return NewAnnotatedError(ErrInvalidArgument, $"invalid byteorder operator: {bop}");
        }
        if (blen > Linux.NFT_REG_SIZE)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"byteorder operation cannot use more than {Linux.NFT_REG_SIZE} bytes");
        }
        if ((Nft.Is4ByteRegister(sreg) || Nft.Is4ByteRegister(dreg)) && blen > Linux.NFT_REG32_SIZE)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"byteorder operation cannot use more than {Linux.NFT_REG32_SIZE} bytes");
        }
        if (size > blen)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"byteorder operation cannot use more than {blen} bytes");
        }
        if (size is not (2 or 4 or 8))
        {
            return NewAnnotatedError(ErrInvalidArgument, $"byteorder operation size {size} is not supported");
        }
        AnnotatedError? err = Nft.RegNumToIdx(sreg, blen, out int sregIdx);
        if (err is not null)
        {
            return err;
        }
        err = Nft.RegNumToIdx(dreg, blen, out int dregIdx);
        if (err is not null)
        {
            return err;
        }
        b = new Byteorder { SregIdx = sregIdx, DregIdx = dregIdx, Bop = bop, Blen = blen, Size = size };
        return null;
    }

    internal override Operation DeepCopy() => (Byteorder)MemberwiseClone();

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        Span<byte> r = regs.Bytes;
        Span<byte> src = r[SregIdx..];
        Span<byte> dst = r[DregIdx..];
        bool ntoh = Bop == Linux.NFT_BYTEORDER_NTOH;
        switch (Size)
        {
            case 8:
                for (int i = 0; i < Blen; i += 8)
                {
                    ulong v = ntoh ? BinaryPrimitives.ReadUInt64BigEndian(src.Slice(i, 8)) : BinaryPrimitives.ReadUInt64LittleEndian(src.Slice(i, 8));
                    if (ntoh)
                    {
                        BinaryPrimitives.WriteUInt64LittleEndian(dst[i..], v);
                    }
                    else
                    {
                        BinaryPrimitives.WriteUInt64BigEndian(dst[i..], v);
                    }
                }
                break;
            case 4:
                for (int i = 0; i < Blen; i += 4)
                {
                    uint v = ntoh ? BinaryPrimitives.ReadUInt32BigEndian(src.Slice(i, 4)) : BinaryPrimitives.ReadUInt32LittleEndian(src.Slice(i, 4));
                    if (ntoh)
                    {
                        BinaryPrimitives.WriteUInt32LittleEndian(dst[i..], v);
                    }
                    else
                    {
                        BinaryPrimitives.WriteUInt32BigEndian(dst[i..], v);
                    }
                }
                break;
            case 2:
                for (int i = 0; i < Blen; i += 2)
                {
                    ushort v = ntoh ? BinaryPrimitives.ReadUInt16BigEndian(src.Slice(i, 2)) : BinaryPrimitives.ReadUInt16LittleEndian(src.Slice(i, 2));
                    if (ntoh)
                    {
                        BinaryPrimitives.WriteUInt16LittleEndian(dst[i..], v);
                    }
                    else
                    {
                        BinaryPrimitives.WriteUInt16BigEndian(dst[i..], v);
                    }
                }
                break;
        }
        int rem = Blen % 4;
        if (rem != 0)
        {
            dst.Slice(Blen, 4 - rem).Clear();
        }
    }

    public override string GetExprName() => OpType.OpTypeByteorder.String();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        Log.Warningf($"Nftables: Dumping byteorder operation is not implemented");
        data = null;
        return null;
    }
}

/// <summary>Counts packets and bytes (nftables.counter).</summary>
public sealed class Counter : Operation
{
    private ulong _bytes;
    private ulong _packets;

    internal Counter(ulong startBytes, ulong startPackets)
    {
        _bytes = startBytes;
        _packets = startPackets;
    }

    internal (ulong Bytes, ulong Packets) Values => (Volatile.Read(ref _bytes), Volatile.Read(ref _packets));

    internal override Operation DeepCopy() => new Counter(Volatile.Read(ref _bytes), Volatile.Read(ref _packets));

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        Interlocked.Add(ref _bytes, (ulong)evalCtx.Pkt.Size());
        Interlocked.Increment(ref _packets);
    }

    public override string GetExprName() => OpType.OpTypeCounter.String();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        var m = new NestedAttr();
        m.PutAttr(Linux.NFTA_COUNTER_BYTES, Nlmsg.PutU64(Volatile.Read(ref _bytes)));
        m.PutAttr(Linux.NFTA_COUNTER_PACKETS, Nlmsg.PutU64(Volatile.Read(ref _packets)));
        data = Nft.Buf(m);
        return null;
    }

    private static readonly NlaPolicy[] s_policy = NftAttrs.Policy(
        (Linux.NFTA_COUNTER_PACKETS, new NlaPolicy((byte)Linux.NLA_U64)),
        (Linux.NFTA_COUNTER_BYTES, new NlaPolicy((byte)Linux.NLA_U64)));

    internal static AnnotatedError? Init(ExprInfo exprInfo, out Counter? c)
    {
        c = null;
        AnnotatedError? err = NftAttrs.NfParseWithOpts(exprInfo.ExprData, new NfParseOpts { Policy = s_policy }, out Dictionary<ushort, BytesView>? attrs);
        if (err is not null)
        {
            return err;
        }
        NftAttrs.AttrNetToHostU64(Linux.NFTA_COUNTER_PACKETS, attrs!, out ulong packets);
        NftAttrs.AttrNetToHostU64(Linux.NFTA_COUNTER_BYTES, attrs!, out ulong bytes);
        c = new Counter(bytes, packets);
        return null;
    }
}

/// <summary>Records the time of the last match (nftables.last).</summary>
public sealed class Last : Operation
{
    private long _timestampMS;
    private int _set;

    internal (long TimestampMS, bool Set) Values => (Volatile.Read(ref _timestampMS), Volatile.Read(ref _set) != 0);

    internal override Operation DeepCopy()
    {
        var c = new Last();
        c._timestampMS = Volatile.Read(ref _timestampMS);
        c._set = Volatile.Read(ref _set);
        return c;
    }

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        Volatile.Write(ref _timestampMS, NftClock.UnixNano(evalCtx.NftState.Clock) / 1_000_000);
        Interlocked.CompareExchange(ref _set, 1, 0);
    }

    public override string GetExprName() => OpType.OpTypeLast.String();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        Log.Warningf($"Nftables: Dumping last operation is not implemented");
        data = null;
        return null;
    }
}
