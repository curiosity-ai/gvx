// Port of pkg/sentry/platform/systrap/substore_xplat_arm64.go: the decoder
// and executor of the arm64 guest stores that the sub-block layer runs for
// the guest when a store faults on a composite page. The executor works on
// a register file and an FP state in the layout of fpu.State, so it does
// not depend on the host architecture.

using System.Buffers.Binary;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>The registers of a stopped arm64 thread that a store reads and writes (Go: storeRegs).</summary>
public sealed class StoreRegsArm64(ulong[] regs, ulong sp, byte[] fp)
{
    /// <summary>X0 to X30.</summary>
    public ulong[] Regs { get; } = regs;

    /// <summary>The stack pointer.</summary>
    public ulong Sp { get; set; } = sp;

    /// <summary>The FP state in the layout of fpu.State.</summary>
    public byte[] Fp { get; } = fp;

    /// <summary>Register n; 31 is SP when sp is set and XZR otherwise (Go: get).</summary>
    public ulong Get(byte n, bool sp) => n < 31 ? Regs[n] : sp ? Sp : 0;

    /// <summary>Writes register n; 31 is SP (Go: set).</summary>
    public void Set(byte n, ulong v)
    {
        if (n < 31)
        {
            Regs[n] = v;
            return;
        }
        Sp = v;
    }

    /// <summary>Writes register n; 31 is XZR and ignores the write (Go: setX).</summary>
    public void SetX(byte n, ulong v)
    {
        if (n < 31)
        {
            Regs[n] = v;
        }
    }

    /// <summary>The 16 bytes of vector register n (Go: vreg).</summary>
    public Span<byte> VReg(byte n) => Fp.AsSpan(Gvx.Sentry.Arch.Arch.FPSIMDOffV + (16 * (n & 31)), 16);
}

/// <summary>The addressing mode of a store (Go: storeMode).</summary>
public enum StoreMode : byte
{
    Offset,
    Pre,
    Post,
    Indexed,
}

/// <summary>A decoded store that the Sentry can run (Go: storeInsn).</summary>
public record struct StoreInsnArm64
{
    public byte Base;
    public byte Rt;
    public byte Rt2;
    public int Size;
    public bool Pair;
    public bool Vector;
    public StoreMode Mode;
    public long Imm;
    public byte Index;
    public byte Extend;
    public byte Shift;
    public bool Exclusive;
    public byte Status;

    /// <summary>The address of the first stored register and the writeback value (Go: address).</summary>
    public readonly ulong Address(StoreRegsArm64 r, out ulong newBase, out bool writeback)
    {
        ulong b = r.Get(Base, true);
        newBase = 0;
        writeback = false;
        switch (Mode)
        {
            case StoreMode.Pre:
                {
                    ulong addr = b + (ulong)Imm;
                    newBase = addr;
                    writeback = true;
                    return addr;
                }
            case StoreMode.Post:
                newBase = b + (ulong)Imm;
                writeback = true;
                return b;
            case StoreMode.Indexed:
                {
                    ulong idx = r.Get(Index, false);
                    if (Extend == 2)
                    {
                        idx = (uint)idx;
                    }
                    else if (Extend == 6)
                    {
                        idx = (ulong)(long)(int)idx;
                    }
                    return b + (Shift >= 64 ? 0 : idx << Shift);
                }
        }
        return b + (ulong)Imm;
    }

    /// <summary>The bytes that register n of the instruction stores (Go: value).</summary>
    public readonly byte[] Value(StoreRegsArm64 r, byte n)
    {
        var o = new byte[Size];
        if (Vector)
        {
            r.VReg(n)[..Size].CopyTo(o);
            return o;
        }
        Span<byte> word = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(word, r.Get(n, false));
        word[..Size].CopyTo(o);
        return o;
    }

    /// <summary>
    /// Runs the store (Go: execute). Nothing changes unless check accepts the
    /// range. A store exclusive fails when stale reports a store of another
    /// thread. Returns the first stored address, and false when check refused.
    /// </summary>
    public readonly bool Execute(StoreRegsArm64 r, Func<ulong, int, bool> check, Func<ulong, int, bool> stale, Action<ulong, byte[]> write, out ulong addr)
    {
        addr = Address(r, out ulong newBase, out bool writeback);
        int total = Size;
        if (Pair)
        {
            total *= 2;
        }
        if (!check(addr, total))
        {
            return false;
        }
        if (Exclusive && stale(addr, total))
        {
            if (Status != 31)
            {
                r.Set(Status, 1);
            }
            return true;
        }
        write(addr, Value(r, Rt));
        if (Pair)
        {
            write(addr + (ulong)Size, Value(r, Rt2));
        }
        if (Exclusive && Status != 31)
        {
            r.Set(Status, 0);
        }
        if (writeback)
        {
            r.Set(Base, newBase);
        }
        return true;
    }
}

/// <summary>The arm64 guest store emulator (Go: substore_xplat_arm64.go).</summary>
public static class StoreArm64
{
    /// <summary>
    /// Decodes general-purpose and vector single and pair stores, store
    /// exclusives, and store releases (Go: decodeStore).
    /// </summary>
    public static bool DecodeStore(uint insn, out StoreInsnArm64 s)
    {
        s = new StoreInsnArm64 { Base = (byte)((insn >> 5) & 31), Rt = (byte)(insn & 31), Rt2 = (byte)((insn >> 10) & 31) };
        bool v = ((insn >> 26) & 1) == 1;
        s.Vector = v;
        if ((insn & 0x3f000000) == 0x08000000)
        {
            // Store exclusive and store release.
            if (((insn >> 22) & 1) != 0)
            {
                return false; // A load.
            }
            uint o2 = (insn >> 23) & 1, o1 = (insn >> 21) & 1;
            s.Size = 1 << (int)(insn >> 30);
            if (o2 == 0 && o1 == 0)
            {
                // STXR and STLXR.
                s.Exclusive = true;
                s.Status = (byte)((insn >> 16) & 31);
            }
            else if (o2 == 0 && o1 == 1 && insn >> 30 >= 2)
            {
                // STXP and STLXP.
                s.Pair = true;
                s.Exclusive = true;
                s.Status = (byte)((insn >> 16) & 31);
            }
            else if (o2 == 1 && o1 == 0)
            {
                // STLR and STLLR.
            }
            else
            {
                return false; // Compare and swap, and the reserved encodings.
            }
            return true;
        }
        if ((insn & 0x3fe00c00) == 0x19000000)
        {
            // Unscaled store release (STLURB, STLURH, STLUR).
            s.Size = 1 << (int)(insn >> 30);
            s.Imm = (int)(((insn >> 12) & 0x1ff) << 23) >> 23;
            return true;
        }
        if ((insn & 0x3a000000) == 0x28000000)
        {
            // Store pair.
            if (((insn >> 22) & 1) != 0)
            {
                return false; // A load.
            }
            uint opc = insn >> 30;
            if (!v && opc == 0)
            {
                s.Size = 4;
            }
            else if (!v && opc == 2)
            {
                s.Size = 8;
            }
            else if (v && opc <= 2)
            {
                s.Size = 4 << (int)opc;
            }
            else
            {
                return false; // STGP and the reserved encodings.
            }
            s.Pair = true;
            s.Imm = (long)((int)(((insn >> 15) & 0x7f) << 25) >> 25) * s.Size;
            s.Mode = ((insn >> 23) & 3) switch
            {
                0 or 2 => StoreMode.Offset,
                1 => StoreMode.Post,
                _ => StoreMode.Pre,
            };
            return true;
        }
        if ((insn & 0x3b000000) == 0x39000000)
        {
            // Store with an unsigned immediate.
            if (!SingleStoreSize(insn, v, out int size))
            {
                return false;
            }
            s.Size = size;
            s.Imm = (long)((insn >> 10) & 0xfff) * size;
            return true;
        }
        if ((insn & 0x3b200000) == 0x38000000)
        {
            // Store with a signed immediate.
            if (!SingleStoreSize(insn, v, out int size))
            {
                return false;
            }
            s.Size = size;
            s.Imm = (int)(((insn >> 12) & 0x1ff) << 23) >> 23;
            switch ((insn >> 10) & 3)
            {
                case 0: // STUR
                    s.Mode = StoreMode.Offset;
                    break;
                case 2: // STTR (unprivileged GPR store; V=1 is unallocated)
                    if (v)
                    {
                        return false;
                    }
                    s.Mode = StoreMode.Offset;
                    break;
                case 1:
                    s.Mode = StoreMode.Post;
                    break;
                default:
                    s.Mode = StoreMode.Pre;
                    break;
            }
            return true;
        }
        if ((insn & 0x3b200c00) == 0x38200800)
        {
            // Store with a register offset.
            if (!SingleStoreSize(insn, v, out int size))
            {
                return false;
            }
            s.Size = size;
            s.Mode = StoreMode.Indexed;
            s.Index = (byte)((insn >> 16) & 31);
            s.Extend = (byte)((insn >> 13) & 7);
            if (s.Extend != 2 && s.Extend != 3 && s.Extend != 6 && s.Extend != 7)
            {
                return false;
            }
            if (((insn >> 12) & 1) == 1)
            {
                for (int n = size; n > 1; n >>= 1)
                {
                    s.Shift++;
                }
            }
            return true;
        }
        return false;
    }

    /// <summary>The byte count of a single register store (Go: singleStoreSize).</summary>
    public static bool SingleStoreSize(uint insn, bool vector, out int n)
    {
        int size = (int)(insn >> 30);
        uint opc = (insn >> 22) & 3;
        if (opc == 0)
        {
            n = 1 << size;
            return true;
        }
        if (vector && opc == 2 && size == 0)
        {
            n = 16;
            return true;
        }
        n = 0;
        return false;
    }

    public static ulong MaskBySize(int size) => size switch
    {
        1 => 0xff,
        2 => 0xffff,
        4 => 0xffffffff,
        _ => ulong.MaxValue,
    };

    public static long SignExtendBySize(ulong v, int size) => size switch
    {
        1 => (sbyte)v,
        2 => (short)v,
        4 => (int)v,
        _ => (long)v,
    };

    public static ulong DecodeLEUint(ReadOnlySpan<byte> b) => b.Length switch
    {
        1 => b[0],
        2 => BinaryPrimitives.ReadUInt16LittleEndian(b),
        4 => BinaryPrimitives.ReadUInt32LittleEndian(b),
        8 => BinaryPrimitives.ReadUInt64LittleEndian(b),
        _ => 0,
    };

    public static byte[] EncodeLEUint(ulong v, int size)
    {
        Span<byte> word = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(word, v);
        return word[..size].ToArray();
    }

    /// <summary>
    /// The DC ZVA block size of a DCZID_EL0 value, or 0 when DZP prohibits
    /// zeroing or BS exceeds 9 (Go: computeDCZVABlockSize).
    /// </summary>
    public static int ComputeDCZVABlockSize(ulong dczid)
    {
        if ((dczid & (1 << 4)) != 0)
        {
            return 0;
        }
        ulong bs = dczid & 0xf;
        if (bs > 9)
        {
            return 0;
        }
        return 4 << (int)bs;
    }

    /// <summary>The host DC ZVA block size; the Linux engine sets it from DCZID_EL0 (Go: dcZvaBlockSize).</summary>
    public static int DcZvaBlockSize { get; set; } = 64;

    private static readonly byte[] s_zeros = new byte[2048];

    /// <summary>Reports whether insn is a cache maintenance instruction by address (Go: isCacheMaintenanceByAddress).</summary>
    public static bool IsCacheMaintenanceByAddress(uint insn) => (insn & ~31u) switch
    {
        0xd50b7420 or 0xd5087620 or 0xd50b7a20 or 0xd50b7b20 or 0xd50b7c20 or 0xd50b7d20 or 0xd50b7e20 or 0xd50b7520 => true,
        _ => false,
    };

    /// <summary>
    /// Runs an LSE atomic, a CAS or CASP, a SIMD structure store, or a cache
    /// maintenance instruction by address (Go: emulateAtomicOrCacheOp).
    /// </summary>
    public static bool EmulateAtomicOrCacheOp(uint insn, StoreRegsArm64 r, Func<ulong, int, bool> check, Func<ulong, int, byte[]> read, Action<ulong, byte[]> write, out ulong addr)
    {
        addr = 0;
        if (IsCacheMaintenanceByAddress(insn))
        {
            byte rt = (byte)(insn & 31);
            if (rt == 31)
            {
                return false;
            }
            addr = r.Get(rt, false);
            if ((insn & ~31u) == 0xd50b7420)
            {
                // dc zva
                int zvaSize = DcZvaBlockSize;
                if (zvaSize <= 0 || zvaSize > s_zeros.Length)
                {
                    return false;
                }
                ulong line = addr & ~(ulong)(zvaSize - 1);
                addr = line;
                if (!check(line, zvaSize))
                {
                    return false;
                }
                write(line, s_zeros[..zvaSize]);
                return true;
            }
            return check(addr, 1);
        }

        if ((insn & 0x3f200c00) == 0x38200000)
        {
            // LD<op> and SWP.
            int size = 1 << (int)(insn >> 30);
            byte rn = (byte)((insn >> 5) & 31);
            byte rs = (byte)((insn >> 16) & 31);
            byte rt = (byte)(insn & 31);
            addr = r.Get(rn, true);
            if (!check(addr, size))
            {
                return false;
            }
            ulong mask = MaskBySize(size);
            ulong oldVal = DecodeLEUint(read(addr, size)) & mask;
            ulong srcVal = r.Get(rs, false) & mask;
            uint o3 = (insn >> 15) & 1;
            uint opc = (insn >> 12) & 7;
            ulong newVal;
            if (o3 == 1 && opc == 0)
            {
                newVal = srcVal; // SWP
            }
            else if (o3 == 0)
            {
                switch (opc)
                {
                    case 0:
                        newVal = (oldVal + srcVal) & mask; // LDADD
                        break;
                    case 1:
                        newVal = oldVal & ~srcVal; // LDCLR
                        break;
                    case 2:
                        newVal = oldVal ^ srcVal; // LDEOR
                        break;
                    case 3:
                        newVal = oldVal | srcVal; // LDSET
                        break;
                    case 4:
                        newVal = SignExtendBySize(oldVal, size) >= SignExtendBySize(srcVal, size) ? oldVal : srcVal; // LDSMAX
                        break;
                    case 5:
                        newVal = SignExtendBySize(oldVal, size) <= SignExtendBySize(srcVal, size) ? oldVal : srcVal; // LDSMIN
                        break;
                    case 6:
                        newVal = oldVal >= srcVal ? oldVal : srcVal; // LDUMAX
                        break;
                    default:
                        newVal = oldVal <= srcVal ? oldVal : srcVal; // LDUMIN
                        break;
                }
            }
            else
            {
                return false;
            }
            write(addr, EncodeLEUint(newVal, size));
            if (rt != 31)
            {
                r.SetX(rt, oldVal);
            }
            return true;
        }

        if ((insn & 0x3fa07c00) == 0x08a07c00)
        {
            // CAS.
            int size = 1 << (int)(insn >> 30);
            byte rn = (byte)((insn >> 5) & 31);
            byte rs = (byte)((insn >> 16) & 31);
            byte rt = (byte)(insn & 31);
            addr = r.Get(rn, true);
            if (!check(addr, size))
            {
                return false;
            }
            ulong mask = MaskBySize(size);
            ulong oldVal = DecodeLEUint(read(addr, size)) & mask;
            ulong cmpVal = r.Get(rs, false) & mask;
            if (oldVal == cmpVal)
            {
                write(addr, EncodeLEUint(r.Get(rt, false) & mask, size));
            }
            if (rs != 31)
            {
                r.SetX(rs, oldVal);
            }
            return true;
        }

        if ((insn & 0xbfa07c00) == 0x08207c00)
        {
            // CASP.
            int size = 4 << (int)((insn >> 30) & 1);
            byte rn = (byte)((insn >> 5) & 31);
            byte rs = (byte)((insn >> 16) & 31);
            byte rt = (byte)(insn & 31);
            if ((rs & 1) != 0 || (rt & 1) != 0)
            {
                return false;
            }
            addr = r.Get(rn, true);
            if (!check(addr, size * 2))
            {
                return false;
            }
            ulong mask = MaskBySize(size);
            byte[] raw = read(addr, size * 2);
            ulong old0 = DecodeLEUint(raw.AsSpan(0, size)) & mask;
            ulong old1 = DecodeLEUint(raw.AsSpan(size)) & mask;
            ulong cmp0 = r.Get(rs, false) & mask;
            ulong cmp1 = r.Get((byte)(rs + 1), false) & mask;
            if (old0 == cmp0 && old1 == cmp1)
            {
                var buf = new byte[size * 2];
                EncodeLEUint(r.Get(rt, false) & mask, size).CopyTo(buf, 0);
                EncodeLEUint(r.Get((byte)(rt + 1), false) & mask, size).CopyTo(buf, size);
                write(addr, buf);
            }
            r.SetX(rs, old0);
            r.SetX((byte)(rs + 1), old1);
            return true;
        }

        if (insn >> 31 == 0 && ((insn & 0xbf000000) == 0x0c000000 || (insn & 0xbf000000) == 0x0d000000))
        {
            return EmulateSIMDStoreStructure(insn, r, check, write, out addr);
        }
        return false;
    }

    /// <summary>The fields of an AdvSIMD load or store multiple structures (Go: decodeSIMDStructMultiple).</summary>
    public readonly record struct SimdMultiple(int Nregs, int Selem, int RegBytes, int Esize, bool Post, bool Load, byte Rn, byte Rm, byte Rt);

    /// <summary>Decodes LD1..LD4 or ST1..ST4 multiple structures (Go: decodeSIMDStructMultiple).</summary>
    public static bool DecodeSIMDStructMultiple(uint insn, out SimdMultiple d)
    {
        d = default;
        if (insn >> 31 != 0 || (insn & 0xbf000000) != 0x0c000000)
        {
            return false;
        }
        bool post = ((insn >> 23) & 1) == 1;
        bool load = ((insn >> 22) & 1) == 1;
        byte rm = (byte)((insn >> 16) & 31);
        int nregs = 0, selem = 0, regBytes = 0, esize = 0;
        // Go's named results keep the values set before an early return.
        d = new SimdMultiple(0, 0, 0, 0, post, load, 0, rm, 0);
        if (post)
        {
            if (((insn >> 21) & 1) != 0)
            {
                return false;
            }
        }
        else if (((insn >> 16) & 0x3f) != 0)
        {
            return false;
        }
        int q = (int)((insn >> 30) & 1);
        regBytes = 8 << q;
        int size = (int)((insn >> 10) & 3);
        esize = 1 << size;
        d = d with { RegBytes = regBytes, Esize = esize };
        if (esize > regBytes)
        {
            return false;
        }
        switch ((insn >> 12) & 0xf)
        {
            case 0b0000:
                (nregs, selem) = (4, 4);
                break;
            case 0b0010:
                (nregs, selem) = (4, 1);
                break;
            case 0b0100:
                (nregs, selem) = (3, 3);
                break;
            case 0b0110:
                (nregs, selem) = (3, 1);
                break;
            case 0b0111:
                (nregs, selem) = (1, 1);
                break;
            case 0b1000:
                (nregs, selem) = (2, 2);
                break;
            case 0b1010:
                (nregs, selem) = (2, 1);
                break;
            default:
                return false;
        }
        d = d with { Nregs = nregs, Selem = selem };
        if (esize == 8 && q == 0 && selem > 1)
        {
            return false;
        }
        d = d with { Rn = (byte)((insn >> 5) & 31), Rt = (byte)(insn & 31) };
        return true;
    }

    /// <summary>The fields of an AdvSIMD load or store single structure (Go: decodeSIMDStructSingle).</summary>
    public readonly record struct SimdSingle(int Selem, int Esize, int Index, int RegBytes, bool Replicate, bool Post, bool Load, byte Rn, byte Rm, byte Rt);

    /// <summary>Decodes LD1..LD4, LD1R..LD4R, or ST1..ST4 single structure (Go: decodeSIMDStructSingle).</summary>
    public static bool DecodeSIMDStructSingle(uint insn, out SimdSingle d)
    {
        d = default;
        if (insn >> 31 != 0 || (insn & 0xbf000000) != 0x0d000000)
        {
            return false;
        }
        bool post = ((insn >> 23) & 1) == 1;
        bool load = ((insn >> 22) & 1) == 1;
        byte rm = (byte)((insn >> 16) & 31);
        d = new SimdSingle(0, 0, 0, 0, false, post, load, 0, rm, 0);
        if (!post && rm != 0)
        {
            return false;
        }
        int q = (int)((insn >> 30) & 1);
        int regBytes = 8 << q;
        int rBit = (int)((insn >> 21) & 1);
        int opcode = (int)((insn >> 13) & 7);
        int sBit = (int)((insn >> 12) & 1);
        int size = (int)((insn >> 10) & 3);
        int selem = (((opcode & 1) << 1) | rBit) + 1;
        int esize = 0, index = 0;
        bool replicate = false;
        d = d with { RegBytes = regBytes, Selem = selem };
        switch (opcode >> 1)
        {
            case 0:
                esize = 1;
                index = (q << 3) | (sBit << 2) | size;
                break;
            case 1:
                if ((size & 1) != 0)
                {
                    return false;
                }
                esize = 2;
                index = (q << 2) | (sBit << 1) | (size >> 1);
                break;
            case 2:
                if (size == 0)
                {
                    esize = 4;
                    index = (q << 1) | sBit;
                }
                else if (size == 1 && sBit == 0)
                {
                    esize = 8;
                    index = q;
                }
                else
                {
                    return false;
                }
                break;
            case 3:
                if (!load || sBit != 0 || (size == 3 && q == 0))
                {
                    return false;
                }
                esize = 1 << size;
                replicate = true;
                break;
        }
        d = new SimdSingle(selem, esize, index, regBytes, replicate, post, load, (byte)((insn >> 5) & 31), rm, (byte)(insn & 31));
        return true;
    }

    private static bool EmulateSIMDStoreStructure(uint insn, StoreRegsArm64 r, Func<ulong, int, bool> check, Action<ulong, byte[]> write, out ulong addr)
    {
        addr = 0;
        if (DecodeSIMDStructMultiple(insn, out SimdMultiple m) && !m.Load)
        {
            ulong b = r.Get(m.Rn, true);
            addr = b;
            int total = m.Nregs * m.RegBytes;
            if (!check(b, total))
            {
                return false;
            }
            var buf = new byte[total];
            if (m.Selem == 1)
            {
                for (int i = 0; i < m.Nregs; i++)
                {
                    byte vreg = (byte)((m.Rt + i) & 31);
                    r.VReg(vreg)[..m.RegBytes].CopyTo(buf.AsSpan(i * m.RegBytes));
                }
            }
            else
            {
                int elems = m.RegBytes / m.Esize;
                int off = 0;
                for (int e = 0; e < elems; e++)
                {
                    for (int s = 0; s < m.Selem; s++)
                    {
                        byte vreg = (byte)((m.Rt + s) & 31);
                        r.VReg(vreg).Slice(e * m.Esize, m.Esize).CopyTo(buf.AsSpan(off));
                        off += m.Esize;
                    }
                }
            }
            write(b, buf);
            if (m.Post)
            {
                ulong inc = (ulong)total;
                if (m.Rm != 31)
                {
                    inc = r.Get(m.Rm, false);
                }
                r.Set(m.Rn, b + inc);
            }
            return true;
        }
        if (DecodeSIMDStructSingle(insn, out SimdSingle sg) && !sg.Load)
        {
            ulong b = r.Get(sg.Rn, true);
            addr = b;
            int total = sg.Selem * sg.Esize;
            if (!check(b, total))
            {
                return false;
            }
            var buf = new byte[total];
            for (int s = 0; s < sg.Selem; s++)
            {
                byte vreg = (byte)((sg.Rt + s) & 31);
                r.VReg(vreg).Slice(sg.Index * sg.Esize, sg.Esize).CopyTo(buf.AsSpan(s * sg.Esize));
            }
            write(b, buf);
            if (sg.Post)
            {
                ulong inc = (ulong)total;
                if (sg.Rm != 31)
                {
                    inc = r.Get(sg.Rm, false);
                }
                r.Set(sg.Rn, b + inc);
            }
            return true;
        }
        addr = 0;
        return false;
    }

    /// <summary>
    /// Runs insn, which faulted on a store (Go: emulateGuestStore). False for
    /// an instruction it does not decode or a range the guest cannot write.
    /// </summary>
    public static bool EmulateGuestStore(uint insn, StoreRegsArm64 r, Func<ulong, int, bool> check, Func<ulong, int, byte[]> read, Action<ulong, byte[]> write, Func<ulong, int, bool> stale)
    {
        if (r.Fp.Length < Gvx.Sentry.Arch.Arch.FPSIMDBodySize)
        {
            return false;
        }
        if (DecodeStore(insn, out StoreInsnArm64 st))
        {
            return st.Execute(r, check, stale, write, out _);
        }
        return EmulateAtomicOrCacheOp(insn, r, check, read, write, out _);
    }
}
