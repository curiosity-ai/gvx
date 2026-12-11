// Port of pkg/sentry/platform/systrap/patcher_arm64_xplat.go: the scan of
// the svc, msr tpidr_el0, mrs tpidr_el0, and mrs ctr_el0 instructions of a
// guest code page, and the slots that replace them.

using System.Buffers.Binary;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>Classifies a patched arm64 instruction (Go: siteKind).</summary>
public enum Arm64SiteKind : byte
{
    /// <summary>No site.</summary>
    None = 0,

    /// <summary>A guest `svc #0`.</summary>
    SVC = 1,

    /// <summary>A guest `msr tpidr_el0, xN`.</summary>
    MSR,

    /// <summary>A guest `mrs xN, tpidr_el0`.</summary>
    MRS,

    /// <summary>A guest `mrs xN, ctr_el0`.</summary>
    CTR,
}

/// <summary>One instruction found in an executable page (Go: patchSite).</summary>
public record struct Arm64PatchSite(uint Offset, Arm64SiteKind Kind, byte Reg, uint Orig);

/// <summary>The arm64 patcher (Go: patcher_arm64_xplat.go).</summary>
public static class PatcherArm64
{
    public const uint SVC0 = HV.SVC0;
    public const uint SVCMask = 0xffe0001f;
    public const uint MRSTPIDR = 0xd53bd040;
    public const uint MRSCTR = 0xd53b0020;
    public const uint MSRTPIDR = 0xd51bd040;
    public const uint RegMask = 0x1f;
    public const uint NOP = HV.NOP;
    public const uint ADRx17 = 0x10000000 | 17;
    public const uint LDRLitx16 = 0x58000000 | 16;
    public const uint B = 0x14000000;
    public const uint MRSTPIDRRO = 0xd53bd060;
    public const uint ANDxMinus8 = 0x927df000;

    /// <summary>The register that trap slots use to name the sysmsg.</summary>
    public const int ScratchReg = 18;

    /// <summary>The byte offset of sysmsg.Scratch that trap slots use.</summary>
    public const int TrapScratchOffset = 928;

    /// <summary>The reach of a B instruction: plus or minus 128MiB.</summary>
    public const long BranchRange = 1 << 27;

    public const int TrapSlotSize = 56;
    public const int LoadSlotSize = 16;
    public const int TrapSlotTailOffset = 28;
    public const int TrapSlotLitOffset = 48;

    /// <summary>The CTR_EL0 value that the guest reads, with DIC and IDC set.</summary>
    public const uint CtrEL0Value = 0xb444c004;

    /// <summary>The `dc` operations by virtual address that EL0 may run (Go: arm64DCOps).</summary>
    private static ReadOnlySpan<uint> DCOps => [0xd50b7a20, 0xd50b7b20, 0xd50b7c20, 0xd50b7d20, 0xd50b7e20];

    /// <summary>Returns every aligned word of code that needs a replacement (Go: scanARM64).</summary>
    public static List<Arm64PatchSite> Scan(ReadOnlySpan<byte> code)
    {
        var sites = new List<Arm64PatchSite>();
        for (int off = 0; off + 4 <= code.Length; off += 4)
        {
            uint w = BinaryPrimitives.ReadUInt32LittleEndian(code[off..]);
            if ((w & SVCMask) == SVC0)
            {
                sites.Add(new Arm64PatchSite((uint)off, Arm64SiteKind.SVC, 0, w));
            }
            else if ((w & ~RegMask) == MRSTPIDR)
            {
                sites.Add(new Arm64PatchSite((uint)off, Arm64SiteKind.MRS, (byte)(w & RegMask), w));
            }
            else if ((w & ~RegMask) == MSRTPIDR)
            {
                sites.Add(new Arm64PatchSite((uint)off, Arm64SiteKind.MSR, (byte)(w & RegMask), w));
            }
            else if ((w & ~RegMask) == MRSCTR)
            {
                sites.Add(new Arm64PatchSite((uint)off, Arm64SiteKind.CTR, (byte)(w & RegMask), w));
            }
        }
        return sites;
    }

    /// <summary>Reports whether w is a `dc` operation by virtual address (Go: isDataCacheMaintenance).</summary>
    public static bool IsDataCacheMaintenance(uint w)
    {
        foreach (uint op in DCOps)
        {
            if ((w & ~RegMask) == op)
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Reports whether w is STXR, STLXR, STXP, or STLXP (Go: isStoreExclusive).</summary>
    public static bool IsStoreExclusive(uint w) => (w & 0x3fe07c00) == 0x08007c00 || (w & 0xbfe00000) == 0x88200000;

    /// <summary>Returns the B instruction at from that jumps to to (Go: encodeBranch).</summary>
    public static uint EncodeBranch(ulong from, ulong to)
    {
        if ((from & 3) != 0 || (to & 3) != 0)
        {
            throw new ArgumentException($"unaligned branch {Hex(from)} -> {Hex(to)}");
        }
        long delta = (long)to - (long)from;
        if (delta <= -BranchRange || delta >= BranchRange)
        {
            throw new ArgumentException($"branch {Hex(from)} -> {Hex(to)} exceeds the 128MiB range");
        }
        return B | ((uint)(delta >> 2) & 0x03ffffff);
    }

    // Hex formats a value as Go's %#x does.
    internal static string Hex(ulong v) => v == 0 ? "0x0" : "0x" + v.ToString("x");

    /// <summary>Returns the target of the B instruction at from (Go: decodeBranch).</summary>
    public static bool DecodeBranch(ulong from, uint insn, out ulong target)
    {
        if ((insn & 0xfc000000) != B)
        {
            target = 0;
            return false;
        }
        long imm = (long)(insn & 0x03ffffff) << 38 >> 38;
        target = (ulong)((long)from + (imm * 4));
        return true;
    }

    /// <summary>The slot size of a site kind (Go: slotSizeFor).</summary>
    public static int SlotSizeFor(Arm64SiteKind k) => k is Arm64SiteKind.MRS or Arm64SiteKind.CTR ? LoadSlotSize : TrapSlotSize;

    /// <summary>
    /// Writes a syscall trap slot at slotVA into buf with save as the entry
    /// prologue and restore as the tail epilogue (Go: encodeTrapSysmsgSlot).
    /// </summary>
    public static void EncodeTrapSysmsgSlot(Span<byte> buf, ulong slotVA, ulong retPC, ulong spill, ReadOnlySpan<uint> save, ReadOnlySpan<uint> restore)
    {
        int tailOff = (save.Length + 3) * 4;
        int litOff = (save.Length + 3 + restore.Length + 1) * 4;
        litOff = (litOff + 7) & ~7;
        if (buf.Length < litOff + 8)
        {
            throw new ArgumentException($"trap slot buffer has {buf.Length} bytes");
        }
        int adrOff = save.Length * 4;
        int ldrOff = adrOff + 4;
        uint back = EncodeBranch(slotVA + (ulong)(tailOff + (restore.Length * 4)), retPC);
        int off = 0;
        foreach (uint w in save)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(buf[off..], w);
            off += 4;
        }
        BinaryPrimitives.WriteUInt32LittleEndian(buf[off..], ADRx17 | ((uint)((tailOff - adrOff) >> 2) << 5));
        BinaryPrimitives.WriteUInt32LittleEndian(buf[(off + 4)..], LDRLitx16 | ((uint)((litOff - ldrOff) >> 2) << 5));
        BinaryPrimitives.WriteUInt32LittleEndian(buf[(off + 8)..], HV.BR(16));
        off += 12;
        foreach (uint w in restore)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(buf[off..], w);
            off += 4;
        }
        BinaryPrimitives.WriteUInt32LittleEndian(buf[off..], back);
        BinaryPrimitives.WriteUInt64LittleEndian(buf[litOff..], spill);
    }

    /// <summary>Writes a trap slot at slotVA into buf (Go: encodeTrapSlot).</summary>
    public static void EncodeTrapSlot(Span<byte> buf, ulong slotVA, ulong retPC, ulong spill)
    {
        const uint ptr0 = MRSTPIDRRO | ScratchReg;
        const uint ptr1 = ANDxMinus8 | (ScratchReg << 5) | ScratchReg;
        ReadOnlySpan<uint> save =
        [
            ptr0, ptr1,
            HV.STRX(ScratchReg, 16, TrapScratchOffset),
            HV.STRX(ScratchReg, 17, TrapScratchOffset + 8),
        ];
        ReadOnlySpan<uint> restore =
        [
            ptr0, ptr1,
            HV.LDRX(ScratchReg, 16, TrapScratchOffset),
            HV.LDRX(ScratchReg, 17, TrapScratchOffset + 8),
        ];
        EncodeTrapSysmsgSlot(buf, slotVA, retPC, spill, save, restore);
    }

    /// <summary>
    /// Writes a 16-byte slot that reads a sysmsg base register, optionally
    /// clears its low 3 bits, loads the word at off into reg, and branches to
    /// retPC (Go: encodeLoadSysmsgSlot).
    /// </summary>
    public static void EncodeLoadSysmsgSlot(Span<byte> buf, ulong slotVA, ulong retPC, byte reg, uint sysRegBase, bool maskLowBits, uint off)
    {
        if (buf.Length < LoadSlotSize)
        {
            throw new ArgumentException($"load slot buffer has {buf.Length} bytes");
        }
        if (reg >= 31)
        {
            throw new ArgumentException($"load slot register {reg}");
        }
        if (off % 8 != 0 || off / 8 > 0xfff)
        {
            throw new ArgumentException($"tls offset {Hex(off)} is not encodable");
        }
        uint r = reg;
        if (maskLowBits)
        {
            uint back1 = EncodeBranch(slotVA + 12, retPC);
            BinaryPrimitives.WriteUInt32LittleEndian(buf, sysRegBase | r);
            BinaryPrimitives.WriteUInt32LittleEndian(buf[4..], ANDxMinus8 | (r << 5) | r);
            BinaryPrimitives.WriteUInt32LittleEndian(buf[8..], HV.LDRX(reg, reg, off));
            BinaryPrimitives.WriteUInt32LittleEndian(buf[12..], back1);
            return;
        }
        uint back = EncodeBranch(slotVA + 8, retPC);
        BinaryPrimitives.WriteUInt32LittleEndian(buf, sysRegBase | r);
        BinaryPrimitives.WriteUInt32LittleEndian(buf[4..], HV.LDRX(reg, reg, off));
        BinaryPrimitives.WriteUInt32LittleEndian(buf[8..], back);
        BinaryPrimitives.WriteUInt32LittleEndian(buf[12..], NOP);
    }

    /// <summary>Writes a slot that replaces `mrs xN, tpidr_el0` (Go: encodeLoadSlot).</summary>
    public static void EncodeLoadSlot(Span<byte> buf, ulong slotVA, ulong retPC, byte reg, uint tlsOffset) =>
        EncodeLoadSysmsgSlot(buf, slotVA, retPC, reg, MRSTPIDRRO, true, tlsOffset);

    /// <summary>The movz and movk that load <see cref="CtrEL0Value"/> into reg (Go: ctrWords).</summary>
    public static (uint, uint) CtrWords(byte reg) =>
        (HV.MOVZ(reg, (ushort)(CtrEL0Value & 0xffff)), HV.MOVK(reg, (ushort)(CtrEL0Value >> 16), 16));

    /// <summary>Writes a slot that replaces `mrs xN, ctr_el0` (Go: encodeCTRSlot).</summary>
    public static void EncodeCTRSlot(Span<byte> buf, ulong slotVA, ulong retPC, byte reg)
    {
        if (buf.Length < LoadSlotSize)
        {
            throw new ArgumentException($"ctr slot buffer has {buf.Length} bytes");
        }
        if (reg >= 31)
        {
            throw new ArgumentException($"ctr slot register {reg}");
        }
        uint back = EncodeBranch(slotVA + 8, retPC);
        (uint w0, uint w1) = CtrWords(reg);
        BinaryPrimitives.WriteUInt32LittleEndian(buf, w0);
        BinaryPrimitives.WriteUInt32LittleEndian(buf[4..], w1);
        BinaryPrimitives.WriteUInt32LittleEndian(buf[8..], back);
        BinaryPrimitives.WriteUInt32LittleEndian(buf[12..], NOP);
    }

    /// <summary>
    /// Decodes an MRS of the identification registers, CTR_EL0, and
    /// DCZID_EL0 that Linux exposes to EL0 (Go: decodeARM64SysRegMRS).
    /// </summary>
    public static bool DecodeSysRegMRS(uint insn, out byte rt, out ulong val)
    {
        rt = 0;
        val = 0;
        if (!HV.DecodeMRSSysRegISS(insn, out var iss))
        {
            return false;
        }
        var ids = HV.DefaultIDRegisters();
        ids.CTR = CtrEL0Value;
        if (!ids.EmulateSysRegRead(iss, out val))
        {
            val = 0;
            return false;
        }
        rt = (byte)iss.Rt;
        return true;
    }
}
