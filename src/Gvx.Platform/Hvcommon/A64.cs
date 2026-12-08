// Port of pkg/sentry/platform/hvcommon/a64.go: A64 instruction encoders,
// the communication page header, exception syndrome decoding, the EL1
// vector page stub, and ID register emulation.

using System.Buffers.Binary;
using Gvx.Abi;
using L = Gvx.Abi.Linux;

namespace Gvx.Sentry.Platform.Hvcommon;

/// <summary>The op0, op1, CRn, CRm, and op2 fields of an MRS or MSR (SysReg).</summary>
public readonly record struct SysReg(uint Value);

/// <summary>How the Sentry handles a synchronous A64 exception (A64ExitKind).</summary>
public enum A64ExitKind : byte
{
    A64ExitSyscall,
    A64ExitSignal,
    A64ExitSysReg,
    A64ExitSkip,
}

/// <summary>Options of the EL1 vector page stub (A64StubOptions).</summary>
public struct A64StubOptions
{
    public ulong ExitLoadAddress;
    public bool SpillFP;
    public long OffVRegs;
    public long OffFPSR;
    public long OffFPCR;
    public bool WriteExitReason;
    public long OffExitReason;
    public ushort ExitException;
    public bool ReloadTTBR0;
    public long OffRoot;
    public long OffFlags;
}

/// <summary>The decoded ISS of a trapped MSR, MRS, or system instruction (SysRegISS).</summary>
public readonly record struct SysRegISS(bool Read, uint Rt, uint Op0, uint Op1, uint CRn, uint CRm, uint Op2)
{
    /// <summary>The register key: op0, op1, CRn, CRm, op2 (Key).</summary>
    public uint Key() => (Op0 << 14) | (Op1 << 11) | (CRn << 7) | (CRm << 3) | Op2;
}

/// <summary>The ID register values the platform exposes (IDRegisters).</summary>
public struct IDRegisters
{
    public ulong MIDR;
    public ulong PFR0;
    public ulong PFR1;
    public ulong ISAR0;
    public ulong ISAR1;
    public ulong MMFR0;
    public ulong MMFR1;
    public ulong MMFR2;
    public ulong CTR;

    /// <summary>Reads the virtual counter; null leaves counter reads to the hypervisor.</summary>
    public Func<ulong>? Counter;

    /// <summary>
    /// Returns the value of an emulated system register read; false when the
    /// read is not emulated (EmulateSysRegRead).
    /// </summary>
    public readonly bool EmulateSysRegRead(SysRegISS iss, out ulong value)
    {
        value = 0;
        if (!iss.Read)
        {
            return false;
        }
        switch (iss.Key())
        {
            case Hvcommon.KeyMIDR:
                value = MIDR;
                return true;
            case Hvcommon.KeyMPIDR:
                value = Hvcommon.MPIDRSafeVal;
                return true;
            case Hvcommon.KeyREVIDR:
                return true;
            case Hvcommon.KeyIDAA64PFR0:
                value = Hvcommon.IDAA64PFR0SafeVal | (PFR0 & Hvcommon.IDAA64PFR0Visible);
                return true;
            case Hvcommon.KeyIDAA64PFR1:
                return true;
            case Hvcommon.KeyIDAA64DFR0:
                value = Hvcommon.IDAA64DFR0SafeVal;
                return true;
            case Hvcommon.KeyIDAA64ISAR0:
                value = ISAR0 & Hvcommon.IDAA64ISAR0Visible;
                return true;
            case Hvcommon.KeyIDAA64ISAR1:
                value = ISAR1 & Hvcommon.IDAA64ISAR1Visible;
                return true;
            case Hvcommon.KeyIDAA64MMFR0:
                value = Hvcommon.IDAA64MMFR0SafeVal;
                return true;
            case Hvcommon.KeyIDAA64MMFR1:
                return true;
            case Hvcommon.KeyIDAA64MMFR2:
                value = MMFR2 & Hvcommon.IDAA64MMFR2Visible;
                return true;
            case Hvcommon.KeyCTREL0:
                value = CTR != 0 ? CTR : Hvcommon.DefaultCTREL0;
                return true;
            case Hvcommon.KeyDCZIDEL0:
                value = Hvcommon.DefaultDCZIDEL0;
                return true;
            case Hvcommon.KeyCNTPCT or Hvcommon.KeyCNTVCT:
                if (Counter is not null)
                {
                    value = Counter();
                    return true;
                }
                return false;
        }
        // The rest of the ID space reads as zero.
        return iss.Op0 == 3 && iss.Op1 == 0 && iss.CRn == 0 && iss.CRm >= 2 && iss.CRm <= 7;
    }
}

public static partial class Hvcommon
{
    /// <summary>Encodes the system register fields of an MRS or MSR (MakeSysReg).</summary>
    public static SysReg MakeSysReg(uint op0, uint op1, uint crn, uint crm, uint op2) =>
        new(((op0 & 1) << 19) | (op1 << 16) | (crn << 12) | (crm << 8) | (op2 << 5));

    public static readonly SysReg SysRegSPEL0 = MakeSysReg(3, 0, 4, 1, 0);
    public static readonly SysReg SysRegELREL1 = MakeSysReg(3, 0, 4, 0, 1);
    public static readonly SysReg SysRegSPSREL1 = MakeSysReg(3, 0, 4, 0, 0);
    public static readonly SysReg SysRegTPIDREL0 = MakeSysReg(3, 3, 13, 0, 2);
    public static readonly SysReg SysRegFAREL1 = MakeSysReg(3, 0, 6, 0, 0);
    public static readonly SysReg SysRegESREL1 = MakeSysReg(3, 0, 5, 2, 0);
    public static readonly SysReg SysRegFPSR = MakeSysReg(3, 3, 4, 4, 1);
    public static readonly SysReg SysRegFPCR = MakeSysReg(3, 3, 4, 4, 0);
    public static readonly SysReg SysRegTTBR0EL1 = MakeSysReg(3, 0, 2, 0, 0);

    public const uint NOP = 0xD503201F;
    public const uint SVC0 = 0xD4000001;
    public const uint ERET = 0xD69F03E0;
    public const uint ISB = 0xD5033FDF;
    public const uint DSBNSH = 0xD503379F;
    public const uint DSBISH = 0xD5033B9F;
    public const uint TLBIVMALLE1 = 0xD508871F;
    public const uint ICIALLUIS = 0xD508711F;

    public static uint HVC(ushort imm) => 0xD4000002 | ((uint)imm << 5);

    public static uint BRK(ushort imm) => 0xD4200000 | ((uint)imm << 5);

    public static uint MRS(long rt, SysReg reg) => 0xD5300000 | reg.Value | (uint)rt;

    public static uint MSR(SysReg reg, long rt) => 0xD5100000 | reg.Value | (uint)rt;

    public static uint MOVZShift(long rd, ushort imm, long shift) => 0xD2800000 | ((uint)(shift / 16) << 21) | ((uint)imm << 5) | (uint)rd;

    public static uint MOVZ(long rd, ushort imm) => MOVZShift(rd, imm, 0);

    public static uint MOVZW(long rd, ushort imm) => 0x52800000 | ((uint)imm << 5) | (uint)rd;

    public static uint MOVK(long rd, ushort imm, long shift) => 0xF2800000 | ((uint)(shift / 16) << 21) | ((uint)imm << 5) | (uint)rd;

    /// <summary>Loads a 64-bit constant in four instructions (MovConst).</summary>
    public static uint[] MovConst(long rd, ulong val) =>
        [MOVZ(rd, (ushort)val), MOVK(rd, (ushort)(val >> 16), 16), MOVK(rd, (ushort)(val >> 32), 32), MOVK(rd, (ushort)(val >> 48), 48)];

    /// <summary>Loads a constant, skipping zero upper chunks (MovConstCompact).</summary>
    public static List<uint> MovConstCompact(long rd, ulong val)
    {
        var words = new List<uint> { MOVZ(rd, (ushort)val) };
        for (int sh = 16; sh < 64; sh += 16)
        {
            ushort chunk = (ushort)(val >> sh);
            if (chunk != 0)
            {
                words.Add(MOVK(rd, chunk, sh));
            }
        }
        return words;
    }

    public static uint MOVReg(long dst, long src) => 0xAA0003E0 | ((uint)src << 16) | (uint)dst;

    public static uint BR(long rn) => 0xD61F0000 | ((uint)rn << 5);

    public static uint BLR(long rn) => 0xD63F0000 | ((uint)rn << 5);

    public static uint B(long byteOff) => 0x14000000 | ((uint)(byteOff / 4) & 0x03FFFFFF);

    public static uint CBZ(long rt, long byteOff) => 0xB4000000 | (((uint)(byteOff / 4) & 0x7FFFF) << 5) | (uint)rt;

    public static uint TBZ(long rt, long bit, long byteOff) => TestBranch(0x36000000, rt, bit, byteOff);

    public static uint TBNZ(long rt, long bit, long byteOff) => TestBranch(0x37000000, rt, bit, byteOff);

    private static uint TestBranch(uint op, long rt, long bit, long byteOff)
    {
        uint b5 = (uint)(bit >> 5) & 1;
        uint b40 = (uint)(bit & 0x1F);
        return op | (b5 << 31) | (b40 << 19) | (((uint)(byteOff / 4) & 0x3FFF) << 5) | (uint)rt;
    }

    public static uint STPX(long rn, long t1, long t2, long off) => 0xA9000000 | (PairOffset(off, 8) << 15) | ((uint)t2 << 10) | ((uint)rn << 5) | (uint)t1;

    public static uint LDPX(long rn, long t1, long t2, long off) => 0xA9400000 | (PairOffset(off, 8) << 15) | ((uint)t2 << 10) | ((uint)rn << 5) | (uint)t1;

    public static uint STPQ(long rn, long t1, long t2, long off) => 0xAD000000 | (PairOffset(off, 16) << 15) | ((uint)t2 << 10) | ((uint)rn << 5) | (uint)t1;

    public static uint LDPQ(long rn, long t1, long t2, long off) => 0xAD400000 | (PairOffset(off, 16) << 15) | ((uint)t2 << 10) | ((uint)rn << 5) | (uint)t1;

    public static uint STRX(long rn, long t, long off) => 0xF9000000 | (SlotOffset(off, 8) << 10) | ((uint)rn << 5) | (uint)t;

    public static uint LDRX(long rn, long t, long off) => 0xF9400000 | (SlotOffset(off, 8) << 10) | ((uint)rn << 5) | (uint)t;

    public static uint STRW(long rn, long t, long off) => 0xB9000000 | (SlotOffset(off, 4) << 10) | ((uint)rn << 5) | (uint)t;

    public static uint LDRW(long rn, long t, long off) => 0xB9400000 | (SlotOffset(off, 4) << 10) | ((uint)rn << 5) | (uint)t;

    public static uint STPXSP(long t1, long t2, long off) => STPX(31, t1, t2, off);

    public static uint LDPXSP(long t1, long t2, long off) => LDPX(31, t1, t2, off);

    public static uint STPQSP(long t1, long t2, long off) => STPQ(31, t1, t2, off);

    public static uint LDPQSP(long t1, long t2, long off) => LDPQ(31, t1, t2, off);

    public static uint STRXSP(long t, long off) => STRX(31, t, off);

    public static uint LDRXSP(long t, long off) => LDRX(31, t, off);

    public static uint STRWSP(long t, long off) => STRW(31, t, off);

    public static uint LDRWSP(long t, long off) => LDRW(31, t, off);

    /// <summary>The scaled 7-bit offset of a pair instruction; throws when out of range (pairOffset).</summary>
    private static uint PairOffset(long off, long scale)
    {
        if (off % scale != 0 || off < -64 * scale || off > 63 * scale)
        {
            throw new ArgumentOutOfRangeException(nameof(off), $"hvcommon: pair offset {off} is out of range");
        }
        return (uint)(off / scale) & 0x7F;
    }

    /// <summary>The scaled 12-bit offset of a single load or store; throws when out of range (slotOffset).</summary>
    private static uint SlotOffset(long off, long scale)
    {
        if (off % scale != 0 || off < 0 || off / scale > 0xFFF)
        {
            throw new ArgumentOutOfRangeException(nameof(off), $"hvcommon: slot offset {off} is out of range");
        }
        return (uint)(off / scale);
    }

    // Offsets of the CommHeader fields at the start of the communication page.
    public const int CommOffRegs = 0x000;
    public const int CommOffSP = 0x0F8;
    public const int CommOffPC = 0x100;
    public const int CommOffPstate = 0x108;
    public const int CommOffTLS = 0x110;
    public const int CommOffFaultAddr = 0x118;
    public const int CommOffESR = 0x120;
    public const int CommOffVector = 0x128;
    public const int CommHeaderSize = 0x130;

    public const int VectorSlots = 16;
    public const int VectorSlotSize = 0x80;
    public const int VectorCommonOffset = VectorSlots * VectorSlotSize;
    public const int SlotCurrentSPxSync = 4;
    public const int SlotLowerSync = 8;
    public const int SlotLowerIRQ = 9;
    public const int SlotLowerSError = 11;

    // Exception classes of ESR_EL1.
    public const ulong ECUnknown = 0x00;
    public const ulong ECWFx = 0x01;
    public const ulong ECFPAccess = 0x07;
    public const ulong ECIllegalState = 0x0E;
    public const ulong ECSVC64 = 0x15;
    public const ulong ECHVC64 = 0x16;
    public const ulong ECSysReg = 0x18;
    public const ulong ECInstrAbortLower = 0x20;
    public const ulong ECPCAlignment = 0x22;
    public const ulong ECDataAbortLower = 0x24;
    public const ulong ECSPAlignment = 0x26;
    public const ulong ECFPExc64 = 0x2C;
    public const ulong ECSError = 0x2F;
    public const ulong ECBreakpointLower = 0x30;
    public const ulong ECBreakpointCur = 0x31;
    public const ulong ECSoftStepLower = 0x32;
    public const ulong ECSoftStepCur = 0x33;
    public const ulong ECWatchpointLower = 0x34;
    public const ulong ECWatchpointCur = 0x35;
    public const ulong ECBRK64 = 0x3C;

    public const int ESRECShift = 26;
    public const ulong ESRFSCMask = 0x3F;

    public const ulong FSCTranslationL0 = 0x04;
    public const ulong FSCTranslationL3 = 0x07;
    public const ulong FSCPermissionL1 = 0x0D;
    public const ulong FSCPermissionL3 = 0x0F;
    public const ulong FSCSyncExternal = 0x10;
    public const ulong FSCAlignment = 0x21;

    public const uint A64FlagReloadTTBR0 = 1 << 0;
    public const uint A64FlagFlushICache = 1 << 2;

    /// <summary>The exception class of a syndrome (ESREC).</summary>
    public static ulong ESREC(ulong esr) => (esr >> ESRECShift) & 0x3F;

    /// <summary>The fault status code of an abort syndrome (ESRFSC).</summary>
    public static ulong ESRFSC(ulong esr) => esr & ESRFSCMask;

    /// <summary>Drops a top-byte tag from a user address (UntagA64UserAddr).</summary>
    public static ulong UntagA64UserAddr(ulong addr) => (addr & (1UL << 55)) == 0 ? addr & ~(0xFFUL << 56) : addr;

    /// <summary>The access type of an abort syndrome (ESRAccessType).</summary>
    public static AccessType ESRAccessType(ulong esr)
    {
        if (ESREC(esr) == ECInstrAbortLower)
        {
            return AccessType.ExecuteOnly;
        }
        const ulong esrISSWnR = 1 << 6;
        const ulong esrISSCM = 1 << 8;
        if ((esr & esrISSWnR) != 0 && (esr & esrISSCM) == 0)
        {
            return AccessType.WriteOnly;
        }
        return AccessType.ReadOnly;
    }

    /// <summary>Decodes a synchronous exception taken from EL0 (DecodeA64SyncException). sig is null except for signals.</summary>
    public static A64ExitKind DecodeA64SyncException(ulong esr, ulong far, ulong pc, ulong sp, out SignalInfo? sig, out AccessType at)
    {
        sig = null;
        at = default;
        A64ExitKind Sig(long signo, int code, ulong addr, AccessType access, out SignalInfo? s, out AccessType a)
        {
            var info = new SignalInfo { Signo = (int)signo, Code = code };
            info.SetAddr(addr);
            s = info;
            a = access;
            return A64ExitKind.A64ExitSignal;
        }
        switch (ESREC(esr))
        {
            case ECSVC64:
                return A64ExitKind.A64ExitSyscall;
            case ECWFx:
                return A64ExitKind.A64ExitSkip;
            case ECSysReg:
                return A64ExitKind.A64ExitSysReg;
            case ECInstrAbortLower or ECDataAbortLower:
            {
                ulong addr = UntagA64UserAddr(far);
                AccessType access = ESRAccessType(esr);
                ulong fsc = ESRFSC(esr);
                if (fsc == FSCAlignment)
                {
                    return Sig(L.SIGBUS, BusAdrAln, addr, access, out sig, out at);
                }
                if (fsc <= FSCTranslationL3)
                {
                    return Sig(L.SIGSEGV, SegvMapErr, addr, access, out sig, out at);
                }
                if (fsc >= 0x09 && fsc <= FSCPermissionL3)
                {
                    return Sig(L.SIGSEGV, SegvAccErr, addr, access, out sig, out at);
                }
                return Sig(L.SIGBUS, BusAdrErr, addr, access, out sig, out at);
            }
            case ECPCAlignment:
                return Sig(L.SIGBUS, BusAdrAln, far, default, out sig, out at);
            case ECSPAlignment:
                return Sig(L.SIGBUS, BusAdrAln, sp, default, out sig, out at);
            case ECFPExc64:
                return Sig(L.SIGFPE, FpeFltInv, pc, default, out sig, out at);
            case ECBRK64:
                return Sig(L.SIGTRAP, L.TRAP_BRKPT, pc, default, out sig, out at);
            case ECSoftStepLower or ECSoftStepCur:
                return Sig(L.SIGTRAP, L.TRAP_TRACE, pc, default, out sig, out at);
            case ECBreakpointLower or ECBreakpointCur:
                return Sig(L.SIGTRAP, L.TRAP_HWBKPT, pc, default, out sig, out at);
            case ECWatchpointLower or ECWatchpointCur:
                return Sig(L.SIGTRAP, L.TRAP_HWBKPT, far, default, out sig, out at);
            default:
                return Sig(L.SIGILL, IllIllOpc, pc, default, out sig, out at);
        }
    }

    /// <summary>
    /// Builds the 4K EL1 vector page. Each slot saves X0 and X1, records its
    /// number, and branches to common code that saves the rest of the state
    /// and exits; the reload path restores the state and ERETs. Returns the
    /// page with the offsets of the exit instruction, the reload path, and
    /// its end (BuildA64VectorPage).
    /// </summary>
    public static byte[] BuildA64VectorPage(A64StubOptions opts, out int exitOff, out int reloadOff, out int reloadEnd)
    {
        byte[] page = new byte[PageSize4K];
        int off = 0;
        void Emit(uint insn)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(off, 4), insn);
            off += 4;
        }

        for (int slot = 0; slot < VectorSlots; slot++)
        {
            off = slot * VectorSlotSize;
            Emit(STPXSP(0, 1, CommOffRegs));
            Emit(MOVZ(0, (ushort)slot));
            Emit(STRXSP(0, CommOffVector));
            Emit(B(VectorCommonOffset - off));
        }

        off = VectorCommonOffset;
        for (int k = 1; k <= 14; k++)
        {
            Emit(STPXSP(2 * k, (2 * k) + 1, CommOffRegs + (16 * k)));
        }
        Emit(STRXSP(30, CommOffRegs + (30 * 8)));
        Emit(MRS(0, SysRegSPEL0));
        Emit(MRS(1, SysRegELREL1));
        Emit(MRS(2, SysRegSPSREL1));
        Emit(MRS(3, SysRegTPIDREL0));
        Emit(MRS(4, SysRegFAREL1));
        Emit(MRS(5, SysRegESREL1));
        Emit(STPXSP(0, 1, CommOffSP));
        Emit(STPXSP(2, 3, CommOffPstate));
        Emit(STPXSP(4, 5, CommOffFaultAddr));
        if (opts.SpillFP)
        {
            for (int k = 0; k < 16; k++)
            {
                Emit(STPQSP(2 * k, (2 * k) + 1, opts.OffVRegs + (32 * k)));
            }
            Emit(MRS(0, SysRegFPSR));
            Emit(MRS(1, SysRegFPCR));
            Emit(STRXSP(0, opts.OffFPSR));
            Emit(STRXSP(1, opts.OffFPCR));
            Emit(DSBISH);
        }
        if (opts.WriteExitReason)
        {
            Emit(MOVZW(0, opts.ExitException));
            Emit(STRWSP(0, opts.OffExitReason));
        }
        if (opts.ExitLoadAddress != 0)
        {
            Emit(DSBISH);
            foreach (uint insn in MovConst(0, opts.ExitLoadAddress))
            {
                Emit(insn);
            }
        }
        exitOff = off;
        Emit(opts.ExitLoadAddress != 0 ? LDRX(0, 31, 0) : HVC(0));

        reloadOff = off;
        if (!opts.ReloadTTBR0)
        {
            Emit(LDRXSP(0, opts.OffFlags));
            Emit(CBZ(0, 7 * 4));
            Emit(TBZ(0, 0, 2 * 4));
            Emit(TLBIVMALLE1);
            Emit(TBZ(0, 1, 2 * 4));
            Emit(ICIALLUIS);
            Emit(DSBISH);
            Emit(ISB);
        }
        if (opts.SpillFP)
        {
            Emit(LDRXSP(0, opts.OffFPSR));
            Emit(LDRXSP(1, opts.OffFPCR));
            Emit(MSR(SysRegFPSR, 0));
            Emit(MSR(SysRegFPCR, 1));
            for (int k = 0; k < 16; k++)
            {
                Emit(LDPQSP(2 * k, (2 * k) + 1, opts.OffVRegs + (32 * k)));
            }
        }
        Emit(LDPXSP(0, 1, CommOffSP));
        Emit(LDPXSP(2, 3, CommOffPstate));
        Emit(MSR(SysRegSPEL0, 0));
        Emit(MSR(SysRegELREL1, 1));
        Emit(MSR(SysRegSPSREL1, 2));
        Emit(MSR(SysRegTPIDREL0, 3));
        if (opts.ReloadTTBR0)
        {
            Emit(LDRWSP(0, opts.OffFlags));
            Emit(TBZ(0, 0, 7 * 4));
            Emit(LDRXSP(1, opts.OffRoot));
            Emit(MSR(SysRegTTBR0EL1, 1));
            Emit(ISB);
            Emit(TLBIVMALLE1);
            Emit(DSBNSH);
            Emit(ISB);
            Emit(TBZ(0, 2, 4 * 4));
            Emit(ICIALLUIS);
            Emit(DSBISH);
            Emit(ISB);
            for (int r = 2; r < 30; r += 2)
            {
                Emit(LDPXSP(r, r + 1, CommOffRegs + (r * 8)));
            }
            Emit(LDRXSP(30, CommOffRegs + (30 * 8)));
            Emit(LDPXSP(0, 1, CommOffRegs));
        }
        else
        {
            for (int k = 0; k <= 14; k++)
            {
                Emit(LDPXSP(2 * k, (2 * k) + 1, CommOffRegs + (16 * k)));
            }
            Emit(LDRXSP(30, CommOffRegs + (30 * 8)));
        }
        Emit(ERET);
        reloadEnd = off;
        return page;
    }

    /// <summary>EL1h with DAIF masked.</summary>
    public const ulong PstateEL1h = 0x3C5;

    public const ulong MAIRNormalWB = 0xFF;
    public const ulong CPACRNoTrap = 3 << 20;
    public const ulong CNTKCTLEL0 = 3;
    public const ulong SCTLREL1Set = (1 << 0) | (1 << 2) | (1 << 12) | (1 << 14) | (1 << 15) | (1 << 26);

    /// <summary>TCR_EL1 for 48-bit 4K translation in both halves with the given IPS (TCR).</summary>
    public static ulong TCR(ulong ips)
    {
        const ulong t0sz = 16;
        const ulong irgn0 = 1 << 8;
        const ulong orgn0 = 1 << 10;
        const ulong sh0 = 3 << 12;
        const ulong tg0 = 0 << 14;
        const ulong t1sz = 16 << 16;
        const ulong irgn1 = 1 << 24;
        const ulong orgn1 = 1 << 26;
        const ulong sh1 = 3 << 28;
        const ulong tg1 = 2UL << 30;
        const ulong tbi0 = 1UL << 37;
        return t0sz | irgn0 | orgn0 | sh0 | tg0 | t1sz | irgn1 | orgn1 | sh1 | tg1 | (ips << 32) | tbi0;
    }

    /// <summary>Decodes the ISS of a trapped system register access (DecodeSysRegISS).</summary>
    public static SysRegISS DecodeSysRegISS(ulong esr) => new(
        Read: (esr & 1) != 0,
        Rt: (uint)((esr >> 5) & 0x1f),
        Op0: (uint)((esr >> 20) & 0x3),
        Op1: (uint)((esr >> 14) & 0x7),
        CRn: (uint)((esr >> 10) & 0xf),
        CRm: (uint)((esr >> 1) & 0xf),
        Op2: (uint)((esr >> 17) & 0x7));

    public const uint KeyMIDR = (3 << 14) | (0 << 11) | (0 << 7) | (0 << 3) | 0;
    public const uint KeyMPIDR = (3 << 14) | (0 << 11) | (0 << 7) | (0 << 3) | 5;
    public const uint KeyREVIDR = (3 << 14) | (0 << 11) | (0 << 7) | (0 << 3) | 6;
    public const uint KeyIDAA64PFR0 = (3 << 14) | (0 << 11) | (0 << 7) | (4 << 3) | 0;
    public const uint KeyIDAA64PFR1 = (3 << 14) | (0 << 11) | (0 << 7) | (4 << 3) | 1;
    public const uint KeyIDAA64DFR0 = (3 << 14) | (0 << 11) | (0 << 7) | (5 << 3) | 0;
    public const uint KeyIDAA64ISAR0 = (3 << 14) | (0 << 11) | (0 << 7) | (6 << 3) | 0;
    public const uint KeyIDAA64ISAR1 = (3 << 14) | (0 << 11) | (0 << 7) | (6 << 3) | 1;
    public const uint KeyIDAA64MMFR0 = (3 << 14) | (0 << 11) | (0 << 7) | (7 << 3) | 0;
    public const uint KeyIDAA64MMFR1 = (3 << 14) | (0 << 11) | (0 << 7) | (7 << 3) | 1;
    public const uint KeyIDAA64MMFR2 = (3 << 14) | (0 << 11) | (0 << 7) | (7 << 3) | 2;
    public const uint KeyCTREL0 = (3 << 14) | (3 << 11) | (0 << 7) | (0 << 3) | 1;
    public const uint KeyDCZIDEL0 = (3 << 14) | (3 << 11) | (0 << 7) | (0 << 3) | 7;
    public const uint KeyCNTPCT = (3 << 14) | (3 << 11) | (14 << 7) | (0 << 3) | 1;
    public const uint KeyCNTVCT = (3 << 14) | (3 << 11) | (14 << 7) | (0 << 3) | 2;

    /// <summary>Decodes an MRS instruction word; false for other instructions (DecodeMRSSysRegISS).</summary>
    public static bool DecodeMRSSysRegISS(uint insn, out SysRegISS iss)
    {
        if ((insn & 0xfff00000) != 0xd5300000)
        {
            iss = default;
            return false;
        }
        iss = new SysRegISS(
            Read: true,
            Rt: insn & 0x1f,
            Op0: 2 + ((insn >> 19) & 1),
            Op1: (insn >> 16) & 0x7,
            CRn: (insn >> 12) & 0xf,
            CRm: (insn >> 8) & 0xf,
            Op2: (insn >> 5) & 0x7);
        return true;
    }

    public const ulong IDAA64PFR0Visible = (0xfUL << 16) | (0xfUL << 20) | (0xfUL << 48);
    public const ulong IDAA64PFR0SafeVal = 0x0000_0000_0000_0011;
    public const ulong IDAA64ISAR0Visible = 0x00ff_ffff_f0ff_fff0;
    public const ulong IDAA64ISAR1Visible = 0x00ff_f0ff_00ff_f00f;
    public const ulong IDAA64MMFR0SafeVal = 0x0000_0111_ff00_0000;
    public const ulong IDAA64MMFR2Visible = 0xfUL << 32;
    public const ulong IDAA64DFR0SafeVal = 0x0000_0000_0000_0006;
    public const ulong MPIDRSafeVal = 0x0000_0000_8000_0000;

    public const ulong DefaultMIDREL1 = 0x410fd030;
    public const ulong DefaultIDAA64PFR0EL1 = IDAA64PFR0SafeVal;
    public const ulong DefaultIDAA64ISAR0EL1 = 0x00211120;
    public const ulong DefaultIDAA64ISAR1EL1 = 0x00100001;
    public const ulong DefaultIDAA64MMFR0EL1 = IDAA64MMFR0SafeVal;
    public const ulong DefaultCTREL0 = 0x8444c004;
    public const ulong DefaultDCZIDEL0 = 0x00000004;

    /// <summary>The MIDR that Hypervisor.framework reports.</summary>
    public const ulong HVFMIDREL1 = 0x610f0000;

    /// <summary>The ID registers of a generic Cortex-A class CPU (DefaultIDRegisters).</summary>
    public static IDRegisters DefaultIDRegisters() => new()
    {
        MIDR = DefaultMIDREL1,
        PFR0 = DefaultIDAA64PFR0EL1,
        ISAR0 = DefaultIDAA64ISAR0EL1,
        ISAR1 = DefaultIDAA64ISAR1EL1,
        MMFR0 = DefaultIDAA64MMFR0EL1,
        CTR = DefaultCTREL0,
    };
}
