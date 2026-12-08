// Port of pkg/sentry/platform/hvcommon/x86.go and the constants and
// ReserveForMap of pagetables.go.

using System.Buffers.Binary;
using Gvx.Abi;
using L = Gvx.Abi.Linux;

namespace Gvx.Sentry.Platform.Hvcommon;

/// <summary>Package constants and functions shared by the hypervisor platforms (hvcommon).</summary>
public static partial class Hvcommon
{
    // Linux si_code values for SIGSEGV, SIGBUS, SIGILL, SIGFPE, and SIGTRAP.
    public const int SegvMapErr = 1;
    public const int SegvAccErr = 2;
    public const int BusAdrAln = 1;
    public const int BusAdrErr = 2;
    public const int BusObjErr = 3;
    public const int IllIllOpc = 1;
    public const int IllIllOpn = 2;
    public const int IllIllTrp = 4;
    public const int TrapBrkpt = 1;
    public const int FpeIntDiv = 1;
    public const int FpeIntOvf = 2;
    public const int FpeFltDiv = 3;
    public const int FpeFltOvf = 4;
    public const int FpeFltUnd = 5;
    public const int FpeFltRes = 6;
    public const int FpeFltInv = 7;

    // Architectural x86-64 exception vector numbers.
    public const ulong X86VecDivide = 0;
    public const ulong X86VecDebug = 1;
    public const ulong X86VecNMI = 2;
    public const ulong X86VecBreakpoint = 3;
    public const ulong X86VecOverflow = 4;
    public const ulong X86VecBound = 5;
    public const ulong X86VecInvalidOpcode = 6;
    public const ulong X86VecNoMath = 7;
    public const ulong X86VecDoubleFault = 8;
    public const ulong X86VecInvalidTSS = 10;
    public const ulong X86VecSegNotPresent = 11;
    public const ulong X86VecStackSegment = 12;
    public const ulong X86VecGeneralProt = 13;
    public const ulong X86VecPageFault = 14;
    public const ulong X86VecX87 = 16;
    public const ulong X86VecAlignment = 17;
    public const ulong X86VecMachineCheck = 18;
    public const ulong X86VecSIMD = 19;

    // Segment selectors of the guest GDT, in the Linux x86-64 layout.
    public const ushort SelKernelCS = 0x10;
    public const ushort SelKernelSS = 0x18;
    public const ushort SelUserCS32 = 0x23;
    public const ushort SelUserSS = 0x2B;
    public const ushort SelUserCS64 = 0x33;

    // GDT descriptors for those selectors, with the accessed bits set.
    public const ulong DescKernelCode64 = 0x00AF9B000000FFFF;
    public const ulong DescKernelData = 0x00CF93000000FFFF;
    public const ulong DescUserCode32 = 0x00CFFB000000FFFF;
    public const ulong DescUserData = 0x00CFF3000000FFFF;
    public const ulong DescUserCode64 = 0x00AFFB000000FFFF;

    /// <summary>The size of the TSS without an I/O bitmap.</summary>
    public const int TSSSize = 104;

    /// <summary>The TSS segment limit.</summary>
    public const int TSSLimit = TSSSize - 1;

    /// <summary>The offset of RSP0 in the TSS.</summary>
    public const int TSSRSP0Offset = 4;

    /// <summary>The offset of the I/O map base in the TSS.</summary>
    public const int TSSIOMapOffset = 102;

    public const ulong PageSize4K = 4096;
    public const ulong PageMask4K = PageSize4K - 1;

    /// <summary>The lowest user address the platforms map.</summary>
    public const ulong MinUserAddr = 0x10000;

    public const ulong MaxUserAddrX64 = 1UL << 47;
    public const ulong MaxUserAddrA64 = 1UL << 48;

    /// <summary>Page table pages that splitting one large mapping can need.</summary>
    public const int SplitReserve = 4;

    /// <summary>Page table pages reserved for the kernel half.</summary>
    public const int KernelTablePages = 16;

    /// <summary>
    /// Maps an x86-64 guest exception to a Linux signal and access type
    /// (ClassifyX86Exception). Unrecoverable vectors throw with Go's message.
    /// </summary>
    public static SignalInfo ClassifyX86Exception(ulong vector, ulong errCode, ulong cr2, ulong rip, out AccessType at, out bool hasAddr, out ulong addr)
    {
        var info = default(SignalInfo);
        at = default;
        hasAddr = true;
        addr = rip;
        switch (vector)
        {
            case X86VecPageFault:
                info.Signo = (int)L.SIGSEGV;
                addr = cr2;
                at = new AccessType((errCode & (1 << 1)) == 0, (errCode & (1 << 1)) != 0, (errCode & (1 << 4)) != 0);
                info.Code = (errCode & 1) != 0 ? SegvAccErr : SegvMapErr;
                break;
            case X86VecDebug:
                info.Signo = (int)L.SIGTRAP;
                info.Code = L.TRAP_TRACE;
                break;
            case X86VecBreakpoint:
                info.Signo = (int)L.SIGTRAP;
                info.Code = L.SI_KERNEL;
                hasAddr = false;
                addr = 0;
                break;
            case X86VecGeneralProt or X86VecSegNotPresent or X86VecBound or X86VecInvalidTSS or X86VecStackSegment:
                info.Signo = (int)L.SIGSEGV;
                info.Code = L.SI_KERNEL;
                break;
            case X86VecInvalidOpcode or X86VecNoMath:
                info.Signo = (int)L.SIGILL;
                info.Code = IllIllOpc;
                break;
            case X86VecDivide:
                info.Signo = (int)L.SIGFPE;
                info.Code = FpeIntDiv;
                break;
            case X86VecOverflow:
                info.Signo = (int)L.SIGFPE;
                info.Code = FpeIntOvf;
                break;
            case X86VecX87 or X86VecSIMD:
                info.Signo = (int)L.SIGFPE;
                info.Code = FpeFltInv;
                break;
            case X86VecAlignment:
                info.Signo = (int)L.SIGBUS;
                info.Code = BusAdrAln;
                hasAddr = false;
                addr = 0;
                break;
            case X86VecNMI or X86VecDoubleFault or X86VecMachineCheck:
                at = default;
                hasAddr = false;
                addr = 0;
                throw new InvalidOperationException($"unrecoverable guest exception, vector {vector}, error code 0x{errCode:x}, rip 0x{rip:x}");
            default:
                info.Signo = (int)L.SIGSEGV;
                info.Code = L.SI_KERNEL;
                break;
        }
        if (hasAddr)
        {
            info.SetAddr(addr);
        }
        return info;
    }

    /// <summary>Reports whether the CPU pushes an error code for the vector (VectorHasErrorCode).</summary>
    public static bool VectorHasErrorCode(long vec) => vec is 8 or 10 or 11 or 12 or 13 or 14 or 17 or 21 or 29 or 30;

    /// <summary>
    /// Writes the TSS template into tss, which must hold TSSSize bytes. The
    /// I/O map base points past the limit, so user I/O raises #GP (FillTSS).
    /// </summary>
    public static void FillTSS(Span<byte> tss, ulong kernelStackTop)
    {
        tss[..TSSSize].Clear();
        BinaryPrimitives.WriteUInt64LittleEndian(tss[TSSRSP0Offset..], kernelStackTop);
        BinaryPrimitives.WriteUInt16LittleEndian(tss[TSSIOMapOffset..], TSSSize);
    }

    /// <summary>Encodes a 64-bit interrupt gate at the kernel code segment into g, 16 bytes (IDTGate).</summary>
    public static void IDTGate(ulong handler, long dpl, Span<byte> g)
    {
        g[..16].Clear();
        BinaryPrimitives.WriteUInt16LittleEndian(g, (ushort)handler);
        BinaryPrimitives.WriteUInt16LittleEndian(g[2..], SelKernelCS);
        g[5] = (byte)(0x8E | (byte)((dpl & 3) << 5)); // Present, interrupt gate.
        BinaryPrimitives.WriteUInt16LittleEndian(g[6..], (ushort)(handler >> 16));
        BinaryPrimitives.WriteUInt32LittleEndian(g[8..], (uint)(handler >> 32));
    }

    /// <summary>Appends SWAPGS.</summary>
    public static void AppendSwapgs(List<byte> b) => b.AddRange([0x0F, 0x01, 0xF8]);

    /// <summary>Appends HLT.</summary>
    public static void AppendHlt(List<byte> b) => b.Add(0xF4);

    /// <summary>Appends IRETQ.</summary>
    public static void AppendIretq(List<byte> b) => b.AddRange([0x48, 0xCF]);

    /// <summary>Appends the ModRM and SIB bytes of an absolute disp32 operand, then the displacement.</summary>
    public static void AppendGSOperand(List<byte> b, byte reg, uint disp)
    {
        b.Add((byte)(0x04 | ((reg & 7) << 3)));
        b.Add(0x25);
        Span<byte> d = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(d, disp);
        b.AddRange(d);
    }

    /// <summary>The REX.W prefix, with REX.R for registers 8 to 15.</summary>
    private static byte RexW(long reg) => (byte)(0x48 | ((byte)(reg >> 3) << 2));

    /// <summary>Appends MOV [gs:disp32], r64.</summary>
    public static void AppendMovToGS(List<byte> b, long reg, uint disp)
    {
        b.AddRange([0x65, RexW(reg), 0x89]);
        AppendGSOperand(b, (byte)reg, disp);
    }

    /// <summary>Appends MOV r64, [gs:disp32].</summary>
    public static void AppendMovFromGS(List<byte> b, long reg, uint disp)
    {
        b.AddRange([0x65, RexW(reg), 0x8B]);
        AppendGSOperand(b, (byte)reg, disp);
    }

    /// <summary>Appends PUSH QWORD [gs:disp32].</summary>
    public static void AppendPushGS(List<byte> b, uint disp)
    {
        b.AddRange([0x65, 0xFF]);
        AppendGSOperand(b, 6, disp);
    }

    /// <summary>The page table pages that mapping n 4K pages can need (ReserveForMap).</summary>
    public static long ReserveForMap(ulong n)
    {
        const ulong entries = 512;
        return (long)((n / entries) + 2) + (long)((n / (entries * entries)) + 2) + (long)((n / (entries * entries * entries)) + 2) + 1;
    }
}
