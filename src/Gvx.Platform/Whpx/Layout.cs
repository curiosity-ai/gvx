// Port of pkg/sentry/platform/whpx/layout.go: guest physical and virtual
// layout, the CommPage that the stub and the Sentry share, and the GPA width
// selection.

using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Interop;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;

namespace Gvx.Sentry.Platform.Whpx;

public static partial class Whpx
{
    internal const int PageSize = (int)HV.PageSize4K;
    internal const int PageShift = 12;
    internal const ulong PageMask = HV.PageMask4K;

    /// <summary>The lowest address the Sentry maps for applications.</summary>
    internal const ulong MinUserAddr = HV.MinUserAddr;

    internal const ulong MaxUserAddrX64 = HV.MaxUserAddrX64;
    internal const ulong MaxUserAddrA64 = HV.MaxUserAddrA64;

    // The first GiB of guest physical space stays free of RAM for interrupt
    // controllers and the EL1 notification page.
    internal const ulong GpaWindowBase = 1UL << 30;
    internal const uint MinGPABits = 36;
    internal const uint MaxGPABits = 40;
    internal const ulong MinGPAWindowEnd = 1UL << (int)MinGPABits;
    internal const ulong MaxGPAWindowEnd = 1UL << (int)MaxGPABits;

    /// <summary>The end of the 4 GiB zone for the kernel region and page-table slabs.</summary>
    internal const ulong GpaTableEnd = GpaWindowBase + (4UL << 30);

    /// <summary>The virtual processor cap of one partition.</summary>
    internal const int MaxVPs = 64;

    // GIC registers below RAM. Each redistributor uses two 64 KiB frames.
    internal const ulong A64GicDistributor = 0x08000000;
    internal const ulong A64GicTranslator = 0x08080000;
    internal const ulong A64GicRedistBase = 0x080A0000;
    internal const ulong A64GicRedistSize = 0x20000;

    // Kernel region layout in the upper canonical half.
    internal const ulong KernelBaseX64 = 0xFFFFFF8000000000;
    internal const ulong KernelBaseA64 = 0xFFFF000000000000;
    internal const int KernelCodeOff = 0x1000;
    internal const int KernelSysOff = 0x2000;
    internal const int KernelCommOff = 0x10000;

    // Bits of CommPage.Flags.
    internal const uint FlagReloadRoot = HV.A64FlagReloadTTBR0;
    internal const uint FlagFullRestore = 1 << 1;
    internal const uint FlagICacheSync = HV.A64FlagFlushICache;
    internal const uint FlagLoadFSBase = 1 << 3;
    internal const uint FlagLoadGSBase = 1 << 4;

    // Byte offsets inside CommPage.
    internal const int CommOffRegs = HV.CommOffRegs;
    internal const int CommOffSP = HV.CommOffSP;
    internal const int CommOffPC = HV.CommOffPC;
    internal const int CommOffPstate = HV.CommOffPstate;
    internal const int CommOffTLS = HV.CommOffTLS;
    internal const int CommOffFaultAddr = HV.CommOffFaultAddr;
    internal const int CommOffFaultCode = HV.CommOffESR;
    internal const int CommOffVector = HV.CommOffVector;
    internal const int CommOffCS = 0x130;
    internal const int CommOffSS = 0x138;
    internal const int CommOffRoot = 0x140;
    internal const int CommOffExitReason = 0x148;
    internal const int CommOffFlags = 0x14C;
    internal const int CommOffGSBase = 0x150;
    internal const int CommEnd = 0x158;
    internal const int CommTSSOff = 0x800;
    internal const int CommTSSSize = 104;
    internal const int CommStackTop = PageSize;

    /// <summary>Chooses the partition GPA width in [MinGPABits, MaxGPABits] (selectGPABits).</summary>
    internal static uint SelectGPABits(bool arm64, uint capBits, uint cpuBits)
    {
        uint bits = capBits;
        if (bits == 0)
        {
            bits = MinGPABits;
        }
        if (cpuBits != 0 && cpuBits < bits)
        {
            bits = cpuBits;
        }
        bits = Math.Min(Math.Max(bits, MinGPABits), MaxGPABits);
        if (arm64 && bits < 40)
        {
            return MinGPABits;
        }
        return bits;
    }
}

/// <summary>Why the in-partition stub stopped a virtual processor (ExitReason).</summary>
public enum ExitReason : uint
{
    /// <summary>The stub has not stopped since the last resume.</summary>
    ExitNone = 0,

    /// <summary>A SYSCALL instruction entered the amd64 stub.</summary>
    ExitSyscall = 1,

    /// <summary>A CPU exception from user mode reached the stub; on arm64 every EL0 exception, SVC included.</summary>
    ExitException = 2,

    /// <summary>An exception inside the stub itself.</summary>
    ExitKernelFault = 3,
}

/// <summary>The layout of the 4 KiB CommPage (CommPage).</summary>
[StructLayout(LayoutKind.Explicit, Size = Whpx.PageSize)]
internal struct CommPageData
{
    [FieldOffset(Whpx.CommOffRegs)] public Array31<ulong> Regs;
    [FieldOffset(Whpx.CommOffSP)] public ulong SP;
    [FieldOffset(Whpx.CommOffPC)] public ulong PC;
    [FieldOffset(Whpx.CommOffPstate)] public ulong Pstate;
    [FieldOffset(Whpx.CommOffTLS)] public ulong TLS;
    [FieldOffset(Whpx.CommOffFaultAddr)] public ulong FaultAddr;
    [FieldOffset(Whpx.CommOffFaultCode)] public ulong ESR;
    [FieldOffset(Whpx.CommOffVector)] public ulong Vector;
    [FieldOffset(Whpx.CommOffCS)] public ulong CS;
    [FieldOffset(Whpx.CommOffSS)] public ulong SS;
    [FieldOffset(Whpx.CommOffRoot)] public ulong Root;
    [FieldOffset(Whpx.CommOffExitReason)] public uint ExitReason;
    [FieldOffset(Whpx.CommOffFlags)] public uint Flags;
    [FieldOffset(Whpx.CommOffGSBase)] public ulong GSBase;
}

/// <summary>A host view of one CommPage (overlayCommPage). The page lives in host memory that the guest maps.</summary>
internal sealed class CommPage(nint addr)
{
    /// <summary>The host address of the page.</summary>
    internal readonly nint Addr = addr;

    internal ref CommPageData D => ref HostMemory.Ref<CommPageData>(Addr);

    internal uint ExitReason
    {
        get => Volatile.Read(ref D.ExitReason);
        set => Volatile.Write(ref D.ExitReason, value);
    }

    internal uint Flags
    {
        get => Volatile.Read(ref D.Flags);
        set => Volatile.Write(ref D.Flags, value);
    }

    /// <summary>The task state segment bytes.</summary>
    internal Span<byte> TSS => HostMemory.Span(Addr + Whpx.CommTSSOff, Whpx.CommTSSSize);
}

/// <summary>The guest virtual addresses of the shared kernel region (kernelLayout).</summary>
internal record struct KernelLayout(ulong Base)
{
    internal static KernelLayout New(bool arm64) => new(arm64 ? Whpx.KernelBaseA64 : Whpx.KernelBaseX64);

    /// <summary>The stub code page.</summary>
    internal readonly ulong Code() => Base + Whpx.KernelCodeOff;

    /// <summary>The amd64 GDT and IDT page.</summary>
    internal readonly ulong Sys() => Base + Whpx.KernelSysOff;

    /// <summary>The CommPage of virtual processor slot.</summary>
    internal readonly ulong Comm(int slot) => Base + Whpx.KernelCommOff + (ulong)slot * Whpx.PageSize;
}
