// Port of the arm64 parts of pkg/ring0 that run on the host: aarch64.go,
// defs_arm64.go, and IsCanonical of kernel_arm64.go.
//
// The rest (entry_arm64.s, lib_arm64.s, SwitchToUser, TLB and FPSIMD
// helpers) is guest machine code that .NET cannot express. Go keeps the
// interrupt stack inside the CPU object; Layout records the offsets the
// assembly expects within CPUArchState.

namespace Gvx.Ring0.Arm64;

/// <summary>An arm64 exception vector (Vector).</summary>
public enum Vector : ulong
{
    El1InvSync,
    El1InvIrq,
    El1InvFiq,
    El1InvError,
    El1Sync,
    El1Irq,
    El1Fiq,
    El1Err,
    El0Sync,
    El0Irq,
    El0Fiq,
    El0Err,
    El0InvSync,
    El0InvIrq,
    El0InvFiq,
    El0InvErr,
    El1SyncDa,
    El1SyncIa,
    El1SyncSpPc,
    El1SyncUndef,
    El1SyncDbg,
    El1SyncInv,
    El0SyncSVC,
    El0SyncDa,
    El0SyncIa,
    El0SyncFpsimdAcc,
    El0SyncSveAcc,
    El0SyncFpsimdExc,
    El0SyncSys,
    El0SyncSpPc,
    El0SyncUndef,
    El0SyncDbg,
    El0SyncWfx,
    El0SyncInv,
    El0ErrNMI,
    El0ErrBounce,

    /// <summary>A system call (Syscall).</summary>
    Syscall = El0SyncSVC,

    /// <summary>A user data abort (PageFault).</summary>
    PageFault = El0SyncDa,

    /// <summary>A bounce out of the guest (VirtualizationException).</summary>
    VirtualizationException = El0ErrBounce,
}

/// <summary>The layout of CPUArchState that the arm64 entry assembly uses.</summary>
public static class Layout
{
    public const int ArchStateSize = 256;
    public const int StackSize = 176;
    public const int ErrorCode = 176;
    public const int ErrorType = 184;
    public const int FaultAddr = 192;
    public const int El0Fp = 200;
    public const int Ttbr0Kvm = 208;
    public const int Ttbr0App = 216;
    public const int VecCode = 224;
    public const int AppAddr = 232;
    public const int LazyVFP = 240;
    public const int AppASID = 248;
}

/// <summary>Package constants and functions of ring0 on arm64.</summary>
public static class Ring0
{
    /// <summary>Bits of the virtual address space (VirtualAddressBits).</summary>
    public const ulong VirtualAddressBits = 48;

    /// <summary>Bits of the physical address space (PhysicalAddressBits).</summary>
    public static ulong PhysicalAddressBits = 40;

    /// <summary>The size of user space (UserspaceSize).</summary>
    public const ulong UserspaceSize = 1UL << (int)VirtualAddressBits;

    /// <summary>The largest user address (MaximumUserAddress).</summary>
    public const ulong MaximumUserAddress = UserspaceSize;

    /// <summary>The first kernel address (KernelStartAddress).</summary>
    public const ulong KernelStartAddress = ~0UL - (UserspaceSize - 1);

    internal const ulong PSR_D_BIT = 0x00000200;
    internal const ulong PSR_A_BIT = 0x00000100;
    internal const ulong PSR_I_BIT = 0x00000080;
    internal const ulong PSR_F_BIT = 0x00000040;
    internal const int PSR_DAIF_SHIFT = 6;
    internal const ulong PSR_DAIF_MASK = 0xfUL << PSR_DAIF_SHIFT;
    internal const ulong PSR_MODE_EL0t = 0x00000000;
    internal const ulong PSR_MODE_EL1t = 0x00000004;
    internal const ulong PSR_MODE_EL1h = 0x00000005;
    internal const ulong PSR_MODE_MASK = 0x0000000f;

    public const ulong PsrFlagsClear = PSR_MODE_MASK | PSR_DAIF_MASK;
    public const ulong PsrModeMask = PSR_MODE_MASK;
    public const ulong KernelFlagsSet = PSR_MODE_EL1h | PSR_D_BIT | PSR_A_BIT | PSR_I_BIT | PSR_F_BIT;
    public const ulong UserFlagsSet = PSR_MODE_EL0t;

    /// <summary>The number of vectors (_NR_INTERRUPTS).</summary>
    internal const int NrInterrupts = (int)Vector.El0ErrBounce + 1;

    /// <summary>Reports whether addr is canonical (IsCanonical).</summary>
    public static bool IsCanonical(ulong addr) => addr <= 0x0000ffffffffffff || addr >= 0xffff000000000000;

    /// <summary>Does nothing on arm64 (Init).</summary>
    public static void Init()
    {
    }

    /// <summary>Does nothing on arm64 (InitDefault).</summary>
    public static void InitDefault()
    {
    }

    /// <summary>The kernel virtual address of a host address (kernelAddr).</summary>
    public static ulong KernelAddr(ulong hostAddr) => KernelStartAddress | hostAddr;
}

/// <summary>Architecture options of a switch to user mode (SwitchArchOpts).</summary>
public struct SwitchArchOpts
{
    /// <summary>The application ASID.</summary>
    public ushort UserASID;

    /// <summary>The kernel ASID.</summary>
    public ushort KernelASID;
}

/// <summary>The arm64 per-CPU state that host code reads and writes (CPUArchState).</summary>
public sealed class CPUArchState
{
    private ulong _errorCode;
    private ulong _errorType;
    private ulong _faultAddr;
    private ulong _vecCode;
    private ulong _lazyVFP;

    internal ulong Ttbr0Kvm;
    internal ulong Ttbr0App;
    internal ulong AppAddr;

    /// <summary>The last error code and whether it came from user mode (ErrorCode).</summary>
    public (ulong Value, bool User) ErrorCode() => (_errorCode, _errorType != 0);

    /// <summary>Clears the error code, marking user mode (ClearErrorCode).</summary>
    public void ClearErrorCode()
    {
        _errorCode = 0;
        _errorType = 1;
    }

    /// <summary>The fault address of the last exception (FaultAddr).</summary>
    public ulong FaultAddr() => _faultAddr;

    public void SetTtbr0Kvm(ulong value) => Ttbr0Kvm = value;

    public void SetTtbr0App(ulong value) => Ttbr0App = value;

    /// <summary>The vector of the last exception (GetVector).</summary>
    public Vector GetVector() => (Vector)_vecCode;

    public void SetAppAddr(ulong value) => AppAddr = value;

    public ulong GetLazyVFP() => _lazyVFP;

    /// <summary>Records an exit from the guest; Go's entry assembly writes these fields.</summary>
    internal void RecordException(Vector vector, ulong errorCode, bool user, ulong faultAddr, ulong lazyVFP)
    {
        _vecCode = (ulong)vector;
        _errorCode = errorCode;
        _errorType = user ? 1UL : 0;
        _faultAddr = faultAddr;
        _lazyVFP = lazyVFP;
    }
}
