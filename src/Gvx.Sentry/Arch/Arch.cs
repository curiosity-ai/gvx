// Port of pkg/sentry/arch/arch.go, auxv.go, and fpsimd_layout_xplat.go.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Io;
using Gvx.Sentry.Limits;

namespace Gvx.Sentry.Arch;

/// <summary>
/// An architecture (Go <c>arch.Arch</c>). Go builds one architecture into the
/// binary; the port carries both, in Gvx.Sentry.Arch.Amd64 and
/// Gvx.Sentry.Arch.Arm64, and <see cref="Host"/> names the native one.
/// </summary>
public readonly record struct Arch(long Value)
{
    /// <summary>The x86-64 architecture.</summary>
    public static readonly Arch AMD64 = new(0);

    /// <summary>The aarch64 architecture.</summary>
    public static readonly Arch ARM64 = new(1);

    /// <summary>The host architecture (Go <c>arch.Host</c>).</summary>
    public static Arch Host { get; } =
        RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? ARM64 : AMD64;

    /// <summary>The offset of the 32-bit FPSR in the arm64 fpu.State.</summary>
    public const int FPSIMDOffFPSR = 0;

    /// <summary>The offset of the 32-bit FPCR in the arm64 fpu.State.</summary>
    public const int FPSIMDOffFPCR = 4;

    /// <summary>The offset of V0 in the arm64 fpu.State; V0 to V31 follow, 16 bytes each.</summary>
    public const int FPSIMDOffV = 8;

    /// <summary>The size of the arm64 fpu.State body: FPSR, FPCR, and V0 to V31.</summary>
    public const int FPSIMDBodySize = FPSIMDOffV + 32 * 16;

    /// <summary>Formats like Go's String method.</summary>
    public override string ToString() => Value switch
    {
        0 => "amd64",
        1 => "arm64",
        _ => $"Arch({Value})",
    };

    /// <summary>The AT_PLATFORM string (Linux ELF_PLATFORM).</summary>
    public string Platform() => Value switch
    {
        0 => "x86_64",
        1 => "aarch64",
        _ => "unknown",
    };
}

/// <summary>
/// The architecture-neutral part of a thread context (Go's unexported
/// <c>contextInterface</c>). Members that take per-architecture types, such
/// as signal frames and FP state, live on each Context64.
/// </summary>
public interface IArchContext
{
    /// <summary>The architecture of this context.</summary>
    Arch Arch();

    /// <summary>The byte width of a native value.</summary>
    ulong Width();

    /// <summary>The syscall number.</summary>
    ulong SyscallNo();

    /// <summary>Saves the register that the syscall handler clobbers.</summary>
    void SyscallSaveOrig();

    /// <summary>The syscall arguments.</summary>
    SyscallArguments SyscallArgs();

    /// <summary>The syscall return value.</summary>
    ulong Return();

    /// <summary>Sets the syscall return value.</summary>
    void SetReturn(ulong value);

    /// <summary>Rewinds over the syscall instruction so it runs again.</summary>
    void RestartSyscall();

    /// <summary>Rewinds over the syscall instruction and selects restart_syscall(2).</summary>
    void RestartSyscallWithRestartBlock();

    /// <summary>The instruction pointer.</summary>
    ulong IP();

    /// <summary>Sets the instruction pointer.</summary>
    void SetIP(ulong value);

    /// <summary>The stack pointer.</summary>
    ulong Stack();

    /// <summary>Sets the stack pointer.</summary>
    void SetStack(ulong value);

    /// <summary>The frame pointer.</summary>
    ulong FramePointer();

    /// <summary>The TLS pointer.</summary>
    ulong TLS();

    /// <summary>Sets the TLS pointer; false if value is invalid.</summary>
    bool SetTLS(ulong value);

    /// <summary>The GS base.</summary>
    ulong GS();

    /// <summary>Sets the GS base; false if value is invalid.</summary>
    bool SetGS(ulong value);

    /// <summary>Sets the register that holds the IP of an interrupted old rseq.</summary>
    void SetOldRSeqInterruptedIP(ulong value);

    /// <summary>Reports whether single stepping is enabled.</summary>
    bool SingleStep();

    /// <summary>Enables single stepping.</summary>
    void SetSingleStep();

    /// <summary>Disables single stepping.</summary>
    void ClearSingleStep();

    /// <summary>Returns every register by name.</summary>
    Dictionary<string, ulong> RegisterMap();

    /// <summary>Returns a layout for a new MM within [min, max].</summary>
    Errno NewMmapLayout(Addr min, Addr max, LimitSet limits, out MmapLayout layout);

    /// <summary>Returns a preferred load address for a PIE within l.</summary>
    Addr PIELoadAddress(in MmapLayout l);

    /// <summary>Implements PTRACE_PEEKUSR; value is the native word read.</summary>
    Errno PtracePeekUser(ulong addr, out ulong value);

    /// <summary>Implements PTRACE_POKEUSR.</summary>
    Errno PtracePokeUser(ulong addr, ulong data);

    /// <summary>Implements PTRACE_GETREGS.</summary>
    Errno PtraceGetRegs(IWriter dst, out int n);

    /// <summary>Implements PTRACE_SETREGS.</summary>
    Errno PtraceSetRegs(IReader src, out int n);

    /// <summary>Reports whether every register must be restored on the next switch.</summary>
    bool FullRestore();

    /// <summary>Records the access of an unresolved user fault for the next SIGSEGV or SIGBUS frame.</summary>
    void SetFaultAccess(AccessType at);
}

/// <summary>A search direction for mmaps (Go <c>arch.MmapDirection</c>).</summary>
public enum MmapDirection : long
{
    /// <summary>Prefer lower addresses.</summary>
    MmapBottomUp,

    /// <summary>Prefer higher addresses.</summary>
    MmapTopDown,
}

/// <summary>The layout of a user address space; upper bounds are exclusive (Go <c>arch.MmapLayout</c>).</summary>
public record struct MmapLayout(
    Addr MinAddr,
    Addr MaxAddr,
    Addr BottomUpBase,
    Addr TopDownBase,
    MmapDirection DefaultDirection,
    ulong MaxStackRand)
{
    /// <summary>Reports whether the layout is valid.</summary>
    public readonly bool Valid() =>
        MinAddr <= MaxAddr &&
        BottomUpBase >= MinAddr && BottomUpBase <= MaxAddr &&
        TopDownBase >= MinAddr && TopDownBase <= MaxAddr;

    /// <summary>Formats like Go's %+v.</summary>
    public override readonly string ToString() =>
        $"{{MinAddr:{MinAddr} MaxAddr:{MaxAddr} BottomUpBase:{BottomUpBase} TopDownBase:{TopDownBase} DefaultDirection:{(long)DefaultDirection} MaxStackRand:{MaxStackRand}}}";
}

/// <summary>
/// A syscall argument. Accessors are named after the C type and convert to
/// the closest .NET type with the right width and sign extension.
/// </summary>
public readonly record struct SyscallArgument(ulong Value)
{
    /// <summary>A pointer argument.</summary>
    public Addr Pointer() => new(Value);

    /// <summary>A 32-bit signed integer argument.</summary>
    public int Int() => (int)Value;

    /// <summary>A 32-bit unsigned integer argument.</summary>
    public uint Uint() => (uint)Value;

    /// <summary>A 64-bit signed integer argument.</summary>
    public long Int64() => (long)Value;

    /// <summary>A 64-bit unsigned integer argument.</summary>
    public ulong Uint64() => Value;

    /// <summary>A size_t argument.</summary>
    public ulong SizeT() => Value;

    /// <summary>A mode_t argument.</summary>
    public ulong ModeT() => (ushort)Value;
}

/// <summary>The six arguments of a syscall (Go <c>arch.SyscallArguments</c>).</summary>
[InlineArray(6)]
public struct SyscallArguments
{
    private SyscallArgument _e0;
}

/// <summary>An entry of an ELF auxiliary vector (Go <c>arch.AuxEntry</c>).</summary>
public readonly record struct AuxEntry(ulong Key, Addr Value);
