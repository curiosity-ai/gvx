// Port of pkg/sentry/platform/systrap/sysmsg: sysmsg.go, sysmsg_amd64.go,
// sysmsg_arm64.go, sysmsg_layout_amd64.go, sysmsg_layout_arm64.go,
// sysmsg_unsafe.go, sighandler_amd64.go, and sighandler_arm64.go. The
// structures live in memory that the Sentry shares with the stub threads,
// so they are blittable with the C layout of sysmsg.h. Go picks the
// architecture at build time; the port keeps both and selects by host.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using Amd64Regs = Gvx.Abi.Amd64.PtraceRegs;
using Arm64Regs = Gvx.Abi.Arm64.PtraceRegs;
using CpuidAmd64 = Gvx.Cpuid.Amd64.FeatureSet;
using CpuidArm64 = Gvx.Cpuid.Arm64.FeatureSet;
using SignalInfo = Gvx.Abi.SignalInfo;

namespace Gvx.Sentry.Platform.Systrap.Sysmsg;

/// <summary>The state of a sysmsg thread (Go: sysmsg.ThreadState).</summary>
public enum ThreadState : uint
{
    /// <summary>The thread is executing the user workload.</summary>
    None = 0,

    /// <summary>The last event has been handled and the stub thread can be resumed.</summary>
    Done,

    /// <summary>The syshandler started filling the sysmsg struct.</summary>
    Prep,

    /// <summary>The thread fell asleep because there were not enough contexts to process.</summary>
    Asleep,

    /// <summary>Set once at sysmsg thread creation: the thread has no context yet.</summary>
    Initializing,

    /// <summary>A fast-path stub thread popped a context that needs signal-frame restoration.</summary>
    TransitionToSighandler,
}

/// <summary>Why a context exited back to the Sentry (Go: sysmsg.ContextState).</summary>
public enum ContextState : uint
{
    /// <summary>Running in the user task or ready to run.</summary>
    None = 0,

    /// <summary>A syscall event from the sighandler.</summary>
    Syscall,

    /// <summary>A fault event that needs to be handled.</summary>
    Fault,

    /// <summary>A syscall event from a function call (syshandler).</summary>
    SyscallTrap,

    /// <summary>The syscall can be replaced with a function call.</summary>
    SyscallCanBePatched,

    /// <summary>A stub thread died unexpectedly.</summary>
    UnexpectedDeath,

    /// <summary>An invalid state that the Sentry should never see.</summary>
    Invalid,
}

/// <summary>Known stub-thread failure modes (Go: sysmsg.StubError; see sysmsg.h:stub_error).</summary>
public enum StubError
{
    /// <summary>sysmsg->self did not match sysmsg.</summary>
    BadSysmsg = 0x0bad0000,

    /// <summary>sysmsg->state was invalid.</summary>
    BadThreadState,

    /// <summary>Stubs removed more threads from the spinning queue than were put in.</summary>
    BadSpinningQueueDecref,

    /// <summary>arch_prctl failed.</summary>
    ArchPrctl,

    /// <summary>futex failed.</summary>
    Futex,

    /// <summary>A context from the context queue had an unexpected value.</summary>
    BadContextID,

    /// <summary>The floating point state header did not match the expected value.</summary>
    FpStateBadHeader,
}

/// <summary>The current state of a sysmsg thread (Go: sysmsg.Msg).</summary>
[StructLayout(LayoutKind.Sequential)]
public struct Msg
{
    /// <summary>A pointer to itself in the process address space.</summary>
    public ulong Self;

    /// <summary>The return address from the syshandler function.</summary>
    public ulong RetAddr;

    /// <summary>The address of the syshandler function.</summary>
    public ulong Syshandler;

    /// <summary>The address of the thread syshandler stack.</summary>
    public ulong SyshandlerStack;

    /// <summary>The stack register before the syshandler function was called.</summary>
    public ulong AppStack;

    /// <summary>Non-zero if there is a postponed interrupt (Go: interrupt).</summary>
    public uint Interrupt;

    /// <summary>What the sysmsg thread is doing.</summary>
    public ThreadState State;

    /// <summary>A pointer to the ThreadContext the thread is processing.</summary>
    public ulong Context;

    /// <summary>The size of a faulted instruction.</summary>
    public int FaultJump;

    /// <summary>The error with which the {sig|sys}handler crashes the stub thread.</summary>
    public int Err;

    /// <summary>Additional information about the panic.</summary>
    public int ErrAdditional;

    /// <summary>The code line on which the {sig|sys}handler crashed the stub thread.</summary>
    public int Line;

    /// <summary>Visibility into the stub from the Sentry.</summary>
    public ulong Debug;

    /// <summary>The ID of the sysmsg thread.</summary>
    public uint ThreadID;

    /// <summary>Initializes the message.</summary>
    public void Init(uint threadID)
    {
        Err = 0;
        ErrAdditional = 0;
        Line = -1;
        ThreadID = threadID;
        Context = 0;
    }

    /// <summary>Atomically sets the thread state.</summary>
    public void SetState(ThreadState state) => Volatile.Write(ref Unsafe.As<ThreadState, uint>(ref State), (uint)state);

    /// <summary>Atomically reads the thread state.</summary>
    public readonly ThreadState GetState() => (ThreadState)Volatile.Read(in Unsafe.As<ThreadState, uint>(ref Unsafe.AsRef(in State)));

    /// <summary>Atomically compares and swaps the thread state.</summary>
    public bool CompareAndSwapState(ThreadState old, ThreadState state) =>
        Interlocked.CompareExchange(ref Unsafe.As<ThreadState, uint>(ref State), (uint)state, (uint)old) == (uint)old;

    /// <summary>Converts <see cref="Err"/> to a platform ContextError (Go: ConvertSysmsgErr).</summary>
    public readonly ContextError ConvertSysmsgErr()
    {
        const string prefix = "systrap stub thread failure:";
        int line = Volatile.Read(in Line);
        string suffix = $"(failed on line {line}; {ToString()})";
        int err = Volatile.Read(in Err);
        int add = Volatile.Read(in ErrAdditional);
        string msg = (StubError)err switch
        {
            StubError.BadSysmsg => $"{prefix} sysmsg->self did not match sysmsg during sig/sys-handler {suffix}",
            StubError.BadThreadState => $"{prefix} sysmsg->state was invalid during sys-handler {suffix}",
            StubError.BadSpinningQueueDecref => $"{prefix} imbalanced use of spinning queue {suffix}",
            StubError.ArchPrctl => $"{prefix} arch_prctl error=0x{Sysmsg.Hex(add)} {suffix}",
            StubError.Futex => $"{prefix} futex error=0x{Sysmsg.Hex(add)} {suffix}",
            StubError.BadContextID => $"{prefix} unexpected context ID ({add}) from context queue {suffix}",
            StubError.FpStateBadHeader => $"{prefix} FP state context magic header ({add}) does not match expected FPSIMD_MAGIC {suffix}",
            _ => $"{prefix} unknown reason (0x{Sysmsg.Hex(err)}) (possible shared memory corruption) {suffix}",
        };
        return new ContextError(new InvalidOperationException(msg), Errno.EPERM);
    }

    /// <summary>Formats the message as Go's Msg.String does.</summary>
    public override readonly string ToString()
    {
        var b = new StringBuilder();
        b.Append($"sysmsg.Msg{{msg: {Self:x} state {(uint)State}");
        b.Append($" err {Sysmsg.Hex(Err)} line {Line} debug {Debug:x}");
        b.Append($" app stack {AppStack:x}");
        b.Append($" context {Context:x}");
        b.Append($" ThreadID {ThreadID}");
        b.Append('}');
        return b.ToString();
    }
}

/// <summary>The fixed-size FP state buffer of a ThreadContext.</summary>
[InlineArray((int)Sysmsg.MaxFPStateLen)]
public struct FPStateBuffer
{
    private byte _e0;
}

/// <summary>
/// Fields that follow the registers in a ThreadContext. Both architectures
/// share them; only the register set before them differs.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
public struct ThreadContextTail
{
    /// <summary>The siginfo struct.</summary>
    public SignalInfo SignalInfo;

    /// <summary>The signal that the stub asks the Sentry to handle.</summary>
    public long Signo;

    /// <summary>Why the context exited back to the Sentry.</summary>
    public ContextState State;

    /// <summary>Set to indicate that this context has been interrupted.</summary>
    public uint Interrupt;

    /// <summary>The sysmsg thread that works on the context.</summary>
    public uint ThreadID;

    /// <summary>The previous sysmsg thread that ran the context.</summary>
    public uint LastThreadID;

    /// <summary>Set when the Sentry goroutine busy-polls instead of using FUTEX_WAIT.</summary>
    public uint SentryFastPath;

    /// <summary>The time a stub thread picked the context up.</summary>
    public ulong AckedTime;

    /// <summary>The time the State changed, as the stub thread recorded it.</summary>
    public ulong StateChangedTime;

    /// <summary>A pointer to thread local storage (arm64 only).</summary>
    public ulong TLS;

    /// <summary>Whether the application uses the GS register (amd64 only).</summary>
    public ulong GsUsedByApp;

    /// <summary>Visibility into the stub from the Sentry.</summary>
    public ulong Debug;

    /// <summary>An error code that clarifies the nature of the signal.</summary>
    public ulong SigError;

    /// <summary>Atomically sets the context state.</summary>
    public void SetState(ContextState state) => Volatile.Write(ref Unsafe.As<ContextState, uint>(ref State), (uint)state);

    /// <summary>Atomically reads the context state.</summary>
    public readonly ContextState GetState() => (ContextState)Volatile.Read(in Unsafe.As<ContextState, uint>(ref Unsafe.AsRef(in State)));

    /// <summary>Atomically compares and swaps the context state.</summary>
    public bool CompareAndSwapState(ContextState old, ContextState state) =>
        Interlocked.CompareExchange(ref Unsafe.As<ContextState, uint>(ref State), (uint)state, (uint)old) == (uint)old;
}

/// <summary>The amd64 ThreadContext of a sysmsg thread (Go: sysmsg.ThreadContext on amd64).</summary>
[StructLayout(LayoutKind.Sequential)]
public struct ThreadContextAmd64
{
    /// <summary>The FPU state that the syshandler saves and the sighandler copies.</summary>
    public FPStateBuffer FPState;

    /// <summary>Set when the stub thread must restore FPState because the Sentry changed it.</summary>
    public ulong FPStateChanged;

    /// <summary>The general purpose registers of the context.</summary>
    public Amd64Regs Regs;

    /// <summary>The fields after the registers.</summary>
    public ThreadContextTail Tail;

    /// <summary>Initializes the context.</summary>
    public void Init(uint initialThreadID)
    {
        FPStateChanged = 1;
        Regs = default;
        Tail.Signo = 0;
        Tail.SignalInfo = default;
        Tail.State = ContextState.None;
        Tail.ThreadID = initialThreadID;
    }
}

/// <summary>The arm64 ThreadContext of a sysmsg thread (Go: sysmsg.ThreadContext on arm64).</summary>
[StructLayout(LayoutKind.Sequential)]
public struct ThreadContextArm64
{
    /// <summary>The FPU state that the syshandler saves and the sighandler copies.</summary>
    public FPStateBuffer FPState;

    /// <summary>Set when the stub thread must restore FPState because the Sentry changed it.</summary>
    public ulong FPStateChanged;

    /// <summary>The general purpose registers of the context.</summary>
    public Arm64Regs Regs;

    /// <summary>The fields after the registers.</summary>
    public ThreadContextTail Tail;

    /// <summary>Initializes the context.</summary>
    public void Init(uint initialThreadID)
    {
        FPStateChanged = 1;
        Regs = default;
        Tail.Signo = 0;
        Tail.SignalInfo = default;
        Tail.State = ContextState.None;
        Tail.ThreadID = initialThreadID;
    }
}

/// <summary>The amd64 architecture state that the Sentry passes to the stub (Go: sysmsg.ArchState on amd64).</summary>
[StructLayout(LayoutKind.Sequential)]
public struct ArchStateAmd64
{
    /// <summary>fxsave.</summary>
    public const uint Fxsave = 0;

    /// <summary>xsave.</summary>
    public const uint Xsave = 1;

    /// <summary>xsaveopt. The kernel does not allow xsavec from userspace.</summary>
    public const uint Xsaveopt = 2;

    internal uint XsaveMode;
    internal uint FpLenValue;
    internal uint Fsgsbase;

    /// <summary>Initializes the state from a feature set.</summary>
    public void Init(CpuidAmd64 fs)
    {
        ulong fpLen = fs.ExtendedStateSize().Size;
        // TODO(gvisor.dev/issues/9896): Implement AMX Support.
        FpLenValue = (uint)(fpLen - fs.AMXExtendedStateSize());
        XsaveMode = fs.UseXsaveopt() ? Xsaveopt : fs.UseXsave() ? Xsave : Fxsave;
        if (fs.UseFSGSBASE())
        {
            Fsgsbase = 1;
        }
    }

    /// <summary>The FP state length.</summary>
    public readonly long FpLen() => FpLenValue;

    /// <inheritdoc/>
    public override readonly string ToString() =>
        $"sysmsg.ArchState{{ xsaveMode {XsaveMode} fsgsbase {Fsgsbase} fpLen {FpLenValue} }}";
}

/// <summary>The arm64 architecture state that the Sentry passes to the stub (Go: sysmsg.ArchState on arm64).</summary>
[StructLayout(LayoutKind.Sequential)]
public struct ArchStateArm64
{
    internal uint FpLenValue;

    /// <summary>Initializes the state from a feature set.</summary>
    public void Init(CpuidArm64 fs) => FpLenValue = (uint)fs.ExtendedStateSize().Size;

    /// <summary>The FP state length.</summary>
    public readonly long FpLen() => FpLenValue;

    /// <inheritdoc/>
    public override readonly string ToString() => $"sysmsg.ArchState{{ fpLen {FpLenValue} }}";
}

/// <summary>The per-thread memory layout of a stub thread (Go: sysmsg_layout_*.go).</summary>
public readonly record struct ThreadMemLayout(
    ulong MemSize,
    ulong GuardSize,
    ulong PrivateStackOffset,
    ulong PrivateStackSize,
    ulong SharedStackSize,
    ulong SharedStackOffset,
    ulong MsgOffsetFromSharedStack);

/// <summary>Offsets of the exported symbols of a sighandler blob (Go: Sighandler_blob_offset____export_*).</summary>
public sealed record SighandlerOffsets(
    ulong ArchState,
    ulong ContextQueueAddr,
    ulong ContextRegion,
    ulong DeepSleepTimeout,
    ulong DisableSyscallPatching,
    ulong PageSize,
    ulong PerThreadMemSize,
    ulong RestoreRt,
    ulong Sighandler,
    ulong SpinningQueueAddr,
    ulong Start,
    ulong StubStart,
    ulong Syshandler);

/// <summary>Package-level functions and constants of sysmsg.</summary>
public static class Sysmsg
{
    /// <summary>The largest FPState that is saved; chosen to fit ThreadContext into one page.</summary>
    public const uint MaxFPStateLen = 3584;

    /// <summary>The memory allocated for one ThreadContext (64-byte and page aligned).</summary>
    public const ulong AllocatedSizeofThreadContextStruct = 4096;

    /// <summary>The amd64 per-thread layout, which has 4 KB pages only.</summary>
    public static readonly ThreadMemLayout Amd64Layout = new(8 << 12, 1 << 12, 1 << 12, 2 << 12, 4 << 12, 4 << 12, 3 << 12);

    /// <summary>The arm64 per-thread layout with 4 KB pages.</summary>
    public static readonly ThreadMemLayout Arm64Layout4K = new(8 << 12, 1 << 12, 1 << 12, 2 << 12, 4 << 12, 4 << 12, 3 << 12);

    /// <summary>The arm64 per-thread layout with 64 KB pages.</summary>
    public static readonly ThreadMemLayout Arm64Layout64K = new(5 << 16, 1 << 16, 1 << 16, 1 << 16, 2 << 16, 3 << 16, 1 << 16);

    /// <summary>The arm64 layout for a page size, or an empty layout when unsupported (Go: hostThreadMemLayout).</summary>
    public static ThreadMemLayout Arm64LayoutFor(ulong pageSize) => pageSize switch
    {
        1 << 12 => Arm64Layout4K,
        1 << 16 => Arm64Layout64K,
        _ => default,
    };

    /// <summary>The layout of the host.</summary>
    public static readonly ThreadMemLayout Layout = Gvx.Sentry.Arch.Arch.Host == Gvx.Sentry.Arch.Arch.AMD64
        ? Amd64Layout
        : Arm64LayoutFor((ulong)Environment.SystemPageSize);

    /// <summary>The size of a per-thread memory region.</summary>
    public static ulong PerThreadMemSize => Layout.MemSize;

    /// <summary>The size of the unmapped region before the signal stack.</summary>
    public static ulong GuardSize => Layout.GuardSize;

    /// <summary>The offset of the private stack.</summary>
    public static ulong PerThreadPrivateStackOffset => Layout.PrivateStackOffset;

    /// <summary>The size of the private stack.</summary>
    public static ulong PerThreadPrivateStackSize => Layout.PrivateStackSize;

    /// <summary>The size of the shared stack region, which includes the sysmsg.</summary>
    public static ulong PerThreadSharedStackSize => Layout.SharedStackSize;

    /// <summary>The offset of the shared stack region.</summary>
    public static ulong PerThreadSharedStackOffset => Layout.SharedStackOffset;

    /// <summary>The offset of the Msg structure on the thread stack.</summary>
    public static ulong MsgOffsetFromSharedStack => Layout.MsgOffsetFromSharedStack;

    /// <summary>The size of a spinning queue memory region.</summary>
    public static ulong SpinningQueueMemSize => (ulong)Environment.SystemPageSize;

    /// <summary>The address of the sysmsg structure for a stack address.</summary>
    public static ulong StackAddrToMsg(ulong sp) => sp + MsgOffsetFromSharedStack;

    /// <summary>The address of the syshandler stack for a stack address.</summary>
    public static ulong StackAddrToSyshandlerStack(ulong sp) => sp + PerThreadPrivateStackOffset + PerThreadPrivateStackSize;

    /// <summary>The start address of a stack for a sysmsg address.</summary>
    public static ulong MsgToStackAddr(ulong msg) => msg - MsgOffsetFromSharedStack;

    /// <summary>The amd64 sighandler blob offsets (Go: sighandler_amd64.go).</summary>
    public static readonly SighandlerOffsets OffsetsAmd64 = new(
        ArchState: 0x1690,
        ContextQueueAddr: 0x16b0,
        ContextRegion: 0x16a8,
        DeepSleepTimeout: 0x16b8,
        DisableSyscallPatching: 0x1680,
        PageSize: ulong.MaxValue,
        PerThreadMemSize: ulong.MaxValue,
        RestoreRt: 0x0,
        Sighandler: 0x100,
        SpinningQueueAddr: 0x16a0,
        Start: ulong.MaxValue,
        StubStart: 0x1688,
        Syshandler: 0xd98);

    /// <summary>The arm64 sighandler blob offsets (Go: sighandler_arm64.go).</summary>
    public static readonly SighandlerOffsets OffsetsArm64 = new(
        ArchState: 0xb10,
        ContextQueueAddr: 0xb30,
        ContextRegion: 0xb38,
        DeepSleepTimeout: 0xb40,
        DisableSyscallPatching: 0xb18,
        PageSize: 0xb08,
        PerThreadMemSize: 0xb00,
        RestoreRt: 0x0,
        Sighandler: 0x188,
        SpinningQueueAddr: 0xb28,
        Start: 0xcc,
        StubStart: 0xb20,
        Syshandler: 0x450);

    private static readonly Lazy<byte[]> s_blobAmd64 = new(() => Load("sighandler.built-in.amd64.bin"));
    private static readonly Lazy<byte[]> s_blobArm64 = new(() => Load("sighandler.built-in.arm64.bin"));

    /// <summary>The compiled amd64 signal handler (Go: SighandlerBlob on amd64).</summary>
    public static ReadOnlySpan<byte> SighandlerBlobAmd64 => s_blobAmd64.Value;

    /// <summary>The compiled arm64 signal handler (Go: SighandlerBlob on arm64).</summary>
    public static ReadOnlySpan<byte> SighandlerBlobArm64 => s_blobArm64.Value;

    /// <summary>The signal handler of the host architecture.</summary>
    public static ReadOnlySpan<byte> SighandlerBlob =>
        Gvx.Sentry.Arch.Arch.Host == Gvx.Sentry.Arch.Arch.AMD64 ? SighandlerBlobAmd64 : SighandlerBlobArm64;

    /// <summary>The blob offsets of the host architecture.</summary>
    public static SighandlerOffsets Offsets =>
        Gvx.Sentry.Arch.Arch.Host == Gvx.Sentry.Arch.Arch.AMD64 ? OffsetsAmd64 : OffsetsArm64;

    private static byte[] Load(string name)
    {
        using Stream s = typeof(Sysmsg).Assembly.GetManifestResourceStream(name)
            ?? throw new InvalidOperationException($"missing resource {name}");
        var b = new byte[s.Length];
        s.ReadExactly(b);
        return b;
    }

    /// <summary>Formats a signed value as Go's %x does.</summary>
    internal static string Hex(long v) => v < 0 ? "-" + ((ulong)(-v)).ToString("x") : ((ulong)v).ToString("x");

    /// <summary>
    /// Sleeps on the State futex of a ThreadContext at a host address (Go:
    /// ThreadContext.SleepOnState). EAGAIN and EINTR count as success.
    /// timeout is the address of a timespec, or 0.
    /// </summary>
    public static Errno SleepOnState(nuint stateAddr, ContextState curState, nuint timeout)
    {
        long r = Posix.Syscall6(Gvx.Host.Sysno.Futex, stateAddr, Gvx.Abi.Linux.FUTEX_WAIT, (ulong)curState, timeout, 0, 0);
        if (r >= 0)
        {
            return Errno.NOERRNO;
        }
        var e = Gvx.Host.HostErrno.FromResult(r);
        return e == Errno.EAGAIN || e == Errno.EINTR ? Errno.NOERRNO : e;
    }
}
