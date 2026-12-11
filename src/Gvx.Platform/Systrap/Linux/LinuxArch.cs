// The architecture switch of the Linux engine of
// pkg/sentry/platform/systrap. Go builds subprocess_amd64.go or
// subprocess_arm64.go (and the other per-architecture files) into one
// binary; the port carries both and picks the host one at run time, as
// Gvx.Sentry.Arch, ring0, and whpx do. HostRegs holds arch.Registers of
// either architecture, the type of the stub thread registers in Go.

using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Sentry.Platform.Systrap.Sysmsg;
using A64Registers = Gvx.Sentry.Arch.Arm64.Registers;
using Amd64Regs = Gvx.Abi.Amd64.PtraceRegs;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>The words of <see cref="HostRegs"/>: room for the larger arm64 register set.</summary>
[InlineArray(35)]
internal struct HostRegsWords
{
    private ulong _e0;
}

/// <summary>
/// The registers of a stub thread on the host architecture (Go:
/// arch.Registers): amd64 PtraceRegs, or arm64 PtraceRegs followed by
/// TPIDR_EL0.
/// </summary>
internal struct HostRegs
{
    /// <summary>The size of the amd64 PtraceRegs.</summary>
    public const int Amd64Size = 216;

    /// <summary>The size of the arm64 PtraceRegs, the NT_PRSTATUS register set.</summary>
    public const int Arm64PtraceSize = 272;

    private HostRegsWords _words;

    /// <summary>The bytes of the register set.</summary>
    [UnscopedRef]
    public Span<byte> Bytes => MemoryMarshal.AsBytes((Span<ulong>)_words);

    /// <summary>The bytes that NT_PRSTATUS transfers on the host.</summary>
    [UnscopedRef]
    public Span<byte> PrstatusBytes => Bytes[..(LinuxArch.IsArm64 ? Arm64PtraceSize : Amd64Size)];

    /// <summary>The read-only bytes that NT_PRSTATUS transfers on the host.</summary>
    [UnscopedRef]
    public readonly ReadOnlySpan<byte> PrstatusBytesR => MemoryMarshal.AsBytes((ReadOnlySpan<ulong>)_words)[..(LinuxArch.IsArm64 ? Arm64PtraceSize : Amd64Size)];

    /// <summary>The amd64 view.</summary>
    [UnscopedRef]
    public ref Amd64Regs Amd64 => ref MemoryMarshal.AsRef<Amd64Regs>(Bytes);

    /// <summary>The arm64 view.</summary>
    [UnscopedRef]
    public ref A64Registers Arm64 => ref MemoryMarshal.AsRef<A64Registers>(Bytes);

    /// <summary>The read-only amd64 view.</summary>
    [UnscopedRef]
    public readonly ref readonly Amd64Regs Amd64R => ref MemoryMarshal.AsRef<Amd64Regs>(MemoryMarshal.AsBytes((ReadOnlySpan<ulong>)_words));

    /// <summary>The read-only arm64 view.</summary>
    [UnscopedRef]
    public readonly ref readonly A64Registers Arm64R => ref MemoryMarshal.AsRef<A64Registers>(MemoryMarshal.AsBytes((ReadOnlySpan<ulong>)_words));
}

/// <summary>The per-architecture helpers of the engine, for the host architecture.</summary>
internal static class LinuxArch
{
    /// <summary>Whether the host is arm64; the engine supports amd64 and arm64.</summary>
    public static readonly bool IsArm64 = Gvx.Sentry.Arch.Arch.Host == Gvx.Sentry.Arch.Arch.ARM64;

    /// <summary>The size of the syscall instruction of the stub (Go: arch.SyscallWidth).</summary>
    public static ulong SyscallWidth => IsArm64 ? 4UL : 2UL;

    /// <summary>Go: createSyscallRegs.</summary>
    public static HostRegs CreateSyscallRegs(in HostRegs initRegs, ulong sysno, ReadOnlySpan<ulong> args)
    {
        HostRegs regs = initRegs;
        if (IsArm64)
        {
            regs.Arm64 = SystrapArm64.CreateSyscallRegs(in initRegs.Arm64R, sysno, args);
        }
        else
        {
            regs.Amd64 = StubThread.CreateSyscallRegs(in initRegs.Amd64R, sysno, args);
        }
        return regs;
    }

    /// <summary>Go: syscallReturnValue.</summary>
    public static Errno SyscallReturnValue(in HostRegs regs, out ulong rval) =>
        IsArm64
            ? SystrapArm64.SyscallReturnValue(in regs.Arm64R, out rval)
            : StubThread.SyscallReturnValue(in regs.Amd64R, out rval);

    /// <summary>Go: dumpRegs.</summary>
    public static string DumpRegs(in HostRegs regs) =>
        IsArm64
            ? SystrapArm64.DumpRegs(in regs.Arm64R)
            : Ptrace.Amd64.DumpRegs(in regs.Amd64R);

    /// <summary>Go: adjustInitRegsRip, followed by the zero stack of grabInitRegs.</summary>
    public static void AdjustInitRegs(ref HostRegs regs)
    {
        if (IsArm64)
        {
            SystrapArm64.AdjustInitRegsRip(ref regs.Arm64);
            regs.Arm64.Sp = 0;
        }
        else
        {
            regs.Amd64.Rip -= StubThread.InitRegsRipAdjustment;
            regs.Amd64.Rsp = 0;
        }
    }

    /// <summary>Go: initChildProcessPPID.</summary>
    public static void InitChildProcessPPID(ref HostRegs regs)
    {
        if (IsArm64)
        {
            SystrapArm64.InitChildProcessPPID(ref regs.Arm64);
        }
        else
        {
            regs.Amd64.Rbx = LinuxStub.NewStub;
        }
    }

    /// <summary>The registers of detach (Go: syscallThread.detach).</summary>
    public static HostRegs DetachRegs(in HostRegs initRegs, ulong stubAddr, uint state, bool seccompLoop)
    {
        HostRegs regs = initRegs;
        if (IsArm64)
        {
            regs.Arm64 = SystrapArm64.DetachRegs(in initRegs.Arm64R, stubAddr, state, seccompLoop, LinuxStub.SyscallStubMessageOff);
            return regs;
        }
        ref Amd64Regs r = ref regs.Amd64;
        r.Rsp = 0;
        r.R12 = stubAddr;
        r.R13 = state + 1;
        r.Rbx = seccompLoop ? LinuxStub.RunSeccompLoop : LinuxStub.RunSyscallLoop;
        // Skip the syscall instruction.
        r.Rip += 2;
        return regs;
    }

    /// <summary>The registers that start a sysmsg thread in its handler (Go: setArchSpecificRegs).</summary>
    public static HostRegs SysmsgThreadRegs(in HostRegs sysmsgInitRegs, ulong msgSelf)
    {
        var regs = default(HostRegs);
        if (!IsArm64)
        {
            // Go: resetSysemuRegs, then the GS base, which is set only here.
            ref readonly Amd64Regs init = ref sysmsgInitRegs.Amd64R;
            ref Amd64Regs r = ref regs.Amd64;
            r.Cs = init.Cs;
            r.Ss = init.Ss;
            r.Ds = init.Ds;
            r.Es = init.Es;
            r.Fs = init.Fs;
            r.Gs = init.Gs;
            r.Gs_base = msgSelf;
        }
        return regs;
    }

    /// <summary>The access of a fault from the signal error code (Go: sigErrorToAccessType).</summary>
    public static AccessType SigErrorToAccessType(ulong sigError) =>
        IsArm64 ? SystrapArm64.SigErrorToAccessType(sigError) : Subprocess.SigErrorToAccessTypeAmd64(sigError);
}
