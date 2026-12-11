// Port of the linux/arm64 parts of pkg/sentry/platform/systrap:
// subprocess_arm64.go, the register setup of detach in
// syscall_thread_arm64.go, cputicksFreq and initStubArchGlobals of
// systrap_arm64.go, filters_arm64.go, rseq_xplat_arm64.go, and
// hostarch.ESRAccessType (pkg/hostarch/hostarch_arm64.go), which the
// engine uses as sigErrorToAccessType. Go builds one architecture; the port
// keeps both, and LinuxArch picks the host one at run time.
// tests/golden/systrapa64 pins these helpers against the Go arm64 code.

using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Seccomp;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform.Systrap.Sysmsg;
using A64Registers = Gvx.Sentry.Arch.Arm64.Registers;
using Arm64Context = Gvx.Sentry.Arch.Arm64.Context64;
using LinuxAbi = Gvx.Abi.Linux;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>Host system call numbers of linux/arm64 that the engine uses.</summary>
internal static class NrArm64
{
    public const long Read = 63;
    public const long Mmap = 222;
    public const long Mprotect = 226;
    public const long Munmap = 215;
    public const long RtSigaction = 134;
    public const long RtSigprocmask = 135;
    public const long Ioctl = 29;
    public const long SchedYield = 124;
    public const long ClockNanosleep = 115;
    public const long Getpid = 172;
    public const long Clone = 220;
    public const long Exit = 93;
    public const long Wait4 = 260;
    public const long Kill = 129;
    public const long Ptrace = 117;
    public const long Getppid = 173;
    public const long Setsid = 157;
    public const long Sigaltstack = 132;
    public const long Getpriority = 141;
    public const long Setpriority = 140;
    public const long Prctl = 167;
    public const long Gettid = 178;
    public const long Futex = 98;
    public const long ExitGroup = 94;
    public const long Tgkill = 131;
    public const long Waitid = 95;
    public const long RtTgsigqueueinfo = 240;
    public const long Seccomp = 277;
    public const long Rseq = 293;
    public const long Mseal = 462;
}

/// <summary>The linux/arm64 helpers of the systrap engine.</summary>
internal static class SystrapArm64
{
    /// <summary>The size of the svc instruction (Go: initRegsRipAdjustment).</summary>
    public const ulong InitRegsRipAdjustment = 4;

    /// <summary>The RSEQ_SIG value of the C library on arm64 (Go: rseqSig).</summary>
    public const uint RseqSig = 0xd428bc00;

    /// <summary>The fallback counter frequency when CNTFRQ_EL0 reads zero (Go: typicalCNTFRQ).</summary>
    public const long TypicalCNTFRQ = 24 * 1000 * 1000;

    // Go: subprocess.go.
    private const int ERESTARTNOINTR = 513;

    // pkg/hostarch/hostarch_arm64.go.
    private const int ESR_ELx_EC_SHIFT = 26;
    private const ulong ESR_ELx_EC_MASK = 0x3FUL << ESR_ELx_EC_SHIFT;
    private const ulong ESR_ELx_EC_IABT_LOW = 0x20;
    private const ulong ESR_ELx_EC_DABT_LOW = 0x24;
    private const ulong ESR_ELx_WNR = 1 << 6;
    private const ulong ESR_ELx_CM = 1 << 8;

    /// <summary>
    /// Returns initRegs with the syscall number in x8 and up to six
    /// arguments in x0 to x5; unused argument registers are zero (Go:
    /// createSyscallRegs).
    /// </summary>
    public static A64Registers CreateSyscallRegs(in A64Registers initRegs, ulong sysno, ReadOnlySpan<ulong> args)
    {
        A64Registers regs = initRegs;
        regs.Regs[8] = sysno;
        for (int i = 0; i < 6; i++)
        {
            regs.Regs[i] = i < args.Length ? args[i] : 0;
        }
        return regs;
    }

    /// <summary>
    /// Undoes the restart of an -ERESTARTNOINTR that the host kernel takes
    /// for a return value when it delivers SIGSYS; the syscall fastpath
    /// delivers no signal (Go: updateSyscallRegs).
    /// </summary>
    public static void UpdateSyscallRegs(ref A64Registers regs, ContextState ctxState)
    {
        if (ctxState == ContextState.SyscallTrap)
        {
            return;
        }
        // The kernel compares the low 32 bits only.
        if ((int)regs.Regs[8] >= 0 && (int)regs.Regs[0] == -ERESTARTNOINTR)
        {
            regs.Pc += Arm64Context.SyscallWidth;
        }
    }

    /// <summary>Extracts the return value of a system call from x0 (Go: syscallReturnValue).</summary>
    public static Errno SyscallReturnValue(in A64Registers regs, out ulong rval)
    {
        long r = (long)regs.Regs[0];
        if (r < 0)
        {
            rval = 0;
            return (Errno)(ulong)-r;
        }
        rval = (ulong)r;
        return Errno.NOERRNO;
    }

    /// <summary>Formats the registers for a panic message (Go: dumpRegs).</summary>
    public static string DumpRegs(in A64Registers regs)
    {
        var m = new StringBuilder();
        m.Append("Registers:\n");
        for (int i = 0; i < 31; i++)
        {
            Line(m, "Regs[" + i.ToString(CultureInfo.InvariantCulture) + "]\t", regs.Regs[i]);
        }
        Line(m, "Sp\t", regs.Sp);
        Line(m, "Pc\t", regs.Pc);
        Line(m, "Pstate\t", regs.Pstate);
        return m.ToString();
    }

    private static void Line(StringBuilder m, string name, ulong v) =>
        m.Append('\t').Append(name).Append(" = ").Append(v.ToString("x16", CultureInfo.InvariantCulture)).Append('\n');

    /// <summary>Moves the PC back onto the svc instruction of the stub (Go: adjustInitRegsRip).</summary>
    public static void AdjustInitRegsRip(ref A64Registers initRegs) => initRegs.Pc -= InitRegsRipAdjustment;

    /// <summary>Sets x9 to _NEW_STUB, which makes the stub clone itself (Go: initChildProcessPPID).</summary>
    public static void InitChildProcessPPID(ref A64Registers initRegs) => initRegs.Regs[9] = LinuxStub.NewStub;

    /// <summary>Does nothing: arm64 has no vsyscall emulation (Go: maybePatchSignalInfo).</summary>
    public static bool MaybePatchSignalInfo(ref A64Registers regs, ref SignalInfo signalInfo) => false;

    /// <summary>The access of a fault from its exception syndrome (Go: sigErrorToAccessType, hostarch.ESRAccessType).</summary>
    public static AccessType SigErrorToAccessType(ulong code)
    {
        switch ((code & ESR_ELx_EC_MASK) >> ESR_ELx_EC_SHIFT)
        {
            case ESR_ELx_EC_IABT_LOW:
                return AccessType.ExecuteOnly;
            case ESR_ELx_EC_DABT_LOW:
                // Cache maintenance and address translation faults set WnR.
                return (code & (ESR_ELx_WNR | ESR_ELx_CM)) == ESR_ELx_WNR ? AccessType.WriteOnly : AccessType.ReadOnly;
            default:
                return AccessType.NoAccess;
        }
    }

    /// <summary>
    /// The registers with which detach starts the request loop of a syscall
    /// thread: x12 the message, x13 the next state, x19 the stub message, x9
    /// the loop, and the PC past the svc (Go: syscallThread.detach).
    /// </summary>
    public static A64Registers DetachRegs(in A64Registers initRegs, ulong stubAddr, uint state, bool seccompLoop, ulong stubMessageOff)
    {
        A64Registers regs = initRegs;
        regs.Sp = 0;
        regs.Regs[12] = stubAddr;
        regs.Regs[13] = state + 1;
        regs.Regs[19] = stubAddr + stubMessageOff;
        regs.Regs[9] = seccompLoop ? LinuxStub.RunSeccompLoop : LinuxStub.RunSyscallLoop;
        // Skip the syscall instruction.
        regs.Pc += Arm64Context.SyscallWidth;
        return regs;
    }

    /// <summary>The frequency of the counter that cputicks reads, from CNTFRQ_EL0 (Go: cputicksFreq).</summary>
    public static ulong CputicksFreq(long cntfrq) => cntfrq > 0 ? (ulong)cntfrq : TypicalCNTFRQ;

    /// <summary>The syscalls that only the platform makes on arm64 (Go: archSyscallFilters).</summary>
    public static SyscallRules ArchSyscallFilters() => new(new Dictionary<ulong, ISyscallRule>
    {
        [NrArm64.Ptrace] = new Or(
            new PerArg(new EqualTo(LinuxAbi.PTRACE_GETREGSET), new AnyValue(), new EqualTo(LinuxAbi.NT_ARM_TLS)),
            new PerArg(new EqualTo(LinuxAbi.PTRACE_SETREGSET), new AnyValue(), new EqualTo(LinuxAbi.NT_ARM_TLS))),
    });

    /// <summary>The hottest syscalls of the platform on arm64: none (Go: hottestSyscalls).</summary>
    public static ulong[]? HottestSyscalls() => null;
}

/// <summary>
/// The trap table state of an address space on arm64, where syscall patching
/// is not supported: every operation does nothing (Go: usertrap.State of
/// usertrap_arm64.go).
/// </summary>
public sealed class UsertrapStateArm64 : IUsertrapState
{
    /// <summary>The largest size of a trap table (Go: TrapTableSize).</summary>
    public static ulong TrapTableSize() => Usertrap.Usertrap.TrapTableSizeArm64();

    /// <inheritdoc/>
    public bool Disabled() => true;

    /// <inheritdoc/>
    public void Disable()
    {
    }

    /// <inheritdoc/>
    public Exception? PatchSyscall(Gvx.IContext ctx, Gvx.Sentry.Arch.IArchContext ac, IMemoryManager mm) => null;

    /// <inheritdoc/>
    public Exception? HandleFault(Gvx.IContext ctx, Gvx.Sentry.Arch.IArchContext ac, IMemoryManager mm) => null;

    /// <inheritdoc/>
    public Addr RewindPC(Gvx.IContext ctx, Addr ip, IMemoryManager mm, out Exception? err)
    {
        err = null;
        return ip;
    }

    /// <inheritdoc/>
    public Exception? UnpatchSyscalls(Gvx.IContext ctx, IMemoryManager mm) => null;

    /// <inheritdoc/>
    public void PreFork()
    {
    }

    /// <inheritdoc/>
    public void PostFork()
    {
    }
}
