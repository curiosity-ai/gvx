// Port of the register helpers of pkg/sentry/platform/ptrace:
// subprocess_amd64.go, subprocess_arm64.go, ptrace_amd64.go, and
// ptrace_arm64.go. Go builds one architecture; the port keeps both, and the
// engine uses the host one.

using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Sentry.Arch;
using Amd64Regs = Gvx.Abi.Amd64.PtraceRegs;
using Arm64Context = Gvx.Sentry.Arch.Arm64.Context64;
using Arm64Regs = Gvx.Sentry.Arch.Arm64.Registers;
using LinuxAbi = Gvx.Abi.Linux;

namespace Gvx.Sentry.Platform.Ptrace;

/// <summary>Linux restart errnos that only ptrace syscall-exit tracing reveals.</summary>
public static class RestartErrno
{
    public const ulong ERESTARTSYS = 512;
    public const ulong ERESTARTNOINTR = 513;
    public const ulong ERESTARTNOHAND = 514;
    public const ulong ERESTART_RESTARTBLOCK = 516;
}

/// <summary>The amd64 register helpers (Go: subprocess_amd64.go and ptrace_amd64.go).</summary>
public static class Amd64
{
    /// <summary>The size of the syscall instruction.</summary>
    public const ulong InitRegsRipAdjustment = 2;

    /// <summary>The x86 trap flag (Go: arch.X86TrapFlag).</summary>
    private const ulong X86TrapFlag = 1UL << 8;

    /// <summary>Copies the segment registers of the stub's initial registers into regs before PTRACE_SYSEMU.</summary>
    public static void ResetSysemuRegs(ref Amd64Regs regs, in Amd64Regs initRegs)
    {
        regs.Cs = initRegs.Cs;
        regs.Ss = initRegs.Ss;
        regs.Ds = initRegs.Ds;
        regs.Es = initRegs.Es;
        regs.Fs = initRegs.Fs;
        regs.Gs = initRegs.Gs;
    }

    /// <summary>Returns initRegs with the syscall number and up to six arguments set.</summary>
    public static Amd64Regs CreateSyscallRegs(in Amd64Regs initRegs, ulong sysno, ReadOnlySpan<SyscallArgument> args)
    {
        Amd64Regs regs = initRegs;
        regs.Rax = sysno;
        if (args.Length >= 1)
        {
            regs.Rdi = args[0].Uint64();
        }
        if (args.Length >= 2)
        {
            regs.Rsi = args[1].Uint64();
        }
        if (args.Length >= 3)
        {
            regs.Rdx = args[2].Uint64();
        }
        if (args.Length >= 4)
        {
            regs.R10 = args[3].Uint64();
        }
        if (args.Length >= 5)
        {
            regs.R8 = args[4].Uint64();
        }
        if (args.Length >= 6)
        {
            regs.R9 = args[5].Uint64();
        }
        return regs;
    }

    /// <summary>Reports whether the trap flag is set.</summary>
    public static bool IsSingleStepping(in Amd64Regs regs) => (regs.Eflags & X86TrapFlag) != 0;

    /// <summary>Restores rax after sysemu: ptrace shows -ENOSYS there on syscall-enter-stop.</summary>
    public static void UpdateSyscallRegs(ref Amd64Regs regs) => regs.Rax = regs.Orig_rax;

    /// <summary>
    /// Returns the syscall result in rax. A negative value sets errno to
    /// its negation and returns 0; otherwise errno is 0.
    /// </summary>
    public static ulong SyscallReturnValue(in Amd64Regs regs, out ulong errno)
    {
        long rval = (long)regs.Rax;
        if (rval < 0)
        {
            errno = (ulong)-rval;
            return 0;
        }
        errno = 0;
        return (ulong)rval;
    }

    /// <summary>Formats the registers for a panic message.</summary>
    public static string DumpRegs(in Amd64Regs regs)
    {
        var m = new StringBuilder();
        m.Append("Registers:\n");
        Line(m, "R15\t", regs.R15);
        Line(m, "R14\t", regs.R14);
        Line(m, "R13\t", regs.R13);
        Line(m, "R12\t", regs.R12);
        Line(m, "Rbp\t", regs.Rbp);
        Line(m, "Rbx\t", regs.Rbx);
        Line(m, "R11\t", regs.R11);
        Line(m, "R10\t", regs.R10);
        Line(m, "R9\t", regs.R9);
        Line(m, "R8\t", regs.R8);
        Line(m, "Rax\t", regs.Rax);
        Line(m, "Rcx\t", regs.Rcx);
        Line(m, "Rdx\t", regs.Rdx);
        Line(m, "Rsi\t", regs.Rsi);
        Line(m, "Rdi\t", regs.Rdi);
        Line(m, "Orig_rax", regs.Orig_rax);
        Line(m, "Rip\t", regs.Rip);
        Line(m, "Cs\t", regs.Cs);
        Line(m, "Eflags\t", regs.Eflags);
        Line(m, "Rsp\t", regs.Rsp);
        Line(m, "Ss\t", regs.Ss);
        Line(m, "Fs_base\t", regs.Fs_base);
        Line(m, "Gs_base\t", regs.Gs_base);
        Line(m, "Ds\t", regs.Ds);
        Line(m, "Es\t", regs.Es);
        Line(m, "Fs\t", regs.Fs);
        Line(m, "Gs\t", regs.Gs);
        return m.ToString();
    }

    internal static void Line(StringBuilder m, string name, ulong v) =>
        m.Append('\t').Append(name).Append(" = ").Append(v.ToString("x16", CultureInfo.InvariantCulture)).Append('\n');

    /// <summary>Moves the instruction pointer back onto the stub's syscall instruction.</summary>
    public static void AdjustInitRegsRip(ref Amd64Regs initRegs) => initRegs.Rip -= InitRegsRipAdjustment;

    /// <summary>Passes the expected parent pid to a new stub process in R15, and sets Rbx to 1.</summary>
    public static void InitChildProcessPPID(ref Amd64Regs initRegs, int ppid)
    {
        initRegs.R15 = (ulong)(long)ppid;
        // Rbx has to be set to 1 when creating stub process.
        initRegs.Rbx = 1;
    }

    /// <summary>
    /// Turns a SIGSYS from the vsyscall filter into a SIGSEGV at the call
    /// address, and unwinds the emulated call. Call only for signals from the kernel.
    /// </summary>
    public static void PatchSignalInfo(ref Amd64Regs regs, ref SignalInfo signalInfo)
    {
        if (signalInfo.Signo == (int)LinuxAbi.SIGSYS)
        {
            signalInfo.Signo = (int)LinuxAbi.SIGSEGV;
            regs.Rip = signalInfo.Addr();
            regs.Rsp -= 8;
        }
    }

    /// <summary>The stack pointer.</summary>
    public static ulong StackPointer(in Amd64Regs regs) => regs.Rsp;
}

/// <summary>The arm64 register helpers (Go: subprocess_arm64.go and ptrace_arm64.go).</summary>
public static class Arm64
{
    /// <summary>The size of the svc instruction.</summary>
    public const ulong InitRegsRipAdjustment = 4;

    /// <summary>Does nothing: arm64 has no segment registers to reset.</summary>
    public static void ResetSysemuRegs(ref Arm64Regs regs, in Arm64Regs initRegs)
    {
    }

    /// <summary>Returns initRegs with the syscall number in x8 and up to six arguments in x0 to x5.</summary>
    public static Arm64Regs CreateSyscallRegs(in Arm64Regs initRegs, ulong sysno, ReadOnlySpan<SyscallArgument> args)
    {
        Arm64Regs regs = initRegs;
        regs.Regs[8] = sysno;
        for (int i = 0; i < 6 && i < args.Length; i++)
        {
            regs.Regs[i] = args[i].Uint64();
        }
        return regs;
    }

    /// <summary>Reports whether PSTATE.SS is set.</summary>
    public static bool IsSingleStepping(in Arm64Regs regs) => (regs.Pstate & Arm64Context.ARMTrapFlag) != 0;

    /// <summary>
    /// Undoes the PC rewind that the kernel makes when x0 holds a restart
    /// errno at a sysemu stop. The kernel compares the low 32 bits only.
    /// </summary>
    public static void UpdateSyscallRegs(ref Arm64Regs regs)
    {
        if ((int)regs.Regs[8] >= 0)
        {
            switch ((int)regs.Regs[0])
            {
                case -(int)RestartErrno.ERESTARTSYS:
                case -(int)RestartErrno.ERESTARTNOINTR:
                case -(int)RestartErrno.ERESTARTNOHAND:
                case -(int)RestartErrno.ERESTART_RESTARTBLOCK:
                    regs.Pc += Arm64Context.SyscallWidth;
                    break;
            }
        }
    }

    /// <summary>
    /// Returns the syscall result in x0. A negative value sets errno to its
    /// negation and returns 0; otherwise errno is 0.
    /// </summary>
    public static ulong SyscallReturnValue(in Arm64Regs regs, out ulong errno)
    {
        long rval = (long)regs.Regs[0];
        if (rval < 0)
        {
            errno = (ulong)-rval;
            return 0;
        }
        errno = 0;
        return (ulong)rval;
    }

    /// <summary>Formats the registers for a panic message.</summary>
    public static string DumpRegs(in Arm64Regs regs)
    {
        var m = new StringBuilder();
        m.Append("Registers:\n");
        for (int i = 0; i < 31; i++)
        {
            Amd64.Line(m, "Regs[" + i.ToString(CultureInfo.InvariantCulture) + "]\t", regs.Regs[i]);
        }
        Amd64.Line(m, "Sp\t", regs.Sp);
        Amd64.Line(m, "Pc\t", regs.Pc);
        Amd64.Line(m, "Pstate\t", regs.Pstate);
        return m.ToString();
    }

    /// <summary>Moves the program counter back onto the stub's svc instruction.</summary>
    public static void AdjustInitRegsRip(ref Arm64Regs initRegs) => initRegs.Pc -= InitRegsRipAdjustment;

    /// <summary>Passes the expected parent pid to a new stub process in x7, and sets x9 to 1.</summary>
    public static void InitChildProcessPPID(ref Arm64Regs initRegs, int ppid)
    {
        initRegs.Regs[7] = (ulong)(long)ppid;
        // R9 has to be set to 1 when creating stub process.
        initRegs.Regs[9] = 1;
    }

    /// <summary>Turns a SIGSYS into a SIGSEGV at the call address, as on amd64.</summary>
    public static void PatchSignalInfo(ref Arm64Regs regs, ref SignalInfo signalInfo)
    {
        if (signalInfo.Signo == (int)LinuxAbi.SIGSYS)
        {
            signalInfo.Signo = (int)LinuxAbi.SIGSEGV;
            regs.Pc = signalInfo.Addr();
            regs.Sp -= 8;
        }
    }

    /// <summary>The stack pointer.</summary>
    public static ulong StackPointer(in Arm64Regs regs) => regs.Sp;
}

/// <summary>
/// A wait4 status as Go's unix.WaitStatus decodes it. Unlike
/// <see cref="WaitStatus"/>, the accessors return -1 when they do not apply.
/// </summary>
public readonly record struct HostWaitStatus(uint Value)
{
    private const int SIGTRAP = 5;

    public bool Exited() => (Value & 0x7f) == 0;

    public int ExitStatus() => Exited() ? (int)((Value >> 8) & 0xff) : -1;

    public bool Signaled() => (Value & 0x7f) != 0x7f && (Value & 0x7f) != 0;

    public int Signal() => Signaled() ? (int)(Value & 0x7f) : -1;

    public bool Stopped() => (Value & 0xff) == 0x7f;

    public int StopSignal() => Stopped() ? (int)((Value >> 8) & 0xff) : -1;

    public bool Continued() => Value == 0xffff;

    public int TrapCause() => StopSignal() != SIGTRAP ? -1 : (int)(Value >> 16);

    /// <summary>Formats like Go's %v of the uint32.</summary>
    public override string ToString() => Value.ToString(CultureInfo.InvariantCulture);
}
