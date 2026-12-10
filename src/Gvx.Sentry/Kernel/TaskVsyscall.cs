// Port of the vsyscall emulation of pkg/sentry/kernel/task_syscall.go
// (doVsyscall, runVsyscallAfterPtraceEventSeccomp, doVsyscallInvoke) and
// SyscallTable.LookupEmulate of syscalls.go.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using MetricPkg = Gvx.Metric.Metric;

namespace Gvx.Sentry.Kernel;

public sealed partial class SyscallTable
{
    /// <summary>The syscall that execution at addr emulates, if any (Go: LookupEmulate).</summary>
    public bool LookupEmulate(Addr addr, out ulong sysno) => Emulate.TryGetValue(addr.Value, out sysno);
}

/// <summary>Continues a vsyscall after PTRACE_EVENT_SECCOMP (Go: runVsyscallAfterPtraceEventSeccomp).</summary>
internal sealed class RunVsyscallAfterPtraceEventSeccomp(Addr addr, ulong wantSysno, ulong caller) : TaskRunState
{
    public override TaskRunState? Execute(Task t)
    {
        if (t.Killed())
        {
            return RunInterrupt.Instance;
        }
        ulong sysno = t.Arch().SyscallNo();
        // "... the syscall may not be changed to another system call using the
        // orig_rax register. It may only be changed to -1 order [sic] to skip the
        // currently emulated call. ... The tracer MUST NOT modify rip or rsp." -
        // Documentation/prctl/seccomp_filter.txt. On Linux, changing orig_ax or ip
        // causes do_exit(SIGSYS), and changing sp is ignored.
        if ((sysno != ulong.MaxValue && sysno != wantSysno) || t.Arch().IP() != addr.Value)
        {
            t.PrepareExit(Linux.WaitStatusTerminationSignal(new Signal(Linux.SIGSYS)));
            return RunExit.Instance;
        }
        if (sysno == ulong.MaxValue)
        {
            return RunApp.Instance;
        }
        return t.DoVsyscallInvoke(sysno, t.Arch().SyscallArgs(), caller);
    }
}

public sealed partial class Task
{
    /// <summary>
    /// Emulates a vsyscall of sysno, signalled by an execution fault at addr,
    /// and returns the next run state (Go: doVsyscall).
    /// </summary>
    internal TaskRunState DoVsyscall(Addr addr, ulong sysno)
    {
        MetricPkg.WeirdnessMetric.Increment(MetricPkg.WeirdnessTypeVsyscallCount);

        // Grab the caller up front, to make sure there's a sensible stack.
        Span<byte> word = stackalloc byte[8];
        int width = (int)Arch().Width();
        Errno cerr = CopyInBytes(new Addr(Arch().Stack()), word[..width], out int n);
        if (cerr == Errno.NOERRNO && n < width)
        {
            cerr = Errno.EFAULT;
        }
        if (cerr != Errno.NOERRNO)
        {
            Log.Debugf($"{LogPrefix()}vsyscall {sysno}: error reading return address from stack: {cerr}");
            ForceSignal(new Signal(Linux.SIGSEGV), false);
            SendSignal(Signals.SignalInfoPriv(new Signal(Linux.SIGSEGV)));
            return RunApp.Instance;
        }
        ulong caller = width == 8 ? BinaryPrimitives.ReadUInt64LittleEndian(word) : BinaryPrimitives.ReadUInt32LittleEndian(word);

        // For _vsyscalls_, there is no need to translate System V calling convention
        // to syscall ABI because they both use RDI, RSI, and RDX for the first three
        // arguments and none of the vsyscalls uses more than two arguments.
        var args = Arch().SyscallArgs();
        if (SeccompState is not null && !ConsumeSeccompRestartSyscallBypass(sysno))
        {
            switch (CheckSeccompSyscall((int)sysno, args, addr))
            {
                case Linux.SECCOMP_RET_ERRNO:
                case Linux.SECCOMP_RET_TRAP:
                    Log.Debugf($"{LogPrefix()}vsyscall {sysno}, caller {caller:x}: denied by seccomp");
                    return RunApp.Instance;
                case Linux.SECCOMP_RET_ALLOW:
                    break;
                case Linux.SECCOMP_RET_TRACE:
                    Log.Debugf($"{LogPrefix()}vsyscall {sysno}, caller {caller:x}: stopping for PTRACE_EVENT_SECCOMP");
                    return new RunVsyscallAfterPtraceEventSeccomp(addr, sysno, caller);
                case Linux.SECCOMP_RET_KILL_PROCESS:
                    Log.Debugf($"{LogPrefix()}vsyscall {sysno}: killed by seccomp (process)");
                    PrepareGroupExit(Linux.WaitStatusTerminationSignal(new Signal(Linux.SIGSYS)));
                    return RunExit.Instance;
                case Linux.SECCOMP_RET_KILL_THREAD:
                    Log.Debugf($"{LogPrefix()}vsyscall {sysno}: killed by seccomp");
                    PrepareExit(Linux.WaitStatusTerminationSignal(new Signal(Linux.SIGSYS)));
                    return RunExit.Instance;
                case var r:
                    throw new InvalidOperationException($"Unknown seccomp result {r}");
            }
        }
        return DoVsyscallInvoke(sysno, args, caller);
    }

    // Runs the emulated syscall and returns to caller (Go: doVsyscallInvoke).
    internal TaskRunState DoVsyscallInvoke(ulong sysno, in SyscallArguments args, ulong caller)
    {
        Errno err = ExecuteSyscall(sysno, args, out ulong rval, out SyscallControl? ctrl);
        if (ctrl is not null)
        {
            Log.Debugf($"{LogPrefix()}vsyscall {sysno}, caller {caller:x}: syscall control");
            // Set the return value. The stack has already been adjusted.
            Arch().SetReturn(0);
        }
        else if (err == Errno.NOERRNO)
        {
            Log.Debugf($"{LogPrefix()}vsyscall {sysno}, caller {caller:x}: successfully emulated syscall");
            // Set the return value. The stack has already been adjusted.
            Arch().SetReturn(rval);
        }
        else
        {
            Log.Debugf($"{LogPrefix()}vsyscall {sysno}, caller {caller:x}: emulated syscall returned error: {err}");
            if (err == Errno.EFAULT)
            {
                ForceSignal(new Signal(Linux.SIGSEGV), false);
                SendSignal(Signals.SignalInfoPriv(new Signal(Linux.SIGSEGV)));
                // A return is not emulated in this case.
                return RunApp.Instance;
            }
            Arch().SetReturn(unchecked((ulong)-(long)ExtractErrno(err)));
        }
        Arch().SetIP(caller);
        Arch().SetStack(Arch().Stack() + Arch().Width());
        return RunApp.Instance;
    }
}
