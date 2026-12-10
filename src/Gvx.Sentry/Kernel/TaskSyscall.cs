// Port of pkg/sentry/kernel/task_syscall.go and syscalls.go. Runtime/trace
// regions are not ported; vsyscall emulation is in TaskVsyscall.cs.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using OS = Gvx.Abi.OS;

namespace Gvx.Sentry.Kernel;

/// <summary>Restarts an interrupted syscall through restart_syscall(2) (Go: SyscallRestartBlock).</summary>
public interface ISyscallRestartBlock
{
    Errno Restart(Task t, out ulong rval);
}

/// <summary>How a syscall continues (Go: SyscallControl).</summary>
public sealed class SyscallControl(TaskRunState? next, bool ignoreReturn)
{
    internal readonly TaskRunState? Next = next;
    internal readonly bool IgnoreReturn = ignoreReturn;

    /// <summary>Exits the task (Go: CtrlDoExit).</summary>
    public static readonly SyscallControl CtrlDoExit = new(RunExit.Instance, true);

    // Resumes without touching the return register (Go: ctrlResume).
    internal static readonly SyscallControl CtrlResume = new(null, true);

    // Checks for stops, then invokes the syscall again (Go:
    // ctrlStopAndReinvokeSyscall); used by the external hook before a syscall.
    internal static readonly SyscallControl CtrlStopAndReinvokeSyscall = new(RunSyscallReinvoke.Instance, true);
}

/// <summary>A syscall implementation (Go: SyscallFn).</summary>
public delegate Errno SyscallFn(Task t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl);

/// <summary>The handler of unknown syscalls (Go: MissingFn).</summary>
public delegate Errno MissingFn(Task t, ulong sysno, in SyscallArguments args, out ulong rval);

/// <summary>The level of support of a syscall (Go: SyscallSupportLevel).</summary>
public enum SyscallSupportLevel
{
    SupportUndocumented = 0,
    SupportUnimplemented = 1,
    SupportPartial = 2,
    SupportFull = 3,
}

/// <summary>A syscall table entry (Go: Syscall).</summary>
public sealed class Syscall
{
    public string Name = "";
    public SyscallFn? Fn;
    public SyscallSupportLevel SupportLevel;
    public string Note = "";
    public string[]? URLs;

    /// <summary>Converts the arguments to a proto for seccheck sinks, or null (Go: PointCallback).</summary>
    public SyscallToProto? PointCallback;
}

/// <summary>The syscalls of an OS and architecture (Go: SyscallTable).</summary>
public sealed partial class SyscallTable
{
    // Go: sentry.MaxSyscallNum.
    private const ulong MaxSyscallNum = SyscallFilter.MaxSyscallNum;

    private static readonly List<SyscallTable> s_tables = [];
    private static readonly Lock s_mu = new();

    public OS OS;
    public Arch.Arch Arch;
    public uint AuditNumber;
    public Dictionary<ulong, Syscall> Table = [];

    /// <summary>Addresses whose execution emulates a syscall (vsyscall).</summary>
    public Dictionary<ulong, ulong> Emulate = [];
    public MissingFn? Missing;

    /// <summary>Traces this table (Go: Stracer).</summary>
    public IStracer? Stracer;

    /// <summary>The strace and seccheck enable bits (Go: FeatureEnable).</summary>
    public readonly SyscallFlagsTable FeatureEnable = new();

    /// <summary>Handles an external callback (Go: External).</summary>
    public Action<Kernel>? External;

    /// <summary>Gates External before a syscall runs; null allows it (Go: ExternalFilterBefore).</summary>
    public Func<Task, ulong, SyscallArguments, bool>? ExternalFilterBefore;

    /// <summary>Gates External after a syscall runs; null allows it (Go: ExternalFilterAfter).</summary>
    public Func<Task, ulong, SyscallArguments, bool>? ExternalFilterAfter;

    private readonly SyscallFn?[] _lookup = new SyscallFn?[MaxSyscallNum + 1];

    private readonly SyscallToProto?[] _pointCallbacks = new SyscallToProto?[MaxSyscallNum + 1];

    /// <summary>A snapshot of the registered tables (Go: SyscallTables).</summary>
    public static SyscallTable[] SyscallTables()
    {
        lock (s_mu)
        {
            return [.. s_tables];
        }
    }

    /// <summary>Looks up a registered table (Go: LookupSyscallTable).</summary>
    public static SyscallTable? Lookup(OS os, Arch.Arch a)
    {
        lock (s_mu)
        {
            foreach (var s in s_tables)
            {
                if (s.OS == os && s.Arch == a)
                {
                    return s;
                }
            }
            return null;
        }
    }

    /// <summary>Registers a table (Go: RegisterSyscallTable).</summary>
    public static void Register(SyscallTable s)
    {
        lock (s_mu)
        {
            foreach (var num in s.Table.Keys)
            {
                if (num > MaxSyscallNum)
                {
                    throw new InvalidOperationException($"SyscallTable contains too large syscall number {num}");
                }
            }
            foreach (var t in s_tables)
            {
                if (t.OS == s.OS && t.Arch == s.Arch)
                {
                    throw new InvalidOperationException($"Duplicate SyscallTable registered for OS {s.OS} Arch {s.Arch}");
                }
            }
            s_tables.Add(s);
        }
        s.Init();
    }

    /// <summary>Builds the lookup array (Go: Init).</summary>
    public void Init()
    {
        foreach (var (num, sc) in Table)
        {
            _lookup[num] = sc.Fn;
            _pointCallbacks[num] = sc.PointCallback;
        }
        FeatureEnable.Init(Table);
    }

    /// <summary>The seccheck callback of sysno, or null (Go: LookupSyscallToProto).</summary>
    public SyscallToProto? LookupSyscallToProto(ulong sysno) => sysno <= MaxSyscallNum ? _pointCallbacks[sysno] : null;

    /// <summary>The number of the syscall named name (Go: LookupNo).</summary>
    public bool LookupNo(string name, out ulong sysno)
    {
        foreach (var (num, sc) in Table)
        {
            if (sc.Name == name)
            {
                sysno = num;
                return true;
            }
        }
        sysno = 0;
        return false;
    }

    /// <summary>The implementation of sysno, or null (Go: Lookup).</summary>
    public SyscallFn? Lookup(ulong sysno) => sysno <= MaxSyscallNum ? _lookup[sysno] : null;

    /// <summary>The name of sysno (Go: LookupName).</summary>
    public string LookupName(ulong sysno) => Table.TryGetValue(sysno, out var sc) ? sc.Name : $"sys_{sysno}";
}

/// <summary>Returns to application code after a syscall (Go: runSyscallExit).</summary>
internal sealed class RunSyscallExit : TaskRunState
{
    public static readonly RunSyscallExit Instance = new();

    public override TaskRunState? Execute(Task t)
    {
        t.PtraceSyscallExit();
        return RunApp.Instance;
    }
}

/// <summary>Continues a syscall after a syscall-enter-stop (Go: runSyscallAfterSyscallEnterStop).</summary>
internal sealed class RunSyscallAfterSyscallEnterStop : TaskRunState
{
    public static readonly RunSyscallAfterSyscallEnterStop Instance = new();

    public override TaskRunState? Execute(Task t)
    {
        t.SendPtraceCodeSignal();
        if (t.Killed())
        {
            return RunInterrupt.Instance;
        }
        ulong sysno = t.Arch().SyscallNo();
        if (sysno == ulong.MaxValue)
        {
            return RunSyscallExit.Instance;
        }
        return t.DoSyscallInvoke(sysno, t.Arch().SyscallArgs());
    }
}

/// <summary>Finishes a PTRACE_SYSEMU stop (Go: runSyscallAfterSysemuStop).</summary>
internal sealed class RunSyscallAfterSysemuStop : TaskRunState
{
    public static readonly RunSyscallAfterSysemuStop Instance = new();

    public override TaskRunState? Execute(Task t)
    {
        t.SendPtraceCodeSignal();
        if (t.Killed())
        {
            return RunInterrupt.Instance;
        }
        return RunSyscallExit.Instance.Execute(t);
    }
}

/// <summary>Continues a syscall after PTRACE_EVENT_SECCOMP (Go: runSyscallAfterPtraceEventSeccomp).</summary>
internal sealed class RunSyscallAfterPtraceEventSeccomp : TaskRunState
{
    public static readonly RunSyscallAfterPtraceEventSeccomp Instance = new();

    public override TaskRunState? Execute(Task t)
    {
        if (t.Killed())
        {
            // "[S]yscall-exit-stop is not generated prior to death by SIGKILL." - ptrace(2)
            return RunInterrupt.Instance;
        }
        ulong sysno = t.Arch().SyscallNo();
        // "The tracer can skip the system call by changing the syscall number
        // to -1." - Documentation/prctl/seccomp_filter.txt
        if (sysno == ulong.MaxValue)
        {
            return RunSyscallExit.Instance.Execute(t);
        }
        return t.DoSyscallEnter(sysno, t.Arch().SyscallArgs());
    }
}

/// <summary>Reinvokes the current syscall (Go: runSyscallReinvoke).</summary>
internal sealed class RunSyscallReinvoke : TaskRunState
{
    public static readonly RunSyscallReinvoke Instance = new();

    public override TaskRunState? Execute(Task t)
    {
        if (t.Killed())
        {
            return RunInterrupt.Instance;
        }
        return t.DoSyscallInvoke(t.Arch().SyscallNo(), t.Arch().SyscallArgs());
    }
}

public sealed partial class Task
{
    // Sends the signal the tracer injected at a syscall stop, if any.
    internal void SendPtraceCodeSignal()
    {
        var sig = new Signal(PtraceCode);
        if (sig.IsValid())
        {
            lock (Tg.SignalHandlersField.Mu)
            {
                SendForcedSignalLocked(Signals.SignalInfoPriv(sig), false);
            }
        }
    }

    internal Errno ExecuteSyscall(ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        var s = SyscallTable()!;
        // One load and branch: strace and seccheck are rare.
        if ((s.FeatureEnable.Word(sysno) & ~SyscallFlags.SyscallPresent) != 0)
        {
            return ExecuteSyscallTraced(s, sysno, args, out rval, out ctrl);
        }
        var fn = s.Lookup(sysno);
        if (fn is not null)
        {
            return fn(this, sysno, args, out rval, out ctrl);
        }
        ctrl = null;
        return s.Missing!(this, sysno, args, out rval);
    }

    // Go: invokeExternal. Stops the task and runs the table's External hook
    // on another thread, which ends the stop when the hook returns.
    private void InvokeExternal()
    {
        BeginExternalStop();
        var t = new Thread(() =>
        {
            try
            {
                SyscallTable()!.External!(Kernel());
            }
            finally
            {
                EndExternalStop();
            }
        })
        { IsBackground = true, Name = "syscall-external" };
        t.Start();
    }

    // The part of Go's executeSyscall that runs when a strace, seccheck, or
    // external hook bit is set for sysno.
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private Errno ExecuteSyscallTraced(SyscallTable s, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        uint fe = s.FeatureEnable.Word(sysno);
        object? straceContext = null;
        if ((fe & SyscallFlags.StraceEnableBits) != 0)
        {
            straceContext = s.Stracer!.SyscallEnter(this, sysno, args, fe);
        }
        SeccheckSyscallEnter(s, fe, sysno, args);

        Errno err;
        if ((fe & SyscallFlags.ExternalBeforeEnable) != 0 && (s.ExternalFilterBefore is null || s.ExternalFilterBefore(this, sysno, args)))
        {
            InvokeExternal();
            // Check for stops, then invoke the syscall again.
            rval = 0;
            err = Errno.NOERRNO;
            ctrl = SyscallControl.CtrlStopAndReinvokeSyscall;
        }
        else
        {
            var fn = s.Lookup(sysno);
            if (fn is not null)
            {
                err = fn(this, sysno, args, out rval, out ctrl);
            }
            else
            {
                ctrl = null;
                err = s.Missing!(this, sysno, args, out rval);
            }
        }

        if ((fe & SyscallFlags.ExternalAfterEnable) != 0 && (s.ExternalFilterAfter is null || s.ExternalFilterAfter(this, sysno, args)))
        {
            // The syscall is not invoked again.
            InvokeExternal();
        }

        if ((fe & SyscallFlags.StraceEnableBits) != 0)
        {
            s.Stracer!.SyscallExit(straceContext, this, sysno, rval, err);
        }
        SeccheckSyscallExit(s, fe, sysno, args, rval, err);
        return err;
    }

    internal TaskRunState DoSyscall()
    {
        Arch().SyscallSaveOrig();
        ulong sysno = Arch().SyscallNo();
        var args = Arch().SyscallArgs();
        Arch().SetReturn(unchecked((ulong)-(long)Errno.ENOSYS));
        // The null check is for performance: seccomp is rare.
        if (SeccompState is not null && !ConsumeSeccompRestartSyscallBypass(sysno))
        {
            switch (CheckSeccompSyscall((int)sysno, args, new Addr(Arch().IP())))
            {
                case Linux.SECCOMP_RET_ERRNO:
                case Linux.SECCOMP_RET_TRAP:
                    return RunSyscallExit.Instance;
                case Linux.SECCOMP_RET_ALLOW:
                    break;
                case Linux.SECCOMP_RET_KILL_PROCESS:
                    PrepareGroupExit(Linux.WaitStatusTerminationSignal(new Signal(Linux.SIGSYS)));
                    return RunExit.Instance;
                case Linux.SECCOMP_RET_KILL_THREAD:
                    PrepareExit(Linux.WaitStatusTerminationSignal(new Signal(Linux.SIGSYS)));
                    return RunExit.Instance;
                case Linux.SECCOMP_RET_TRACE:
                    return RunSyscallAfterPtraceEventSeccomp.Instance;
                case var r:
                    throw new InvalidOperationException($"Unknown seccomp result {r}");
            }
        }
        return DoSyscallEnter(sysno, args);
    }

    internal TaskRunState DoSyscallEnter(ulong sysno, in SyscallArguments args)
    {
        if (PtraceSyscallEnter(out var next))
        {
            return next!;
        }
        return DoSyscallInvoke(sysno, args);
    }

    internal TaskRunState DoSyscallInvoke(ulong sysno, in SyscallArguments args)
    {
        var err = ExecuteSyscall(sysno, args, out ulong rval, out var ctrl);
        if (ctrl is not null)
        {
            if (!ctrl.IgnoreReturn)
            {
                Arch().SetReturn(rval);
            }
            if (ctrl.Next is not null)
            {
                return ctrl.Next;
            }
        }
        else if (err != Errno.NOERRNO)
        {
            Arch().SetReturn(unchecked((ulong)-(long)ExtractErrno(err)));
            HaveSyscallReturn = true;
        }
        else
        {
            Arch().SetReturn(rval);
        }
        return RunSyscallExit.Instance.Execute(this)!;
    }

    internal TaskRunState DoSyscallError(Errno err)
    {
        Arch().SetReturn(unchecked((ulong)-(long)ExtractErrno(err)));
        HaveSyscallReturn = true;
        return RunSyscallExit.Instance;
    }

    /// <summary>The Linux errno of err (Go: ExtractErrno).</summary>
    public static int ExtractErrno(Errno err)
    {
        if (err == Errno.NOERRNO)
        {
            return 0;
        }
        if (Memmap.Memmap.IsBusError(err))
        {
            return (int)Errno.EFAULT;
        }
        if (err.IsSafecopyFault())
        {
            // Go: the linuxerr unwrapper that pkg/safecopy registers.
            return (int)Errno.EFAULT;
        }
        if (err == GoErr.BufferedIOFallback)
        {
            return (int)Errno.ENODEV;
        }
        if (err.IsSentinel())
        {
            throw new InvalidOperationException($"Unknown syscall error: {err}");
        }
        return (int)err;
    }
}
