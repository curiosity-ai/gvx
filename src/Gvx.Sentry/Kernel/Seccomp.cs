// Port of pkg/sentry/kernel/seccomp.go: seccomp-bpf syscall filters, their
// per-syscall-number action cache, attach and TSYNC, and evaluation on
// syscall entry. gVisor has no SECCOMP_RET_USER_NOTIF path.

using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Abi;
using Gvx.Bpf;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using ArchKind = Gvx.Sentry.Arch.Arch;
using BpfPkg = Gvx.Bpf.Bpf;
using BpfProgram = Gvx.Bpf.Program;

namespace Gvx.Sentry.Kernel;

/// <summary>One seccomp filter (Go: SyscallFilter). Immutable.</summary>
public readonly partial struct SyscallFilter
{
    // Go: maxSyscallFilterInstructions.
    internal const int MaxSyscallFilterInstructions = 1 << 15;

    // The size of the seccomp_data prefix that holds the syscall number and
    // audit architecture; reads beyond it cannot be cached by syscall number
    // (Go: seccompCacheableInputSize).
    internal const int SeccompCacheableInputSize = 8;

    // An invalid action code: a syscall number has no action (Go: noBPFAction).
    internal const uint NoBPFAction = Linux.SECCOMP_RET_ACTION_FULL;

    // Go: sentry.MaxSyscallNum.
    internal const int MaxSyscallNum = 2000;

    // The BPF program. If _fixed is not null, the program need not be correct
    // for the syscalls that have a fixed action.
    private readonly BpfProgram _program;

    // The actions that depend on the syscall number only, or null.
    private readonly FixedSyscallActions? _fixed;

    private SyscallFilter(BpfProgram program, FixedSyscallActions? fixedActions)
    {
        _program = program;
        _fixed = fixedActions;
    }

    internal BpfProgram Program => _program;

    /// <summary>Returns a filter that evaluates program for all syscalls (Go: NewSyscallFilter).</summary>
    public static SyscallFilter NewSyscallFilter(BpfProgram program) => new(program, null);

    /// <summary>
    /// Returns a filter for architecture auditNumber that does not evaluate
    /// program for syscalls with a fixed action (Go:
    /// NewSyscallFilterWithFixedActions). fixedAction returns the action of a
    /// syscall number and whether it is fixed.
    /// </summary>
    public static SyscallFilter NewSyscallFilterWithFixedActions(uint auditNumber, BpfProgram program, Func<int, (BPFAction Action, bool Ok)> fixedAction)
    {
        var fixedActions = new FixedSyscallActions(auditNumber);
        for (int sysno = 0; sysno < fixedActions.Actions.Length; sysno++)
        {
            var (action, ok) = fixedAction(sysno);
            if (!ok)
            {
                action = new BPFAction(NoBPFAction);
            }
            else if (action.Value == NoBPFAction)
            {
                throw new InvalidOperationException(string.Create(CultureInfo.InvariantCulture, $"syscall {sysno} has invalid fixed seccomp action {GoText.Hx(action.Value)}"));
            }
            fixedActions.Actions[sysno] = action.Value;
        }
        return new(program, fixedActions);
    }

    /// <summary>Returns a human-readable description of the filter (Go: String).</summary>
    public override string ToString()
    {
        var b = new StringBuilder();
        var c = CultureInfo.InvariantCulture;
        if (_fixed is not null)
        {
            // Group the syscall numbers by action, in order of first use.
            var actions = new List<uint>();
            var sysnos = new Dictionary<uint, List<int>>();
            for (int sysno = 0; sysno < _fixed.Actions.Length; sysno++)
            {
                uint action = _fixed.Actions[sysno];
                if (!sysnos.TryGetValue(action, out var list))
                {
                    actions.Add(action);
                    sysnos[action] = list = [];
                }
                list.Add(sysno);
            }
            b.Append(c, $"Fixed actions for architecture {GoText.Hx(_fixed.AuditNumber)}:\n");
            foreach (uint action in actions)
            {
                if (action == NoBPFAction)
                {
                    continue;
                }
                b.Append(c, $"  {GoText.Hx(action)} ({new BPFAction(action)}): syscalls {FormatRanges(sysnos[action])}\n");
            }
            b.Append(c, $"No fixed action: syscalls {FormatRanges(sysnos.GetValueOrDefault(NoBPFAction) ?? [])}\n");
            b.Append("Program for the syscalls with no fixed action:\n");
        }
        try
        {
            b.Append(BpfPkg.DecodeProgram(_program));
        }
        catch (FormatException e)
        {
            b.Append(c, $"cannot decode program: {e.Message}\n");
        }
        return b.ToString();
    }

    // Formats sorted numbers as ranges, such as "1-3, 7", or "none".
    private static string FormatRanges(List<int> sorted)
    {
        if (sorted.Count == 0)
        {
            return "none";
        }
        var b = new StringBuilder();
        for (int i = 0; i < sorted.Count;)
        {
            int j = i;
            while (j + 1 < sorted.Count && sorted[j + 1] == sorted[j] + 1)
            {
                j++;
            }
            if (b.Length > 0)
            {
                b.Append(", ");
            }
            b.Append(sorted[i].ToString(CultureInfo.InvariantCulture));
            if (i != j)
            {
                b.Append('-').Append(sorted[j].ToString(CultureInfo.InvariantCulture));
            }
            i = j + 1;
        }
        return b.ToString();
    }

    /// <summary>The number of instructions of the filter's program (Go: ProgramLength).</summary>
    public int ProgramLength() => _program.Length;

    /// <summary>Returns the fixed action of sysno on architecture auditNumber, if any (Go: FixedAction).</summary>
    public bool FixedAction(int sysno, uint auditNumber, out uint action)
    {
        if (_fixed is null || _fixed.AuditNumber != auditNumber || sysno < 0 || sysno > MaxSyscallNum)
        {
            action = 0;
            return false;
        }
        action = _fixed.Actions[sysno];
        return action != NoBPFAction;
    }

    /// <summary>
    /// Returns the result of the filter for input, a serialized seccomp_data
    /// (Go: Evaluate). On failure, returns false; error describes it.
    /// </summary>
    public bool TryEvaluate(ReadOnlySpan<byte> input, out uint result, out string? error)
    {
        if (_fixed is not null)
        {
            if (input.Length < SeccompCacheableInputSize)
            {
                result = 0;
                error = ShortInput(input.Length);
                return false;
            }
            int sysno = BinaryPrimitives.ReadInt32LittleEndian(input);
            uint auditNumber = BinaryPrimitives.ReadUInt32LittleEndian(input[4..]);
            if (FixedAction(sysno, auditNumber, out result))
            {
                error = null;
                return true;
            }
        }
        if (BpfPkg.TryExec<NativeEndian>(_program, input, out result, out var e))
        {
            error = null;
            return true;
        }
        error = ExecError(e);
        return false;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static string ShortInput(int n) =>
        string.Create(CultureInfo.InvariantCulture, $"seccomp input has {n} bytes, expected at least {SeccompCacheableInputSize}");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static string ExecError(Error e) => e.Message;
}

// The actions of syscall numbers for one architecture (Go: fixedSyscallActions).
internal sealed class FixedSyscallActions(uint auditNumber)
{
    public readonly uint AuditNumber = auditNumber;

    // Indexed by syscall number; NoBPFAction means no fixed action.
    public readonly uint[] Actions = new uint[SyscallFilter.MaxSyscallNum + 1];
}

// The filters of a task (Go: taskSeccomp). Immutable once a task uses it.
internal sealed partial class TaskSeccomp
{
    // The filters, in installation order.
    public SyscallFilter[] Filters = [];

    // The action of each syscall number, where it depends only on the
    // architecture and the syscall number in every filter; NoBPFAction where
    // not cacheable.
    public uint[] Cache = [];

    // The AUDIT_ARCH_* of the task image used to compute Cache.
    public uint CacheAuditNumber;

    // Recomputes Cache from Filters (Go: populateCache). No task may
    // evaluate this TaskSeccomp at the same time.
    public void PopulateCache(Task t)
    {
        uint auditNumber = t.Image.St!.AuditNumber;
        // The smallest result so far for each syscall number, or NoBPFAction
        // if a filter is not cacheable for it.
        var cache = new uint[SyscallFilter.MaxSyscallNum + 1];
        Array.Fill(cache, Linux.SECCOMP_RET_ALLOW);
        // The input differs only by syscall number between executions.
        var sd = new SeccompData { Arch = auditNumber };
        byte[] input = MemoryMarshal.AsBytes(new ReadOnlySpan<SeccompData>(in sd)).ToArray();
        var metrics = new ExecutionMetrics();
        // Apply the filters as EvaluateSyscallFilters does: backwards, keeping
        // the smallest result. A syscall number is not cacheable if any filter
        // is not cacheable for it.
        for (int i = Filters.Length - 1; i >= 0; i--)
        {
            ref readonly var f = ref Filters[i];
            for (int sysno = 0; sysno <= SyscallFilter.MaxSyscallNum; sysno++)
            {
                uint cached = cache[sysno];
                if (cached == SyscallFilter.NoBPFAction)
                {
                    continue;
                }
                if (!f.FixedAction(sysno, auditNumber, out uint result))
                {
                    BinaryPrimitives.WriteUInt32LittleEndian(input, (uint)sysno);
                    if (!CheckFilterCacheability(f.Program, input, metrics, out result))
                    {
                        cache[sysno] = SyscallFilter.NoBPFAction;
                        continue;
                    }
                }
                // Compare the SECCOMP_RET_ACTION_FULL-masked actions as signed
                // integers, so that SECCOMP_RET_KILL_PROCESS takes precedence.
                if ((int)(result & Linux.SECCOMP_RET_ACTION_FULL) < (int)(cached & Linux.SECCOMP_RET_ACTION_FULL))
                {
                    cache[sysno] = result;
                }
            }
        }
        Cache = cache;
        CacheAuditNumber = auditNumber;
    }

    // Runs program on input and returns its result if the result is
    // cacheable (Go: checkFilterCacheability).
    private static bool CheckFilterCacheability(BpfProgram program, ReadOnlySpan<byte> input, ExecutionMetrics metrics, out uint result)
    {
        result = 0;
        if (BpfPkg.InstrumentedExecWithMetrics<NativeEndian>(program, input, metrics) is not null)
        {
            return false;
        }
        var accessed = metrics.InputAccessed;
        for (int offset = SyscallFilter.SeccompCacheableInputSize; offset < accessed.Length; offset++)
        {
            if (accessed[offset])
            {
                return false;
            }
        }
        result = metrics.ReturnValue;
        return true;
    }
}

// Continues seccomp TSYNC once the lock that serializes it with execve is
// held (Go: runSeccompAfterExecveCredsLock).
internal sealed class RunSeccompAfterExecveCredsLock(BpfProgram program) : TaskRunState
{
    public override TaskRunState? Execute(Task t)
    {
        if (t.Killed())
        {
            // ExecveCredsMutexUnlock does not pass the lock to a killed task,
            // so reading the owner without a lock does not race.
            if (t.ExecveCredsMutexOwner is not null)
            {
                t.ExecveCredsMutexUnlock();
            }
            return RunInterrupt.Instance;
        }
        try
        {
            var err = t.AppendSyscallFilter(SyscallFilter.NewSyscallFilter(program), true);
            if (err != Errno.NOERRNO)
            {
                return t.DoSyscallError(err);
            }
            return RunSyscallExit.Instance;
        }
        finally
        {
            t.ExecveCredsMutexUnlock();
        }
    }
}

public sealed partial class Task
{
    // The seccomp filters of the task, or null (Go: seccomp, an atomic pointer).
    private TaskSeccomp? _seccomp;

    internal TaskSeccomp? SeccompState
    {
        get => Volatile.Read(ref _seccomp);
        set => Volatile.Write(ref _seccomp, value);
    }

    private static SignalInfo SeccompSiginfo(Task t, int errno, int sysno, Addr ip)
    {
        var si = new SignalInfo { Signo = (int)Linux.SIGSYS, Errno = errno, Code = (int)Linux.SYS_SECCOMP };
        si.SetCallAddr(ip.Value);
        si.SetSyscall(sysno);
        si.SetArch(t.SyscallTable()!.AuditNumber);
        return si;
    }

    // Returns true if the syscall about to be filtered is the restart_syscall
    // that resumes a syscall interrupted by a checkpoint. Any other syscall
    // clears the bypass (Go: consumeSeccompRestartSyscallBypass).
    internal bool ConsumeSeccompRestartSyscallBypass(ulong sysno)
    {
        bool bypass = BypassSeccompRestartSyscall;
        BypassSeccompRestartSyscall = false;
        ulong restartNr = Arch().Arch() == ArchKind.ARM64
            ? Gvx.Sentry.Arch.Arm64.Context64.RestartSyscallNr
            : Gvx.Sentry.Arch.Amd64.Context64.RestartSyscallNr;
        return bypass && sysno == restartNr;
    }

    /// <summary>
    /// Applies the task's seccomp filters before syscall sysno at ip (Go:
    /// checkSeccompSyscall). Runs on the task goroutine.
    /// </summary>
    internal uint CheckSeccompSyscall(int sysno, in SyscallArguments args, Addr ip)
    {
        var result = new BPFAction(EvaluateSyscallFilters(sysno, args, ip));
        // SECCOMP_RET_ACTION_FULL keeps SECCOMP_RET_KILL_PROCESS (0x80000000)
        // apart from SECCOMP_RET_KILL_THREAD.
        uint action = result.Value & Linux.SECCOMP_RET_ACTION_FULL;
        switch (action)
        {
            case Linux.SECCOMP_RET_TRAP:
                // Send a forced SIGSYS without executing the syscall; the
                // SECCOMP_RET_DATA part is si_errno.
                ForceSignal(new Signal(Linux.SIGSYS), false);
                SendSignal(SeccompSiginfo(this, result.Data(), sysno, ip));
                // As Linux's syscall_rollback(): the return register holds the
                // syscall number on x86_64 and the first argument on arm64.
                if (Arch().Arch() == ArchKind.ARM64)
                {
                    Arch().SetReturn(args[0].Value);
                }
                else
                {
                    Arch().SetReturn((ulong)(long)sysno);
                }
                break;
            case Linux.SECCOMP_RET_ERRNO:
                // The lower 16 bits are the errno; the syscall does not run.
                Arch().SetReturn(unchecked((ulong)-(long)result.Data()));
                break;
            case Linux.SECCOMP_RET_TRACE:
                // Notify a ptrace tracer; with no tracer, return -ENOSYS.
                if (!PtraceSeccomp(result.Data()))
                {
                    Arch().SetReturn(unchecked((ulong)-(long)Errno.ENOSYS));
                    return Linux.SECCOMP_RET_ERRNO;
                }
                break;
            case Linux.SECCOMP_RET_LOG:
                return Linux.SECCOMP_RET_ALLOW;
            case Linux.SECCOMP_RET_ALLOW:
            case Linux.SECCOMP_RET_KILL_PROCESS:
            case Linux.SECCOMP_RET_KILL_THREAD:
                break;
            default:
                // As Linux does.
                return Linux.SECCOMP_RET_KILL_THREAD;
        }
        return action;
    }

    internal uint EvaluateSyscallFilters(int sysno, in SyscallArguments args, Addr ip)
    {
        uint ret = Linux.SECCOMP_RET_ALLOW;
        var ts = SeccompState;
        if (ts is null)
        {
            return ret;
        }
        uint arch = Image.St!.AuditNumber;
        if (arch == ts.CacheAuditNumber && sysno >= 0 && sysno <= SyscallFilter.MaxSyscallNum)
        {
            uint cached = ts.Cache[sysno];
            if (cached != SyscallFilter.NoBPFAction)
            {
                return cached;
            }
        }
        var data = new SeccompData
        {
            Nr = sysno,
            Arch = arch,
            InstructionPointer = ip.Value,
        };
        for (int i = 0; i < 6; i++)
        {
            data.Args[i] = args[i].Value;
        }
        ReadOnlySpan<byte> input = MemoryMarshal.AsBytes(new ReadOnlySpan<SeccompData>(in data));
        // Every installed filter is evaluated, in reverse order; the least
        // permissive result wins (kernel/seccomp.c:seccomp_run_filters()).
        var filters = ts.Filters;
        for (int i = filters.Length - 1; i >= 0; i--)
        {
            if (!filters[i].TryEvaluate(input, out uint thisRet, out string? err))
            {
                LogFilterError(i, err);
                thisRet = Linux.SECCOMP_RET_KILL_THREAD;
            }
            // Compare the SECCOMP_RET_ACTION_FULL-masked actions as signed
            // integers, so that SECCOMP_RET_KILL_PROCESS takes precedence.
            if ((int)(thisRet & Linux.SECCOMP_RET_ACTION_FULL) < (int)(ret & Linux.SECCOMP_RET_ACTION_FULL))
            {
                ret = thisRet;
            }
        }
        return ret;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void LogFilterError(int i, string? err) => Log.Debugf($"seccomp-bpf filter {i} returned error: {err}");

    /// <summary>Adds f as a syscall filter (Go: AppendSyscallFilter). Runs on the task goroutine.</summary>
    public Errno AppendSyscallFilter(SyscallFilter f, bool syncAll)
    {
        // The signal mutex keeps a concurrent TSYNC from another task from
        // interleaving with this read-copy-update.
        lock (Tg.SignalHandlersField.Mu)
        {
            // Cap the combined length of all filters, plus 4 instructions per
            // filter beyond the first, as Linux does.
            int totalLength = f.ProgramLength();
            var newSeccomp = new TaskSeccomp();
            var filters = new List<SyscallFilter>();
            if (SeccompState is { } ts)
            {
                foreach (var existing in ts.Filters)
                {
                    totalLength += existing.ProgramLength() + 4;
                }
                filters.AddRange(ts.Filters);
            }
            if (totalLength > SyscallFilter.MaxSyscallFilterInstructions)
            {
                return Errno.ENOMEM;
            }
            filters.Add(f);
            newSeccomp.Filters = [.. filters];
            newSeccomp.PopulateCache(this);
            SeccompState = newSeccomp;
            if (syncAll)
            {
                bool currentNoNewPrivs = GetNoNewPrivs();
                foreach (var ot in Tg.Tasks)
                {
                    if (ot != this)
                    {
                        // A thread may not escape NoNewPrivs through a sibling's TSYNC.
                        if (currentNoNewPrivs)
                        {
                            ot.SetNoNewPrivs();
                        }
                        ot.SeccompState = newSeccomp;
                    }
                }
            }
            return Errno.NOERRNO;
        }
    }

    /// <summary>
    /// Adds program p and syncs it to the other tasks of the group,
    /// serialized with a concurrent execve (Go: AppendSyscallFilterAndTsync).
    /// Must be called from a syscall handler on the task goroutine.
    /// </summary>
    public SyscallControl AppendSyscallFilterAndTsync(BpfProgram p)
    {
        // As kernel/seccomp.c:seccomp_sync_threads(), a sibling may not change
        // its credentials or NoNewPrivs during the sync.
        ExecveCredsMutexStartLock(Tg);
        return new SyscallControl(new RunSeccompAfterExecveCredsLock(p), false);
    }

    /// <summary>The SECCOMP_MODE_* of the task (Go: SeccompMode).</summary>
    public int SeccompMode() =>
        SeccompState is { } ts && ts.Filters.Length > 0 ? Linux.SECCOMP_MODE_FILTER : Linux.SECCOMP_MODE_NONE;
}
