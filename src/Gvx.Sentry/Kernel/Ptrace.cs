// Port of the access checks of pkg/sentry/kernel/ptrace.go (CanTrace, YAMA
// relational scope, exceptions). Attaching, ptrace stops, and ptrace
// events are stage 2: PtraceTracer is never set yet.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Mm;
using AtomicInt32 = Gvx.AtomicBitops.Int32;
using DumpabilityKind = Gvx.Sentry.Mm.Dumpability;

namespace Gvx.Sentry.Kernel;

public sealed partial class Kernel
{
    // Tracees with a PR_SET_PTRACER exception, and their allowed tracer (null for any).
    internal readonly Dictionary<Task, Task?> PtraceExceptions = new(ReferenceEqualityComparer.Instance);

    /// <summary>The YAMA ptrace scope (Go: YAMAPtraceScope).</summary>
    public AtomicInt32 YAMAPtraceScope = new((int)Linux.YAMA_SCOPE_RELATIONAL);
}

public sealed partial class Task
{
    /// <summary>The tracer, or null (Go: Tracer).</summary>
    public Task? Tracer() => Volatile.Read(ref PtraceTracer);

    internal bool HasTracer() => Tracer() is not null;

    // Enters a PTRACE_EVENT_SECCOMP stop if the tracer asked for one (Go:
    // ptraceSeccomp). Tasks have no tracer before ptrace attach is ported.
    internal bool PtraceSeccomp(ushort data)
    {
        if (!HasTracer())
        {
            return false;
        }
        throw new NotImplementedException("PTRACE_EVENT_SECCOMP");
    }

    // Enters a syscall-enter-stop if the tracer asked for one (Go:
    // ptraceSyscallEnter).
    internal bool PtraceSyscallEnter(out TaskRunState? next)
    {
        next = null;
        return false;
    }

    /// <summary>Whether the task may trace target (Go: CanTrace).</summary>
    public bool CanTrace(Task target, bool attach)
    {
        MemoryManager? targetMM;
        bool targetUserDumpable;
        lock (target.Mu)
        {
            targetMM = target.MemoryManager();
            targetUserDumpable = target.UserDumpable;
        }
        return CanTraceWithMM(target, attach, targetMM, targetUserDumpable);
    }

    private bool CanTraceWithMM(Task target, bool attach, MemoryManager? targetMM, bool targetUserDumpable)
    {
        if (Tg == target.Tg)
        {
            return true;
        }
        if (!CanTraceStandardWithMM(target, targetMM, targetUserDumpable))
        {
            return false;
        }
        if (!Auth.Auth.LandlockCanPtrace(Credentials().LandlockDomain, target.Credentials().LandlockDomain))
        {
            return false;
        }
        if (attach && K.YAMAPtraceScope.Load() == Linux.YAMA_SCOPE_RELATIONAL)
        {
            Tg.Pidns.Owner.Mu.RLock();
            try
            {
                if (!CanTraceYAMALocked(target))
                {
                    return false;
                }
            }
            finally
            {
                Tg.Pidns.Owner.Mu.RUnlock();
            }
        }
        return true;
    }

    private bool CanTraceStandardWithMM(Task target, MemoryManager? targetMM, bool targetUserDumpable)
    {
        var callerCreds = Credentials();
        var targetCreds = target.Credentials();
        var ptraceCap = new Capability(Linux.CAP_SYS_PTRACE);
        bool hasCap = callerCreds.HasCapabilityIn(ptraceCap, targetCreds.UserNamespace);
        if (!hasCap)
        {
            var cuid = callerCreds.RealKUID;
            if (cuid != targetCreds.RealKUID || cuid != targetCreds.EffectiveKUID || cuid != targetCreds.SavedKUID)
            {
                return false;
            }
            var cgid = callerCreds.RealKGID;
            if (cgid != targetCreds.RealKGID || cgid != targetCreds.EffectiveKGID || cgid != targetCreds.SavedKGID)
            {
                return false;
            }
        }
        if (targetMM is not null)
        {
            var ns = targetMM.UserNamespace() ?? throw new InvalidOperationException("MemoryManager has no user namespace");
            if (targetMM.Dumpability() != DumpabilityKind.UserDumpable && !callerCreds.HasCapabilityIn(ptraceCap, ns))
            {
                return false;
            }
        }
        else if (!targetUserDumpable && !callerCreds.HasCapabilityIn(ptraceCap, K.RootUserNamespace()!))
        {
            return false;
        }
        if (!hasCap)
        {
            if (callerCreds.UserNamespace != targetCreds.UserNamespace)
            {
                return false;
            }
            if ((targetCreds.PermittedCaps.Value & ~callerCreds.PermittedCaps.Value) != 0)
            {
                return false;
            }
        }
        return true;
    }

    private bool CanTraceYAMALocked(Task target)
    {
        var tracer = target.Tracer();
        if (tracer is not null && tracer.Tg == Tg)
        {
            return true;
        }
        if (target.IsYAMADescendantOfLocked(this) || target.HasYAMAExceptionForLocked(this))
        {
            return true;
        }
        return HasCapabilityIn(new Capability(Linux.CAP_SYS_PTRACE), target.UserNamespace());
    }

    private bool IsYAMADescendantOfLocked(Task ancestor)
    {
        for (var walker = this; walker is not null; walker = walker.ParentField)
        {
            if (walker.Tg.LeaderLocked == ancestor.Tg.LeaderLocked)
            {
                return true;
            }
        }
        return false;
    }

    private bool HasYAMAExceptionForLocked(Task tracer)
    {
        if (!K.PtraceExceptions.TryGetValue(Tg.LeaderLocked!, out var allowed))
        {
            return false;
        }
        return allowed is null || tracer.IsYAMADescendantOfLocked(allowed);
    }

    /// <summary>Clears the PR_SET_PTRACER exception (Go: ClearYAMAException).</summary>
    public void ClearYAMAException()
    {
        Tg.Pidns.Owner.Mu.Lock();
        try
        {
            K.PtraceExceptions.Remove(Tg.LeaderLocked!);
        }
        finally
        {
            Tg.Pidns.Owner.Mu.Unlock();
        }
    }

    /// <summary>Sets the PR_SET_PTRACER exception (Go: SetYAMAException).</summary>
    public void SetYAMAException(Task? tracer)
    {
        Tg.Pidns.Owner.Mu.Lock();
        try
        {
            K.PtraceExceptions[Tg.LeaderLocked!] = tracer;
        }
        finally
        {
            Tg.Pidns.Owner.Mu.Unlock();
        }
    }
}
