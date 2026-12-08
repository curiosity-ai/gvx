// Ports Task.NumaPolicy and SetNumaPolicy from
// pkg/sentry/kernel/task_sched.go, and Task.CanTraceAndGetMM from
// pkg/sentry/kernel/ptrace.go, for get_mempolicy(2), set_mempolicy(2), and
// process_vm_readv(2). As in Go, clone does not copy the NUMA policy.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Mm;

namespace Gvx.Sentry.Kernel;

public sealed partial class Task
{
    // Protected by Mu.
    private NumaPolicy _numaPolicy;
    private ulong _numaNodeMask;

    /// <summary>The task's NUMA policy and node mask (Go: NumaPolicy).</summary>
    public (NumaPolicy Policy, ulong NodeMask) GetNumaPolicy()
    {
        lock (Mu)
        {
            return (_numaPolicy, _numaNodeMask);
        }
    }

    /// <summary>Sets the task's NUMA policy (Go: SetNumaPolicy).</summary>
    public void SetNumaPolicy(NumaPolicy policy, ulong nodeMask)
    {
        lock (Mu)
        {
            _numaPolicy = policy;
            _numaNodeMask = nodeMask;
        }
    }

    /// <summary>
    /// Linux's mm_access(): the CanTrace check against target's
    /// MemoryManager, which is returned with a user reference the caller drops
    /// with DecUsers. ESRCH if target has no MemoryManager, EACCES if the
    /// check fails (Go: CanTraceAndGetMM).
    /// </summary>
    public Errno CanTraceAndGetMM(Task target, bool attach, out MemoryManager? targetMM)
    {
        bool targetUserDumpable;
        lock (target.Mu)
        {
            targetMM = target.MemoryManager();
            targetUserDumpable = target.UserDumpable;
        }
        if (targetMM is null)
        {
            return Errno.ESRCH;
        }
        if (!targetMM.IncUsers())
        {
            targetMM = null;
            return Errno.EFAULT;
        }
        if (!CanTraceWithMM(target, attach, targetMM, targetUserDumpable))
        {
            targetMM.DecUsers(this);
            targetMM = null;
            return Errno.EACCES;
        }
        return Errno.NOERRNO;
    }
}
