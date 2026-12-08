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
}
