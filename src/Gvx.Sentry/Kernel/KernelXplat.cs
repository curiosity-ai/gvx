// Port of pkg/sentry/kernel task_activity_xplat.go (IdleTaskActivityChan),
// engine_fault_xplat.go (recordEngineFault, TakeEngineFault), and
// kmsg_boot_xplat.go (WriteBootMessages).

using System.Runtime.CompilerServices;

namespace Gvx.Sentry.Kernel;

public sealed partial class Kernel
{
    // Go taskActivityCh: completed (and replaced) on every 0 to 1 transition
    // of the running task count. Guarded by _runningTasksMu.
    private TaskCompletionSource _taskActivity = new(TaskCreationOptions.RunContinuationsAsynchronously);

    // Go engineFaults: the cause of the last engine fault of each kernel.
    private static readonly ConditionalWeakTable<Kernel, StrongBox<string>> s_engineFaults = new();

    /// <summary>
    /// Returns the task that completes when a task becomes runnable, and true
    /// when every task sleeps now (Go IdleTaskActivityChan). While a task runs
    /// it returns null and false.
    /// </summary>
    public (System.Threading.Tasks.Task? Activity, bool Idle) IdleTaskActivityChan()
    {
        lock (_runningTasksMu)
        {
            if (_runningTasks.Load() != 0)
            {
                return (null, false);
            }
            return (_taskActivity.Task, true);
        }
    }

    // Completes the current activity task and installs a fresh one. The
    // caller holds _runningTasksMu (Go: close(k.taskActivityCh)).
    private void SignalTaskActivityLocked()
    {
        TaskCompletionSource old = _taskActivity;
        _taskActivity = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        old.TrySetResult();
    }

    /// <summary>Keeps the text of an error as the cause of the last engine fault (Go recordEngineFault).</summary>
    internal void RecordEngineFault(string cause)
    {
        lock (s_engineFaults)
        {
            s_engineFaults.AddOrUpdate(this, new StrongBox<string>(cause));
        }
    }

    /// <summary>
    /// Returns the cause of the last engine fault of the kernel and clears it,
    /// or an empty string when none happened (Go TakeEngineFault).
    /// </summary>
    public string TakeEngineFault()
    {
        lock (s_engineFaults)
        {
            if (!s_engineFaults.TryGetValue(this, out StrongBox<string>? cause))
            {
                return "";
            }
            s_engineFaults.Remove(this);
            return cause.Value ?? "";
        }
    }
}

public sealed partial class KernelLog
{
    // Go bootMessages.
    private static readonly string[] s_bootMessages =
    [
        "Synthesizing system calls...",
        "Mounting deweydecimalfs...",
        "Moving files to filing cabinet...",
        "Digging up root...",
        "Constructing home...",
        "Segmenting fault lines...",
        "Creating bureaucratic processes...",
        "Searching for needles in stacks...",
        "Preparing for the zombie uprising...",
        "Feeding the init monster...",
        "Creating cloned children...",
        "Daemonizing children...",
        "Waiting for children...",
        "Gathering forks...",
        "Committing treasure map to memory...",
        "Reading process obituaries...",
        "Searching for socket adapter...",
        "Creating process schedule...",
        "Generating random numbers by fair dice roll...",
        "Rewriting operating system in Javascript...",
        "Reticulating splines...",
        "Consulting tar man page...",
        "Forking spaghetti code...",
        "Checking naughty and nice process list...",
        "Granting licence to kill(2)...",
        "Letting the watchdogs out...",
        "Conjuring /dev/null black hole...",
        "Adversarially training Redcode AI...",
        "Singleplexing /dev/ptmx...",
        "Recruiting cron-ies...",
        "Verifying that no non-zero bytes made their way into /dev/zero...",
        "Accelerating teletypewriter to 9600 baud...",
        "DeFUSEing fork bombs...",
        "Deleting VFS and rebuilding it from scratch...",
        "Asking an AI agent to fix the bugs...",
        "Rewriting the kernel in Rust...",
        "Politicking the oom killer...",
    ];

    // Go bootMessageCount.
    private const int BootMessageCount = 10;

    /// <summary>
    /// Writes "Starting gVisor...", ten random lines, and "Ready!" at the
    /// info level (Go WriteBootMessages).
    /// </summary>
    public void WriteBootMessages()
    {
        Printk(KernelLogConsts.LogInfo, "Starting gVisor...");
        int[] perm = new int[s_bootMessages.Length];
        for (int i = 0; i < perm.Length; i++)
        {
            perm[i] = i;
        }
        Random.Shared.Shuffle(perm);
        for (int i = 0; i < BootMessageCount; i++)
        {
            Printk(KernelLogConsts.LogInfo, s_bootMessages[perm[i]]);
        }
        Printk(KernelLogConsts.LogInfo, "Ready!");
    }
}
