// Port of Kernel.WaitForTaskActivity (pkg/sentry/kernel/kernel.go) and
// Task.TaskGoroutineStateTime (task_sched.go), which the watchdog uses.

using KtimeTime = Gvx.Sentry.Ktime.Time;

namespace Gvx.Sentry.Kernel;

public sealed partial class Kernel
{
    /// <summary>
    /// Blocks until a task is running and returns true, or returns false
    /// once stop is set (Go WaitForTaskActivity). IncRunningTasks pulses the
    /// running-task monitor only when the CPU clock ticker sleeps, so the
    /// wait also rechecks every 50 ms.
    /// </summary>
    public bool WaitForTaskActivity(WaitHandle stop)
    {
        while (true)
        {
            lock (_runningTasksMu)
            {
                if (_runningTasks.Load() != 0)
                {
                    return true;
                }
                if (stop.WaitOne(0))
                {
                    return false;
                }
                Monitor.Wait(_runningTasksMu, 50);
            }
        }
    }
}

public sealed partial class Task
{
    /// <summary>The goroutine state and the CPU clock time it was set (Go TaskGoroutineStateTime).</summary>
    public (TaskGoroutineState State, KtimeTime Time) TaskGoroutineStateTime()
    {
        ulong v = _gostate.Load();
        return ((TaskGoroutineState)(v & ((1 << GostateBits) - 1)), KtimeTime.FromNanoseconds((long)(v >> GostateBits)));
    }
}
