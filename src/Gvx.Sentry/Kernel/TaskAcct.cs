// Port of the timer half of pkg/sentry/kernel/task_acct.go: getitimer(2),
// setitimer(2), RLIMIT_CPU timers, and the listeners of the thread group's
// interval timers.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Ktime;
using Gvx.Sentry.Limits;
using ITimer = Gvx.Sentry.Ktime.ITimer;
using KtimePkg = Gvx.Sentry.Ktime.Ktime;
using LimitsPkg = Gvx.Sentry.Limits.Limits;

namespace Gvx.Sentry.Kernel;

public sealed partial class Task
{
    /// <summary>Implements getitimer(2) (Go: Getitimer). Runs on the task goroutine.</summary>
    public Errno Getitimer(int id, out ItimerVal val)
    {
        ITimer timer;
        switch (id)
        {
            case Linux.ITIMER_REAL:
                timer = Tg.ItimerRealTimer;
                break;
            case Linux.ITIMER_VIRTUAL:
                timer = Tg.ItimerVirtTimer;
                break;
            case Linux.ITIMER_PROF:
                timer = Tg.ItimerProfTimer;
                break;
            default:
                val = default;
                return Errno.EINVAL;
        }
        var (tm, s) = timer.Get();
        var (v, iv) = KtimePkg.SpecFromSetting(tm, s);
        val = new ItimerVal { Value = Linux.DurationToTimeval(v), Interval = Linux.DurationToTimeval(iv) };
        return Errno.NOERRNO;
    }

    /// <summary>Implements setitimer(2) (Go: Setitimer). Runs on the task goroutine.</summary>
    public Errno Setitimer(int id, ItimerVal newitv, out ItimerVal old)
    {
        old = default;
        ITimer timer;
        int last;
        switch (id)
        {
            case Linux.ITIMER_REAL:
                timer = Tg.ItimerRealTimer;
                last = 0;
                break;
            case Linux.ITIMER_VIRTUAL:
                timer = Tg.ItimerVirtTimer;
                last = 1;
                break;
            case Linux.ITIMER_PROF:
                timer = Tg.ItimerProfTimer;
                last = 2;
                break;
            default:
                return Errno.EINVAL;
        }
        var err = KtimePkg.SettingFromSpec(newitv.Value.ToDuration(), newitv.Interval.ToDuration(), timer.Clock(), out var news);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (last == 1)
        {
            Volatile.Write(ref Tg.AppCPUClockLast, this);
        }
        else if (last == 2)
        {
            Volatile.Write(ref Tg.AppSysCPUClockLast, this);
        }
        var (tm, olds) = timer.Set(news, null);
        var (oldval, oldiv) = KtimePkg.SpecFromSetting(tm, olds);
        old = new ItimerVal { Value = Linux.DurationToTimeval(oldval), Interval = Linux.DurationToTimeval(oldiv) };
        return Errno.NOERRNO;
    }

    /// <summary>A clock of the CPU time the task spent in application code (Go: UserCPUClock).</summary>
    public IClock UserCPUClock() => AppCPUClock;

    /// <summary>A clock of the CPU time the task spent in application and sentry code (Go: CPUClock).</summary>
    public IClock CPUClock() => AppSysCPUClock;

    /// <summary>Called by setrlimit(2) after RLIMIT_CPU changes (Go: NotifyRlimitCPUUpdated). Runs on the task goroutine.</summary>
    public void NotifyRlimitCPUUpdated() => Tg.NotifyRlimitCPUUpdated(this);
}

public sealed partial class ThreadGroup
{
    /// <summary>A clock of the CPU time the group spent in application code (Go: UserCPUClock).</summary>
    public IClock UserCPUClock() => AppCPUClock;

    /// <summary>A clock of the CPU time the group spent in application and sentry code (Go: CPUClock).</summary>
    public IClock CPUClock() => AppSysCPUClock;

    internal void NotifyRlimitCPUUpdated(Task t)
    {
        lock (TimerMu)
        {
            var rlimitCPU = _limits.Get(LimitType.CPU);
            Volatile.Write(ref AppSysCPUClockLast, t);
            RlimitCPUSoftTimer.Set(new Setting
            {
                Enabled = rlimitCPU.Cur != LimitsPkg.Infinity,
                Next = KtimePkg.FromSeconds((long)Math.Min(rlimitCPU.Cur, long.MaxValue)),
                Period = 1_000_000_000,
            }, null);
            RlimitCPUHardTimer.Set(new Setting
            {
                Enabled = rlimitCPU.Max != LimitsPkg.Infinity,
                Next = KtimePkg.FromSeconds((long)Math.Min(rlimitCPU.Max, long.MaxValue)),
            }, null);
        }
    }
}

/// <summary>Sends SIGALRM for ITIMER_REAL (Go: itimerRealListener).</summary>
internal sealed class ItimerRealListener(ThreadGroup tg) : IListener
{
    public void NotifyTimer(ulong exp) => tg.SendSignal(Signals.SignalInfoPriv(new Signal(Linux.SIGALRM)));
}

/// <summary>Sends SIGVTALRM for ITIMER_VIRTUAL (Go: itimerVirtListener).</summary>
internal sealed class ItimerVirtListener(ThreadGroup tg) : IListener
{
    public void NotifyTimer(ulong exp) => Volatile.Read(ref tg.AppCPUClockLast)!.SendGroupSignal(Signals.SignalInfoPriv(new Signal(Linux.SIGVTALRM)));
}

/// <summary>Sends SIGPROF for ITIMER_PROF (Go: itimerProfListener).</summary>
internal sealed class ItimerProfListener(ThreadGroup tg) : IListener
{
    public void NotifyTimer(ulong exp) => Volatile.Read(ref tg.AppSysCPUClockLast)!.SendGroupSignal(Signals.SignalInfoPriv(new Signal(Linux.SIGPROF)));
}

/// <summary>Sends SIGXCPU at the soft RLIMIT_CPU (Go: rlimitCPUSoftListener).</summary>
internal sealed class RlimitCPUSoftListener(ThreadGroup tg) : IListener
{
    public void NotifyTimer(ulong exp) => Volatile.Read(ref tg.AppSysCPUClockLast)!.SendGroupSignal(Signals.SignalInfoPriv(new Signal(Linux.SIGXCPU)));
}

/// <summary>Kills the group at the hard RLIMIT_CPU (Go: rlimitCPUHardListener).</summary>
internal sealed class RlimitCPUHardListener(ThreadGroup tg) : IListener
{
    public void NotifyTimer(ulong exp) => Volatile.Read(ref tg.AppSysCPUClockLast)!.SendSignalForced(Signals.SignalInfoPriv(new Signal(Linux.SIGKILL)), true);
}
