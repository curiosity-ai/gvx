// Replays the stage 2 kernel goldens (oracle/kernelgolden/kernel_timers_test.go
// and its siblings): timers.txt runs on a deterministic timer scheduler, the
// counterpart of the oracle's synctest bubble.

using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Ktime;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Time;
using KTask = Gvx.Sentry.Kernel.Task;
using LimitsPkg = Gvx.Sentry.Limits.Limits;

namespace Gvx.Tests;

/// <summary>
/// A thread-safe deterministic ITimerScheduler for kernel goldens. Wakeups run
/// only from Sleep, on the driver thread, one at a time in deadline order;
/// after each, Sleep waits until the tasks are quiescent, as time in a
/// synctest bubble advances only when every goroutine is blocked.
/// </summary>
internal sealed class KernelFakeScheduler : ITimerScheduler
{
    private readonly Lock _mu = new();
    private readonly List<Kicker> _kickers = [];
    private long _now;

    public long Now
    {
        get
        {
            lock (_mu)
            {
                return _now;
            }
        }
    }

    public ITimerKicker NewKicker(ITimerTickTarget target)
    {
        var k = new Kicker(this, target);
        lock (_mu)
        {
            _kickers.Add(k);
        }
        return k;
    }

    private Kicker? TakeDue()
    {
        lock (_mu)
        {
            Kicker? due = null;
            foreach (var k in _kickers)
            {
                if (k.Closed)
                {
                    continue;
                }
                if (k.Posted)
                {
                    k.Posted = false;
                    return k;
                }
                if (k.Deadline >= 0 && k.Deadline <= _now && (due is null || k.Deadline < due.Deadline))
                {
                    due = k;
                }
            }
            if (due is not null)
            {
                due.Deadline = -1;
            }
            return due;
        }
    }

    /// <summary>Advances time by d, like time.Sleep in a bubble.</summary>
    public void Sleep(long d, Action quiesce)
    {
        long end;
        lock (_mu)
        {
            end = _now + d;
        }
        while (true)
        {
            if (TakeDue() is { } due)
            {
                due.Target.Tick();
                quiesce();
                continue;
            }
            lock (_mu)
            {
                long next = long.MaxValue;
                foreach (var k in _kickers)
                {
                    if (!k.Closed && k.Deadline >= 0 && k.Deadline <= end && k.Deadline < next)
                    {
                        next = k.Deadline;
                    }
                }
                if (next == long.MaxValue)
                {
                    _now = end;
                    return;
                }
                _now = Math.Max(_now, next);
            }
        }
    }

    private sealed class Kicker(KernelFakeScheduler s, ITimerTickTarget target) : ITimerKicker
    {
        public readonly ITimerTickTarget Target = target;
        public long Deadline = -1;
        public bool Posted;
        public bool Closed;

        public void Reset(long ns)
        {
            lock (s._mu)
            {
                long d = Math.Max(ns, 0);
                Deadline = d > long.MaxValue - s._now ? long.MaxValue : s._now + d;
            }
        }

        public void Stop()
        {
            lock (s._mu)
            {
                Deadline = -1;
            }
        }

        public void Post()
        {
            lock (s._mu)
            {
                Posted = true;
            }
        }

        public void Close()
        {
            lock (s._mu)
            {
                Closed = true;
            }
        }
    }
}

/// <summary>The C# twin of the oracle's kernelBubbleClocks.</summary>
internal sealed class BubbleClocks(KernelFakeScheduler sched) : IClocks
{
    // Midnight UTC 2000-01-01, where synctest bubbles start.
    private const long BubbleEpoch = 946684800_000000000;

    public UpdateResult Update(bool parked) => default;

    public Errno GetTime(ClockID c, out long ns)
    {
        ns = c == ClockID.Realtime ? BubbleEpoch + sched.Now : sched.Now + 1_000_000_000;
        return Errno.NOERRNO;
    }

    public bool MonotonicRawEnabled() => false;

    public bool TSCSnapshot(out TSCSnapshot snap)
    {
        snap = default;
        return false;
    }
}

internal sealed partial class KernelTestFixture
{
    /// <summary>The deterministic scheduler, for fixtures that replay a synctest bubble.</summary>
    public KernelFakeScheduler? Sched;

    /// <summary>Adds CPU clock readings to Dump.</summary>
    public bool Cpu;

    private static void SetExtra(KTask t, string s)
    {
        var f = s_current!;
        lock (f._waitMu)
        {
            f._waits[f.K.TaskSet()!.Root.IDOfTask(t).Value] = s;
        }
    }

    private static Timeval ItimerTimeval(long us) => new() { Sec = us / 1_000_000, Usec = us % 1_000_000 };

    private static string FmtItimerVal(ItimerVal v) =>
        string.Create(CultureInfo.InvariantCulture, $"{v.Value.Sec}:{v.Value.Usec},{v.Interval.Sec}:{v.Interval.Usec}");

    private static string FmtItimerspec(Itimerspec v) =>
        string.Create(CultureInfo.InvariantCulture, $"{v.Value.ToNsecCapped()},{v.Interval.ToNsecCapped()}");

    private static Errno TimerClock(KTask t, int id, out IClock? c)
    {
        c = id switch
        {
            (int)Linux.CLOCK_REALTIME => t.Kernel().RealtimeClock(),
            (int)Linux.CLOCK_MONOTONIC => t.Kernel().MonotonicClock(),
            (int)Linux.CLOCK_BOOTTIME => t.Kernel().BoottimeClock(),
            (int)Linux.CLOCK_PROCESS_CPUTIME_ID => t.ThreadGroup().CPUClock(),
            (int)Linux.CLOCK_THREAD_CPUTIME_ID => t.CPUClock(),
            _ => null,
        };
        return c is null ? Errno.EINVAL : Errno.NOERRNO;
    }

    private static void AddStage2Syscalls(Action<ulong, string, Func<KTask, SyscallArguments, (ulong, SyscallControl?, Errno)>> add)
    {
        add(36, "getitimer", (t, a) =>
        {
            var err = t.Getitimer(Int(a, 0), out var v);
            if (err == Errno.NOERRNO)
            {
                SetExtra(t, "cur=" + FmtItimerVal(v));
            }
            return (0, null, err);
        });
        add(38, "setitimer", (t, a) =>
        {
            var nv = new ItimerVal { Value = ItimerTimeval((long)a[1].Value), Interval = ItimerTimeval((long)a[2].Value) };
            var err = t.Setitimer(Int(a, 0), nv, out var old);
            if (err == Errno.NOERRNO)
            {
                SetExtra(t, "old=" + FmtItimerVal(old));
            }
            return (0, null, err);
        });
        add(222, "timer_create", (t, a) =>
        {
            var err = TimerClock(t, Int(a, 0), out var c);
            if (err != Errno.NOERRNO)
            {
                return (0, null, err);
            }
            Sigevent? sev = null;
            if (Int(a, 1) >= 0)
            {
                sev = new Sigevent { Notify = Int(a, 1), Signo = Int(a, 2), Tid = Int(a, 3), Value = a[4].Value };
            }
            err = t.IntervalTimerCreate(c!, sev, out var id);
            return ((ulong)(long)id.Value, null, err);
        });
        add(223, "timer_settime", (t, a) =>
        {
            var its = new Itimerspec { Value = Linux.NsecToTimespec((long)a[2].Value), Interval = Linux.NsecToTimespec((long)a[3].Value) };
            var err = t.IntervalTimerSettime(new TimerID(Int(a, 0)), its, (Int(a, 1) & Linux.TIMER_ABSTIME) != 0, out var old);
            if (err == Errno.NOERRNO)
            {
                SetExtra(t, "old=" + FmtItimerspec(old));
            }
            return (0, null, err);
        });
        add(224, "timer_gettime", (t, a) =>
        {
            var err = t.IntervalTimerGettime(new TimerID(Int(a, 0)), out var cur);
            if (err == Errno.NOERRNO)
            {
                SetExtra(t, "cur=" + FmtItimerspec(cur));
            }
            return (0, null, err);
        });
        add(225, "timer_getoverrun", (t, a) =>
        {
            var err = t.IntervalTimerGetoverrun(new TimerID(Int(a, 0)), out int o);
            return ((ulong)(long)o, null, err);
        });
        add(226, "timer_delete", (t, a) => (0, null, t.IntervalTimerDelete(new TimerID(Int(a, 0)))));
        add(302, "prlimit64", (t, a) =>
        {
            var err = t.ThreadGroup().Limits().Set(LimitType.CPU, new Limit(a[0].Value, a[1].Value), true, out _);
            if (err != Errno.NOERRNO)
            {
                return (0, null, err);
            }
            t.NotifyRlimitCPUUpdated();
            return (0, null, Errno.NOERRNO);
        });
    }

    private bool ExtraOp(string[] fs, Func<int, ulong> n)
    {
        int tid = fs.Length > 1 ? (int)n(1) : 0;
        switch (fs[0])
        {
            case "sleep":
                Sched!.Sleep((long)n(1), Quiesce);
                break;
            case "pausetime":
                {
                    var ctx = K.SupervisorContext();
                    K.Pause();
                    K.PauseTimeLocked(ctx);
                    Sched!.Sleep((long)n(1), Quiesce);
                    K.ResumeTimeLocked(ctx);
                    K.Unpause();
                    break;
                }
            case "getitimer":
                Syscall(tid, 36, n(2));
                break;
            case "setitimer":
                Syscall(tid, 38, n(2), n(3), n(4));
                break;
            case "tcreate":
                Syscall(tid, 222, n(2), n(3), n(4), n(5), n(6));
                break;
            case "tset":
                Syscall(tid, 223, n(2), n(3), n(4), n(5));
                break;
            case "tget":
                Syscall(tid, 224, n(2));
                break;
            case "tover":
                Syscall(tid, 225, n(2));
                break;
            case "tdel":
                Syscall(tid, 226, n(2));
                break;
            case "rlimitcpu":
                Syscall(tid, 302, n(2), n(3));
                break;

            default:
                return false;
        }
        return true;
    }

    private void DumpHeader()
    {
        if (Cpu)
        {
            Out.Add($"  clock mono={D(K.MonotonicClock().Now().Nanoseconds())} cpu={D(K.CPUClockNow().Nanoseconds())}");
        }
    }

    private void DumpExtra(KTask t, StringBuilder sb)
    {

        if (Cpu && t.ExitState() == TaskExitState.TaskExitNone)
        {
            var s = t.CPUStats();
            sb.Append(CultureInfo.InvariantCulture, $" cpu={s.UserTime},{s.SysTime}");
            if (t == t.ThreadGroup().Leader())
            {
                s = t.ThreadGroup().CPUStats();
                sb.Append(CultureInfo.InvariantCulture, $" tgcpu={s.UserTime},{s.SysTime}");
            }
        }
    }

    /// <summary>Replays a script golden of oracle/kernelgolden against a fresh kernel.</summary>
    public static void Replay(string name, bool bubble, bool cpu)
    {
        string[] golden = Golden.Lines("kernel", name);
        var f = new KernelTestFixture { Cpu = cpu };
        if (bubble)
        {
            f.Sched = new KernelFakeScheduler();
        }
        f.Init();
        f.Dump();
        int i = f.Out.Count;
        Assert.Equal(golden[..i], f.Out);
        while (i < golden.Length)
        {
            string line = golden[i];
            Assert.StartsWith("> ", line);
            int start = f.Out.Count;
            f.Op(line[2..]);
            for (int j = start; j < f.Out.Count; j++, i++)
            {
                Assert.True(i < golden.Length, $"extra output: {f.Out[j]}");
                Assert.True(golden[i] == f.Out[j], $"{name}:{i + 1} after {line}\nwant: {golden[i]}\ngot:  {f.Out[j]}");
            }
        }
    }
}

[Collection("KernelFixture")]
public sealed class KernelStage2GoldenTests
{
    private static bool Supported() =>
        OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
        System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096;

    [Fact]
    public void TimerArmDisarmDoesNotAllocate()
    {
        if (!Supported())
        {
            return;
        }
        var f = new KernelTestFixture();
        f.Init();
        try
        {
            var t = f.Task(1);
            Assert.Equal(Errno.NOERRNO, t.IntervalTimerCreate(f.K.MonotonicClock(), new Sigevent { Notify = Linux.SIGEV_NONE }, out var id));
            var arm = new Itimerspec { Value = new Timespec { Sec = 1 } };
            bool ok = true;
            void Loop()
            {
                for (int j = 0; j < 256; j++)
                {
                    ok &= t.IntervalTimerSettime(id, arm, false, out _) == Errno.NOERRNO;
                    ok &= t.IntervalTimerSettime(id, default, false, out _) == Errno.NOERRNO;
                }
            }
            long allocated = Alloc.Min(Loop);
            Assert.True(ok);
            Assert.Equal(0, allocated);
        }
        finally
        {
            f.K.Kill(Linux.WaitStatusExit(0));
            f.K.WaitExited();
        }
    }

    [Fact]
    public void TimersMatchGo()
    {
        if (Supported())
        {
            KernelTestFixture.Replay("timers.txt", bubble: true, cpu: true);
        }
    }
}
