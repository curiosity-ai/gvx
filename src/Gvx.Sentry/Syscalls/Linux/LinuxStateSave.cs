// Save and restore of the syscall restart blocks of
// pkg/sentry/syscalls/linux (linux_state_autogen.go: futexWaitRestartBlock in
// sys_futex.go, pollRestartBlock in sys_poll.go, and
// clockNanosleepRestartBlock in sys_time.go), through the state model.

using Gvx.Sentry.Kernel;
using Gvx.Sentry.StateModel;
using Gvx.State;
using KTask = Gvx.Sentry.Kernel.Task;
using KtimeLoad = Gvx.Sentry.Ktime.KtimeLoad;
using M = Gvx.Sentry.StateModel.Sentry.Syscalls.Linux;
using MKtime = Gvx.Sentry.StateModel.Sentry.Ktime;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    /// <summary>
    /// The model of a restart block of this package, or null if b is not
    /// one. Go saves the block by pointer. owner is the task that holds the
    /// block.
    /// </summary>
    internal static object? RestartBlockModel(ISyscallRestartBlock b, ModelSaver s, KTask? owner)
    {
        if (s.TryGet(b, out object model))
        {
            return model;
        }
        switch (b)
        {
            case FutexWaitRestartBlock f:
                return s.Add(f, new M.FutexWaitRestartBlock
                {
                    duration = f.Duration,
                    addr = f.FutexAddr,
                    @private = f.Private,
                    val = f.Val,
                    mask = f.Mask,
                });
            case PollRestartBlock p:
                return s.Add(p, new M.PollRestartBlock { pfdAddr = p.PfdAddr.Value, nfds = p.Nfds, timeout = p.Timeout });
            case ClockNanosleepRestartBlock n:
            {
                // Go's CPU clocks are fields of their task or thread group,
                // whose model must hold the clock's model before it is
                // referenced.
                if (n.Clock is Ktime.SyntheticClock sc && !s.TryGet(sc, out MKtime.SyntheticClock _))
                {
                    owner?.Kernel().SaveCPUClockOwner(sc, s);
                }
                var m = s.Add(n, new M.ClockNanosleepRestartBlock
                {
                    end = new MKtime.Time { ns = n.End.Nanoseconds() },
                    rem = n.Rem.Value,
                });
                m.c = s.Iface(n.Clock);
                return m;
            }
            default:
                return null;
        }
    }

    /// <summary>The live restart block of a model of this package, or null if m is not one.</summary>
    internal static ISyscallRestartBlock? RestartBlockFromModel(ModelLoader l, object m)
    {
        if (l.TryGet(m, out ISyscallRestartBlock live))
        {
            return live;
        }
        return m switch
        {
            M.FutexWaitRestartBlock f => l.Add(f, new FutexWaitRestartBlock(f.duration, f.addr, f.@private, f.val, f.mask)),
            M.PollRestartBlock p => l.Add(p, new PollRestartBlock(new Addr(p.pfdAddr), p.nfds, p.timeout)),
            M.ClockNanosleepRestartBlock n => l.Add(n, new ClockNanosleepRestartBlock(
                KtimeLoad.ClockFromModel(l, n.c), Ktime.Time.FromNanoseconds(n.end.ns), new Addr(n.rem))),
            _ => null,
        };
    }
}
