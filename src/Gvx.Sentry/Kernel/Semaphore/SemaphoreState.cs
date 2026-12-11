// The stateify code of SysV semaphore sets (pkg/sentry/kernel/semaphore
// semaphore_state_autogen.go). Go fails a save while a semaphore has
// waiters; the port does the same.

using Gvx.Sentry.StateModel;
using Gvx.State;
using IpcObject = Gvx.Sentry.Kernel.Ipc.Object;
using KTime = Gvx.Sentry.Ktime.Time;
using M = Gvx.Sentry.StateModel.Sentry.Kernel.Semaphore;
using MKtime = Gvx.Sentry.StateModel.Sentry.Ktime;

namespace Gvx.Sentry.Kernel.Semaphore;

public sealed partial class Set
{
    internal M.Set ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Set m))
        {
            return m;
        }
        m = s.Add(this, new M.Set());
        m.registry = _registry.ToModel(s);
        m.obj = Obj.ToModel(s);
        lock (_mu)
        {
            m.opTime = new MKtime.Time { ns = _opTime.Nanoseconds() };
            m.changeTime = new MKtime.Time { ns = _changeTime.Nanoseconds() };
            var sems = new M.Sem[_sems.Length];
            for (int i = 0; i < _sems.Length; i++)
            {
                if (!_sems[i].Waiters.Empty())
                {
                    throw new StateException("waiters is not the zero value, expected zero");
                }
                sems[i] = new M.Sem { value = _sems[i].Value, pid = _sems[i].Pid };
            }
            m.sems = sems;
            m.dead = _dead;
        }
        return m;
    }

    internal static Set? Load(ModelLoader l, M.Set? m) => l.Obj(m, m => new Set(
        Registry.Load(l, m.registry)!,
        IpcObject.Load(l, m.obj!),
        KTime.FromNanoseconds(m.changeTime.ns),
        m.sems.Length), (set, m) =>
    {
        lock (set._mu)
        {
            set._opTime = KTime.FromNanoseconds(m.opTime.ns);
            ReadOnlySpan<M.Sem> sems = m.sems.Span;
            for (int i = 0; i < sems.Length; i++)
            {
                set._sems[i].Value = sems[i].value;
                set._sems[i].Pid = sems[i].pid;
            }
            set._dead = m.dead;
        }
    });
}
