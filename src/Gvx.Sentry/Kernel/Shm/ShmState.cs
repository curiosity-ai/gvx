// The stateify code of SysV shared memory segments (pkg/sentry/kernel/shm
// shm_state_autogen.go and shm.go's afterLoad).

using Gvx.Sentry.Memmap;
using Gvx.Sentry.StateModel;
using KTime = Gvx.Sentry.Ktime.Time;
using M = Gvx.Sentry.StateModel.Sentry.Kernel.Shm;
using MKtime = Gvx.Sentry.StateModel.Sentry.Ktime;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Kernel.Shm;

public sealed partial class Shm
{
    // A loaded segment (Go: the fields stateify loads, then afterLoad, which
    // takes the MemoryFile of the restore).
    private Shm(M.Shm m, ModelLoader l)
    {
        _mf = l.Kernel!.MemoryFile()!;
        _registry = Registry.Load(l, m.registry)!;
        _devID = m.devID;
        Size = m.size;
        _effectiveSize = m.effectiveSize;
        _fr = new FileRange(m.fr.Start, m.fr.End);
        Obj = Ipc.Object.Load(l, m.obj!);
        _creatorPID = m.creatorPID;
    }

    internal M.Shm ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Shm m))
        {
            return m;
        }
        m = s.Add(this, new M.Shm());
        m.ShmRefs = new M.ShmRefs { refCount = S.I64(_refs.ReadRefs()) };
        m.registry = _registry.ToModel(s);
        m.devID = _devID;
        m.size = Size;
        m.effectiveSize = _effectiveSize;
        m.fr = new StateModel.Sentry.Memmap.FileRange { Start = _fr.Start, End = _fr.End };
        m.obj = Obj.ToModel(s);
        lock (Mu)
        {
            m.attachTime = new MKtime.Time { ns = _attachTime.Nanoseconds() };
            m.detachTime = new MKtime.Time { ns = _detachTime.Nanoseconds() };
            m.changeTime = new MKtime.Time { ns = _changeTime.Nanoseconds() };
            m.lastAttachDetachPID = _lastAttachDetachPID;
            m.pendingDestruction = PendingDestruction;
        }
        m.creatorPID = _creatorPID;
        return m;
    }

    internal static Shm? Load(ModelLoader l, M.Shm? m) => l.Obj(m, m => new Shm(m, l), (shm, m) =>
    {
        shm._refs.LoadRefs(shm, m.ShmRefs.refCount.value);
        shm._attachTime = KTime.FromNanoseconds(m.attachTime.ns);
        shm._detachTime = KTime.FromNanoseconds(m.detachTime.ns);
        shm._changeTime = KTime.FromNanoseconds(m.changeTime.ns);
        shm._lastAttachDetachPID = m.lastAttachDetachPID;
        shm.PendingDestruction = m.pendingDestruction;
    });
}

/// <summary>Interface dispatch of the SysV IPC mechanism models.</summary>
internal static class IpcModels
{
    internal static object? Model(ModelSaver s, object live) => live switch
    {
        Shm shm => shm.ToModel(s),
        Semaphore.Set set => set.ToModel(s),
        Msgqueue.Queue q => q.ToModel(s),
        _ => null,
    };

    internal static object? Live(ModelLoader l, object m) => m switch
    {
        M.Shm shm => Shm.Load(l, shm),
        StateModel.Sentry.Kernel.Semaphore.Set set => Semaphore.Set.Load(l, set),
        StateModel.Sentry.Kernel.Msgqueue.Queue q => Msgqueue.Queue.Load(l, q),
        _ => null,
    };
}

