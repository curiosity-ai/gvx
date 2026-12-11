// The save side of the remaining pkg/sentry/kernel types: run states,
// cgroup registries, and the objects the port cannot save yet, which fail
// the save with a StateException naming them.

using Gvx.Abi;
using Gvx.Sentry.StateModel;
using Gvx.State;
using M = Gvx.Sentry.StateModel.Sentry.Kernel;
using MA = Gvx.Sentry.StateModel.Sentry.Arch;
using MLinux = Gvx.Sentry.StateModel.Abi.Linux;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Kernel;

internal static class KernelSaveExtensions
{
    internal static MA.AuxEntry ToModel(this Arch.AuxEntry a) => new() { Key = a.Key, Value = a.Value.Value };

    /// <summary>The model of a run state: Go's run states are typed nil pointers or structs.</summary>
    internal static object? ToModel(this TaskRunState state, ModelSaver s) => state switch
    {
        RunApp => GoNilPointer.Of<M.RunApp>(),
        RunExit => GoNilPointer.Of<M.RunExit>(),
        RunExitMain => GoNilPointer.Of<M.RunExitMain>(),
        RunExitNotify => GoNilPointer.Of<M.RunExitNotify>(),
        RunInterrupt => GoNilPointer.Of<M.RunInterrupt>(),
        RunInterruptAfterSignalDeliveryStop => GoNilPointer.Of<M.RunInterruptAfterSignalDeliveryStop>(),
        RunSyscallAfterSyscallEnterStop => GoNilPointer.Of<M.RunSyscallAfterSyscallEnterStop>(),
        RunSyscallAfterSysemuStop => GoNilPointer.Of<M.RunSyscallAfterSysemuStop>(),
        RunSyscallReinvoke => GoNilPointer.Of<M.RunSyscallReinvoke>(),
        RunSyscallExit => GoNilPointer.Of<M.RunSyscallExit>(),
        RunSyscallAfterPtraceEventSeccomp => GoNilPointer.Of<M.RunSyscallAfterPtraceEventSeccomp>(),
        _ => throw new StateException($"task run state {state.GetType().Name} is not saved by the port"),
    };

    /// <summary>The model of a task stop: Go's group and frozen stops are typed nil pointers.</summary>
    internal static object ToModel(this ITaskStop stop, ModelSaver s) => stop switch
    {
        GroupStop => GoNilPointer.Of<M.GroupStop>(),
        FrozenStop => GoNilPointer.Of<M.FrozenStop>(),
        _ => throw new StateException($"task stop {stop.GetType().Name} is not saved by the port"),
    };

    /// <summary>The model of a restart block; the blocks live in syscalls/linux.</summary>
    internal static object ToModel(this ISyscallRestartBlock b, ModelSaver s, Task owner) =>
        Syscalls.Linux.Linux.RestartBlockModel(b, s, owner)
        ?? throw new StateException($"syscall restart block {b.GetType().Name} is not saved by the port");

    internal static object? ToModel(this ICgroup2 c, ModelSaver s) => s.Iface(c);

    internal static M.Cgroup ToModel(this Cgroup c, ModelSaver s) =>
        new() { Dentry = c.Dentry.ToModel(s), CgroupImpl = s.Iface(c.Impl) };

    /// <summary>The model of a queued signal's information; Go points to it from the pending signal.</summary>
    internal static MLinux.SignalInfo ToModel(this SignalInfo info, ModelSaver s)
    {
        var m = new MLinux.SignalInfo { Signo = info.Signo, Errno = info.Errno, Code = info.Code };
        ((ReadOnlySpan<byte>)info.Fields).CopyTo(m.Fields);
        return m;
    }
}

public sealed partial class Kernel
{
    /// <summary>
    /// Saves the task or thread group whose CPU clock c is, so that its
    /// model holds the model of c, which Go saves as a field of its owner.
    /// The kernel is paused.
    /// </summary>
    internal void SaveCPUClockOwner(Ktime.SyntheticClock c, ModelSaver s)
    {
        foreach (Task t in Tasks!.Root.Tids.Keys)
        {
            if (ReferenceEquals(t.AppCPUClock, c) || ReferenceEquals(t.AppSysCPUClock, c))
            {
                t.ToModel(s);
                return;
            }
            if (ReferenceEquals(t.Tg.AppCPUClock, c) || ReferenceEquals(t.Tg.AppSysCPUClock, c))
            {
                t.Tg.ToModel(s);
                return;
            }
        }
    }
}

public sealed partial class SyslogMessages
{
    internal GoSlice<byte> MsgForSave()
    {
        lock (_mu)
        {
            return _msg is null ? default : (byte[])_msg.Clone();
        }
    }
}

public sealed partial class CgroupRegistry
{
    internal M.CgroupRegistry ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.CgroupRegistry m))
        {
            return m;
        }
        m = s.Add(this, new M.CgroupRegistry());
        m.v2fs = V2fs?.ToModel(s);
        m.lastHierarchyID = S.U32(_lastHierarchyID.Load());
        m.lastCgroupID = S.U32(_lastCgroupID.Load());
        lock (_mu)
        {
            m.controllers = [];
            foreach ((string ty, ICgroupController c) in _controllers)
            {
                m.controllers[S.S(ty)] = s.Iface(c);
            }
            // Go copies a hierarchy into both maps; the copies share the controller map.
            var hs = new Dictionary<CgroupHierarchy, M.Hierarchy>(ReferenceEqualityComparer.Instance);
            M.Hierarchy H(CgroupHierarchy h)
            {
                if (!hs.TryGetValue(h, out M.Hierarchy hm))
                {
                    hm = new M.Hierarchy { id = h.Id, name = S.S(h.Name), controllers = [], fs = h.Fs.ToModel(s) };
                    foreach ((string ty, ICgroupController c) in h.Controllers)
                    {
                        hm.controllers[S.S(ty)] = s.Iface(c);
                    }
                    hs[h] = hm;
                }
                return hm;
            }
            m.hierarchies = [];
            foreach ((uint id, CgroupHierarchy h) in _hierarchies)
            {
                m.hierarchies[id] = H(h);
            }
            m.hierarchiesByName = [];
            foreach ((string name, CgroupHierarchy h) in _hierarchiesByName)
            {
                m.hierarchiesByName[S.S(name)] = H(h);
            }
            m.cgroups = [];
            foreach ((uint id, ICgroupImpl c) in _cgroups)
            {
                m.cgroups[id] = s.Iface(c);
            }
        }
        return m;
    }
}

public sealed partial class IntervalTimer
{
    internal M.IntervalTimer ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.IntervalTimer m))
        {
            return m;
        }
        m = s.Add(this, new M.IntervalTimer());
        m.timer = s.Iface(_timer);
        m.clock = s.Iface(_clock);
        m.target = _target?.ToModel(s);
        m.signo = _signo.Value;
        m.id = _id.Value;
        m.sigval = _sigval;
        m.group = _group;
        m.sigpending = _sigpending;
        m.sigorphan = _sigorphan;
        m.overrunCur = _overrunCur;
        m.overrunLast = _overrunLast;
        return m;
    }
}

public sealed partial class SocketRecord
{
    internal M.SocketRecord ToModel(ModelSaver s) =>
        s.TryGet(this, out M.SocketRecord m) ? m : s.Add(this, new M.SocketRecord { k = K?.ToModel(s), Sock = Sock.ToModel(s), ID = ID });

    internal static SocketRecord? Load(ModelLoader l, M.SocketRecord? m) => l.Obj(m, m => new SocketRecord { K = l.Kernel, ID = m.ID }, (r, m) =>
        r.Sock = Vfs.FileDescription.Load(l, m.Sock)!);
}

public sealed partial class CgroupMount
{
    internal M.CgroupMount ToModel(ModelSaver s) =>
        s.TryGet(this, out M.CgroupMount m) ? m : s.Add(this, new M.CgroupMount { Fs = Fs.ToModel(s), Root = Root.ToModel(s), Mount = Mount.ToModel(s) });

    internal static CgroupMount? Load(ModelLoader l, M.CgroupMount? m) => l.Obj(m, _ => new CgroupMount(), (c, m) =>
    {
        c.Fs = Vfs.Filesystem.Load(l, m.Fs)!;
        c.Root = Vfs.Dentry.Load(l, m.Root)!;
        c.Mount = Vfs.Mount.Load(l, m.Mount)!;
    });
}

internal sealed partial class TaskSeccomp
{
    internal M.TaskSeccomp ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.TaskSeccomp m))
        {
            return m;
        }
        m = s.Add(this, new M.TaskSeccomp());
        m.filters = Filters.Length == 0 ? default : Array.ConvertAll(Filters, f => f.ToModel(s));
        Cache.CopyTo(m.cache, 0);
        m.cacheAuditNumber = CacheAuditNumber;
        return m;
    }
}

public readonly partial struct SyscallFilter
{
    internal M.SyscallFilter ToModel(ModelSaver s)
    {
        ReadOnlySpan<Gvx.Bpf.Instruction> insns = _program.Instructions;
        var mi = new StateModel.Bpf.Instruction[insns.Length];
        for (int i = 0; i < mi.Length; i++)
        {
            mi[i] = new StateModel.Bpf.Instruction { OpCode = insns[i].OpCode, JumpIfTrue = insns[i].JumpIfTrue, JumpIfFalse = insns[i].JumpIfFalse, K = insns[i].K };
        }
        M.FixedSyscallActions? fixedModel = null;
        if (_fixed is not null)
        {
            if (s.TryGet(_fixed, out M.FixedSyscallActions fm))
            {
                fixedModel = fm;
            }
            else
            {
                fixedModel = s.Add(_fixed, new M.FixedSyscallActions { auditNumber = _fixed.AuditNumber });
                _fixed.Actions.CopyTo(fixedModel.actions, 0);
            }
        }
        return new M.SyscallFilter { program = new StateModel.Bpf.Program { instructions = mi.Length == 0 ? default : mi }, @fixed = fixedModel };
    }

    internal static SyscallFilter FromModel(ModelLoader l, M.SyscallFilter m)
    {
        var insns = new Gvx.Bpf.Instruction[m.program.instructions.Length];
        ReadOnlySpan<StateModel.Bpf.Instruction> mi = m.program.instructions.Span;
        for (int i = 0; i < insns.Length; i++)
        {
            insns[i] = new Gvx.Bpf.Instruction { OpCode = mi[i].OpCode, JumpIfTrue = mi[i].JumpIfTrue, JumpIfFalse = mi[i].JumpIfFalse, K = mi[i].K };
        }
        FixedSyscallActions? fixedActions = l.Obj(m.@fixed, f =>
        {
            var a = new FixedSyscallActions(f.auditNumber);
            f.actions.CopyTo(a.Actions, 0);
            return a;
        }, static (_, _) => { });
        return new SyscallFilter(Gvx.Bpf.Program.FromSavedInstructions(insns), fixedActions);
    }
}

internal sealed partial class PidStruct
{
    internal M.Pid ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Pid m))
        {
            return m;
        }
        m = s.Add(this, new M.Pid());
        m.t = T?.ToModel(s);
        m.ready = S.B(Ready.Load());
        m.notifier = Notifier.ToModel();
        return m;
    }

    private PidStruct(ModelLoader l)
    {
    }

    internal static PidStruct? Load(ModelLoader l, M.Pid? m) => l.Obj(m, _ => new PidStruct(l), (p, m) =>
    {
        p._t = Task.Load(l, m.t);
        p.Ready.Store(ModelLoader.B(m.ready));
    });
}

public sealed partial class PidFD
{
    internal M.PidFD ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.PidFD m))
        {
            return m;
        }
        m = s.Add(this, new M.PidFD());
        Vfsfd.FillModel(s, m.vfsFD);
        m.isThread = IsThread;
        m.pid = Pid.ToModel(s);
        return m;
    }

    internal static PidFD? Load(ModelLoader l, M.PidFD? m) => l.Obj(m, m =>
    {
        var fd = new PidFD(PidStruct.Load(l, m.pid)!, m.isThread);
        l.Add(m.vfsFD, fd.Vfsfd);
        return fd;
    }, (fd, m) => fd.Vfsfd.FromModel(l, m.vfsFD));
}

public sealed partial class TTY
{
    internal M.TTY ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.TTY m))
        {
            return m;
        }
        m = s.Add(this, new M.TTY());
        m.TTYOperations = s.Iface(Operations);
        m.index = _index;
        m.devID = S.U32(_devID.Load());
        lock (Mu)
        {
            m.tg = Tg?.ToModel(s);
        }
        return m;
    }

    internal static TTY? Load(ModelLoader l, M.TTY? m) => l.Obj(m, m =>
        new TTY(m.index, (ITTYOperations)ModelLoad.Iface(l, m.TTYOperations)!), (t, m) =>
        {
            t._devID.Store(m.devID.value);
            t.Tg = Gvx.Sentry.Kernel.ThreadGroup.Load(l, m.tg);
        });
}
