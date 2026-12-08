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
        _ => throw new StateException($"task run state {state.GetType().Name} is not saved by the port"),
    };

    internal static object ToModel(this ITaskStop stop, ModelSaver s) =>
        throw new StateException($"task stop {stop.GetType().Name} is not saved by the port");

    internal static object ToModel(this ISyscallRestartBlock b, ModelSaver s) =>
        throw new StateException($"syscall restart block {b.GetType().Name} is not saved by the port");

    internal static object? ToModel(this ICgroup2 c, ModelSaver s) => s.Iface(c);

    internal static M.Cgroup ToModel(this Cgroup c, ModelSaver s) =>
        throw new StateException("cgroup v1 membership is not saved by the port");

    internal static MLinux.SignalInfo ToModel(this SignalInfo info, ModelSaver s) =>
        throw new StateException("queued signals are not saved by the port");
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
        if (_controllers.Count > 0 || _hierarchies.Count > 0 || _cgroups.Count > 0)
        {
            throw new StateException("cgroup v1 hierarchies are not saved by the port");
        }
        m.controllers = [];
        m.hierarchies = [];
        m.hierarchiesByName = [];
        m.cgroups = [];
        return m;
    }
}

public sealed partial class IntervalTimer
{
    internal M.IntervalTimer ToModel(ModelSaver s) => throw new StateException("POSIX interval timers are not saved by the port");
}

public sealed partial class SocketRecord
{
    internal M.SocketRecord ToModel(ModelSaver s) => throw new StateException("sockets are not saved by the port");
}

public sealed partial class CgroupMount
{
    internal M.CgroupMount ToModel(ModelSaver s) => throw new StateException("cgroup v1 mounts are not saved by the port");
}

internal sealed partial class TaskSeccomp
{
    internal M.TaskSeccomp ToModel(ModelSaver s) => throw new StateException("seccomp filters are not saved by the port");
}

internal sealed partial class PidStruct
{
    internal M.Pid ToModel(ModelSaver s) => throw new StateException("pidfd state is not saved by the port");
}

public sealed partial class TTY
{
    internal M.TTY ToModel(ModelSaver s) => throw new StateException("TTYs are not saved by the port");
}
