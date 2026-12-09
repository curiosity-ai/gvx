// Port of pkg/shim/v1/proc/init_state.go, exec_state.go, and
// deleted_state.go.

using Gvx.Containerd;
using Gvx.Internal.Gvxshim;
using Gvx.Runsc;
using Gvx.Shim.GoRunc;
using Gvx.Shim.V1.Extension;
using Gvx.Shim.V1.Runsccmd;

namespace Gvx.Shim.V1.Proc;

// Go: stateTransition.
internal enum StateTransition
{
    Running,
    Stopped,
    Deleted,
}

/// <summary>The state of an init process (Go: initState).</summary>
internal interface IInitState
{
    void Start(ShimContext ctx, RestoreConfig? restoreConf);

    void Delete(ShimContext ctx);

    IProcess Exec(ShimContext ctx, string path, ExecConfig r);

    string State(ShimContext ctx);

    Stats Stats(ShimContext ctx, string id);

    void Kill(ShimContext ctx, uint sig, bool all);

    void SetExited(long status);

    void CheckpointSandbox(ShimContext ctx, CheckpointOpts opts);
}

/// <summary>The state of an exec'd process (Go: execState).</summary>
internal interface IExecState
{
    void Resize(WinSize ws);

    void Start(ShimContext ctx, RestoreConfig? restoreConf);

    void Delete(ShimContext ctx);

    void Kill(ShimContext ctx, uint sig, bool all);

    void SetExited(long status);
}

internal static class States
{
    public static string Name(StateTransition t) => t switch
    {
        StateTransition.Running => "running",
        StateTransition.Stopped => "stopped",
        StateTransition.Deleted => "deleted",
        _ => throw new InvalidOperationException($"unknown state: {(int)t}"),
    };

    public static Exception InvalidTransition(string from, StateTransition to) =>
        new InvalidOperationException($"invalid state transition {GoText.Quote(from)} to {GoText.Quote(Name(to))}");

    // Go: handleStoppedKill.
    public static void HandleStoppedKill(uint signal)
    {
        if (signal is 15 or 9)
        {
            // Container is already stopped, so everything inside the
            // container has already been killed.
            return;
        }
        throw Errgrpc.ToGRPCf(Errdefs.ErrNotFound, "process not found");
    }
}

// Go: createdState.
internal sealed class CreatedState(Init p) : IInitState
{
    private void Transition(StateTransition t) => p.InitState = t switch
    {
        StateTransition.Running => new RunningState(p),
        StateTransition.Stopped => new StoppedState(p),
        StateTransition.Deleted => new DeletedState(),
        _ => throw States.InvalidTransition("created", t),
    };

    public void Start(ShimContext ctx, RestoreConfig? restoreConf)
    {
        try
        {
            p.StartProcess(ctx, restoreConf);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            // A non-root container that cannot start stays created forever,
            // and containerd cannot delete a created container; treat it as
            // stopped.
            if (!p.Sandbox)
            {
                p.CloseIOForStartFailure();
                p.SetExitedLocked(Proc.InternalErrorCode);
                Transition(StateTransition.Stopped);
            }
            throw;
        }
        Transition(StateTransition.Running);
    }

    public void Delete(ShimContext ctx)
    {
        p.DeleteProcess(ctx);
        Transition(StateTransition.Deleted);
    }

    public void Kill(ShimContext ctx, uint sig, bool all) => p.KillProcess(ctx, sig, all);

    public void SetExited(long status)
    {
        p.SetExitedLocked(status);
        Transition(StateTransition.Stopped);
    }

    public IProcess Exec(ShimContext ctx, string path, ExecConfig r) => p.ExecProcess(path, r);

    public string State(ShimContext ctx) => p.State(ctx);

    public Stats Stats(ShimContext ctx, string id) => p.StatsProcess(ctx, id);

    public void CheckpointSandbox(ShimContext ctx, CheckpointOpts opts) =>
        throw new RunscException("cannot checkpoint a created container (not running)");
}

// Go: runningState.
internal sealed class RunningState(Init p) : IInitState
{
    private void Transition(StateTransition t) => p.InitState = t switch
    {
        StateTransition.Stopped => new StoppedState(p),
        _ => throw States.InvalidTransition("running", t),
    };

    public void Start(ShimContext ctx, RestoreConfig? restoreConf) => throw new RunscException("cannot start a running container");

    public void Delete(ShimContext ctx) => throw new RunscException("cannot delete a running container");

    public void Kill(ShimContext ctx, uint sig, bool all) => p.KillProcess(ctx, sig, all);

    public void SetExited(long status)
    {
        p.SetExitedLocked(status);
        Transition(StateTransition.Stopped);
    }

    public IProcess Exec(ShimContext ctx, string path, ExecConfig r) => p.ExecProcess(path, r);

    public string State(ShimContext ctx) => p.State(ctx);

    public Stats Stats(ShimContext ctx, string id) => p.StatsProcess(ctx, id);

    public void CheckpointSandbox(ShimContext ctx, CheckpointOpts opts) => p.CheckpointSandboxProcess(ctx, opts);
}

// Go: stoppedState.
internal sealed class StoppedState(Init process) : IInitState
{
    private void Transition(StateTransition t) => process.InitState = t switch
    {
        StateTransition.Deleted => new DeletedState(),
        _ => throw States.InvalidTransition("stopped", t),
    };

    public void Start(ShimContext ctx, RestoreConfig? restoreConf) => throw new RunscException("cannot start a stopped container");

    public void Delete(ShimContext ctx)
    {
        process.DeleteProcess(ctx);
        Transition(StateTransition.Deleted);
    }

    public void Kill(ShimContext ctx, uint sig, bool all) => States.HandleStoppedKill(sig);

    public void SetExited(long status) => process.SetExitedLocked(status);

    public IProcess Exec(ShimContext ctx, string path, ExecConfig r) => throw new RunscException("cannot exec in a stopped state");

    public string State(ShimContext ctx) => "stopped";

    public Stats Stats(ShimContext ctx, string id) => throw new RunscException("cannot stat a stopped container");

    public void CheckpointSandbox(ShimContext ctx, CheckpointOpts opts) => throw new RunscException("cannot checkpoint a stopped container");
}

// Go: deletedState, which serves both process kinds.
internal sealed class DeletedState : IInitState, IExecState
{
    public void Resize(WinSize ws) => throw new RunscException("cannot resize a deleted container/process");

    public void Start(ShimContext ctx, RestoreConfig? restoreConf) => throw new RunscException("cannot start a deleted container/process");

    public void Delete(ShimContext ctx) => throw Errdefs.Wrap("cannot delete a deleted container/process", Errdefs.ErrNotFound);

    public void Kill(ShimContext ctx, uint sig, bool all) => States.HandleStoppedKill(sig);

    public void SetExited(long status)
    {
    }

    public IProcess Exec(ShimContext ctx, string path, ExecConfig r) => throw new RunscException("cannot exec in a deleted state");

    // There is no "deleted" state; the closest one is stopped.
    public string State(ShimContext ctx) => "stopped";

    public Stats Stats(ShimContext ctx, string id) => throw new RunscException("cannot stat a stopped container/process");

    public void CheckpointSandbox(ShimContext ctx, CheckpointOpts opts) => throw new RunscException("cannot checkpoint a deleted container/process");
}

// Go: execCreatedState.
internal sealed class ExecCreatedState(ExecProcess p) : IExecState
{
    private void Transition(StateTransition t) => p.ExecState = t switch
    {
        StateTransition.Running => new ExecRunningState(p),
        StateTransition.Stopped => new ExecStoppedState(p),
        StateTransition.Deleted => new DeletedState(),
        _ => throw States.InvalidTransition("created", t),
    };

    public void Resize(WinSize ws) => p.ResizeLocked(ws);

    public void Start(ShimContext ctx, RestoreConfig? restoreConf)
    {
        if (restoreConf is not null)
        {
            throw new RunscException("cannot restore an exec'd process");
        }
        p.StartProcess(ctx);
        Transition(StateTransition.Running);
    }

    public void Delete(ShimContext ctx)
    {
        p.DeleteProcess(ctx);
        Transition(StateTransition.Deleted);
    }

    public void Kill(ShimContext ctx, uint sig, bool all) => p.KillProcess(ctx, sig);

    public void SetExited(long status)
    {
        p.SetExitedLocked(status);
        Transition(StateTransition.Stopped);
    }
}

// Go: execRunningState.
internal sealed class ExecRunningState(ExecProcess p) : IExecState
{
    private void Transition(StateTransition t) => p.ExecState = t switch
    {
        StateTransition.Stopped => new ExecStoppedState(p),
        _ => throw States.InvalidTransition("running", t),
    };

    public void Resize(WinSize ws) => p.ResizeLocked(ws);

    public void Start(ShimContext ctx, RestoreConfig? restoreConf) => throw new RunscException("cannot start a running process");

    public void Delete(ShimContext ctx) => throw new RunscException("cannot delete a running process");

    public void Kill(ShimContext ctx, uint sig, bool all) => p.KillProcess(ctx, sig);

    public void SetExited(long status)
    {
        p.SetExitedLocked(status);
        Transition(StateTransition.Stopped);
    }
}

// Go: execStoppedState.
internal sealed class ExecStoppedState(ExecProcess p) : IExecState
{
    private void Transition(StateTransition t) => p.ExecState = t switch
    {
        StateTransition.Deleted => new DeletedState(),
        _ => throw States.InvalidTransition("stopped", t),
    };

    public void Resize(WinSize ws) => throw new RunscException("cannot resize a stopped container");

    public void Start(ShimContext ctx, RestoreConfig? restoreConf) => throw new RunscException("cannot start a stopped process");

    public void Delete(ShimContext ctx)
    {
        p.DeleteProcess(ctx);
        Transition(StateTransition.Deleted);
    }

    public void Kill(ShimContext ctx, uint sig, bool all) => States.HandleStoppedKill(sig);

    public void SetExited(long status)
    {
    }
}
