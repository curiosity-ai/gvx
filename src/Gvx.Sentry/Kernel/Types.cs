// Port of the small declarations of pkg/sentry/kernel: threads.go (ThreadID),
// sessions.go (SessionID, ProcessGroupID), task.go (TaskOrigin),
// task_exit.go (TaskExitState, events, WaitOptions, WaitResult),
// task_sched.go (TaskGoroutineState), task_stop.go (TaskStop), task_work.go
// (TaskWorker), context.go (context keys), and fd_table.go (FDFlags).

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Waiter;

namespace Gvx.Sentry.Kernel;

/// <summary>A thread identifier (Go: kernel.ThreadID).</summary>
public readonly record struct ThreadID(int Value)
{
    /// <summary>Formats like Go's String.</summary>
    public override string ToString() => Value.ToString(CultureInfo.InvariantCulture);

    public static implicit operator ThreadID(int v) => new(v);
}

/// <summary>A session identifier (Go: kernel.SessionID).</summary>
public readonly record struct SessionID(int Value)
{
    public override string ToString() => Value.ToString(CultureInfo.InvariantCulture);
}

/// <summary>A process group identifier (Go: kernel.ProcessGroupID).</summary>
public readonly record struct ProcessGroupID(int Value)
{
    public override string ToString() => Value.ToString(CultureInfo.InvariantCulture);
}

/// <summary>Where a task came from (Go: TaskOrigin).</summary>
public enum TaskOrigin : long
{
    /// <summary>Not known.</summary>
    OriginUnknown,

    /// <summary>Created by an exec request.</summary>
    OriginExec,
}

/// <summary>The exit state of a task (Go: TaskExitState).</summary>
public enum TaskExitState : uint
{
    TaskExitNone,
    TaskExitInitiated,
    TaskExitZombie,
    TaskExitDead,
}

/// <summary>The state of a task goroutine (Go: TaskGoroutineState).</summary>
public enum TaskGoroutineState : uint
{
    TaskGoroutineNonexistent,
    TaskGoroutineRunningSys,
    TaskGoroutineRunningApp,
    TaskGoroutineBlockedInterruptible,
    TaskGoroutineBlockedUninterruptible,
    TaskGoroutineStopped,
}

/// <summary>The disposition of a signal (Go: SignalAction).</summary>
public enum SignalAction : long
{
    SignalActionTerm,
    SignalActionCore,
    SignalActionStop,
    SignalActionIgnore,
    SignalActionHandler,
}

/// <summary>Whether the root init can ignore unhandled signals (Go: SignalUnkillablePolicy).</summary>
public enum SignalUnkillablePolicy : long
{
    SignalUnkillableNone,
    SignalUnkillableLinux,
}

/// <summary>Context.Value keys of the package (Go: contextID).</summary>
public enum ContextID : long
{
    CtxCanTrace,
    CtxKernel,
    CtxPIDNamespace,
    CtxTask,
    CtxUTSNamespace,
    CtxCgroupNamespace,
    CtxFSRestore,
}

/// <summary>
/// A condition that stops a task goroutine (Go: TaskStop). Implementations
/// are compared by type, as Go compares them with type assertions.
/// </summary>
public interface ITaskStop
{
    /// <summary>Whether SIGKILL ends the stop.</summary>
    bool Killable();
}

/// <summary>Deferred work that runs on a task goroutine (Go: TaskWorker).</summary>
public interface ITaskWorker
{
    void TaskWork(Task t);
}

/// <summary>An action that runs when a task is destroyed (Go: TaskDestroyAction).</summary>
public interface ITaskDestroyAction
{
    void TaskDestroyAction(IContext ctx);
}

/// <summary>The flags of a file descriptor (Go: FDFlags).</summary>
public readonly record struct FDFlags(bool CloseOnExec)
{
    /// <summary>The O_CLOEXEC form.</summary>
    public ulong ToLinuxFileFlags() => CloseOnExec ? (ulong)Linux.O_CLOEXEC : 0;

    /// <summary>The FD_CLOEXEC form.</summary>
    public ulong ToLinuxFDFlags() => CloseOnExec ? (ulong)Linux.FD_CLOEXEC : 0;
}

/// <summary>Options of Task.Wait (Go: WaitOptions).</summary>
public sealed class WaitOptions
{
    /// <summary>If not zero, only this thread ID is waited for.</summary>
    public ThreadID SpecificTID;

    /// <summary>If not null, only this thread group is waited for.</summary>
    public ThreadGroup? SpecificThreadGroup;

    /// <summary>If not zero, only this process group is waited for.</summary>
    public ProcessGroupID SpecificPGID;

    /// <summary>Wait for non-clone tasks.</summary>
    public bool NonCloneTasks;

    /// <summary>Wait for clone tasks.</summary>
    public bool CloneTasks;

    /// <summary>Wait for children of tasks in the same thread group.</summary>
    public bool SiblingChildren;

    /// <summary>The events to wait for.</summary>
    public EventMask Events;

    /// <summary>Whether a found event is consumed.</summary>
    public bool ConsumeEvent;

    /// <summary>The error for an interrupted block. NOERRNO means do not block.</summary>
    public Errno BlockInterruptErr;

    /// <summary>Do not block even if BlockInterruptErr is set.</summary>
    public bool NonBlock;
}

/// <summary>The result of Task.Wait (Go: WaitResult).</summary>
public sealed class WaitResult
{
    public Task Task = null!;
    public ThreadID TID;
    public Auth.UID UID;
    public EventMask Event;
    public WaitStatus Status;
}

/// <summary>Package constants.</summary>
public static partial class KernelConsts
{
    /// <summary>The most tasks of a PID namespace (Go: TasksLimit).</summary>
    public const int TasksLimit = 1 << 16;

    /// <summary>The TID of init.</summary>
    public const int InitTID = 1;

    /// <summary>The largest file descriptor table (Go: MaxFdLimit).</summary>
    public const int MaxFdLimit = int.MaxValue;

    /// <summary>Wait events (Go: EventExit and friends).</summary>
    public const EventMask EventExit = (EventMask)1;
    public const EventMask EventChildGroupStop = (EventMask)2;
    public const EventMask EventTraceeStop = (EventMask)4;
    public const EventMask EventGroupContinue = (EventMask)8;

    /// <summary>A non-blocking Wait found eligible threads but no events (Go: ErrNoWaitableEvent).</summary>
    public const Errno ErrNoWaitableEvent = (Errno)(GoErr.Base + 0x100);

    /// <summary>Supported clone flags (Go: SupportedCloneFlags).</summary>
    public const ulong SupportedCloneFlags = Linux.CLONE_VM | Linux.CLONE_FS | Linux.CLONE_FILES | Linux.CLONE_SYSVSEM |
        Linux.CLONE_THREAD | Linux.CLONE_SIGHAND | Linux.CLONE_NEWPID |
        Linux.CLONE_CHILD_CLEARTID | Linux.CLONE_CHILD_SETTID | Linux.CLONE_PARENT |
        Linux.CLONE_PARENT_SETTID | Linux.CLONE_SETTLS | Linux.CLONE_NEWUSER | Linux.CLONE_NEWUTS |
        Linux.CLONE_NEWIPC | Linux.CLONE_NEWNET | Linux.CLONE_PTRACE | Linux.CLONE_UNTRACED |
        Linux.CLONE_IO | Linux.CLONE_VFORK | Linux.CLONE_DETACHED | Linux.CLONE_NEWNS |
        Linux.CLONE_PIDFD | Linux.CLONE_CLEAR_SIGHAND | Linux.CLONE_INTO_CGROUP |
        Linux.CLONE_NEWCGROUP;

    /// <summary>SIGKILL and SIGSTOP (Go: UnblockableSignals).</summary>
    public static readonly SignalSet UnblockableSignals = Linux.MakeSignalSet(new Signal(Linux.SIGKILL), new Signal(Linux.SIGSTOP));

    /// <summary>The stop signals (Go: StopSignals).</summary>
    public static readonly SignalSet StopSignals = Linux.MakeSignalSet(
        new Signal(Linux.SIGSTOP), new Signal(Linux.SIGTSTP), new Signal(Linux.SIGTTIN), new Signal(Linux.SIGTTOU));

    /// <summary>The signal that panics the sentry (Go: SignalPanic).</summary>
    public static readonly Signal SignalPanic = new(Linux.SIGUSR2);
}
