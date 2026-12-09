// Port of pkg/sentry/kernel/task_image.go and task_exec.go. Seccheck
// execve points are not ported.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Mm;
using Gvx.Sentry.Vfs;
using System.Runtime.CompilerServices;
using DumpabilityKind = Gvx.Sentry.Mm.Dumpability;
using FutexManager = Gvx.Sentry.Kernel.Futex.Manager;
using LoaderPkg = Gvx.Sentry.Loader.Loader;
using LoadArgs = Gvx.Sentry.Loader.LoadArgs;
using SysErr = Gvx.Syserr.Error;
using SyserrPkg = Gvx.Syserr;

namespace Gvx.Sentry.Kernel;

/// <summary>The image of a task: its address space and registers (Go: TaskImage).</summary>
public sealed partial class TaskImage
{
    /// <summary>The name of the executable.</summary>
    public string Name = "";

    /// <summary>The register state.</summary>
    public IArchContext? Arch;

    /// <summary>The address space.</summary>
    public MemoryManager? MemoryManager;

    internal FutexManager? Fu;
    internal SyscallTable? St;

    /// <summary>Whether the image is not dumpable.</summary>
    public bool NotDumpable;

    internal TaskImage Clone() => (TaskImage)MemberwiseClone();

    internal void Release(IContext ctx)
    {
        if (MemoryManager is not null)
        {
            MemoryManager.DecUsers(ctx);
            MemoryManager = null;
        }
        Fu = null;
    }

    /// <summary>Copies the image for a new task (Go: Fork).</summary>
    public Errno Fork(IContext ctx, Kernel k, bool shareAddressSpace, out TaskImage? result)
    {
        var img = new TaskImage
        {
            Name = Name,
            Arch = ArchFork(Arch!),
            St = St,
            NotDumpable = NotDumpable,
        };
        if (shareAddressSpace)
        {
            img.MemoryManager = MemoryManager;
            if (img.MemoryManager is not null && !img.MemoryManager.IncUsers())
            {
                throw new InvalidOperationException("TaskImage.Fork called with userless TaskImage.MemoryManager");
            }
            img.Fu = Fu;
        }
        else
        {
            var err = MemoryManager!.Fork(ctx, out var newMM);
            if (err is not null)
            {
                result = null;
                return err is LinuxErrorException le ? le.Errno : Errno.ENOMEM;
            }
            img.MemoryManager = newMM;
            img.Fu = k.Futexes!.Fork();
        }
        result = img;
        return Errno.NOERRNO;
    }

    internal static IArchContext ArchFork(IArchContext a) => a switch
    {
        Gvx.Sentry.Arch.Amd64.Context64 c => c.Fork(),
        Gvx.Sentry.Arch.Arm64.Context64 c => c.Fork(),
        _ => throw new InvalidOperationException("unknown architecture context"),
    };
}

/// <summary>Stops an execing task until its siblings exit (Go: siblingExitStop).</summary>
internal sealed class SiblingExitStop : ITaskStop
{
    public static readonly SiblingExitStop Instance = new();

    public bool Killable() => true;
}

/// <summary>Waits for the execve credentials mutex (Go: execveCredsMutexStop).</summary>
internal sealed class ExecveCredsMutexStop : ITaskStop
{
    public static readonly ExecveCredsMutexStop Instance = new();

    public bool Killable() => true;
}

/// <summary>Loads the new image once the credentials mutex is held (Go: runExecveAfterExecveCredsLock).</summary>
internal sealed class RunExecveAfterExecveCredsLock : TaskRunState
{
    public ByteString[] Argv = [];
    public ByteString[] Envv = [];
    public ByteString Pathname;

    // The unmodified pathname passed to execve(2) (Go: execfn).
    public ByteString Execfn;

    // The mapped VFS path of the executable that seccheck reports, once the
    // loader opened it (Go updates pathname).
    public string? MappedPathname;
    public int Flags;
    public FileDescription? Executable;
    public bool CloseOnExec;

    public override TaskRunState? Execute(Task t)
    {
        try
        {
            if (t.Killed())
            {
                if (t.ExecveCredsMutexOwner is not null)
                {
                    t.ExecveCredsMutexUnlock();
                }
                return RunInterrupt.Instance;
            }
            var fsContext = t.FSContext();
            var root = fsContext.RootDirectory();
            var wd = fsContext.WorkingDirectory();
            try
            {
                // Cannot gain privileges if the ptracer's capabilities prevent it.
                bool stopPrivGain = t.ShouldStopPrivGainDueToPtracerLocked();
                if (fsContext.CheckAndPreventSharingOutsideTG(t.Tg))
                {
                    stopPrivGain = true;
                }
                var loadArgs = new LoadArgs
                {
                    Root = root,
                    WorkingDir = wd,
                    RemainingTraversals = new StrongBox<ulong>(Linux.MaxSymlinkTraversals),
                    ResolveFinal = (Flags & Linux.AT_SYMLINK_NOFOLLOW) == 0,
                    Filename = Pathname,
                    File = Executable,
                    CloseOnExec = CloseOnExec,
                    Argv = Argv,
                    Envv = Envv,
                    NoNewPrivs = t.GetNoNewPrivs(),
                    StopPrivGain = stopPrivGain,
                    AllowSUID = t.K.AllowSUID,
                };
                t.K.SetHWCaps(ref loadArgs);
                if (Seccheck.Seccheck.Global.Enabled(Seccheck.Point.Execve) && Executable is null)
                {
                    // Keep the first executable opened (interpreter scripts
                    // may open several).
                    loadArgs.AfterOpen = f =>
                    {
                        if (Executable is null)
                        {
                            f.IncRef();
                            Executable = f;
                            MappedPathname = f.MappedName(t);
                        }
                    };
                }
                var se = t.K.LoadTaskImage(t, loadArgs, out var image, out var newCreds, out bool secureExec);
                if (se is not null)
                {
                    t.ReleaseExecveCredsLocks();
                    return t.DoSyscallError(se.ToError());
                }
                return ExecveWithImage(t, image!, newCreds!, secureExec, this);
            }
            finally
            {
                root.DecRef(t);
                wd.DecRef(t);
            }
        }
        finally
        {
            Executable?.DecRef(t);
        }
    }

    private static TaskRunState ExecveWithImage(Task t, TaskImage newImage, Credentials newCreds, bool secureExec, RunExecveAfterExecveCredsLock r)
    {
        bool release = true;
        try
        {
            // Kernel locks cannot be held while the executable is stat'ed.
            if (Seccheck.Seccheck.Global.Enabled(Seccheck.Point.Execve))
            {
                var serr = t.SendExecveSeccheck(r.Argv, r.Envv, r.Executable, r.MappedPathname ?? r.Pathname.ToString(), r.Execfn.ToString());
                if (serr != Errno.NOERRNO)
                {
                    return t.DoSyscallError(serr);
                }
            }
            t.Tg.Pidns.Owner.Mu.Lock();
            try
            {
                lock (t.Tg.SignalHandlersField.Mu)
                {
                    if (t.Tg.Exiting || t.Tg.Execing is not null)
                    {
                        return t.DoSyscallError(Errno.EINTR);
                    }
                    t.Tg.EndGroupStopLocked(false);
                    t.Tg.Execing = t;
                    if (t.Tg.Tasks.First!.Value != t.Tg.Tasks.Last!.Value)
                    {
                        foreach (var sibling in t.Tg.Tasks)
                        {
                            if (t != sibling)
                            {
                                sibling.KillLocked();
                            }
                        }
                        t.BeginInternalStopLocked(SiblingExitStop.Instance);
                    }
                    release = false;
                    return new RunExecveAfterSiblingExitStop(newImage, newCreds, secureExec);
                }
            }
            finally
            {
                t.Tg.Pidns.Owner.Mu.Unlock();
            }
        }
        finally
        {
            if (release)
            {
                newImage.Release(t);
                t.ReleaseExecveCredsLocks();
            }
        }
    }
}

/// <summary>Installs the new image once siblings have exited (Go: runExecveAfterSiblingExitStop).</summary>
internal sealed class RunExecveAfterSiblingExitStop(TaskImage image, Credentials newCreds, bool secureExec) : TaskRunState
{
    // The image the execve installs (Go: image).
    internal TaskImage Image => image;

    public override TaskRunState? Execute(Task t)
    {
        try
        {
            t.Tg.Pidns.Owner.Mu.Lock();
            t.Tg.Execing = null;
            if (t.Killed())
            {
                t.Tg.Pidns.Owner.Mu.Unlock();
                image.Release(t);
                return RunInterrupt.Instance;
            }
            // Save the old thread ID for PTRACE_EVENT_EXEC. A tracer that
            // attaches after this point sees 0, as on Linux.
            var oldTID = default(ThreadID);
            if (t.Tracer() is { } execTracer)
            {
                execTracer.Tg.Pidns.Tids.TryGetValue(t, out oldTID);
            }
            t.PromoteLocked();
            // "POSIX timers are not preserved (timer_create(2))." - execve(2).
            // Timers are destroyed without holding any mutexes, to avoid
            // circular lock ordering.
            var oldSignalHandlers = t.Tg.SignalHandlersField;
            oldSignalHandlers.Mu.Enter();
            IntervalTimer[] its = [.. t.Tg.Timers.Values];
            t.Tg.Timers.Clear();
            oldSignalHandlers.Mu.Exit();
            t.Tg.Pidns.Owner.Mu.Unlock();
            foreach (var it in its)
            {
                it.DestroyTimer();
            }
            t.Tg.Pidns.Owner.Mu.Lock();
            oldSignalHandlers.Mu.Enter();
            t.Tg.SetSignalHandlersLocked(oldSignalHandlers.CopyForExecLocked());
            oldSignalHandlers.Mu.Exit();
            t.SignalStackField = new SignalStack { Flags = (uint)Linux.SS_DISABLE };
            t.Tg.TerminationSignalField = new Signal(Linux.SIGCHLD);
            t.Tg.ExecedField = true;
            t.UpdateRSSLocked();
            // Restartable sequence state is discarded.
            t.RseqPreempted = false;
            t.RseqCPU = -1;
            t.RseqAddr = default;
            t.RseqSignature = 0;
            t.OldRSeqCPUAddr = default;
            Volatile.Write(ref t.Tg.OldRSeqCritical, OldRSeqCriticalRegion.Empty);
            t.Tg.Pidns.Owner.Mu.Unlock();

            t.UnshareFdTable(t.FdTable!.CurrentMaxFDs());
            t.FdTable!.RemoveIf(t, (_, flags) => flags.CloseOnExec);
            t.ExitRobustList();
            if (secureExec)
            {
                t.SetParentDeathSignal(default);
            }
            var oldCreds = t.Credentials();
            if (image.NotDumpable || oldCreds.EffectiveKUID != oldCreds.RealKUID || oldCreds.EffectiveKGID != oldCreds.RealKGID)
            {
                image.MemoryManager!.SetDumpability(DumpabilityKind.NotDumpable);
            }
            else
            {
                image.MemoryManager!.SetDumpability(DumpabilityKind.UserDumpable);
            }
            if (newCreds.EffectiveKUID != oldCreds.EffectiveKUID || newCreds.EffectiveKGID != oldCreds.EffectiveKGID ||
                newCreds.FilesystemKUID != oldCreds.FilesystemKUID || newCreds.FilesystemKGID != oldCreds.FilesystemKGID ||
                !newCreds.PermittedCaps.IsSubsetOf(oldCreds.PermittedCaps))
            {
                image.MemoryManager!.SetDumpability(DumpabilityKind.NotDumpable);
                t.SetParentDeathSignal(default);
            }
            t.P.PrepareExecve();
            t.StoreCredentials(newCreds);
            TaskImage oldImage;
            lock (t.Mu)
            {
                oldImage = t.Image;
                t.Image = image;
            }
            oldImage.Release(t);
            t.UnstopVforkParent();
            t.P.FullStateChanged();
            t.PtraceExec(oldTID);
            return RunSyscallExit.Instance;
        }
        finally
        {
            t.ReleaseExecveCredsLocks();
        }
    }
}

public sealed partial class Task
{
    /// <summary>Implements execve(2) (Go: Execve). executable carries a reference the call consumes.</summary>
    public SyscallControl Execve(ByteString[] argv, ByteString[] envv, int flags, ByteString pathname, FileDescription? executable, bool closeOnExec)
    {
        ExecveCredsMutexStartLock(Tg);
        var r = new RunExecveAfterExecveCredsLock
        {
            Argv = argv,
            Envv = envv,
            Pathname = pathname,
            Execfn = pathname,
            Flags = flags,
            Executable = executable,
            CloseOnExec = closeOnExec,
        };
        return new SyscallControl(r, true);
    }

    internal void PromoteLocked()
    {
        var oldLeader = Tg.LeaderLocked!;
        if (this == oldLeader)
        {
            return;
        }
        for (var ns = Tg.Pidns; ns is not null; ns = ns.Parent)
        {
            var oldTID = ns.Tids[this];
            var leaderTID = ns.Tids[oldLeader];
            ns.Tids[oldLeader] = oldTID;
            ns.Tids[this] = leaderTID;
            ns.Tasks[oldTID] = oldLeader;
            ns.Tasks[leaderTID] = this;
        }
        var oldStartTime = oldLeader.StartTime();
        lock (Mu)
        {
            _startTime = oldStartTime;
        }
        Tg.LeaderLocked = this;
        oldLeader.ExitParentNotified = true;
        oldLeader.ExitParentAcked = true;
        // A traced old leader is detached rather than waiting for its tracer
        // to acknowledge its death.
        if (oldLeader.Tracer() is { } tracer)
        {
            tracer.PtraceTracees.Remove(oldLeader);
            oldLeader.ForgetTracerLocked();
            tracer.Tg.EventQueue.Notify(KernelConsts.EventExit | KernelConsts.EventTraceeStop | KernelConsts.EventGroupContinue);
        }
        NotifyPIDFDsOnDeathLocked();
        // In taking the old leader's identity, t takes over its pidfds. The old
        // pid struct cannot be ready yet, since t, a subthread, exists.
        if (oldLeader.Pid is { } pid)
        {
            pid.T = this;
            (Pid, oldLeader.Pid) = (pid, null);
        }
        oldLeader.ExitNotifyLocked(false);
    }

    // Whether the tracer's capabilities prevent t from gaining privileges
    // (Go: shouldStopPrivGainDueToPtracerLocked).
    internal bool ShouldStopPrivGainDueToPtracerLocked()
    {
        var tracer = Tracer();
        if (tracer is null)
        {
            return false;
        }
        return !tracer.Credentials().HasCapabilityIn(new Capability(Linux.CAP_SYS_PTRACE), Credentials().UserNamespace);
    }

    internal void ExecveCredsMutexStartLock(ThreadGroup tg)
    {
        lock (tg.ExecveCredsMutexMu)
        {
            lock (Tg.SignalHandlersField.Mu)
            {
                if (ExecveCredsMutexOwner is not null)
                {
                    throw new InvalidOperationException("Task already holds a execveCredsMutex lock");
                }
                if (KilledLocked())
                {
                    return;
                }
                if (!tg.ExecveCredsMutexLocked)
                {
                    tg.ExecveCredsMutexLocked = true;
                    ExecveCredsMutexOwner = tg;
                    return;
                }
                BeginInternalStopLocked(ExecveCredsMutexStop.Instance);
                tg.ExecveCredsMutexWaiters[this] = 0;
            }
        }
    }

    internal void ExecveCredsMutexUnlock()
    {
        var tg = ExecveCredsMutexOwner ?? throw new InvalidOperationException("calling Task does not hold hold any execveCredsMutex lock");
        lock (tg.ExecveCredsMutexMu)
        {
            if (!tg.ExecveCredsMutexLocked)
            {
                throw new InvalidOperationException("unlock of unlocked ThreadGroup execveCredsMutex");
            }
            tg.ExecveCredsMutexLocked = false;
            ExecveCredsMutexOwner = null;
            foreach (var t2 in tg.ExecveCredsMutexWaiters.Keys.ToArray())
            {
                tg.ExecveCredsMutexWaiters.Remove(t2);
                if (ExecveCredsMutexStartLocked(tg, t2))
                {
                    break;
                }
            }
        }
    }

    private static bool ExecveCredsMutexStartLocked(ThreadGroup tg, Task t2)
    {
        lock (t2.Tg.SignalHandlersField.Mu)
        {
            if (t2.Stop is ExecveCredsMutexStop)
            {
                tg.ExecveCredsMutexLocked = true;
                if (t2.ExecveCredsMutexOwner is not null)
                {
                    throw new InvalidOperationException("Task already holds a execveCredsMutex lock");
                }
                t2.ExecveCredsMutexOwner = tg;
                t2.EndInternalStopLocked();
                return true;
            }
            return false;
        }
    }

    internal void ReleaseExecveCredsLocks()
    {
        ExecveCredsMutexUnlock();
        FSContext().AllowSharing();
    }
}

public sealed partial class Kernel
{
    /// <summary>Loads an executable into a new task image (Go: LoadTaskImage).</summary>
    public SysErr? LoadTaskImage(IContext ctx, LoadArgs args, out TaskImage? image, out Credentials? creds, out bool secureExec)
    {
        image = null;
        creds = null;
        secureExec = false;
        var merr = MemoryManager.NewMemoryManager(Platform, _mf!, out var m);
        if (merr is not null)
        {
            Log.Warningf($"Failed to create new memory manager: {merr.Message}");
            return SyserrPkg.ErrNoMemory;
        }
        try
        {
            args.MemoryManager = m!;
            var err = LoaderPkg.Load(ctx, args, _extraAuxv, _vdso!, out var info, out creds, out secureExec);
            if (err is not null)
            {
                return err;
            }
            var st = SyscallTable.Lookup(info.OS, info.Arch!.Arch());
            if (st is null)
            {
                return ErrNoSyscalls;
            }
            if (info.NotDumpable)
            {
                m!.SetDumpability(DumpabilityKind.NotDumpable);
            }
            m!.SetUserNamespace(info.UserNamespace!);
            if (!m.IncUsers())
            {
                throw new InvalidOperationException("Failed to increment users count on new MM");
            }
            image = new TaskImage
            {
                Name = info.Name.ToString(),
                Arch = info.Arch,
                MemoryManager = m,
                Fu = Futexes!.Fork(),
                St = st,
                NotDumpable = info.NotDumpable,
            };
            return null;
        }
        finally
        {
            m!.DecUsers(ctx);
        }
    }

    private static readonly SysErr ErrNoSyscalls = SyserrPkg.New("no syscall table found", Errno.ENOEXEC);
}
