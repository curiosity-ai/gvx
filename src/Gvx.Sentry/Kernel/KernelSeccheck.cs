// Port of pkg/sentry/kernel/seccheck.go and the seccheck parts of
// executeSyscall in task_syscall.go.

using Google.Protobuf;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Seccheck;
using Gvx.Sentry.Seccheck.Points.Proto;
using PbSyscall = Gvx.Sentry.Seccheck.Points.Proto.Syscall;
using SeccheckPkg = Gvx.Sentry.Seccheck.Seccheck;

namespace Gvx.Sentry.Kernel;

public sealed partial class Task
{
    /// <summary>The working directory path of t, or "" (Go: getTaskCurrentWorkingDirectory).</summary>
    internal static string GetTaskCurrentWorkingDirectory(Task t)
    {
        // Grab the filesystem context first: it needs the task set lock.
        // The values stay usable after unlocking, since no other task can
        // change t's root and working directory.
        Vfs.VirtualDentry root, wd;
        t.K.Tasks!.Mu.RLock();
        try
        {
            root = t.FSContext().RootDirectory();
            wd = t.FSContext().WorkingDirectory();
        }
        finally
        {
            t.K.Tasks!.Mu.RUnlock();
        }
        // VFS operations run outside the task lock to avoid lock cycles with
        // filesystem locks.
        string cwd = "";
        if (root.Ok())
        {
            if (wd.Ok())
            {
                t.K.VFS().PathnameWithDeleted(t, root, wd, out var name);
                cwd = name.ToString();
                wd.DecRef(t);
            }
            root.DecRef(t);
        }
        return cwd;
    }

    /// <summary>Fills info with the context fields of mask (Go: LoadSeccheckData).</summary>
    public static void LoadSeccheckData(Task t, FieldMask mask, ContextData info)
    {
        string cwd = "";
        if (mask.Contains(Field.CtxtCwd))
        {
            cwd = GetTaskCurrentWorkingDirectory(t);
        }
        t.K.Tasks!.Mu.RLock();
        try
        {
            LoadSeccheckDataLocked(t, mask, info, cwd);
        }
        finally
        {
            t.K.Tasks!.Mu.RUnlock();
        }
    }

    /// <summary>
    /// Fills info with the context fields of mask (Go: LoadSeccheckDataLocked).
    /// Preconditions: the task set lock is held for reading.
    /// </summary>
    public static void LoadSeccheckDataLocked(Task t, FieldMask mask, ContextData info, string cwd)
    {
        var root = t.K.Tasks!.Root;
        if (mask.Contains(Field.CtxtTime))
        {
            info.TimeNs = t.K.RealtimeClock().Now().Nanoseconds();
        }
        if (mask.Contains(Field.CtxtThreadID))
        {
            root.Tids.TryGetValue(t, out var tid);
            info.ThreadId = tid.Value;
        }
        if (mask.Contains(Field.CtxtThreadStartTime))
        {
            info.ThreadStartTimeNs = t.StartTime().Nanoseconds();
        }
        if (mask.Contains(Field.CtxtThreadGroupID))
        {
            root.Tgids.TryGetValue(t.Tg, out var tgid);
            info.ThreadGroupId = tgid.Value;
        }
        if (mask.Contains(Field.CtxtThreadGroupStartTime))
        {
            info.ThreadGroupStartTimeNs = t.Tg.LeaderLocked!.StartTime().Nanoseconds();
        }
        if (mask.Contains(Field.CtxtContainerID))
        {
            info.ContainerId = t.Tg.LeaderLocked!.ContainerID();
        }
        if (mask.Contains(Field.CtxtCwd))
        {
            info.Cwd = cwd;
        }
        if (mask.Contains(Field.CtxtProcessName))
        {
            info.ProcessName = t.Name();
        }
        if (mask.Contains(Field.CtxtParentThreadGroupID))
        {
            if (t.ParentField is { } parent)
            {
                root.Tgids.TryGetValue(parent.Tg, out var ptgid);
                info.ParentThreadGroupId = ptgid.Value;
            }
        }
        if (mask.Contains(Field.CtxtIsExecSession))
        {
            info.IsExecSession = t.Origin == TaskOrigin.OriginExec;
        }
        if (mask.Contains(Field.CtxtCredentials))
        {
            var creds = t.Credentials();
            info.Credentials = new Credentials
            {
                RealUid = creds.RealKUID.Value,
                EffectiveUid = creds.EffectiveKUID.Value,
                SavedUid = creds.SavedKUID.Value,
                RealGid = creds.RealKGID.Value,
                EffectiveGid = creds.EffectiveKGID.Value,
                SavedGid = creds.SavedKGID.Value,
            };
        }
    }

    /// <summary>
    /// The errno a syscall returns for a sink error (Go passes the error to
    /// ExtractErrno, which panics on errors that carry no errno).
    /// </summary>
    internal static Errno SinkErrno(GoError err) =>
        err is Eventchannel.ErrnoError ee ? ee.Errno : throw new InvalidOperationException($"Unknown syscall error: {err.Message}");

    private readonly struct CloneVisitor(Task t, FieldSet fields, CloneInfo info) : ISinkVisitor
    {
        public GoError? Visit(ISink sink) => sink.Clone(t, fields, info);
    }

    // The seccheck part of Go's Task.Clone. Returns the error of the first
    // sink that fails, as an errno.
    private Errno SendCloneSeccheck(Task nt, ulong flags)
    {
        var (fields, info) = GetCloneSeccheckInfo(nt, flags);
        var v = new CloneVisitor(this, fields, info);
        var err = SeccheckPkg.Global.SentToSinks(ref v);
        return err is null ? Errno.NOERRNO : SinkErrno(err);
    }

    // Go: getCloneSeccheckInfo.
    private (FieldSet, CloneInfo) GetCloneSeccheckInfo(Task nt, ulong flags)
    {
        var fields = SeccheckPkg.Global.GetFieldSet(Point.Clone);
        string cwd = "";
        if (fields.Context.Contains(Field.CtxtCwd))
        {
            cwd = GetTaskCurrentWorkingDirectory(this);
        }
        K.Tasks!.Mu.RLock();
        try
        {
            var root = nt.K.Tasks!.Root;
            root.Tids.TryGetValue(nt, out var ntid);
            root.Tgids.TryGetValue(nt.Tg, out var ntgid);
            var info = new CloneInfo
            {
                CreatedThreadId = ntid.Value,
                CreatedThreadGroupId = ntgid.Value,
                CreatedThreadStartTimeNs = nt.StartTime().Nanoseconds(),
                Flags = flags,
            };
            if (!fields.Context.Empty())
            {
                info.ContextData = new ContextData();
                LoadSeccheckDataLocked(this, fields.Context, info.ContextData, cwd);
            }
            return (fields, info);
        }
        finally
        {
            K.Tasks!.Mu.RUnlock();
        }
    }

    private readonly struct TaskExitVisitor(Task t, FieldSet fields, Seccheck.Points.Proto.TaskExit info) : ISinkVisitor
    {
        public GoError? Visit(ISink sink) => sink.TaskExit(t, fields, info);
    }

    // The seccheck part of Go's runExitMain.execute.
    internal void SendTaskExitSeccheck()
    {
        int exitStatus;
        lock (Tg.SignalHandlersField.Mu)
        {
            exitStatus = (int)Tg.ExitStatusField.Value;
        }
        var info = new Seccheck.Points.Proto.TaskExit { ExitStatus = exitStatus };
        var fields = SeccheckPkg.Global.GetFieldSet(Point.TaskExit);
        if (!fields.Context.Empty())
        {
            info.ContextData = new ContextData();
            LoadSeccheckData(this, fields.Context, info.ContextData);
        }
        var v = new TaskExitVisitor(this, fields, info);
        SeccheckPkg.Global.SentToSinks(ref v);
    }

    private readonly struct ExitNotifyParentVisitor(Task t, FieldSet fields, ExitNotifyParentInfo info) : ISinkVisitor
    {
        public GoError? Visit(ISink sink) => sink.ExitNotifyParent(t, fields, info);
    }

    // The seccheck part of Go's exitNotifyLocked. Preconditions: the task
    // set lock is held for writing.
    internal void SendExitNotifyParentSeccheckLocked()
    {
        var (fields, info) = GetExitNotifyParentSeccheckInfoLocked();
        var v = new ExitNotifyParentVisitor(this, fields, info);
        if (SeccheckPkg.Global.SentToSinks(ref v) is { } err)
        {
            Log.Infof($"Ignoring error from ExitNotifyParent point: {err.Message}");
        }
    }

    // Go: getExitNotifyParentSeccheckInfo. Go calls it with the task set
    // lock held and does not compute the working directory.
    private (FieldSet, ExitNotifyParentInfo) GetExitNotifyParentSeccheckInfoLocked()
    {
        // The group exit status can change until the group is exiting.
        int exitStatus;
        lock (Tg.SignalHandlersField.Mu)
        {
            exitStatus = (int)Tg.ExitStatusField.Value;
        }
        var info = new ExitNotifyParentInfo { ExitStatus = exitStatus };
        var fields = SeccheckPkg.Global.GetFieldSet(Point.ExitNotifyParent);
        if (!fields.Context.Empty())
        {
            info.ContextData = new ContextData();
            // cwd isn't used for exit notifications.
            LoadSeccheckDataLocked(this, fields.Context, info.ContextData, "");
        }
        return (fields, info);
    }

    // The seccheck enter part of Go's executeSyscall.
    private void SeccheckSyscallEnter(SyscallTable s, uint fe, ulong sysno, in SyscallArguments args)
    {
        if ((fe & SyscallFlags.SecCheckRawEnter) != 0)
        {
            var info = RawSyscall(sysno, args);
            var fields = SeccheckPkg.Global.GetFieldSet(SeccheckPkg.GetPointForSyscall(SyscallType.RawEnter, sysno));
            if (!fields.Context.Empty())
            {
                info.ContextData = new ContextData();
                LoadSeccheckData(this, fields.Context, info.ContextData);
            }
            var v = new RawVisitor(this, fields, info);
            SeccheckPkg.Global.SentToSinks(ref v);
        }
        if ((fe & SyscallFlags.SecCheckEnter) != 0)
        {
            var fields = SeccheckPkg.Global.GetFieldSet(SeccheckPkg.GetPointForSyscall(SyscallType.Enter, sysno));
            ContextData? ctxData = null;
            if (!fields.Context.Empty())
            {
                ctxData = new ContextData();
                LoadSeccheckData(this, fields.Context, ctxData);
            }
            var info = new SyscallInfo { Sysno = sysno, Args = args };
            // Go calls a nil callback and panics; only syscalls with points
            // are enabled for schematized events.
            var msg = s.LookupSyscallToProto(sysno)!(this, fields, ctxData, info, out var msgType);
            var v = new SyscallVisitor(this, fields, ctxData, msgType, msg);
            SeccheckPkg.Global.SentToSinks(ref v);
        }
    }

    // The seccheck exit part of Go's executeSyscall.
    private void SeccheckSyscallExit(SyscallTable s, uint fe, ulong sysno, in SyscallArguments args, ulong rval, Errno err)
    {
        if ((fe & SyscallFlags.SecCheckRawExit) != 0)
        {
            var info = RawSyscall(sysno, args);
            info.Exit = new Exit { Result = (long)rval, Errorno = ExtractErrno(err) };
            var fields = SeccheckPkg.Global.GetFieldSet(SeccheckPkg.GetPointForSyscall(SyscallType.RawExit, sysno));
            if (!fields.Context.Empty())
            {
                info.ContextData = new ContextData();
                LoadSeccheckData(this, fields.Context, info.ContextData);
            }
            var v = new RawVisitor(this, fields, info);
            SeccheckPkg.Global.SentToSinks(ref v);
        }
        if ((fe & SyscallFlags.SecCheckExit) != 0)
        {
            var fields = SeccheckPkg.Global.GetFieldSet(SeccheckPkg.GetPointForSyscall(SyscallType.Exit, sysno));
            ContextData? ctxData = null;
            if (!fields.Context.Empty())
            {
                ctxData = new ContextData();
                LoadSeccheckData(this, fields.Context, ctxData);
            }
            var info = new SyscallInfo { Exit = true, Sysno = sysno, Args = args, Rval = rval, Errno = ExtractErrno(err) };
            var msg = s.LookupSyscallToProto(sysno)!(this, fields, ctxData, info, out var msgType);
            var v = new SyscallVisitor(this, fields, ctxData, msgType, msg);
            SeccheckPkg.Global.SentToSinks(ref v);
        }
    }

    private static PbSyscall RawSyscall(ulong sysno, in SyscallArguments args) => new()
    {
        Sysno = sysno,
        Arg1 = args[0].Uint64(),
        Arg2 = args[1].Uint64(),
        Arg3 = args[2].Uint64(),
        Arg4 = args[3].Uint64(),
        Arg5 = args[4].Uint64(),
        Arg6 = args[5].Uint64(),
    };

    private readonly struct RawVisitor(Task t, FieldSet fields, PbSyscall info) : ISinkVisitor
    {
        public GoError? Visit(ISink sink) => sink.RawSyscall(t, fields, info);
    }

    private readonly struct SyscallVisitor(Task t, FieldSet fields, ContextData? ctxData, MessageType msgType, IMessage msg) : ISinkVisitor
    {
        public GoError? Visit(ISink sink) => sink.Syscall(t, fields, ctxData, msgType, msg);
    }
}
