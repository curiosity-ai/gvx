// Port of pkg/gvx/control_exec.go: exec.start, its sessions, the exec user
// resolution, and the stream writers of the exec stdio.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.GvxControl;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using GvxStream = Gvx.GvxControl.Stream;
using IoStream = System.IO.Stream;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using Linux = Gvx.Abi.Linux;
using TuningKeys = Gvx.Tuning.Tuning;

namespace Gvx.Sdk;

/// <summary>One running exec process (Go: execSession).</summary>
internal sealed class ExecSession
{
    public int Pid;
    public ThreadGroup? Tg;
    public TtyState? Tty;
    public Action? Cancel;
    public ManualResetEventSlim? Done;
}

/// <summary>
/// Writes exec output to a stream channel until detached (Go: streamOutWriter).
/// A detached writer drops output so guest writes never block.
/// </summary>
internal sealed class StreamOutWriter(CancellationToken ctx, GvxStream stream, Channel ch) : IoStream
{
    private readonly Lock _mu = new();
    private bool _disabled;

    public override bool CanRead => false;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        lock (_mu)
        {
            if (_disabled)
            {
                return;
            }
        }
        try
        {
            stream.WriteData(ctx, ch, buffer.ToArray(), false);
        }
        catch (Gvx.Runsc.RunscException e)
        {
            throw new IOException(e.Message, e);
        }
        catch (OperationCanceledException e)
        {
            throw new IOException("context canceled", e);
        }
    }

    // Go: detach.
    public void Detach()
    {
        lock (_mu)
        {
            _disabled = true;
        }
    }

    public override void Flush()
    {
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();
}

public sealed partial class Sandbox
{
    private readonly Lock _execMu = new();
    private readonly Dictionary<int, ExecSession> _execSessions = [];
    private long _execReserved;
    private uint _nextStdioMinor = 3;

    // Go: activeExecCount.
    private long ActiveExecCount()
    {
        lock (_execMu)
        {
            return _execSessions.Count + _execReserved;
        }
    }

    // Go: addStdioQuiescer. Returns the function that removes q once.
    private Action AddStdioQuiescer(ISaveQuiescer q)
    {
        StdioQuiescer(q, true);
        int once = 0;
        return () =>
        {
            if (Interlocked.Exchange(ref once, 1) == 0)
            {
                StdioQuiescer(q, false);
            }
        };
    }

    /// <summary>
    /// Resolves the user and credentials of an exec process (Go:
    /// resolveExecCredentials).
    /// </summary>
    private (ExecUser User, Credentials Creds) ResolveExecCredentials(IContext sctx, VirtualFilesystem vfsObj, Credentials rootCreds, VirtualDentry rootDentry, string userSpec, bool? privileged)
    {
        string reqUser = GoText.TrimSpace(userSpec);
        bool useHostIdent = reqUser == GvxSdk.HostIdentityUser || (reqUser.Length == 0 && _cfg.HostIdentity);
        string spec = reqUser;
        if (spec.Length == 0)
        {
            spec = _cfg.User;
            if (spec.Length == 0 && _resolvedImg is not null)
            {
                spec = _resolvedImg.Config.User;
            }
        }
        if (useHostIdent && _hostIdent is null)
        {
            if (OperatingSystem.IsWindows())
            {
                throw ControlErrors.New(ErrorCode.InvalidArgument, $"user {GoText.Quote(GvxSdk.HostIdentityUser)} is not supported on Windows hosts");
            }
            throw ControlErrors.New(ErrorCode.InvalidArgument, $"user {GoText.Quote(GvxSdk.HostIdentityUser)} requires Config.HostIdentity or a mount with perms=host");
        }
        byte[]? passwd = GvxSdk.ReadGuestFile(sctx, vfsObj, rootCreds, rootDentry, "/etc/passwd", MaxGuestIdentityFile);
        ExecUser user;
        if (useHostIdent)
        {
            user = GvxSdk.HostExecUser(_hostIdent!, passwd);
        }
        else
        {
            byte[]? group = GvxSdk.ReadGuestFile(sctx, vfsObj, rootCreds, rootDentry, "/etc/group", MaxGuestIdentityFile);
            try
            {
                user = GvxSdk.ResolveExecUser(spec, passwd, group);
            }
            catch (GvxException e)
            {
                throw ControlErrors.New(ErrorCode.InvalidArgument, $"resolve user {GoText.Quote(spec)}: {e.Message}");
            }
        }
        var extra = new KGID[user.ExtraGIDs?.Count ?? 0];
        for (int i = 0; i < extra.Length; i++)
        {
            extra[i] = new KGID(user.ExtraGIDs![i]);
        }
        bool dropCaps = privileged is false;
        if (user.UID == 0 && user.GID == 0 && extra.Length == 0 && !dropCaps)
        {
            return (user, rootCreds);
        }
        TaskCapabilities? caps = null;
        if (dropCaps)
        {
            // A non-null zero TaskCapabilities drops every capability, even for UID 0.
            caps = new TaskCapabilities();
        }
        else if (user.UID == 0)
        {
            caps = new TaskCapabilities
            {
                PermittedCaps = Auth.AllCapabilities,
                InheritableCaps = Auth.AllCapabilities,
                EffectiveCaps = Auth.AllCapabilities,
                BoundingCaps = Auth.AllCapabilities,
            };
        }
        return (user, Credentials.NewUserCredentials(new KUID(user.UID), new KGID(user.GID), extra, caps, rootCreds.UserNamespace));
    }

    // Go: handleExecStart.
    private void HandleExecStart(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        ExecStartRequest req = DecodeParams<ExecStartRequest>(raw);
        List<string> argv = req.Argv ?? [];
        if (argv.Count == 0 || GoText.TrimSpace(argv[0]).Length == 0)
        {
            throw ControlErrors.New(ErrorCode.InvalidArgument, "exec argv must not be empty");
        }
        if (req.TTY && !ControlCapabilities().Contains(Cap.ExecTTY))
        {
            throw ControlErrors.New(ErrorCode.ForbiddenByPolicy, "exec TTY allocation is disabled by policy");
        }

        // Wait for kernel startup before taking _opMu, as Go does.
        _ = ActiveKernelChecked(ctx);

        _opMu.RLock();
        bool opLocked = true;
        void UnlockOp()
        {
            if (opLocked)
            {
                opLocked = false;
                _opMu.RUnlock();
            }
        }
        bool reserved = false;
        void ReleaseReserved()
        {
            if (reserved)
            {
                reserved = false;
                lock (_execMu)
                {
                    _execReserved--;
                }
            }
        }
        try
        {
            (KernelT k, _) = ActiveKernelNowChecked();
            bool paused;
            long maxSessions;
            lock (_mu)
            {
                paused = _userPaused;
                maxSessions = _cfg.Tuning.Int(TuningKeys.ControlMaxExecSessions);
            }
            if (paused)
            {
                throw ControlErrors.New(ErrorCode.AlreadyPaused, "cannot exec while sandbox is paused");
            }
            if (maxSessions <= 0)
            {
                maxSessions = 32;
            }
            lock (_execMu)
            {
                if (_execSessions.Count + _execReserved >= maxSessions)
                {
                    throw ControlErrors.New(ErrorCode.LimitExceeded, $"active exec session limit ({maxSessions}) reached");
                }
                _execReserved++;
            }
            reserved = true;
            ExecStartLocked(ctx, stream, req, argv, k, ref reserved, UnlockOp);
        }
        finally
        {
            ReleaseReserved();
            UnlockOp();
        }
    }

    // The part of handleExecStart that runs with the session reserved.
    private void ExecStartLocked(CancellationToken ctx, GvxStream stream, ExecStartRequest req, List<string> argv, KernelT k, ref bool reserved, Action unlockOp)
    {
        IContext sctx = k.SupervisorContext();
        (VirtualDentry root, MountNamespace mntns) = GuestRootChecked(sctx, k);
        int vfsReleased = 0;
        void ReleaseVFS()
        {
            if (Interlocked.Exchange(ref vfsReleased, 1) == 0)
            {
                root.DecRef(sctx);
                mntns.DecRef(sctx);
            }
        }
        ThreadGroup tg;
        int pid;
        StreamOutWriter? streamOut = null;
        StreamOutWriter? streamErr = null;
        TtyState? tty = null;
        StdinPump? pump = null;
        var cleanups = new List<Action>();
        void RunCleanup()
        {
            for (int i = cleanups.Count - 1; i >= 0; i--)
            {
                cleanups[i]();
            }
        }
        var execCts = new CancellationTokenSource();
        try
        {
            IContext sctxWithRoot = WithGuestVFS(sctx, root, mntns);
            Credentials rootCreds = Credentials.NewRootCredentials(k.RootUserNamespace()!);
            VirtualFilesystem vfsObj = k.VFS();

            List<string> mergedEnv = GvxSdk.MergeExecEnv(_cfg.Envv, req.Env);
            string workDir = GoText.TrimSpace(req.WorkDir);
            if (workDir.Length == 0)
            {
                workDir = InitialWorkingDir();
            }
            if (!workDir.StartsWith('/'))
            {
                throw ControlErrors.New(ErrorCode.InvalidArgument, $"working directory {GoText.Quote(workDir)} must be absolute");
            }

            string execPath;
            try
            {
                execPath = GvxSdk.ResolveGuestExecutable(sctxWithRoot, vfsObj, rootCreds, root, argv[0], workDir, mergedEnv);
            }
            catch (GvxException e)
            {
                throw ControlErrors.New(ErrorCode.NotFound, e.Message);
            }

            (ExecUser user, Credentials procCreds) = ResolveExecCredentials(sctxWithRoot, vfsObj, rootCreds, root, req.User, req.Privileged);
            Gvx.Sentry.Limits.LimitSet ls = GvxSdk.CreateSandboxLimitSet();

            // Docker-style stdin: closed (/dev/null EOF) unless req.Stdin is true.
            IoStream? inReader = null;
            IoStream outWriter = IoStream.Null;
            IoStream errWriter = IoStream.Null;
            if (!req.Detach)
            {
                streamOut = new StreamOutWriter(ctx, stream, Channel.Stdout);
                outWriter = streamOut;
                if (req.TTY)
                {
                    errWriter = streamOut;
                }
                else
                {
                    streamErr = new StreamOutWriter(ctx, stream, Channel.Stderr);
                    errWriter = streamErr;
                }
                if (req.Stdin)
                {
                    inReader = stream.ChannelReader(ctx, Channel.Stdin);
                }
                if (req.TTY)
                {
                    ushort rows = req.Rows == 0 ? (ushort)24 : req.Rows;
                    ushort cols = req.Cols == 0 ? (ushort)80 : req.Cols;
                    tty = new TtyState(inReader, outWriter, true, rows, cols);
                    Action removeTTY = AddStdioQuiescer(tty);
                    TtyState t = tty;
                    cleanups.Add(removeTTY);
                    cleanups.Add(t.Stop);
                }
                else if (inReader is not null)
                {
                    pump = new StdinPump(inReader);
                    Action removePump = AddStdioQuiescer(pump);
                    StdinPump p = pump;
                    cleanups.Add(removePump);
                    cleanups.Add(p.Stop);
                }
            }

            uint baseMinor = Interlocked.Add(ref _nextStdioMinor, 3) - 3;
            FileDescription[] stdioFDs;
            Action unregisterDevs;
            try
            {
                (stdioFDs, unregisterDevs) = GvxSdk.OpenStdioFDsAtMinor(sctx, vfsObj, rootCreds, baseMinor, inReader, outWriter, errWriter, tty, pump);
            }
            catch (GvxException e)
            {
                throw ControlErrors.New(ErrorCode.Internal, $"open exec stdio: {e.Message}");
            }
            cleanups.Add(unregisterDevs);

            FDTable fdTable = k.NewFDTable();
            Errno fdErr = fdTable.NewFDs(sctx, 0, stdioFDs, default, out _);
            foreach (FileDescription fd in stdioFDs)
            {
                fd.DecRef(sctx);
            }
            if (fdErr != Errno.NOERRNO)
            {
                fdTable.DecRef(sctx);
                throw ControlErrors.New(ErrorCode.Internal, $"bind exec stdio: {fdErr.Message()}");
            }

            mntns.IncRef();
            var procArgs = new CreateProcessArgs
            {
                Filename = execPath,
                Argv = [.. argv],
                Envv = [.. GvxSdk.FinalizeEnv(ApplyProxyEnv(mergedEnv), user.Home, Hostname(), req.TTY)],
                WorkingDirectory = workDir,
                Credentials = procCreds,
                FDTable = fdTable,
                MountNamespace = mntns,
                Umask = InitialUmask(),
                Limits = ls,
                MaxSymlinkTraversals = Linux.MaxSymlinkTraversals,
                UTSNamespace = k.RootUTSNamespace()!,
                IPCNamespace = k.RootIPCNamespace()!,
                Origin = TaskOrigin.OriginExec,
                ContainerID = _cfg.Name.Length == 0 ? "gvx-default" : _cfg.Name,
                PIDNamespace = k.RootPIDNamespace(),
                TTY = tty?.KTTY,
            };
            string? cerr = k.CreateProcess(procArgs, out ThreadGroup? created, out ThreadID tid);
            fdTable.DecRef(sctx);
            ReleaseVFS();
            if (cerr is not null)
            {
                // Go matches linuxerr.EAGAIN; the port receives its text.
                if (cerr == Errno.EAGAIN.Message())
                {
                    throw ControlErrors.New(ErrorCode.LimitExceeded, $"create exec process {GoText.Quote(execPath)}: {cerr}");
                }
                throw ControlErrors.New(ErrorCode.Internal, $"create exec process {GoText.Quote(execPath)}: {cerr}");
            }
            tg = created!;
            pid = tid.Value;
            k.StartProcess(tg);
            tty?.StartPump();
        }
        catch
        {
            execCts.Cancel();
            RunCleanup();
            ReleaseVFS();
            throw;
        }

        var sessDone = new ManualResetEventSlim();
        var sess = new ExecSession { Pid = pid, Tg = tg, Tty = tty, Cancel = execCts.Cancel, Done = sessDone };
        lock (_execMu)
        {
            if (reserved)
            {
                reserved = false;
                _execReserved--;
            }
            _execSessions[pid] = sess;
        }
        unlockOp();

        int finished = 0;
        void FinishSession()
        {
            if (Interlocked.Exchange(ref finished, 1) != 0)
            {
                return;
            }
            execCts.Cancel();
            RunCleanup();
            lock (_execMu)
            {
                _execSessions.Remove(pid);
            }
            sessDone.Set();
        }

        EmitEvent("exec", "start", new Dictionary<string, string> { ["pid"] = GvxSdk.Itoa(pid), ["argv"] = string.Join(' ', argv) });

        if (req.Detach)
        {
            StartBackground(() =>
            {
                tg.WaitExited();
                WaitStatus ws = tg.ExitStatus();
                FinishSession();
                EmitEvent("exec", "exit", new Dictionary<string, string> { ["pid"] = GvxSdk.Itoa(pid), ["exit_code"] = GvxSdk.Itoa(ws.ExitStatus()) });
            });
            stream.Reply(new ExecStartResponse { PID = pid });
            return;
        }

        try
        {
            stream.SendResponse(new ExecStartResponse { PID = pid });
        }
        catch (Exception e) when (e is Gvx.Runsc.RunscException or IOException)
        {
            // The client disappeared right after start; let the process finish.
            streamOut?.Detach();
            streamErr?.Detach();
            StartBackground(() =>
            {
                tg.WaitExited();
                FinishSession();
            });
            throw;
        }

        // Listen for client-sent exec.resize and exec.signal events while attached.
        CancellationToken execCtx = execCts.Token;
        var evThread = StartBackground(() =>
        {
            while (true)
            {
                EventEnvelope? ev;
                try
                {
                    ev = stream.RecvEvent(execCtx);
                }
                catch (Exception e) when (e is Gvx.Runsc.RunscException or IOException or OperationCanceledException)
                {
                    return;
                }
                if (ev is null)
                {
                    return;
                }
                HandleExecEvent(k, tg, tty, ev);
            }
        });

        var exited = System.Threading.Tasks.Task.Factory.StartNew(tg.WaitExited, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        try
        {
            exited.Wait(ctx);
        }
        catch (OperationCanceledException)
        {
        }
        if (exited.IsCompleted)
        {
            // Read the exit status before finishing the session, so a save
            // never races with kernel task reads.
            execCts.Cancel();
            evThread.Join();
            WaitStatus ws = tg.ExitStatus();
            FinishSession();
            TryCloseChannel(stream, Channel.Stdout);
            if (!req.TTY)
            {
                TryCloseChannel(stream, Channel.Stderr);
            }
            var exitEv = new ExecExitEvent();
            if (ws.Signaled())
            {
                exitEv.Signal = (int)ws.TerminationSignal().Value;
                exitEv.ExitCode = 128 + (long)ws.TerminationSignal().Value;
            }
            else
            {
                exitEv.ExitCode = ws.ExitStatus();
            }
            EmitEvent("exec", "exit", new Dictionary<string, string> { ["pid"] = GvxSdk.Itoa(pid), ["exit_code"] = GvxSdk.Itoa(exitEv.ExitCode) });
            try
            {
                stream.SendFinalEvent(ctx, "exec.exit", exitEv);
            }
            catch (Exception e) when (e is Gvx.Runsc.RunscException or IOException or OperationCanceledException)
            {
            }
            return;
        }

        // The client disconnected or detached. Detach the stream writers so
        // guest I/O continues without blocking, and reap in the background.
        execCts.Cancel();
        streamOut?.Detach();
        streamErr?.Detach();
        tty?.Stop();
        pump?.Stop();
        StartBackground(() =>
        {
            exited.Wait();
            WaitStatus ws = tg.ExitStatus();
            FinishSession();
            EmitEvent("exec", "exit", new Dictionary<string, string> { ["pid"] = GvxSdk.Itoa(pid), ["exit_code"] = GvxSdk.Itoa(ws.ExitStatus()) });
        });
    }

    // The exec.resize and exec.signal events of an attached exec stream.
    private static void HandleExecEvent(KernelT k, ThreadGroup tg, TtyState? tty, EventEnvelope ev)
    {
        switch (ev.Type)
        {
            case "exec.resize":
                if (tty is not null)
                {
                    var r = new ExecResizeEvent();
                    if (ControlJson.Unmarshal(ev.Data ?? [], r) is null && r.Rows > 0 && r.Cols > 0)
                    {
                        tty.DeliverWinsize(new Gvx.Abi.Winsize { Row = r.Rows, Col = r.Cols });
                    }
                }
                break;
            case "exec.signal":
                {
                    var sigEv = new ExecSignalEvent();
                    if (ControlJson.Unmarshal(ev.Data ?? [], sigEv) is null && GvxSdk.TryParseLinuxSignal(sigEv.Signal, out long sig, out _))
                    {
                        bool sentForeground = false;
                        if (tty is not null && sig != Linux.SIGKILL && tty.KTTY is { } ktty)
                        {
                            if (ktty.ThreadGroup() is { } cttyTG && cttyTG.ForegroundProcessGroup(ktty, out ProcessGroup? fg) == Errno.NOERRNO && fg is not null)
                            {
                                tty.SignalForeground(sig);
                                sentForeground = true;
                            }
                        }
                        if (!sentForeground)
                        {
                            _ = k.SendExternalSignalThreadGroup(tg, new SignalInfo { Signo = (int)sig });
                        }
                    }
                    break;
                }
        }
    }

    private static void TryCloseChannel(GvxStream stream, Channel ch)
    {
        try
        {
            stream.CloseChannel(ch);
        }
        catch (Exception e) when (e is Gvx.Runsc.RunscException or IOException)
        {
        }
    }

    private static Thread StartBackground(Action a)
    {
        var t = new Thread(() => a()) { IsBackground = true, Name = "gvx-exec" };
        t.Start();
        return t;
    }
}

public static partial class GvxSdk
{
    /// <summary>
    /// Overrides base with the KEY=VALUE entries of overrides, keeping the
    /// order of base and appending new keys (Go: mergeExecEnv).
    /// </summary>
    internal static List<string> MergeExecEnv(IReadOnlyList<string>? baseEnv, IReadOnlyList<string>? overrides)
    {
        var out_ = new List<string>(baseEnv ?? []);
        var index = new Dictionary<string, int>(StringComparer.Ordinal);
        for (int i = 0; i < out_.Count; i++)
        {
            int eq = out_[i].IndexOf('=');
            if (eq >= 0)
            {
                index[out_[i][..eq]] = i;
            }
        }
        foreach (string kv in overrides ?? [])
        {
            int eq = kv.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }
            string k = kv[..eq];
            if (index.TryGetValue(k, out int pos))
            {
                out_[pos] = kv;
            }
            else
            {
                index[k] = out_.Count;
                out_.Add(kv);
            }
        }
        return out_;
    }
}
