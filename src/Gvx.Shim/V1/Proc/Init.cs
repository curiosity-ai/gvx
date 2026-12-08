// Port of pkg/shim/v1/proc/init.go and fuse.go.
//
// Go returns errors; these methods throw them, with Go's text and the
// wrapped error as InnerException. Go's context is ShimContext; the runtime
// mutex is a semaphore that a context can abandon, as Go's channel token is.

using System.Diagnostics;
using Grpc.Core;
using Gvx.Containerd;
using Gvx.Errors;
using Gvx.Internal.Gvxshim;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Runsc.Gvisorbinaries;
using Gvx.Shim.GoRunc;
using Gvx.Shim.V1.Extension;
using Gvx.Shim.V1.Runsccmd;
using Gvx.Specs;
using Gvx.Time;
using ConsoleT = Gvx.Containerd.Console;
using RunscCmd = Gvx.Shim.V1.Runsccmd.Runsc;
using ShimUtils = Gvx.Shim.V1.Utils.Utils;

namespace Gvx.Shim.V1.Proc;

/// <summary>The init process of a container (Go: Init).</summary>
public sealed class Init : IProcess
{
    internal const string StatusStopped = "stopped";
    internal const string StatusRunning = "running";

    /// <summary>Timeout of ordinary runsc calls (Go: runscTimeout).</summary>
    internal static TimeSpan RunscTimeout = TimeSpan.FromSeconds(30);

    /// <summary>Timeout of long runsc calls (Go: runscLongOperationTimeout).</summary>
    internal static TimeSpan RunscLongOperationTimeout = TimeSpan.FromMinutes(5);

    /// <summary>The cause of a timed-out runsc call (Go: errRunscTimeout).</summary>
    public static readonly RunscException ErrRunscTimeout = new("runsc operation timed out: context deadline exceeded", ShimContext.DeadlineExceeded);

    /// <summary>Unmounts the rootfs on delete (Go: unmountRootfs); tests replace it.</summary>
    internal static Action<string, int> UnmountRootfs = Gvx.Containerd.Mount.UnmountAll;

    internal readonly WaitGroup Wg = new();
    internal IInitState InitState;
    internal readonly RuntimeMutex Mu = new();
    private readonly CancellationTokenSource _waitBlock = new();
    private readonly string _id;
    private readonly RunscCmd _runtime;
    private readonly Stdio _stdio;
    private ConsoleT? _console;
    private IIO? _io;
    private long _status;
    private GoTime _exited;
    private long _pid;
    private readonly List<IDisposable> _closers = [];
    private Stream? _stdin;
    private readonly Lock _sandboxPidfdMu = new();
    private int _sandboxPidfd = -1;
    private int _ioWaitOnce;
    private readonly ManualResetEventSlim _ioDone = new();
    private int _ioCloseOnce;
    private readonly Gvx.Shim.V1.Utils.Cleanup _rootfsCleanup = new();

    /// <summary>Go: WorkDir.</summary>
    public string WorkDir = "";

    /// <summary>Go: Bundle.</summary>
    public string Bundle = "";

    /// <summary>Go: Platform.</summary>
    public IPlatform? Platform;

    /// <summary>Go: Rootfs.</summary>
    public string Rootfs = "";

    /// <summary>Go: IoUID.</summary>
    public long IoUID;

    /// <summary>Go: IoGID.</summary>
    public long IoGID;

    /// <summary>Go: Sandbox.</summary>
    public bool Sandbox;

    /// <summary>Go: UserLog.</summary>
    public string UserLog = "";

    /// <summary>Go: Monitor.</summary>
    public IProcessMonitor? Monitor;

    /// <summary>Go: FuseAbort.</summary>
    public bool FuseAbort;

    /// <summary>The Kubernetes pod UID (Go: K8sPodUID).</summary>
    public string K8sPodUID = "";

    private Init(string id, RunscCmd runtime, Stdio stdio)
    {
        _id = id;
        _runtime = runtime;
        _stdio = stdio;
        InitState = new CreatedState(this);
    }

    /// <summary>Go: NewRunsc.</summary>
    public static RunscCmd NewRunsc(string root, string path, string ns, string runtime, Dictionary<string, string>? config, Spec? spec)
    {
        if (root.Length == 0)
        {
            root = Proc.RunscRoot;
        }
        return new RunscCmd
        {
            Command = runtime,
            PdeathSignal = 9,
            Log = GoPath.Join(path, "log.json"),
            LogFormat = Format.JSON,
            PanicLog = ShimUtils.PanicLogPath(spec),
            Root = GoPath.Join(root, ns),
            Config = config,
        };
    }

    /// <summary>Go: New.</summary>
    public static Init New(string id, RunscCmd runtime, Stdio stdio) => new(id, runtime, stdio);

    internal static bool IsErr(Exception e) =>
        e is IOException or RunscException or RpcException or UnauthorizedAccessException or OperationCanceledException or System.Net.Sockets.SocketException;

    private static RunscException Wrap(string prefix, Exception e) => Errdefs.Wrap(prefix, e);

    /// <summary>Creates the container with runsc (Go: Create).</summary>
    public void Create(ShimContext ctx0, CreateConfig r)
    {
        using ShimContext ctx = ShimContext.WithTimeoutCause(ctx0, RunscLongOperationTimeout, ErrRunscTimeout);
        ConsoleSocket? socket = null;
        try
        {
            if (r.Terminal)
            {
                try
                {
                    socket = ConsoleSocket.NewTemp();
                }
                catch (Exception e) when (IsErr(e))
                {
                    throw Wrap("failed to create OCI runtime console socket", e);
                }
            }
            else if (Proc.HasNoIO(r))
            {
                try
                {
                    _io = RuncIO.NewNullIO();
                }
                catch (Exception e) when (IsErr(e))
                {
                    throw Wrap("creating new NULL IO", e);
                }
            }
            else
            {
                try
                {
                    _io = RuncIO.NewPipeIO(IoUID, IoGID, Proc.WithConditionalIO(_stdio));
                }
                catch (Exception e) when (IsErr(e))
                {
                    throw Wrap("failed to create OCI runtime io pipes", e);
                }
            }
            string pidFile = GoPath.Join(Bundle, "init.pid");
            var opts = new CreateOpts
            {
                PidFile = pidFile,
                FSRestoreImagePath = r.FSRestoreImagePath,
                FSRestoreDirect = r.FSRestoreDirect,
            };
            if (socket is not null)
            {
                opts.ConsoleSocket = socket;
            }
            if (Sandbox)
            {
                opts.IO = _io;
                opts.UserLog = UserLog;
            }
            try
            {
                _runtime.Create(ctx.Token, r.ID, r.Bundle, opts);
            }
            catch (Exception e) when (IsErr(e))
            {
                throw RuntimeError(e, "OCI runtime create failed");
            }
            long pid;
            try
            {
                pid = RuncIO.ReadPidFile(pidFile);
            }
            catch (Exception e) when (IsErr(e))
            {
                throw Wrap("failed to retrieve OCI runtime container pid", e);
            }
            _pid = pid;
            if (Sandbox)
            {
                PinSandboxPidfd();
            }
            bool ok = false;
            try
            {
                CreateIO(ctx, r, socket);
                ok = true;
            }
            finally
            {
                if (!ok && Sandbox)
                {
                    CloseSandboxPidfd();
                }
            }
        }
        finally
        {
            socket?.Dispose();
        }
    }

    private void CreateIO(ShimContext ctx0, CreateConfig r, ConsoleSocket? socket)
    {
        if (r.Stdin.Length != 0)
        {
            Fifo sc;
            try
            {
                sc = Fifo.OpenFifo(ShimContext.Background, r.Stdin, 0x1 | 0x800 /* O_WRONLY|O_NONBLOCK */, 0);
            }
            catch (Exception e) when (IsErr(e))
            {
                throw Wrap($"failed to open stdin fifo {r.Stdin}", e);
            }
            _stdin = sc;
            _closers.Add(sc);
        }
        using ShimContext ctx = ShimContext.WithTimeout(ctx0, TimeSpan.FromSeconds(30));
        if (socket is not null)
        {
            ConsoleT console;
            try
            {
                console = socket.ReceiveMaster();
            }
            catch (Exception e) when (IsErr(e))
            {
                throw Wrap("failed to retrieve console master", e);
            }
            try
            {
                console = Platform!.CopyConsole(ctx, console, r.ID, r.Stdin, r.Stdout, r.Stderr, Wg);
            }
            catch (Exception e) when (IsErr(e))
            {
                throw Wrap("failed to start console copy", e);
            }
            _console = console;
        }
        else if (!Proc.HasNoIO(r))
        {
            try
            {
                Proc.CopyPipes(_io!, r.Stdin, r.Stdout, r.Stderr, Wg, _closers);
            }
            catch (Exception e) when (IsErr(e))
            {
                throw Wrap("failed to start io pipe copy", e);
            }
        }
    }

    // Go: pinSandboxPidfd. Pins the sandbox only if it is still the runsc
    // sandbox process of this bundle.
    private void PinSandboxPidfd()
    {
        long fd = Posix.Syscall6(434 /* pidfd_open */, (ulong)_pid, 0, 0, 0, 0, 0);
        if (fd < 0)
        {
            Gvx.Log.Warningf($"Cannot pin sandbox process {_pid}; timed-out sandbox termination will fail closed");
            return;
        }
        bool readErr = false;
        string[] args;
        try
        {
            args = System.Text.Encoding.UTF8.GetString(GoOs.ReadFile($"/proc/{_pid}/cmdline")).Split('\0');
        }
        catch (Exception e) when (IsErr(e))
        {
            readErr = true;
            args = [""];
        }
        bool matchingBundle = false;
        foreach (string arg in args)
        {
            if (arg.StartsWith("--bundle=", StringComparison.Ordinal))
            {
                string bundle = arg["--bundle=".Length..];
                matchingBundle = SameFileStat.DevIno(Bundle, out ulong d1, out ulong i1) == Errno.NOERRNO
                    && SameFileStat.DevIno(bundle, out ulong d2, out ulong i2) == Errno.NOERRNO && d1 == d2 && i1 == i2;
                break;
            }
        }
        bool matchingExe = SandboxExecutableMatches();
        Span<PollEvent> poll = [new PollEvent { FD = (int)fd, Events = 1 /* POLLIN */ }];
        int n = Posix.Poll(poll, 0);
        if (readErr || n != 0 || GoPath.Base(args[0]) != "runsc-sandbox" || !matchingBundle || !matchingExe)
        {
            Posix.Close((int)fd);
            Gvx.Log.Warningf($"Cannot verify sandbox process {_pid} for container {GoText.Quote(_id)}; timed-out sandbox termination will fail closed");
            return;
        }
        lock (_sandboxPidfdMu)
        {
            _sandboxPidfd = (int)fd;
        }
    }

    // Go: sandboxExecutableMatches.
    private bool SandboxExecutableMatches()
    {
        string command = _runtime.Command.Length == 0 ? Runsccmd.Runsccmd.DefaultCommand : _runtime.Command;
        string? path = LookPath(command);
        if (path is null)
        {
            return false;
        }
        if (SameFileStat.DevIno($"/proc/{_pid}/exe", out ulong ad, out ulong ai) != Errno.NOERRNO)
        {
            return false;
        }
        bool Matches(string p) => SameFileStat.DevIno(p, out ulong d, out ulong i) == Errno.NOERRNO && d == ad && i == ai;
        if (Matches(path))
        {
            return true;
        }
        try
        {
            path = GoOs.EvalSymlinks(path);
            string dir = Gvisorbinaries.DirForExecutable(path);
            return Matches(GoPath.Join(dir, Gvisorbinaries.GvisorSentry.Name)) || Matches(GoPath.Join(dir, Gvisorbinaries.GvisorSentryPluginStack.Name));
        }
        catch (Exception e) when (IsErr(e))
        {
            return false;
        }
    }

    // Go: exec.LookPath, including names with a slash.
    private static string? LookPath(string file)
    {
        if (!file.Contains('/'))
        {
            return Gvx.Runsc.Donation.ExecCmd.LookPath(file);
        }
        return GoOs.TryStat(file, out GoFileInfo fi) == Errno.NOERRNO && !fi.IsDir && (fi.Mode & 0x49) != 0 ? file : null;
    }

    // Go: lockRuntime.
    internal RuntimeLock LockRuntime(ShimContext parent) => LockRuntimeFor(Mu, parent, RunscTimeout);

    /// <summary>
    /// Takes the runtime mutex under a context with timeout and the
    /// ErrRunscTimeout cause (Go: lockRuntimeFor). Throws the context's cause
    /// when it ends first.
    /// </summary>
    internal static RuntimeLock LockRuntimeFor(RuntimeMutex mu, ShimContext parent, TimeSpan timeout)
    {
        ShimContext ctx = ShimContext.WithTimeoutCause(parent, timeout, ErrRunscTimeout);
        if (!mu.Acquire(ctx))
        {
            Exception cause = ctx.Cause()!;
            ctx.Dispose();
            throw cause;
        }
        if (ctx.Cause() is { } c)
        {
            mu.Unlock();
            ctx.Dispose();
            throw c;
        }
        return new RuntimeLock(mu, ctx);
    }

    /// <summary>Blocks until the process has exited (Go: Wait).</summary>
    public void Wait() => _waitBlock.Token.WaitHandle.WaitOne();

    internal CancellationToken WaitBlock => _waitBlock.Token;

    /// <summary>Go: ID.</summary>
    public string ID => _id;

    /// <summary>Go: Pid.</summary>
    public long Pid => _pid;

    /// <summary>Go: ExitStatus.</summary>
    public long ExitStatus
    {
        get
        {
            Mu.Lock();
            try
            {
                return _status;
            }
            finally
            {
                Mu.Unlock();
            }
        }
    }

    /// <summary>Go: ExitedAt.</summary>
    public GoTime ExitedAt
    {
        get
        {
            Mu.Lock();
            try
            {
                return _exited;
            }
            finally
            {
                Mu.Unlock();
            }
        }
    }

    internal long StatusNoLock => _status;

    /// <summary>Go: Status.</summary>
    public string Status(ShimContext ctx)
    {
        using RuntimeLock l = LockRuntime(ctx);
        return InitState.State(l.Ctx);
    }

    // Go: state.
    internal string State(ShimContext ctx)
    {
        Container c;
        if (FuseAbort)
        {
            if (IsExited)
            {
                return StatusStopped;
            }
            ShimContext stateCtx = ShimContext.WithTimeout(ctx, TimeSpan.FromSeconds(1));
            Exception? err = null;
            c = null!;
            try
            {
                c = _runtime.State(stateCtx.Token, _id);
            }
            catch (Exception e) when (IsErr(e))
            {
                err = e;
            }
            stateCtx.Dispose();
            if (err is not null)
            {
                if (ReferenceEquals(stateCtx.Err(), ShimContext.DeadlineExceeded) && ctx.Err() is null)
                {
                    Gvx.Log.Warningf($"State query for container {GoText.Quote(_id)} wedged in Kernel.Pause, aborting FUSE");
                    _ = AbortFuse();
                    using ShimContext retryCtx = ShimContext.WithTimeout(ctx, TimeSpan.FromSeconds(1));
                    try
                    {
                        Container rc = _runtime.State(retryCtx.Token, _id);
                        return ConvertStatus(rc.Status);
                    }
                    catch (Exception e) when (IsErr(e))
                    {
                        if (e.Message.Contains("does not exist", StringComparison.Ordinal))
                        {
                            return StatusStopped;
                        }
                        throw RuntimeError(e, "OCI runtime state failed");
                    }
                }
                if (err.Message.Contains("does not exist", StringComparison.Ordinal))
                {
                    return StatusStopped;
                }
                throw RuntimeError(err, "OCI runtime state failed");
            }
            return ConvertStatus(c.Status);
        }
        try
        {
            c = _runtime.State(ctx.Token, _id);
        }
        catch (Exception e) when (IsErr(e))
        {
            if (e.Message.Contains("does not exist", StringComparison.Ordinal))
            {
                return StatusStopped;
            }
            throw RuntimeError(e, "OCI runtime state failed");
        }
        return ConvertStatus(c.Status);
    }

    /// <summary>Go: Start.</summary>
    public void Start(ShimContext ctx)
    {
        using RuntimeLock l = LockRuntimeFor(Mu, ctx, RunscLongOperationTimeout);
        InitState.Start(l.Ctx, null);
    }

    // Go: start.
    internal void StartProcess(ShimContext ctx, RestoreConfig? restoreConf)
    {
        IIO? cio = Sandbox ? null : _io;
        if (restoreConf is not { } rc)
        {
            try
            {
                _runtime.Start(ctx.Token, _id, cio);
            }
            catch (Exception e) when (IsErr(e))
            {
                throw RuntimeError(e, "OCI runtime start failed");
            }
        }
        else
        {
            try
            {
                _runtime.Restore(ctx.Token, _id, cio, new RestoreOpts
                {
                    ImagePath = rc.ImagePath,
                    Detach = true,
                    Direct = rc.Direct,
                    Background = rc.Background,
                });
            }
            catch (Exception e) when (IsErr(e))
            {
                throw RuntimeError(e, "OCI runtime restore failed");
            }
        }
        var t = new Thread(() =>
        {
            long status;
            try
            {
                status = _runtime.Wait(CancellationToken.None, _id);
            }
            catch (Exception e) when (IsErr(e))
            {
                Gvx.Log.Warningf($"Failed to wait for container {GoText.Quote(_id)}: {e.Message}");
                KillAll(ShimContext.Background);
                status = Proc.InternalErrorCode;
            }
            Proc.SendExit(new Exit(GoTime.Now(), _id, status));
        })
        { IsBackground = true, Name = "proc-wait" };
        t.Start();
        if (FuseAbort)
        {
            var m = new Thread(MonitorGofer) { IsBackground = true, Name = "proc-gofer" };
            m.Start();
        }
    }

    /// <summary>Go: Restore.</summary>
    public void Restore(ShimContext ctx, RestoreConfig? conf)
    {
        using RuntimeLock l = LockRuntimeFor(Mu, ctx, RunscLongOperationTimeout);
        InitState.Start(l.Ctx, conf);
    }

    /// <summary>Go: CheckpointSandbox.</summary>
    public void CheckpointSandbox(ShimContext ctx, CheckpointOpts opts) =>
        Checkpoint(ctx, (c, _) => InitState.CheckpointSandbox(c, opts));

    /// <summary>Runs call under the runtime mutex with the long timeout (Go: Checkpoint).</summary>
    public void Checkpoint(ShimContext ctx, Action<ShimContext, RunscCmd> call) => RuntimeCallFor(ctx, RunscLongOperationTimeout, call);

    /// <summary>Runs call under the runtime mutex (Go: RuntimeCall).</summary>
    public void RuntimeCall(ShimContext ctx, Action<ShimContext, RunscCmd> call) => RuntimeCallFor(ctx, RunscTimeout, call);

    private void RuntimeCallFor(ShimContext ctx, TimeSpan timeout, Action<ShimContext, RunscCmd> call)
    {
        using RuntimeLock l = LockRuntimeFor(Mu, ctx, timeout);
        call(l.Ctx, _runtime);
    }

    // Go: checkpointSandbox.
    internal void CheckpointSandboxProcess(ShimContext ctx, CheckpointOpts opts) => _runtime.Checkpoint(ctx.Token, _id, opts);

    /// <summary>Go: SetExited.</summary>
    public void SetExited(long status)
    {
        Mu.Lock();
        try
        {
            InitState.SetExited(status);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    // Go: setExited.
    internal void SetExitedLocked(long status)
    {
        if (!_exited.IsZero())
        {
            Gvx.Log.Debugf($"Status already set to {_status}, ignoring status: {status}");
            return;
        }
        Gvx.Log.Debugf($"Setting status: {status}");
        _exited = GoTime.Now();
        _status = status;
        CloseExitedSandboxPidfd();
        try
        {
            Platform!.ShutdownConsole(ShimContext.Background, _console);
        }
        catch (Exception e) when (IsErr(e))
        {
        }
        _waitBlock.Cancel();
    }

    /// <summary>Go: Delete.</summary>
    public void Delete(ShimContext ctx)
    {
        try
        {
            using RuntimeLock l = LockRuntime(ctx);
            InitState.Delete(l.Ctx);
        }
        finally
        {
            CloseExitedSandboxPidfd();
        }
    }

    // Go: delete.
    internal void DeleteProcess(ShimContext ctx)
    {
        Exception? killErr = KillAllLocked(ctx);
        if (ctx.Cause() is { } cause)
        {
            CloseIO();
            if (killErr is not null)
            {
                KillSandboxAfterTimeout(cause, "Delete");
            }
            throw cause;
        }
        try
        {
            WaitForIO(ctx);
        }
        catch
        {
            CloseIO();
            throw;
        }
        if (ctx.Cause() is { } cause2)
        {
            CloseIO();
            throw cause2;
        }
        Exception? err = null;
        if (FuseAbort)
        {
            ShimContext watchdog = ShimContext.WithTimeout(ctx, TimeSpan.FromSeconds(1));
            err = Try(() => _runtime.Delete(watchdog.Token, _id, null));
            watchdog.Dispose();
            if (err is not null && ReferenceEquals(watchdog.Err(), ShimContext.DeadlineExceeded) && ctx.Err() is null)
            {
                Gvx.Log.Warningf($"Container {GoText.Quote(_id)} delete wedged in Kernel.Pause, aborting FUSE connections");
                _ = AbortFuse();
                err = Try(() => _runtime.Delete(ctx.Token, _id, null));
            }
        }
        else
        {
            err = Try(() => _runtime.Delete(ctx.Token, _id, null));
        }
        if (err is not null && Errdefs.Is(ctx.Cause(), ErrRunscTimeout))
        {
            CloseIO();
            KillSandboxAfterTimeout(ctx.Cause()!, "Delete");
        }
        if (err is not null)
        {
            // Ignore errors if a runtime has already deleted the process but
            // we still hold metadata and pipes.
            err = err.Message.Contains("does not exist", StringComparison.Ordinal) ? null : RuntimeError(err, "failed to delete task");
        }
        CloseIO();
        if (err is null)
        {
            CloseSandboxPidfd();
        }
        Action<string, int> unmount = UnmountRootfs;
        string rootfs = Rootfs;
        try
        {
            _rootfsCleanup.Run(ctx.Token, ShimUtils.CleanupLockPath(_runtime.Root, _id), () => unmount(rootfs, 0));
        }
        catch (Exception e) when (IsErr(e))
        {
            Gvx.Log.Warningf($"failed to cleanup rootfs mount: {e.Message}");
            err ??= Wrap("failed rootfs umount", e);
        }
        if (err is not null)
        {
            throw err;
        }
    }

    internal static Exception? Try(Action a)
    {
        try
        {
            a();
            return null;
        }
        catch (Exception e) when (IsErr(e))
        {
            return e;
        }
    }

    // Go: waitForIO.
    private void WaitForIO(ShimContext ctx)
    {
        if (Interlocked.Exchange(ref _ioWaitOnce, 1) == 0)
        {
            var t = new Thread(() =>
            {
                Wg.Wait();
                _ioDone.Set();
            })
            { IsBackground = true, Name = "proc-iowait" };
            t.Start();
        }
        WaitHandle.WaitAny([_ioDone.WaitHandle, ctx.Token.WaitHandle]);
        if (!_ioDone.IsSet)
        {
            throw ctx.Cause()!;
        }
    }

    // Go: createdState.Start's s.p.io.Close() after a failed start.
    internal void CloseIOForStartFailure() => _io?.Dispose();

    // Go: closeIO.
    private void CloseIO()
    {
        if (Interlocked.Exchange(ref _ioCloseOnce, 1) != 0)
        {
            return;
        }
        foreach (IDisposable c in _closers)
        {
            c.Dispose();
        }
        _io?.Dispose();
    }

    // Go: killSandboxAfterTimeout.
    private void KillSandboxAfterTimeout(Exception? cause, string operation)
    {
        if (!Sandbox || !Errdefs.Is(cause, ErrRunscTimeout))
        {
            return;
        }
        lock (_sandboxPidfdMu)
        {
            if (_sandboxPidfd < 0)
            {
                return;
            }
            long r = Posix.Syscall6(424 /* pidfd_send_signal */, (ulong)_sandboxPidfd, 9, 0, 0, 0, 0);
            if (r < 0)
            {
                Gvx.Log.Warningf($"Failed to terminate unresponsive sandbox {GoText.Quote(_id)} after {operation} timed out: {((Errno)(-r)).HostMessage()}");
                return;
            }
            Gvx.Log.Warningf($"Terminated unresponsive sandbox {GoText.Quote(_id)} after its {operation} exceeded {new Gvx.Time.Duration((long)RunscTimeout.TotalNanoseconds)}");
            CloseSandboxPidfdLocked();
        }
    }

    // Go: closeExitedSandboxPidfd.
    private void CloseExitedSandboxPidfd()
    {
        lock (_sandboxPidfdMu)
        {
            if (_sandboxPidfd < 0)
            {
                return;
            }
            Span<PollEvent> poll = [new PollEvent { FD = _sandboxPidfd, Events = 1 }];
            int n = Posix.Poll(poll, 0);
            if (n > 0)
            {
                CloseSandboxPidfdLocked();
            }
        }
    }

    private void CloseSandboxPidfd()
    {
        lock (_sandboxPidfdMu)
        {
            CloseSandboxPidfdLocked();
        }
    }

    private void CloseSandboxPidfdLocked()
    {
        if (_sandboxPidfd < 0)
        {
            return;
        }
        Posix.Close(_sandboxPidfd);
        _sandboxPidfd = -1;
    }

    /// <summary>Go: Resize.</summary>
    public void Resize(WinSize ws)
    {
        Mu.Lock();
        try
        {
            _console?.Resize(ws);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    // Go: resize.
    internal void ResizeLocked(WinSize ws) => _console?.Resize(ws);

    /// <summary>Go: Kill.</summary>
    public void Kill(ShimContext ctx, uint signal, bool all)
    {
        using RuntimeLock l = LockRuntime(ctx);
        try
        {
            InitState.Kill(l.Ctx, signal, all);
        }
        catch (Exception e) when (IsErr(e))
        {
            if (signal == 9 && all)
            {
                KillSandboxAfterTimeout(l.Ctx.Cause(), "explicit SIGKILL --all");
            }
            throw;
        }
    }

    // Go: kill.
    internal void KillProcess(ShimContext ctx0, uint signal, bool all)
    {
        using ShimContext ctx = ShimContext.WithTimeout(ctx0, RunscTimeout);
        Exception? killErr = null;
        TimeSpan backoff = TimeSpan.FromMilliseconds(100);
        TimeSpan timeout = FuseAbort ? TimeSpan.FromSeconds(10) : TimeSpan.FromSeconds(1);
        long start = Stopwatch.GetTimestamp();
        while (Stopwatch.GetElapsedTime(start) < timeout)
        {
            string state = "";
            Exception? err = null;
            if (FuseAbort)
            {
                ShimContext stateCtx = ShimContext.WithTimeout(ctx, TimeSpan.FromSeconds(1));
                try
                {
                    state = InitState.State(stateCtx);
                }
                catch (Exception e) when (IsErr(e))
                {
                    err = e;
                }
                stateCtx.Dispose();
                if (err is not null && ReferenceEquals(stateCtx.Err(), ShimContext.DeadlineExceeded) && ctx.Err() is null)
                {
                    Gvx.Log.Warningf($"State query for container {GoText.Quote(_id)} wedged in Kernel.Pause; aborting FUSE connections");
                    _ = AbortFuse();
                    if (Sandbox && signal == 9 && all)
                    {
                        // A timed-out state query cannot prove that the sandbox has exited.
                        Exception? e2 = KillRuntime(ctx, (int)signal, new KillOpts { All = true });
                        if (e2 is not null && ctx.Err() is not null)
                        {
                            throw ctx.Cause()!;
                        }
                        if (e2 is not null)
                        {
                            throw e2;
                        }
                        return;
                    }
                    state = StatusStopped;
                }
            }
            else
            {
                try
                {
                    state = InitState.State(ctx);
                }
                catch (Exception e) when (IsErr(e))
                {
                    err = e;
                }
            }
            if (err is not null && state != StatusStopped)
            {
                throw RuntimeError(err, "OCI runtime state failed");
            }
            // For runsc, signal only works when container is running state.
            if (state == StatusStopped)
            {
                throw Wrap("no such process", Errdefs.ErrNotFound);
            }
            killErr = KillRuntime(ctx, (int)signal, new KillOpts { All = all });
            if (killErr is null)
            {
                return;
            }
            if (ctx.Wait(backoff))
            {
                throw ctx.Cause()!;
            }
            backoff *= 2;
        }
        throw RuntimeError(killErr!, "kill timeout");
    }

    /// <summary>Kills every process of the container, logging failures (Go: KillAll).</summary>
    public void KillAll(ShimContext context)
    {
        RuntimeLock l;
        try
        {
            l = LockRuntime(context);
        }
        catch (Exception e) when (IsErr(e))
        {
            Gvx.Log.Warningf($"Cannot lock container {GoText.Quote(_id)} for KillAll: {e.Message}");
            return;
        }
        using (l)
        {
            _ = KillAllLocked(l.Ctx);
        }
    }

    // Go: killAllLocked. Returns the error instead of throwing it.
    private Exception? KillAllLocked(ShimContext ctx0)
    {
        using ShimContext ctx = ShimContext.WithTimeout(ctx0, RunscTimeout);
        Exception? err = KillRuntime(ctx, 9, new KillOpts { All = true });
        if (err is not null)
        {
            Gvx.Log.Warningf($"Ignoring error killing container {GoText.Quote(_id)}: {err.Message}");
        }
        return err;
    }

    // Go: killRuntime. Returns the error instead of throwing it.
    private Exception? KillRuntime(ShimContext ctx, int signal, KillOpts? opts)
    {
        if (FuseAbort)
        {
            TimeSpan timeout = signal == 9 ? TimeSpan.FromSeconds(1) : TimeSpan.FromSeconds(2);
            if (opts is { All: true })
            {
                timeout = TimeSpan.FromMilliseconds(500);
            }
            ShimContext watchdog = ShimContext.WithTimeout(ctx, timeout);
            Exception? err = Try(() => _runtime.Kill(watchdog.Token, _id, signal, opts));
            watchdog.Dispose();
            if (err is not null && ReferenceEquals(watchdog.Err(), ShimContext.DeadlineExceeded) && ctx.Err() is null)
            {
                Gvx.Log.Warningf($"Container {GoText.Quote(_id)} kill (signal {signal}) wedged in Kernel.Pause, aborting FUSE connections");
                _ = AbortFuse();
                return Try(() => _runtime.Kill(ctx.Token, _id, signal, opts));
            }
            return err;
        }
        return Try(() => _runtime.Kill(ctx.Token, _id, signal, opts));
    }

    /// <summary>Go: Stdin.</summary>
    public Stream? Stdin => _stdin;

    /// <summary>Go: Runtime.</summary>
    public RunscCmd Runtime() => _runtime;

    /// <summary>Creates an exec'd process (Go: Exec).</summary>
    public IProcess Exec(ShimContext ctx, string path, ExecConfig r)
    {
        using RuntimeLock l = LockRuntime(ctx);
        return InitState.Exec(l.Ctx, path, r);
    }

    // Go: exec.
    internal IProcess ExecProcess(string path, ExecConfig r)
    {
        var spec = new Gvx.Specs.Process();
        if (SpecJson.Unmarshal(r.Spec!.Value.Span, spec) is { } err)
        {
            throw new RunscException(err);
        }
        spec.Terminal = r.Terminal;
        return new ExecProcess(r.ID, path, this, spec, new Stdio(r.Stdin, r.Stdout, r.Stderr, r.Terminal));
    }

    /// <summary>Go: Stats.</summary>
    public Stats Stats(ShimContext ctx, string id)
    {
        using RuntimeLock l = LockRuntime(ctx);
        return InitState.Stats(l.Ctx, id);
    }

    /// <summary>Updates the container's resources from JSON (Go: Update).</summary>
    public void Update(ShimContext ctx, Google.Protobuf.WellKnownTypes.Any? r)
    {
        using RuntimeLock l = LockRuntime(ctx);
        if (r is null)
        {
            throw Wrap("resources are required", Errdefs.ErrInvalidArgument);
        }
        var resources = new LinuxResources();
        if (SpecJson.Unmarshal(r.Value.Span, resources) is { } err)
        {
            throw new RunscException($"decoding resources: {err}");
        }
        _runtime.Update(l.Ctx.Token, _id, resources);
    }

    // Go: stats.
    internal Stats StatsProcess(ShimContext ctx, string id) => _runtime.Stats(ctx.Token, id);

    /// <summary>Go: Stdio.</summary>
    public Stdio Stdio => _stdio;

    /// <summary>
    /// Wraps a runsc error with msg, preferring the last error the runsc log
    /// recorded (Go: runtimeError).
    /// </summary>
    internal RunscException RuntimeError(Exception rErr, string msg)
    {
        string rMsg;
        try
        {
            rMsg = Proc.GetLastRuntimeError(_runtime);
        }
        catch (Exception e) when (IsErr(e))
        {
            return new RunscException($"{msg}: {rErr.Message} (unable to retrieve OCI runtime error: {e.Message})", rErr);
        }
        return rMsg.Length == 0 ? new RunscException($"{msg}: {rErr.Message}", rErr) : new RunscException($"{msg}: {rMsg}");
    }

    // Go: convertStatus.
    internal string ConvertStatus(string status)
    {
        if (status == "created" && !Sandbox && _status == Proc.InternalErrorCode)
        {
            // Treat start failure state for non-root container as stopped.
            return StatusStopped;
        }
        return status;
    }

    // ---------------------------------------------------------------- fuse.go

    // Go: abortFuse. Returns the error.
    private Exception? AbortFuse()
    {
        if (!FuseAbort)
        {
            return null;
        }
        try
        {
            ShimUtils.AbortContainerFuse(K8sPodUID, Bundle, _id);
            return null;
        }
        catch (Exception e) when (IsErr(e))
        {
            Gvx.Log.Warningf($"Failed to abort FUSE connections for container {GoText.Quote(_id)}: {e.Message}");
            return e;
        }
    }

    // Go: isExited.
    internal bool IsExited => _waitBlock.IsCancellationRequested;

    private bool WaitBlockOrTimeout(TimeSpan d) => _waitBlock.Token.WaitHandle.WaitOne(d);

    // Go: monitorGofer.
    private void MonitorGofer()
    {
        long goferPid = 0;
        for (int i = 0; i < 30; i++)
        {
            goferPid = ShimUtils.FindGoferPID(_runtime.Root, Bundle, _id);
            if (goferPid > 0)
            {
                break;
            }
            if (WaitBlockOrTimeout(TimeSpan.FromMilliseconds(100)))
            {
                return;
            }
        }
        if (goferPid <= 0)
        {
            Gvx.Log.Debugf($"monitorGofer: gofer PID not found for container {GoText.Quote(_id)}, giving up");
            return;
        }
        Gvx.Log.Debugf($"Monitoring gofer (PID={goferPid}) for container {GoText.Quote(_id)} (pod {GoText.Quote(K8sPodUID)})");
        try
        {
            ShimUtils.WaitForProcessExit(goferPid, _waitBlock.Token);
        }
        catch (Exception e) when (IsErr(e))
        {
            Gvx.Log.Debugf($"monitorGofer: WaitForProcessExit returned err={e.Message}");
            return;
        }
        Gvx.Log.Debugf($"monitorGofer: gofer PID {goferPid} exited for container {GoText.Quote(_id)}");
        if (IsExited)
        {
            return;
        }
        Gvx.Log.Warningf($"Gofer (PID={goferPid}) for container {GoText.Quote(_id)} died; starting H4 wedge escalation");
        if (WaitBlockOrTimeout(TimeSpan.FromSeconds(2)))
        {
            Gvx.Log.Debugf($"monitorGofer: Container {GoText.Quote(_id)} exited naturally within 2s grace window");
            return;
        }
        if (IsExited)
        {
            return;
        }
        Gvx.Log.Warningf($"Container {GoText.Quote(_id)} wedged in Kernel.Pause following gofer death (PID={goferPid}); aborting FUSE connections");
        if (AbortFuse() is { } err)
        {
            Gvx.Log.Warningf($"abortFuse failed during gofer death escalation for container {GoText.Quote(_id)}: {err.Message}");
        }
        if (WaitBlockOrTimeout(TimeSpan.FromSeconds(1)))
        {
            Gvx.Log.Infof($"Container {GoText.Quote(_id)} exited after FUSE abort following gofer death");
            return;
        }
        if (IsExited)
        {
            return;
        }
        Gvx.Log.Warningf($"Container {GoText.Quote(_id)} did not exit after FUSE abort; escalating to SIGKILL");
        KillAll(ShimContext.Background);
    }
}

/// <summary>
/// A mutex that a context can abandon while waiting (Go: runtimeMutex, a
/// one-slot channel).
/// </summary>
internal sealed class RuntimeMutex
{
    private readonly SemaphoreSlim _token = new(1, 1);

    /// <summary>Takes the mutex, or returns false when ctx ends first (Go: acquire).</summary>
    public bool Acquire(ShimContext ctx)
    {
        try
        {
            _token.Wait(ctx.Token);
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }

    public void Lock() => _token.Wait();

    public void Unlock() => _token.Release();
}

/// <summary>A held runtime mutex and its context; Dispose releases both (Go: the unlock function).</summary>
internal readonly struct RuntimeLock(RuntimeMutex mu, ShimContext ctx) : IDisposable
{
    public ShimContext Ctx => ctx;

    public void Dispose()
    {
        mu.Unlock();
        ctx.Dispose();
    }
}
