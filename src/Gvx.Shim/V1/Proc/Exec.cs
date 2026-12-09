// Port of pkg/shim/v1/proc/exec.go.

using System.Threading.Channels;
using Gvx.Containerd;
using Gvx.Errors;
using Gvx.Internal.Gvxshim;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Shim.GoRunc;
using Gvx.Shim.V1.Extension;
using Gvx.Shim.V1.Runsccmd;
using Gvx.Specs;
using Gvx.Time;
using ConsoleT = Gvx.Containerd.Console;
using RuncExit = Gvx.Shim.GoRunc.Exit;

namespace Gvx.Shim.V1.Proc;

/// <summary>A process exec'd in a running container (Go: execProcess).</summary>
internal sealed class ExecProcess : IProcess
{
    private readonly WaitGroup _wg = new();
    internal IExecState ExecState;
    private readonly RuntimeMutex _mu = new();
    private readonly string _id;
    private ConsoleT? _console;
    private IIO? _io;
    private long _status;
    private GoTime _exited;
    private long _pid;
    private long _internalPid;
    private readonly List<IDisposable> _closers = [];
    private Stream? _stdin;
    private readonly Stdio _stdio;
    private readonly string _path;
    private readonly Process _spec;
    private readonly Init _parent;
    private readonly CancellationTokenSource _waitBlock = new();
    private int _ioWaitOnce;
    private readonly ManualResetEventSlim _ioDone = new();
    private int _ioCloseOnce;

    internal ExecProcess(string id, string path, Init parent, Process spec, Stdio stdio)
    {
        _id = id;
        _path = path;
        _parent = parent;
        _spec = spec;
        _stdio = stdio;
        ExecState = new ExecCreatedState(this);
    }

    public void Wait() => _waitBlock.Token.WaitHandle.WaitOne();

    public string ID => _id;

    public long Pid => Locked(() => _pid);

    public long ExitStatus => Locked(() => _status);

    public GoTime ExitedAt => Locked(() => _exited);

    private T Locked<T>(Func<T> f)
    {
        _mu.Lock();
        try
        {
            return f();
        }
        finally
        {
            _mu.Unlock();
        }
    }

    public void SetExited(long status)
    {
        _mu.Lock();
        try
        {
            ExecState.SetExited(status);
        }
        finally
        {
            _mu.Unlock();
        }
    }

    // Go: setExited.
    internal void SetExitedLocked(long status)
    {
        if (!_exited.IsZero())
        {
            Gvx.Log.Debugf($"Exec: status already set to {_status}, ignoring status: {status}");
            return;
        }
        Gvx.Log.Debugf($"Exec: setting status: {status}");
        _status = status;
        _exited = GoTime.Now();
        try
        {
            _parent.Platform!.ShutdownConsole(ShimContext.Background, _console);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
        }
        _waitBlock.Cancel();
    }

    public void Delete(ShimContext ctx)
    {
        using RuntimeLock l = Init.LockRuntimeFor(_mu, ctx, Init.RunscTimeout);
        ExecState.Delete(l.Ctx);
    }

    // Go: delete.
    internal void DeleteProcess(ShimContext ctx)
    {
        try
        {
            if (Interlocked.Exchange(ref _ioWaitOnce, 1) == 0)
            {
                var t = new Thread(() =>
                {
                    _wg.Wait();
                    _ioDone.Set();
                })
                { IsBackground = true, Name = "exec-iowait" };
                t.Start();
            }
            WaitHandle.WaitAny([_ioDone.WaitHandle, ctx.Token.WaitHandle]);
            if (!_ioDone.IsSet)
            {
                throw ctx.Cause()!;
            }
        }
        finally
        {
            CloseIO();
        }
    }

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

    public void Resize(WinSize ws)
    {
        _mu.Lock();
        try
        {
            ExecState.Resize(ws);
        }
        finally
        {
            _mu.Unlock();
        }
    }

    // Go: resize.
    internal void ResizeLocked(WinSize ws) => _console?.Resize(ws);

    public void Kill(ShimContext ctx, uint signal, bool all)
    {
        using RuntimeLock l = Init.LockRuntimeFor(_mu, ctx, Init.RunscTimeout);
        ExecState.Kill(l.Ctx, signal, false);
    }

    // Go: kill.
    internal void KillProcess(ShimContext ctx, uint sig)
    {
        long internalPid = _internalPid;
        if (internalPid == 0)
        {
            return;
        }
        try
        {
            _parent.Runtime().Kill(ctx.Token, _parent.ID, sig, new KillOpts { Pid = internalPid });
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            throw Errdefs.Wrap(e.Message, Errdefs.ErrNotFound);
        }
    }

    public Stream? Stdin => _stdin;

    public Stdio Stdio => _stdio;

    public void Start(ShimContext ctx)
    {
        using RuntimeLock l = Init.LockRuntimeFor(_mu, ctx, Init.RunscLongOperationTimeout);
        ExecState.Start(l.Ctx, null);
    }

    // Go: start.
    internal void StartProcess(ShimContext ctx)
    {
        ConsoleSocket? socket = null;
        try
        {
            if (_stdio.Terminal)
            {
                try
                {
                    socket = ConsoleSocket.NewTemp();
                }
                catch (Exception e) when (Init.IsErr(e))
                {
                    throw Errdefs.Wrap("failed to create runc console socket", e);
                }
            }
            else if (_stdio.IsNull)
            {
                try
                {
                    _io = RuncIO.NewNullIO();
                }
                catch (Exception e) when (Init.IsErr(e))
                {
                    throw Errdefs.Wrap("creating new NULL IO", e);
                }
            }
            else
            {
                try
                {
                    _io = RuncIO.NewPipeIO(_parent.IoUID, _parent.IoGID, Proc.WithConditionalIO(_stdio));
                }
                catch (Exception e) when (Init.IsErr(e))
                {
                    throw Errdefs.Wrap("failed to create runc io pipes", e);
                }
            }
            var opts = new ExecOpts
            {
                PidFile = GoPath.Join(_path, $"{_id}.pid"),
                InternalPidFile = GoPath.Join(_path, $"{_id}-internal.pid"),
                IO = _io,
                Detach = true,
            };
            try
            {
                if (socket is not null)
                {
                    opts.ConsoleSocket = socket;
                }
                Channel<RuncExit> eventCh = _parent.Monitor!.Subscribe();
                bool release = false;
                try
                {
                    StartSubscribed(ctx, socket, opts, eventCh);
                    release = true;
                }
                finally
                {
                    if (!release)
                    {
                        _parent.Monitor.Unsubscribe(eventCh);
                    }
                }
            }
            finally
            {
                _ = Posix.UnlinkPath(GoOs.CString(opts.PidFile));
                _ = Posix.UnlinkPath(GoOs.CString(opts.InternalPidFile));
            }
        }
        finally
        {
            socket?.Dispose();
        }
    }

    private void StartSubscribed(ShimContext ctx0, ConsoleSocket? socket, ExecOpts opts, Channel<RuncExit> eventCh)
    {
        try
        {
            _parent.Runtime().Exec(ctx0.Token, _parent.ID, _spec, opts);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            _waitBlock.Cancel();
            throw _parent.RuntimeError(e, "OCI runtime exec failed");
        }
        if (_stdio.Stdin.Length != 0)
        {
            Fifo sc;
            try
            {
                sc = Fifo.OpenFifo(ShimContext.Background, _stdio.Stdin, 0x1 | 0x800 /* O_WRONLY|O_NONBLOCK */, 0);
            }
            catch (Exception e) when (Init.IsErr(e))
            {
                throw Errdefs.Wrap($"failed to open stdin fifo {_stdio.Stdin}", e);
            }
            _closers.Add(sc);
            _stdin = sc;
        }
        using (ShimContext ctx = ShimContext.WithTimeout(ctx0, TimeSpan.FromSeconds(30)))
        {
            if (socket is not null)
            {
                ConsoleT console;
                try
                {
                    console = socket.ReceiveMaster();
                }
                catch (Exception e) when (Init.IsErr(e))
                {
                    throw Errdefs.Wrap("failed to retrieve console master", e);
                }
                try
                {
                    _console = _parent.Platform!.CopyConsole(ctx, console, _id, _stdio.Stdin, _stdio.Stdout, _stdio.Stderr, _wg);
                }
                catch (Exception e) when (Init.IsErr(e))
                {
                    throw Errdefs.Wrap("failed to start console copy", e);
                }
            }
            else if (!_stdio.IsNull)
            {
                try
                {
                    Proc.CopyPipes(_io!, _stdio.Stdin, _stdio.Stdout, _stdio.Stderr, _wg, _closers);
                }
                catch (Exception e) when (Init.IsErr(e))
                {
                    throw Errdefs.Wrap("failed to start io pipe copy", e);
                }
            }
        }
        long pid;
        try
        {
            pid = RuncIO.ReadPidFile(opts.PidFile);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            throw Errdefs.Wrap("failed to retrieve OCI runtime exec pid", e);
        }
        _pid = pid;
        long internalPid;
        try
        {
            internalPid = RuncIO.ReadPidFile(opts.InternalPidFile);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            throw Errdefs.Wrap("failed to retrieve OCI runtime exec internal pid", e);
        }
        _internalPid = internalPid;
        IProcessMonitor monitor = _parent.Monitor!;
        var t = new Thread(() =>
        {
            try
            {
                ChannelReader<RuncExit> r = eventCh.Reader;
                while (r.WaitToReadAsync().AsTask().GetAwaiter().GetResult())
                {
                    while (r.TryRead(out RuncExit ev))
                    {
                        if (ev.Pid == _pid)
                        {
                            Proc.SendExit(new Exit(ev.Timestamp, _id, ev.Status));
                            return;
                        }
                    }
                }
            }
            finally
            {
                monitor.Unsubscribe(eventCh);
            }
        })
        { IsBackground = true, Name = "exec-exit" };
        t.Start();
    }

    public void Restore(ShimContext ctx, RestoreConfig? conf) => throw new RunscException("cannot restore an exec'd process");

    public string Status(ShimContext ctx)
    {
        _mu.Lock();
        try
        {
            // Without a pid, the exec process has just been created.
            if (_pid == 0)
            {
                return "created";
            }
            // `runsc exec` lives as long as the process inside the
            // container, so a signal 0 to it tells whether that runs.
            if (Posix.Kill((int)_pid, 0) < 0)
            {
                return "stopped";
            }
            return "running";
        }
        finally
        {
            _mu.Unlock();
        }
    }
}
