// The parts of Go's os/exec.Cmd that go-runc and pkg/shim/v1/runsccmd use:
// command lookup, streams that are not files (copied through pipes by
// background threads), StdoutPipe, WaitDelay, and context cancellation.
// Process creation goes through Gvx.Runsc.Donation.ExecCmd.

using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Runsc.Donation;

namespace Gvx.Shim.GoRunc;

/// <summary>How a wait ended (Go: the error type exec.Cmd.Wait returns).</summary>
public enum ExecWaitResult
{
    /// <summary>The process exited with status 0 and its streams drained (nil).</summary>
    Ok,

    /// <summary>The process exited with a nonzero status or a signal (*exec.ExitError).</summary>
    ExitError,

    /// <summary>Another failure, such as exec.ErrWaitDelay.</summary>
    Other,
}

/// <summary>A command to run (Go: exec.Cmd).</summary>
public sealed class ExecCommand
{
    private const int OCloexec = 0x80000;

    private readonly List<GoFile> _closeAfterStart = [];
    private readonly List<GoFile> _closeAfterWait = [];
    private readonly List<Thread> _copiers = [];
    private ExecCmd? _proc;
    private CancellationTokenRegistration _cancel;

    /// <summary>The resolved program path.</summary>
    public string Path { get; set; } = "";

    /// <summary>The arguments, starting with the command name as given.</summary>
    public List<string> Args { get; } = [];

    /// <summary>The lookup error that Start reports (Go: Cmd.Err).</summary>
    public string? Err { get; set; }

    /// <summary>Standard input: a file is passed as is; another stream is copied in. Null is /dev/null.</summary>
    public Stream? Stdin { get; set; }

    /// <summary>Standard output: a file is passed as is; another stream receives a copy. Null is /dev/null.</summary>
    public Stream? Stdout { get; set; }

    /// <summary>Standard error, as Stdout. When it is the same object as Stdout, both share one pipe.</summary>
    public Stream? Stderr { get; set; }

    /// <summary>Process attributes.</summary>
    public SysProcAttr? SysProcAttr { get; set; }

    /// <summary>How long Wait waits for the copy threads after the process exits, in nanoseconds; 0 waits forever.</summary>
    public long WaitDelay { get; set; }

    /// <summary>Kills the process when canceled (Go: exec.CommandContext).</summary>
    public CancellationToken Context { get; set; }

    /// <summary>The process id after Start.</summary>
    public int Pid => _proc?.Pid ?? 0;

    /// <summary>Go: exec.CommandContext. A name without a slash is looked up in PATH.</summary>
    public static ExecCommand CommandContext(CancellationToken ctx, string name, IEnumerable<string> args)
    {
        var cmd = new ExecCommand { Path = name, Context = ctx };
        cmd.Args.Add(name);
        cmd.Args.AddRange(args);
        if (!name.Contains('/'))
        {
            if (ExecCmd.LookPath(name) is { } p)
            {
                cmd.Path = p;
            }
            else
            {
                cmd.Err = $"exec: {GoText.Quote(name)}: executable file not found in $PATH";
            }
        }
        return cmd;
    }

    /// <summary>The exit status in a wait status: the code, or -1 for a signal (Go: WaitStatus.ExitStatus).</summary>
    public static long ExitStatus(int ws) => (ws & 0x7f) == 0 ? (ws >> 8) & 0xff : -1;

    /// <summary>
    /// Go: Cmd.StdoutPipe. The returned stream reads what the process writes;
    /// Wait closes it.
    /// </summary>
    public Stream StdoutPipe()
    {
        if (Stdout is not null)
        {
            throw new RunscException("exec: Stdout already set");
        }
        if (_proc is not null)
        {
            throw new RunscException("exec: StdoutPipe after process started");
        }
        PipePair(out GoFile r, out GoFile w);
        Stdout = w;
        _closeAfterStart.Add(w);
        _closeAfterWait.Add(r);
        return r;
    }

    private static void PipePair(out GoFile r, out GoFile w)
    {
        int ret = Posix.Pipe2(OCloexec, out int rfd, out int wfd);
        if (ret < 0)
        {
            throw new RunscException($"pipe: {Gvx.Host.HostErrno.FromResult(ret).HostMessage()}");
        }
        r = new GoFile(rfd, "|0", FileAccess.Read);
        w = new GoFile(wfd, "|1", FileAccess.Write);
    }

    /// <summary>Starts the process (Go: Cmd.Start). Throws RunscException with Go's text on failure.</summary>
    public void Start()
    {
        if (Err is not null)
        {
            CloseAll(_closeAfterStart);
            CloseAll(_closeAfterWait);
            throw new RunscException(Err);
        }
        if (_proc is not null)
        {
            throw new RunscException("exec: already started");
        }
        Context.ThrowIfCancellationRequested();
        var proc = new ExecCmd { Path = Path, SysProcAttr = SysProcAttr };
        proc.Args.AddRange(Args);
        var copiers = new List<Action>();
        try
        {
            proc.Stdin = InputFile(copiers);
            proc.Stdout = OutputFile(Stdout, copiers);
            proc.Stderr = Stderr is not null && ReferenceEquals(Stderr, Stdout) ? proc.Stdout : OutputFile(Stderr, copiers);
            proc.Start();
        }
        catch
        {
            CloseAll(_closeAfterStart);
            CloseAll(_closeAfterWait);
            throw;
        }
        _proc = proc;
        CloseAll(_closeAfterStart);
        foreach (Action a in copiers)
        {
            var t = new Thread(() => a()) { IsBackground = true, Name = "exec-copy" };
            t.Start();
            _copiers.Add(t);
        }
        if (Context.CanBeCanceled)
        {
            int pid = proc.Pid;
            _cancel = Context.Register(() => Posix.Kill(pid, 9));
        }
    }

    private FileStream? InputFile(List<Action> copiers)
    {
        switch (Stdin)
        {
            case null:
                return null;
            case FileStream f:
                return f;
        }
        PipePair(out GoFile r, out GoFile w);
        _closeAfterStart.Add(r);
        Stream src = Stdin;
        copiers.Add(() =>
        {
            try
            {
                src.CopyTo(w);
            }
            catch (IOException)
            {
                // Go ignores EPIPE from a child that stopped reading.
            }
            finally
            {
                w.Dispose();
            }
        });
        return r;
    }

    private FileStream? OutputFile(Stream? dst, List<Action> copiers)
    {
        switch (dst)
        {
            case null:
                return null;
            case FileStream f:
                return f;
        }
        PipePair(out GoFile r, out GoFile w);
        _closeAfterStart.Add(w);
        _closeAfterWait.Add(r);
        copiers.Add(() =>
        {
            try
            {
                r.CopyTo(dst);
            }
            catch (IOException)
            {
            }
            catch (ObjectDisposedException)
            {
                // WaitDelay closed the pipe.
            }
        });
        return w;
    }

    /// <summary>
    /// Waits for the process and its copy threads (Go: Cmd.Wait). ws receives
    /// the wait status.
    /// </summary>
    public ExecWaitResult Wait(out int ws)
    {
        if (_proc is null)
        {
            throw new RunscException("exec: not started");
        }
        ws = _proc.Wait();
        _cancel.Dispose();
        bool late = false;
        long deadline = Environment.TickCount64 + (WaitDelay / 1_000_000);
        foreach (Thread t in _copiers)
        {
            if (WaitDelay <= 0)
            {
                t.Join();
                continue;
            }
            if (!t.Join(TimeSpan.FromMilliseconds(Math.Max(0, deadline - Environment.TickCount64))))
            {
                late = true;
                break;
            }
        }
        if (late)
        {
            CloseAll(_closeAfterWait);
            foreach (Thread t in _copiers)
            {
                t.Join();
            }
        }
        CloseAll(_closeAfterWait);
        if (ws != 0)
        {
            return ExecWaitResult.ExitError;
        }
        return late ? ExecWaitResult.Other : ExecWaitResult.Ok;
    }

    private static void CloseAll(List<GoFile> files)
    {
        foreach (GoFile f in files)
        {
            f.Dispose();
        }
        files.Clear();
    }
}
