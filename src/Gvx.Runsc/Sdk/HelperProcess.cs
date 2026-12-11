// Port of pkg/gvx/helper_proc_unix.go and helper_proc_windows.go: the host
// worker processes that extensions start before the host lockdown. Linux
// starts them with ExecCmd (Go's os/exec), so ExtraFiles become descriptors
// 3 and up. macOS starts them with System.Diagnostics.Process, which cannot
// pass extra descriptors (docs/port/divergences.md). Windows confines each
// helper in a job object with UI limits and a Low integrity restricted token.

using System.Diagnostics;
using System.Globalization;
using System.Runtime.Versioning;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Runsc.Donation;
using Microsoft.Win32.SafeHandles;
using HostlockdownPkg = Gvx.Hostlockdown.Hostlockdown;

namespace Gvx.Sdk;

/// <summary>One host worker process launched before the host lockdown (Go: HelperProcess).</summary>
public sealed class HelperProcess
{
    private readonly Lock _mu = new();
    private readonly TaskCompletionSource _done = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly string _name;
    private readonly int _pid;
    private Exception? _waitErr;
    private bool _closed;

    // Exactly one backend is set.
    private readonly ExecCmd? _cmd;
    private readonly Process? _proc;
    private nint _winProc;
    private nint _winJob;

    private HelperProcess(string name, int pid, ExecCmd? cmd, Process? proc, nint winProc, nint winJob)
    {
        _name = name;
        _pid = pid;
        _cmd = cmd;
        _proc = proc;
        _winProc = winProc;
        _winJob = winJob;
    }

    /// <summary>The diagnostic name.</summary>
    public string Name() => _name;

    /// <summary>The host process ID.</summary>
    public long PID() => _pid;

    /// <summary>Completes once the helper exits and is reaped.</summary>
    public Task Done() => _done.Task;

    /// <summary>Blocks until the helper exits and returns its exit error, if any.</summary>
    public Exception? Wait()
    {
        _done.Task.Wait();
        return _waitErr;
    }

    private void Finish(Exception? err)
    {
        _waitErr = err;
        _done.TrySetResult();
    }

    /// <summary>Terminates the helper (SIGKILL, or its job object on Windows). Idempotent.</summary>
    public Exception? Kill()
    {
        if (_done.Task.IsCompleted)
        {
            return null;
        }
        if (OperatingSystem.IsWindows())
        {
            nint job, proc;
            lock (_mu)
            {
                job = _winJob;
                proc = _winProc;
            }
            if (job != 0 && Win32Helper.TerminateJob(job, 1) == 0)
            {
                return null;
            }
            if (proc != 0)
            {
                int err = Win32Shim.Terminate(proc, 1);
                return err == 0 ? null : new GvxException(Win32.ErrorText((uint)err));
            }
            return null;
        }
        if (_proc is not null)
        {
            try
            {
                _proc.Kill();
                return null;
            }
            catch (InvalidOperationException)
            {
                return null;
            }
        }
        int r = Posix.Kill(_pid, 9);
        if (r < 0)
        {
            Errno e = Gvx.Host.HostErrno.FromResult(r);
            if ((e == Errno.ESRCH || e == Errno.EPERM) && _done.Task.IsCompleted)
            {
                return null;
            }
            return _done.Task.IsCompleted ? new GvxException("os: process already finished") : new GvxException(e.HostMessage());
        }
        return null;
    }

    /// <summary>Terminates the helper if it still runs and waits until it is reaped.</summary>
    public Exception? Close()
    {
        lock (_mu)
        {
            if (_closed)
            {
                goto wait;
            }
            _closed = true;
        }
        if (!OperatingSystem.IsWindows() && _done.Task.IsCompleted)
        {
            return null;
        }
        Exception? killErr = Kill();
        _done.Task.Wait();
        if (OperatingSystem.IsWindows())
        {
            nint job, proc;
            lock (_mu)
            {
                (job, proc) = (_winJob, _winProc);
                (_winJob, _winProc) = (0, 0);
            }
            if (job != 0)
            {
                _ = Win32.Close(job);
            }
            if (proc != 0)
            {
                _ = Win32.Close(proc);
            }
        }
        return killErr;
    wait:
        _done.Task.Wait();
        return null;
    }

    // Go: syscall.Signal.String on Linux.
    private static readonly string[] s_signalNames =
    [
        "", "hangup", "interrupt", "quit", "illegal instruction", "trace/breakpoint trap", "aborted", "bus error",
        "floating point exception", "killed", "user defined signal 1", "segmentation fault", "user defined signal 2",
        "broken pipe", "alarm clock", "terminated", "stack fault", "child exited", "continued", "stopped (signal)",
        "stopped", "stopped (tty input)", "stopped (tty output)", "urgent I/O condition", "CPU time limit exceeded",
        "file size limit exceeded", "virtual timer expired", "profiling timer expired", "window changed", "I/O possible",
        "power failure", "bad system call",
    ];

    /// <summary>The text of Go's *exec.ExitError for a wait status, or null for a clean exit.</summary>
    internal static string? ExitErrorText(int status)
    {
        int sig = status & 0x7f;
        if (sig == 0)
        {
            int code = (status >> 8) & 0xff;
            return code == 0 ? null : "exit status " + code.ToString(CultureInfo.InvariantCulture);
        }
        string name = sig < s_signalNames.Length ? s_signalNames[sig] : "signal " + sig.ToString(CultureInfo.InvariantCulture);
        string text = "signal: " + name;
        if ((status & 0x80) != 0)
        {
            text += " (core dumped)";
        }
        return text;
    }

    /// <summary>Starts a helper (Go: spawnHelperProcess).</summary>
    internal static HelperProcess Spawn(CancellationToken ct, HelperSpec spec)
    {
        ct.ThrowIfCancellationRequested();
        if (HostlockdownPkg.IsLockedDown())
        {
            throw GvxErrors.Errorf(GvxSdk.ErrLockdownActive.Message, GvxSdk.ErrLockdownActive);
        }
        if (spec.Path.Length == 0)
        {
            throw GvxSdk.InvalidConfig("helper spec path is empty");
        }
        if (OperatingSystem.IsWindows())
        {
            return SpawnWindows(spec);
        }
        if (OperatingSystem.IsMacOS())
        {
            return SpawnProcess(spec);
        }
        return SpawnLinux(spec);
    }

    private static HelperProcess SpawnLinux(HelperSpec spec)
    {
        ExecCmd cmd = ExecCmd.Command(spec.Path, spec.Args ?? []);
        cmd.Dir = spec.Dir;
        cmd.Env = spec.Env;
        var parentEnds = new List<FileStream>();
        var pumps = new List<Action>();
        var childEnds = new List<FileStream>();
        try
        {
            foreach (SafeFileHandle h in spec.ExtraFiles ?? [])
            {
                cmd.ExtraFiles.Add(new FileStream(new SafeFileHandle(h.DangerousGetHandle(), ownsHandle: false), FileAccess.ReadWrite, 1));
            }
            cmd.Stdin = StdioEnd(spec.Stdin, input: true, childEnds, pumps);
            cmd.Stdout = StdioEnd(spec.Stdout, input: false, childEnds, pumps);
            cmd.Stderr = StdioEnd(spec.Stderr, input: false, childEnds, pumps);
            try
            {
                cmd.Start();
            }
            catch (ExecException e)
            {
                throw GvxErrors.Errorf($"gvx: spawn helper {GoText.Quote(spec.Name)} ({spec.Path}): {e.Message}", e);
            }
        }
        finally
        {
            foreach (FileStream f in childEnds)
            {
                f.Dispose();
            }
            foreach (FileStream f in cmd.ExtraFiles)
            {
                f.Dispose();
            }
        }
        var hp = new HelperProcess(spec.Name, cmd.Pid, cmd, null, 0, 0);
        var threads = new List<Thread>();
        foreach (Action p in pumps)
        {
            var t = new Thread(() => p()) { IsBackground = true, Name = "gvx-helper-io" };
            t.Start();
            threads.Add(t);
        }
        var waiter = new Thread(() =>
        {
            int status = cmd.Wait();
            foreach (Thread t in threads)
            {
                t.Join();
            }
            string? text = ExitErrorText(status);
            hp.Finish(text is null ? null : new GvxException(text));
        })
        { IsBackground = true, Name = "gvx-helper-wait" };
        waiter.Start();
        return hp;
    }

    // The child end of one standard stream: the FileStream itself, the null
    // device, or a pipe that a pump thread copies, as os/exec does for a
    // Reader or Writer that is not an *os.File.
    private static FileStream? StdioEnd(Stream? s, bool input, List<FileStream> childEnds, List<Action> pumps)
    {
        if (s is null || s is FileStream)
        {
            return (FileStream?)s;
        }
        if (Posix.Pipe2(0x80000 /* O_CLOEXEC */, out int r, out int w) < 0)
        {
            throw new GvxException("gvx: create helper stdio pipe");
        }
        var rs = new FileStream(new SafeFileHandle(r, ownsHandle: true), FileAccess.Read, 1);
        var ws = new FileStream(new SafeFileHandle(w, ownsHandle: true), FileAccess.Write, 1);
        if (input)
        {
            childEnds.Add(rs);
            pumps.Add(() =>
            {
                try
                {
                    s.CopyTo(ws);
                }
                catch (IOException)
                {
                }
                finally
                {
                    ws.Dispose();
                }
            });
            return rs;
        }
        childEnds.Add(ws);
        pumps.Add(() =>
        {
            try
            {
                rs.CopyTo(s);
            }
            catch (IOException)
            {
            }
            finally
            {
                rs.Dispose();
            }
        });
        return ws;
    }

    // macOS: System.Diagnostics.Process, which cannot pass ExtraFiles.
    private static HelperProcess SpawnProcess(HelperSpec spec)
    {
        if (spec.ExtraFiles is { Count: > 0 })
        {
            throw new GvxUnportedException("HelperSpec.ExtraFiles on macOS");
        }
        var psi = new ProcessStartInfo(spec.Path)
        {
            UseShellExecute = false,
            WorkingDirectory = spec.Dir,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (string a in spec.Args ?? [])
        {
            psi.ArgumentList.Add(a);
        }
        if (spec.Env is not null)
        {
            psi.Environment.Clear();
            foreach (string kv in spec.Env)
            {
                int i = kv.IndexOf('=', 1);
                if (i > 0)
                {
                    psi.Environment[kv[..i]] = kv[(i + 1)..];
                }
            }
        }
        Process p;
        try
        {
            p = Process.Start(psi) ?? throw new GvxException("process did not start");
        }
        catch (System.ComponentModel.Win32Exception e)
        {
            throw GvxErrors.Errorf($"gvx: spawn helper {GoText.Quote(spec.Name)} ({spec.Path}): fork/exec {spec.Path}: {e.Message}", e);
        }
        var hp = new HelperProcess(spec.Name, p.Id, null, p, 0, 0);
        var copies = new List<Task>
        {
            Task.Run(() => Pump(p.StandardOutput.BaseStream, spec.Stdout)),
            Task.Run(() => Pump(p.StandardError.BaseStream, spec.Stderr)),
        };
        _ = Task.Run(() =>
        {
            try
            {
                if (spec.Stdin is not null)
                {
                    spec.Stdin.CopyTo(p.StandardInput.BaseStream);
                }
            }
            catch (IOException)
            {
            }
            finally
            {
                p.StandardInput.Close();
            }
        });
        _ = Task.Run(() =>
        {
            p.WaitForExit();
            Task.WaitAll([.. copies]);
            int code = p.ExitCode;
            // .NET reports death by signal N as 128 + N.
            int status = code > 128 && code < 160 ? code - 128 : (code & 0xff) << 8;
            string? text = ExitErrorText(status);
            hp.Finish(text is null ? null : new GvxException(text));
        });
        return hp;
    }

    private static void Pump(Stream from, Stream? to)
    {
        try
        {
            if (to is null)
            {
                from.CopyTo(Stream.Null);
            }
            else
            {
                from.CopyTo(to);
            }
        }
        catch (IOException)
        {
        }
    }

    // helper_proc_windows.go constants (golden gvxhost hostabi.txt).
    internal const uint HelperDisableMaxPrivilege = 0x1;
    internal const string HelperLowIntegritySID = "S-1-16-4096";
    internal const uint HelperJobLimitFlags = 0x2000 /* KILL_ON_JOB_CLOSE */ | 0x400 /* DIE_ON_UNHANDLED_EXCEPTION */;
    internal const uint HelperJobUILimits = 0x1 /* HANDLES */ | 0x2 /* READCLIPBOARD */ | 0x4 /* WRITECLIPBOARD */;
    private const uint CreateSuspended = 0x4;
    private const uint CreateNoWindow = 0x08000000;
    private const uint CreateUnicodeEnvironment = 0x400;
    private const int JobObjectBasicUIRestrictions = 4;
    private const int JobObjectExtendedLimitInformation = 9;
    private const uint TokenDuplicate = 0x2, TokenAssignPrimary = 0x1, TokenQuery = 0x8, TokenAdjustDefault = 0x80;

    /// <summary>Go: buildUTF16EnvBlock. Empty entries are skipped.</summary>
    internal static char[] BuildUTF16EnvBlock(IReadOnlyList<string> env)
    {
        var sb = new StringBuilder();
        foreach (string kv in env)
        {
            if (kv.Length == 0)
            {
                continue;
            }
            sb.Append(kv).Append('\0');
        }
        if (sb.Length == 0)
        {
            sb.Append('\0');
        }
        sb.Append('\0');
        return sb.ToString().ToCharArray();
    }

    /// <summary>golang.org/x/sys/windows.EscapeArg.</summary>
    internal static string EscapeArg(string s)
    {
        if (s.Length == 0)
        {
            return "\"\"";
        }
        bool hasSpace = s.AsSpan().IndexOfAny(' ', '\t') >= 0;
        bool needs = hasSpace || s.AsSpan().IndexOfAny('"', '\\') >= 0;
        if (!needs)
        {
            return s;
        }
        var b = new StringBuilder(s.Length + 2);
        if (hasSpace)
        {
            b.Append('"');
        }
        int slashes = 0;
        foreach (char c in s)
        {
            switch (c)
            {
                case '\\':
                    slashes++;
                    b.Append(c);
                    break;
                case '"':
                    b.Append('\\', slashes).Append('\\').Append('"');
                    slashes = 0;
                    break;
                default:
                    slashes = 0;
                    b.Append(c);
                    break;
            }
        }
        if (hasSpace)
        {
            b.Append('\\', slashes).Append('"');
        }
        return b.ToString();
    }

    /// <summary>golang.org/x/sys/windows.ComposeCommandLine.</summary>
    internal static string ComposeCommandLine(IReadOnlyList<string> args)
    {
        if (args.Count == 0)
        {
            return "";
        }
        string prog = args[0];
        bool mustQuote = prog.Length == 0;
        for (int i = 0; i < prog.Length; i++)
        {
            char c = prog[i];
            if (c <= ' ' || (c == '"' && i == 0))
            {
                mustQuote = true;
                break;
            }
        }
        var b = new StringBuilder();
        if (mustQuote)
        {
            b.Append('"').Append(prog.Replace("\"", "", StringComparison.Ordinal)).Append('"');
        }
        else
        {
            if (args.Count == 1)
            {
                return prog;
            }
            b.Append(prog);
        }
        for (int i = 1; i < args.Count; i++)
        {
            b.Append(' ').Append(EscapeArg(args[i]));
        }
        return b.ToString();
    }

    [SupportedOSPlatform("windows")]
    private static GvxException WinErr(string what, string name, int err) =>
        new($"gvx: {what} {GoText.Quote(name)}: {Win32.ErrorText((uint)err)}");

    [SupportedOSPlatform("windows")]
    private static HelperProcess SpawnWindows(HelperSpec spec)
    {
        int err = CreateHelperJob(out nint job);
        if (err != 0)
        {
            throw new GvxException($"gvx: create helper job for {GoText.Quote(spec.Name)}: {Win32.ErrorText((uint)err)}");
        }
        bool keepJob = false;
        try
        {
            err = CreateHelperRestrictedToken(out nint tok);
            if (err != 0)
            {
                throw WinErr("create restricted token for helper", spec.Name, err);
            }
            nint proc, thread;
            uint pid;
            try
            {
                string cmdLine = ComposeCommandLine([spec.Path, .. spec.Args ?? []]);
                IReadOnlyList<string> env = spec.Env ?? [.. Environment.GetEnvironmentVariables().Cast<System.Collections.DictionaryEntry>().Select(e => $"{e.Key}={e.Value}")];
                char[] block = BuildUTF16EnvBlock(env);
                err = Win32Helper.CreateProcessAsUser(tok, spec.Path, cmdLine, block, spec.Dir.Length == 0 ? null : spec.Dir,
                    CreateSuspended | CreateNoWindow | CreateUnicodeEnvironment, out proc, out thread, out pid);
            }
            finally
            {
                _ = Win32.Close(tok);
            }
            if (err != 0)
            {
                throw new GvxException($"gvx: CreateProcessAsUser helper {GoText.Quote(spec.Name)} ({spec.Path}): {Win32.ErrorText((uint)err)}");
            }
            err = Win32Helper.AssignProcess(job, proc);
            if (err != 0)
            {
                _ = Win32Shim.Terminate(proc, 1);
                _ = Win32.Close(thread);
                _ = Win32.Close(proc);
                throw WinErr("AssignProcessToJobObject helper", spec.Name, err);
            }
            err = Win32Helper.Resume(thread);
            if (err != 0)
            {
                _ = Win32Helper.TerminateJob(job, 1);
                _ = Win32.Close(thread);
                _ = Win32.Close(proc);
                throw WinErr("ResumeThread helper", spec.Name, err);
            }
            _ = Win32.Close(thread);
            keepJob = true;
            var hp = new HelperProcess(spec.Name, (int)pid, null, null, proc, job);
            var waiter = new Thread(() =>
            {
                int werr = Win32Shim.WaitObject(proc, 0xFFFFFFFF);
                if (werr != 0)
                {
                    hp.Finish(new GvxException(Win32.ErrorText((uint)werr)));
                    return;
                }
                int cerr = Win32Shim.GetExitCode(proc, out uint code);
                if (cerr != 0)
                {
                    hp.Finish(new GvxException(Win32.ErrorText((uint)cerr)));
                }
                else
                {
                    hp.Finish(code != 0 ? new GvxException($"helper {GoText.Quote(spec.Name)} exited with status {code}") : null);
                }
            })
            { IsBackground = true, Name = "gvx-helper-wait" };
            waiter.Start();
            return hp;
        }
        finally
        {
            if (!keepJob)
            {
                _ = Win32.Close(job);
            }
        }
    }

    /// <summary>The JOBOBJECT_EXTENDED_LIMIT_INFORMATION of a helper job (144 bytes; LimitFlags at 16).</summary>
    internal static byte[] HelperJobLimits()
    {
        byte[] b = new byte[144];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(16), HelperJobLimitFlags);
        return b;
    }

    [SupportedOSPlatform("windows")]
    private static int CreateHelperJob(out nint job)
    {
        int err = Win32Lockdown.CreateJobObject(out job);
        if (err != 0)
        {
            return err;
        }
        err = Win32Lockdown.SetJobInformation(job, JobObjectExtendedLimitInformation, HelperJobLimits());
        if (err == 0)
        {
            Span<byte> ui = stackalloc byte[4];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(ui, HelperJobUILimits);
            err = Win32Lockdown.SetJobInformation(job, JobObjectBasicUIRestrictions, ui);
        }
        if (err != 0)
        {
            _ = Win32.Close(job);
            job = 0;
        }
        return err;
    }

    [SupportedOSPlatform("windows")]
    private static int CreateHelperRestrictedToken(out nint restricted)
    {
        restricted = 0;
        int err = Win32Lockdown.OpenProcessToken(TokenDuplicate | TokenAssignPrimary | TokenQuery | TokenAdjustDefault, out nint primary);
        if (err != 0)
        {
            return err;
        }
        try
        {
            err = Win32Lockdown.CreateRestrictedToken(primary, HelperDisableMaxPrivilege, [], [], out restricted);
            if (err != 0)
            {
                return err;
            }
            err = Win32Helper.SetIntegrityLevel(restricted, HelperLowIntegritySID);
            if (err != 0)
            {
                _ = Win32.Close(restricted);
                restricted = 0;
            }
            return err;
        }
        finally
        {
            _ = Win32.Close(primary);
        }
    }
}
