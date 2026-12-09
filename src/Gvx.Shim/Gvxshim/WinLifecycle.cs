// Ports the serving child of internal/gvxshim/lifecycle.go across hosts:
// on Unix through ExecCommand, and on Windows through Go's os/exec and
// syscall.StartProcess (syscall/exec_windows.go: makeCmdLine and
// appendEscapeArg; os/exec_windows.go: Wait and Kill) with the creation
// flags of platform_windows.go's configureChild.

using System.Runtime.Versioning;
using System.Text;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Shim.GoRunc;

namespace Gvx.Internal.Gvxshim;

/// <summary>The serving child that startInstance launches (Go: *exec.Cmd).</summary>
public interface IShimChild
{
    /// <summary>The process id.</summary>
    int Pid { get; }

    /// <summary>Waits for the process to exit (Go: Cmd.Wait, result ignored).</summary>
    void Wait();

    /// <summary>Go: Process.Kill. A process that already ended is not an error.</summary>
    Exception? Kill();
}

/// <summary>A Unix serving child over ExecCommand.</summary>
public sealed class UnixShimChild(ExecCommand cmd) : IShimChild
{
    public int Pid => cmd.Pid;

    public void Wait() => cmd.Wait(out _);

    public Exception? Kill()
    {
        int r = Posix.Kill(cmd.Pid, 9);
        return r < 0 && Gvx.Host.HostErrno.FromResult(r) != Gvx.Errors.Errno.ESRCH ? new GoSyscallError(Gvx.Host.HostErrno.FromResult(r)) : null;
    }
}

/// <summary>A Windows serving child started with CreateProcessW.</summary>
[SupportedOSPlatform("windows")]
public sealed class WinChildProcess : IShimChild, IDisposable
{
    private nint _process;
    private readonly uint _pid;

    private WinChildProcess(nint process, uint pid)
    {
        _process = process;
        _pid = pid;
    }

    public int Pid => (int)_pid;

    /// <summary>
    /// Go: exec.Cmd.Start with Stdin, Stdout, and Stderr set to files and
    /// SysProcAttr{CreationFlags: flags, HideWindow: hide}. argv[0] names the program.
    /// </summary>
    public static WinChildProcess Start(string exe, string[] argv, int stdin, int stdout, int stderr, uint flags, bool hide)
    {
        int err = Win32Shim.CreateProcess(exe, MakeCmdLine(argv), stdin, stdout, stderr, flags, hide, out nint process, out uint pid);
        if (err != 0)
        {
            throw new WinPathError("fork/exec", exe, (uint)err);
        }
        return new WinChildProcess(process, pid);
    }

    public void Wait()
    {
        if (_process != 0)
        {
            Win32Shim.WaitObject(_process, 0xFFFFFFFF);
        }
    }

    public Exception? Kill()
    {
        if (_process == 0)
        {
            return null;
        }
        int err = Win32Shim.Terminate(_process, 1);
        // A process that already exited refuses termination: os.ErrProcessDone.
        if (err == 0 || Win32Shim.WaitObject(_process, 0) == 0)
        {
            return null;
        }
        return new RunscException("TerminateProcess: " + Win32.ErrorText((uint)err));
    }

    public void Dispose()
    {
        if (_process != 0)
        {
            Win32Shim.Close(_process);
            _process = 0;
        }
    }

    /// <summary>syscall.makeCmdLine: the escaped arguments joined by spaces.</summary>
    public static string MakeCmdLine(IReadOnlyList<string> args)
    {
        var b = new StringBuilder();
        foreach (string v in args)
        {
            if (b.Length > 0)
            {
                b.Append(' ');
            }
            AppendEscapeArg(b, v);
        }
        return b.ToString();
    }

    /// <summary>syscall.appendEscapeArg: CommandLineToArgvW quoting.</summary>
    public static void AppendEscapeArg(StringBuilder b, string s)
    {
        if (s.Length == 0)
        {
            b.Append("\"\"");
            return;
        }
        bool needsBackslash = false, needsQuotes = false;
        foreach (char c in s)
        {
            switch (c)
            {
                case '"':
                case '\\':
                    needsBackslash = true;
                    break;
                case ' ':
                case '\t':
                    needsQuotes = true;
                    break;
            }
        }
        if (!needsBackslash && !needsQuotes)
        {
            b.Append(s);
            return;
        }
        if (!needsBackslash)
        {
            b.Append('"').Append(s).Append('"');
            return;
        }
        if (needsQuotes)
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
                    break;
                case '"':
                    b.Append('\\', slashes + 1);
                    slashes = 0;
                    break;
                default:
                    slashes = 0;
                    break;
            }
            b.Append(c);
        }
        if (needsQuotes)
        {
            b.Append('\\', slashes).Append('"');
        }
    }
}
