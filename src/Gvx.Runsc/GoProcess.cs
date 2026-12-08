// Process-wide state that Go reads from package os: the command line, the
// standard streams, and os.Exit. A runsc command tree can run in-process
// inside a GoProcess.Scope, which redirects the streams and turns os.Exit
// into a GoExitException, so tests can replay the CLI without a child process.

namespace Gvx.Runsc;

/// <summary>Thrown by <see cref="GoProcess.Exit"/> inside a scope; carries the exit status.</summary>
public sealed class GoExitException(int code) : Exception($"exit status {code}")
{
    /// <summary>The status passed to os.Exit.</summary>
    public int Code { get; } = code;
}

/// <summary>Go's os.Args, os.Stdin, os.Stdout, os.Stderr, and os.Exit.</summary>
public static class GoProcess
{
    private static readonly AsyncLocal<ScopeState?> s_scope = new();

    private static readonly Lazy<TextWriter> s_stdout = new(() => new StreamWriter(System.Console.OpenStandardOutput()) { AutoFlush = true });

    private static readonly Lazy<TextWriter> s_stderr = new(() => new StreamWriter(System.Console.OpenStandardError()) { AutoFlush = true });

    private static string[]? s_args;

    /// <summary>os.Args: the program name, then its arguments.</summary>
    public static string[] Args
    {
        get => s_scope.Value?.Args ?? s_args ?? Environment.GetCommandLineArgs();
        set
        {
            if (s_scope.Value is { } s)
            {
                s.Args = value;
            }
            else
            {
                s_args = value;
            }
        }
    }

    /// <summary>os.Stdout as text, flushed after each write.</summary>
    public static TextWriter Stdout => s_scope.Value?.Stdout ?? s_stdout.Value;

    /// <summary>os.Stderr as text, flushed after each write.</summary>
    public static TextWriter Stderr => s_scope.Value?.Stderr ?? s_stderr.Value;

    /// <summary>os.Stdin.</summary>
    public static Stream Stdin => s_scope.Value?.Stdin ?? System.Console.OpenStandardInput();

    /// <summary>Reports whether the caller runs inside an in-process scope.</summary>
    public static bool InScope => s_scope.Value is not null;

    /// <summary>
    /// os.Exit. Inside a scope it throws <see cref="GoExitException"/>;
    /// otherwise it flushes the streams and ends the process.
    /// </summary>
    public static void Exit(int code)
    {
        if (s_scope.Value is not null)
        {
            throw new GoExitException(code);
        }
        Stdout.Flush();
        Stderr.Flush();
        Environment.Exit(code);
    }

    /// <summary>
    /// Runs body with the given command line and streams. Returns the value
    /// body returns, or the status of an os.Exit inside it.
    /// </summary>
    public static int RunScoped(string[] args, TextWriter stdout, TextWriter stderr, Stream? stdin, Func<int> body)
    {
        ScopeState? saved = s_scope.Value;
        s_scope.Value = new ScopeState(args, stdout, stderr, stdin ?? Stream.Null);
        try
        {
            return body();
        }
        catch (GoExitException e)
        {
            return e.Code;
        }
        finally
        {
            s_scope.Value = saved;
        }
    }

    private sealed class ScopeState(string[] args, TextWriter stdout, TextWriter stderr, Stream stdin)
    {
        public string[] Args = args;

        public TextWriter Stdout { get; } = stdout;

        public TextWriter Stderr { get; } = stderr;

        public Stream Stdin { get; } = stdin;
    }
}
