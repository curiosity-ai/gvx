// Port of pkg/log/bug.go and file.go.

using System.Runtime.CompilerServices;
using System.Text;

namespace Gvx;

public static partial class Log
{
    private static readonly Lock s_warnedMu = new();
    private static readonly HashSet<string> s_warned = [];

    private static string BugReport(string file, int line, string? msg)
    {
        var b = new StringBuilder();
        b.Append("WARNING: BUG on ").Append(file).Append(':').Append(line).Append('\n');
        b.Append('\n');
        if (!string.IsNullOrEmpty(msg))
        {
            b.Append(msg).Append('\n');
        }
        return b.ToString();
    }

    /// <summary>Logs a bug report with a stack trace when err is not null (Go: log.BugTraceback).</summary>
    public static void BugTraceback(object? err, [CallerFilePath] string file = "", [CallerLineNumber] int line = 0)
    {
        if (err != null)
        {
            TracebackAll(BugReport(file, line, err is Exception e ? e.Message : err.ToString()), file, line);
        }
    }

    /// <summary>Go: log.BugTracebackf; the message is already formatted.</summary>
    public static void BugTracebackf(string msg, [CallerFilePath] string file = "", [CallerLineNumber] int line = 0) =>
        TracebackAll(BugReport(file, line, msg), file, line);

    /// <summary>Like <see cref="BugTraceback"/>, once per call site (Go: log.BugTracebackOnce).</summary>
    public static void BugTracebackOnce(object? err, [CallerFilePath] string file = "", [CallerLineNumber] int line = 0)
    {
        if (err != null)
        {
            ReportOnce(err is Exception e ? e.Message : err.ToString(), file, line);
        }
    }

    /// <summary>Go: log.BugTracebackfOnce.</summary>
    public static void BugTracebackfOnce(string msg, [CallerFilePath] string file = "", [CallerLineNumber] int line = 0) =>
        ReportOnce(msg, file, line);

    private static void ReportOnce(string? msg, string file, int line)
    {
        lock (s_warnedMu)
        {
            if (s_warned.Add($"{file}:{line}"))
            {
                TracebackAll(BugReport(file, line, msg), file, line);
            }
        }
    }
}

/// <summary>Builds a log path from a pattern (Go: log.FileOpts).</summary>
public interface ILogFileOpts
{
    string Build(string logPattern);
}

/// <summary>Uses the pattern as the path (Go: log.DefaultFileOpts).</summary>
public sealed class DefaultLogFileOpts : ILogFileOpts
{
    public string Build(string logPattern) => logPattern;
}

public static partial class Log
{
    /// <summary>
    /// Opens a log file, creating its directory (Go: log.OpenFile). Returns
    /// null for an empty pattern. Errors carry Go's message prefixes.
    /// </summary>
    public static FileStream? OpenFile(string logPattern, FileMode mode, FileAccess access, ILogFileOpts opts)
    {
        if (logPattern.Length == 0)
        {
            return null;
        }
        string logPath = opts.Build(logPattern);
        string dir = Path.GetDirectoryName(logPath) is { Length: > 0 } d ? d : ".";
        try
        {
            Directory.CreateDirectory(dir);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new IOException($"error creating dir \"{dir}\": {e.Message}", e);
        }
        try
        {
            return new FileStream(logPath, mode, access, FileShare.ReadWrite);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new IOException($"error opening file \"{logPath}\": {e.Message}", e);
        }
    }
}
