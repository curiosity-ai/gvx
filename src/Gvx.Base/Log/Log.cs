// Port of pkg/log/log.go.

using System.Runtime.CompilerServices;

namespace Gvx;

/// <summary>Log verbosity (Go: log.Level). Higher values log more.</summary>
public enum LogLevel : uint
{
    Warning = 0,
    Info = 1,
    Debug = 2,
}

/// <summary>
/// A logger whose level checks happen before message formatting (Go:
/// log.Logger). Call sites use the Debugf, Infof, and Warningf extensions with
/// interpolated strings; disabled levels never format their arguments.
/// </summary>
public interface ILogger
{
    /// <summary>Reports whether messages at level are logged.</summary>
    bool IsLogging(LogLevel level);

    /// <summary>
    /// Decides whether one message at level is emitted. Rate-limited loggers
    /// consume a token here, as Go's wrappers do before formatting.
    /// </summary>
    bool ShouldEmit(LogLevel level);

    /// <summary>Emits a formatted message that passed <see cref="ShouldEmit"/>.</summary>
    void Emit(LogLevel level, string message, string? file, int line);
}

/// <summary>Logger with an atomic level and an emitter (Go: log.BasicLogger).</summary>
public sealed class BasicLogger(LogLevel level, IEmitter emitter) : ILogger
{
    private uint _level = (uint)level;

    public IEmitter Emitter { get; } = emitter;

    public LogLevel Level => (LogLevel)Volatile.Read(ref _level);

    public bool IsLogging(LogLevel level) => Volatile.Read(ref _level) >= (uint)level;

    public bool ShouldEmit(LogLevel level) => IsLogging(level);

    public void SetLevel(LogLevel level) => Volatile.Write(ref _level, (uint)level);

    public void Emit(LogLevel level, string message, string? file, int line) =>
        Emitter.Emit(level, DateTimeOffset.Now, message, file, line);
}

/// <summary>Package-level logging (Go: pkg/log functions).</summary>
public static partial class Log
{
    private static readonly Lock s_mu = new();
    private static BasicLogger s_log = new(LogLevel.Info, new GoogleEmitter(new LogWriter(Console.OpenStandardError())));

    /// <summary>The process-wide logger (Go: log.Log()).</summary>
    public static BasicLogger Current => Volatile.Read(ref s_log);

    /// <summary>The current level; setting it calls <see cref="SetLevel"/>.</summary>
    public static LogLevel Level
    {
        get => Current.Level;
        set => SetLevel(value);
    }

    /// <summary>Replaces the emitter and keeps the level (Go: log.SetTarget).</summary>
    public static void SetTarget(IEmitter target)
    {
        lock (s_mu)
        {
            Volatile.Write(ref s_log, new BasicLogger(Current.Level, target));
        }
    }

    public static void SetLevel(LogLevel level) => Current.SetLevel(level);

    public static bool IsLogging(LogLevel level) => Current.IsLogging(level);

    /// <summary>Emits a preformatted message at level if it is enabled.</summary>
    public static void Emit(LogLevel level, string message, [CallerFilePath] string file = "", [CallerLineNumber] int line = 0)
    {
        var l = Current;
        if (l.ShouldEmit(level))
        {
            l.Emit(level, message, file, line);
        }
    }

    public static void Warningf([InterpolatedStringHandlerArgument] ref WarningHandler h, [CallerFilePath] string file = "", [CallerLineNumber] int line = 0)
    {
        if (h.Enabled)
        {
            h.Logger!.Emit(LogLevel.Warning, h.ToStringAndClear(), file, line);
        }
    }

    public static void Infof([InterpolatedStringHandlerArgument] ref InfoHandler h, [CallerFilePath] string file = "", [CallerLineNumber] int line = 0)
    {
        if (h.Enabled)
        {
            h.Logger!.Emit(LogLevel.Info, h.ToStringAndClear(), file, line);
        }
    }

    public static void Debugf([InterpolatedStringHandlerArgument] ref DebugHandler h, [CallerFilePath] string file = "", [CallerLineNumber] int line = 0)
    {
        if (h.Enabled)
        {
            h.Logger!.Emit(LogLevel.Debug, h.ToStringAndClear(), file, line);
        }
    }

    /// <summary>Go: Level.String.</summary>
    public static string LevelString(LogLevel l) => l switch
    {
        LogLevel.Warning => "Warning",
        LogLevel.Info => "Info",
        LogLevel.Debug => "Debug",
        _ => $"Invalid level: {(uint)l}",
    };

    private const int DefaultStackSize = 1 << 16;

    /// <summary>
    /// Returns the current thread's stack (Go: log.Stacks). .NET cannot dump
    /// other threads, so all is ignored.
    /// </summary>
    public static string Stacks(bool all) => Environment.StackTrace;

    /// <summary>Logs a warning with the current stack appended (Go: log.Traceback).</summary>
    public static void Traceback(string message, [CallerFilePath] string file = "", [CallerLineNumber] int line = 0) =>
        Emit(LogLevel.Warning, message + ":\n" + Stacks(false), file, line);

    /// <summary>Go: log.TracebackAll; see <see cref="Stacks"/>.</summary>
    public static void TracebackAll(string message, [CallerFilePath] string file = "", [CallerLineNumber] int line = 0) =>
        Emit(LogLevel.Warning, message + ":\n" + Stacks(true), file, line);
}

/// <summary>Leveled formatting on any <see cref="ILogger"/>.</summary>
public static class LoggerExtensions
{
    public static void Warningf(this ILogger logger, [InterpolatedStringHandlerArgument(nameof(logger))] ref Log.WarningHandler h, [CallerFilePath] string file = "", [CallerLineNumber] int line = 0)
    {
        if (h.Enabled)
        {
            logger.Emit(LogLevel.Warning, h.ToStringAndClear(), file, line);
        }
    }

    public static void Infof(this ILogger logger, [InterpolatedStringHandlerArgument(nameof(logger))] ref Log.InfoHandler h, [CallerFilePath] string file = "", [CallerLineNumber] int line = 0)
    {
        if (h.Enabled)
        {
            logger.Emit(LogLevel.Info, h.ToStringAndClear(), file, line);
        }
    }

    public static void Debugf(this ILogger logger, [InterpolatedStringHandlerArgument(nameof(logger))] ref Log.DebugHandler h, [CallerFilePath] string file = "", [CallerLineNumber] int line = 0)
    {
        if (h.Enabled)
        {
            logger.Emit(LogLevel.Debug, h.ToStringAndClear(), file, line);
        }
    }
}
