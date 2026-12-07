// Minimal stand-in for pkg/log until the full port lands (see TODO.md).

using System.Runtime.CompilerServices;

namespace Gvx;

public enum LogLevel
{
    Warning = 0,
    Info = 1,
    Debug = 2,
}

/// <summary>
/// Leveled logger. Messages below the current level cost one comparison and
/// never format their arguments (the interpolated handler short-circuits).
/// </summary>
public static class Log
{
    public static LogLevel Level { get; set; } = LogLevel.Info;

    /// <summary>Sink for formatted lines; defaults to stderr. Tests may replace it.</summary>
    public static Action<LogLevel, string> Sink { get; set; } =
        static (lvl, msg) => Console.Error.WriteLine($"{"WID"[(int)lvl]} {msg}");

    public static bool IsLogging(LogLevel level) => level <= Level;

    public static void Warningf([InterpolatedStringHandlerArgument] ref WarningHandler h)
    {
        if (h.Enabled)
        {
            Sink(LogLevel.Warning, h.ToStringAndClear());
        }
    }

    public static void Infof([InterpolatedStringHandlerArgument] ref InfoHandler h)
    {
        if (h.Enabled)
        {
            Sink(LogLevel.Info, h.ToStringAndClear());
        }
    }

    public static void Debugf([InterpolatedStringHandlerArgument] ref DebugHandler h)
    {
        if (h.Enabled)
        {
            Sink(LogLevel.Debug, h.ToStringAndClear());
        }
    }

    [InterpolatedStringHandler]
    public ref struct WarningHandler
    {
        private DefaultInterpolatedStringHandler _inner;
        internal readonly bool Enabled;

        public WarningHandler(int literalLength, int formattedCount, out bool enabled)
        {
            Enabled = enabled = IsLogging(LogLevel.Warning);
            _inner = enabled ? new DefaultInterpolatedStringHandler(literalLength, formattedCount) : default;
        }

        public void AppendLiteral(string s) => _inner.AppendLiteral(s);

        public void AppendFormatted<T>(T value) => _inner.AppendFormatted(value);

        public void AppendFormatted<T>(T value, string? format) => _inner.AppendFormatted(value, format);

        internal string ToStringAndClear() => _inner.ToStringAndClear();
    }

    [InterpolatedStringHandler]
    public ref struct InfoHandler
    {
        private DefaultInterpolatedStringHandler _inner;
        internal readonly bool Enabled;

        public InfoHandler(int literalLength, int formattedCount, out bool enabled)
        {
            Enabled = enabled = IsLogging(LogLevel.Info);
            _inner = enabled ? new DefaultInterpolatedStringHandler(literalLength, formattedCount) : default;
        }

        public void AppendLiteral(string s) => _inner.AppendLiteral(s);

        public void AppendFormatted<T>(T value) => _inner.AppendFormatted(value);

        public void AppendFormatted<T>(T value, string? format) => _inner.AppendFormatted(value, format);

        internal string ToStringAndClear() => _inner.ToStringAndClear();
    }

    [InterpolatedStringHandler]
    public ref struct DebugHandler
    {
        private DefaultInterpolatedStringHandler _inner;
        internal readonly bool Enabled;

        public DebugHandler(int literalLength, int formattedCount, out bool enabled)
        {
            Enabled = enabled = IsLogging(LogLevel.Debug);
            _inner = enabled ? new DefaultInterpolatedStringHandler(literalLength, formattedCount) : default;
        }

        public void AppendLiteral(string s) => _inner.AppendLiteral(s);

        public void AppendFormatted<T>(T value) => _inner.AppendFormatted(value);

        public void AppendFormatted<T>(T value, string? format) => _inner.AppendFormatted(value, format);

        internal string ToStringAndClear() => _inner.ToStringAndClear();
    }
}
