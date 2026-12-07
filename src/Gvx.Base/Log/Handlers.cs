// Interpolated string handlers for pkg/log. They check the level (and any
// rate limit) before formatting, as Go's callers do before fmt.Sprintf.

using System.Runtime.CompilerServices;

namespace Gvx;

public static partial class Log
{
    [InterpolatedStringHandler]
    public ref struct WarningHandler
    {
        private DefaultInterpolatedStringHandler _inner;
        internal readonly ILogger? Logger;
        internal readonly bool Enabled;

        public WarningHandler(int literalLength, int formattedCount, out bool enabled)
            : this(literalLength, formattedCount, Current, out enabled)
        {
        }

        public WarningHandler(int literalLength, int formattedCount, ILogger logger, out bool enabled)
        {
            Logger = logger;
            Enabled = enabled = logger.ShouldEmit(LogLevel.Warning);
            _inner = enabled ? new DefaultInterpolatedStringHandler(literalLength, formattedCount) : default;
        }

        public void AppendLiteral(string s) => _inner.AppendLiteral(s);

        public void AppendFormatted<T>(T value) => _inner.AppendFormatted(value);

        public void AppendFormatted<T>(T value, string? format) => _inner.AppendFormatted(value, format);

        public void AppendFormatted(ReadOnlySpan<char> value) => _inner.AppendFormatted(value);

        internal string ToStringAndClear() => _inner.ToStringAndClear();
    }

    [InterpolatedStringHandler]
    public ref struct InfoHandler
    {
        private DefaultInterpolatedStringHandler _inner;
        internal readonly ILogger? Logger;
        internal readonly bool Enabled;

        public InfoHandler(int literalLength, int formattedCount, out bool enabled)
            : this(literalLength, formattedCount, Current, out enabled)
        {
        }

        public InfoHandler(int literalLength, int formattedCount, ILogger logger, out bool enabled)
        {
            Logger = logger;
            Enabled = enabled = logger.ShouldEmit(LogLevel.Info);
            _inner = enabled ? new DefaultInterpolatedStringHandler(literalLength, formattedCount) : default;
        }

        public void AppendLiteral(string s) => _inner.AppendLiteral(s);

        public void AppendFormatted<T>(T value) => _inner.AppendFormatted(value);

        public void AppendFormatted<T>(T value, string? format) => _inner.AppendFormatted(value, format);

        public void AppendFormatted(ReadOnlySpan<char> value) => _inner.AppendFormatted(value);

        internal string ToStringAndClear() => _inner.ToStringAndClear();
    }

    [InterpolatedStringHandler]
    public ref struct DebugHandler
    {
        private DefaultInterpolatedStringHandler _inner;
        internal readonly ILogger? Logger;
        internal readonly bool Enabled;

        public DebugHandler(int literalLength, int formattedCount, out bool enabled)
            : this(literalLength, formattedCount, Current, out enabled)
        {
        }

        public DebugHandler(int literalLength, int formattedCount, ILogger logger, out bool enabled)
        {
            Logger = logger;
            Enabled = enabled = logger.ShouldEmit(LogLevel.Debug);
            _inner = enabled ? new DefaultInterpolatedStringHandler(literalLength, formattedCount) : default;
        }

        public void AppendLiteral(string s) => _inner.AppendLiteral(s);

        public void AppendFormatted<T>(T value) => _inner.AppendFormatted(value);

        public void AppendFormatted<T>(T value, string? format) => _inner.AppendFormatted(value, format);

        public void AppendFormatted(ReadOnlySpan<char> value) => _inner.AppendFormatted(value);

        internal string ToStringAndClear() => _inner.ToStringAndClear();
    }
}
