// Port of pkg/sentry/seccheck/sinks/null/null.go: a sink that does nothing
// with the trace points, akin to /dev/null.

using Gvx.Errors;

namespace Gvx.Sentry.Seccheck.Sinks.Null;

/// <summary>A checker that does nothing with the trace points.</summary>
public sealed class NullSink : SinkDefaults
{
    /// <summary>The registered sink name.</summary>
    public const string SinkName = "null";

    /// <summary>The sink description that Seccheck.Sinks registers.</summary>
    public static readonly SinkDesc Desc = new(SinkName, null, New);

    private static GoError? New(Dictionary<string, object?>? config, ISinkEndpoint? endpoint, out ISink? sink)
    {
        sink = new NullSink();
        return null;
    }

    public override string Name() => SinkName;
}
