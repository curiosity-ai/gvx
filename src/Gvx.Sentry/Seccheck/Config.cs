// Port of pkg/sentry/seccheck/config.go: trace session configuration,
// creation, sink setup, deletion, and listing.

using Gvx.Errors;

namespace Gvx.Sentry.Seccheck;

/// <summary>A trace session: the points to enable and the sinks that receive them.</summary>
public sealed class SessionConfig
{
    /// <summary>The unique session name (JSON "name").</summary>
    public string Name { get; set; } = "";

    /// <summary>The points to enable (JSON "points"); null when absent.</summary>
    public List<PointConfig>? Points { get; set; }

    /// <summary>
    /// Skips points and fields that are not found (JSON "ignore_missing").
    /// Does not apply to sinks.
    /// </summary>
    public bool IgnoreMissing { get; set; }

    /// <summary>The sinks that process the points (JSON "sinks"); null when absent.</summary>
    public List<SinkConfig>? Sinks { get; set; }

    /// <summary>Session-level options (JSON "options"), as decoded JSON values.</summary>
    public Dictionary<string, object?>? Options { get; set; }

    /// <summary>
    /// Decodes a session configuration the way runsc does: one JSON value
    /// with encoding/json rules and DisallowUnknownFields. Content after the
    /// first value is ignored, as json.Decoder.Decode does.
    /// </summary>
    public static GoError? Decode(ReadOnlySpan<byte> json, out SessionConfig config) =>
        SeccheckJson.DecodeSession(json, disallowUnknownFields: true, out config);

    /// <summary>Decodes a session configuration with json.Unmarshal rules (unknown fields ignored).</summary>
    public static GoError? DecodeLenient(ReadOnlySpan<byte> json, out SessionConfig config) =>
        SeccheckJson.DecodeSession(json, disallowUnknownFields: false, out config);

    /// <summary>Decodes a JSON array of sink configurations (json.Unmarshal into []SinkConfig).</summary>
    public static GoError? DecodeSinks(ReadOnlySpan<byte> json, out List<SinkConfig>? sinks) =>
        SeccheckJson.DecodeSinks(json, out sinks);
}

/// <summary>A point to enable in a session.</summary>
public sealed class PointConfig
{
    /// <summary>The point name (JSON "name").</summary>
    public string Name { get; set; } = "";

    /// <summary>Optional fields to collect (JSON "optional_fields").</summary>
    public List<string>? OptionalFields { get; set; }

    /// <summary>Context fields to collect (JSON "context_fields").</summary>
    public List<string>? ContextFields { get; set; }
}

/// <summary>A sink that processes the points of a session.</summary>
public sealed class SinkConfig
{
    /// <summary>The sink name (JSON "name").</summary>
    public string Name { get; set; } = "";

    /// <summary>The opaque JSON object passed to the sink (JSON "config").</summary>
    public Dictionary<string, object?>? Config { get; set; }

    /// <summary>Ignores errors during sink setup (JSON "ignore_setup_error").</summary>
    public bool IgnoreSetupError { get; set; }

    /// <summary>The runtime status of the sink (JSON "status").</summary>
    public SinkStatus Status { get; set; }

    /// <summary>The endpoint returned from Setup, or null. Not serialized.</summary>
    public ISinkEndpoint? FD { get; set; }
}

public static partial class Seccheck
{
    /// <summary>The name of the only session that can exist for now.</summary>
    public const string DefaultSessionName = "Default";

    private static readonly Lock SessionsMu = new();
    private static readonly Dictionary<string, State> Sessions = [];

    // Go: sessionCounter, created in package init.
    private static readonly Lazy<Gvx.Metric.Uint64Metric> s_sessionCounter = new(() =>
        Gvx.Metric.Metric.MustCreateNewUint64Metric("/trace/sessions_created", new Gvx.Metric.Uint64Metadata
        {
            Cumulative = true,
            Description = "Counts the number of trace sessions created.",
        }));

    /// <summary>
    /// Creates the /trace/sessions_created metric in the default metric set,
    /// as Go's package init does. Boot code calls it before metric initialization.
    /// </summary>
    public static void RegisterMetrics() => _ = s_sessionCounter.Value;

    /// <summary>
    /// Converts a JSON float64 to Go int as Go on amd64 does, on every host.
    /// Out of range values and NaN give CVTTSD2SQ's "integer indefinite"
    /// value, math.MinInt64. Go on arm64 saturates instead (FCVTZS); see
    /// docs/port/divergences.md.
    /// </summary>
    internal static long GoFloatToInt(double f)
    {
        if (f >= -9223372036854775808.0 && f < 9223372036854775808.0)
        {
            return (long)f;
        }
        return long.MinValue;
    }

    /// <summary>Reads the session configuration and applies it to the system.</summary>
    public static GoError? Create(SessionConfig conf, bool force)
    {
        Log.Debugf($"Creating seccheck: {conf}");
        if (conf.Points is { Count: > 0 })
        {
            // Point descriptions are built on first use.
            Initialize();
        }
        lock (SessionsMu)
        {
            if (Sessions.ContainsKey(conf.Name))
            {
                if (!force)
                {
                    return new GoError($"session {GoText.Quote(conf.Name)} already exists");
                }
                GoError? derr = DeleteLocked(conf.Name);
                if (derr is not null)
                {
                    return derr;
                }
                Log.Infof($"Trace session {GoText.Quote(conf.Name)} was deleted to be replaced");
            }
            if (conf.Name != DefaultSessionName)
            {
                return new GoError("only a single \"Default\" session is supported");
            }
            State state = Global;

            long capacity = ExecveHashCache.DefaultCapacity;
            if (conf.Options is not null && conf.Options.TryGetValue("execve_hash_cache_capacity", out object? val))
            {
                if (val is double cnt)
                {
                    capacity = GoFloatToInt(cnt);
                }
                else if (val is long icnt)
                {
                    capacity = icnt;
                }
            }
            var reqs = new List<PointReq>();
            foreach (PointConfig ptConfig in conf.Points ?? [])
            {
                GoError? err = FindPointDesc(ptConfig.Name, out PointDesc? desc);
                if (err is not null)
                {
                    if (conf.IgnoreMissing)
                    {
                        Log.Warningf($"Skipping point {GoText.Quote(ptConfig.Name)}: {err}");
                        continue;
                    }
                    return err;
                }
                var req = new PointReq { Pt = desc!.ID };
                err = SetFields(ptConfig.OptionalFields, desc.OptionalFields, conf.IgnoreMissing, out FieldMask mask);
                if (err is not null)
                {
                    return new GoError($"configuring point {GoText.Quote(ptConfig.Name)}: {err.Message}", err);
                }
                req.Fields.Local = mask;
                err = SetFields(ptConfig.ContextFields, desc.ContextFields, conf.IgnoreMissing, out mask);
                if (err is not null)
                {
                    return new GoError($"configuring point {GoText.Quote(ptConfig.Name)}: {err.Message}", err);
                }
                req.Fields.Context = mask;
                reqs.Add(req);
            }

            foreach (SinkConfig sinkConfig in conf.Sinks ?? [])
            {
                GoError? err = FindSinkDesc(sinkConfig.Name, out SinkDesc? desc);
                if (err is not null)
                {
                    return err;
                }
                err = desc!.New(sinkConfig.Config, sinkConfig.FD, out ISink? sink);
                if (err is not null)
                {
                    return new GoError($"creating event sink: {err.Message}", err);
                }
                state.AppendSink(sink!, reqs);
            }
            if (conf.Sinks is { Count: > 0 })
            {
                state.SetupExecveHashCache(capacity, reqs);
            }
            Sessions[conf.Name] = state;
            if (s_sessionCounter.IsValueCreated)
            {
                s_sessionCounter.Value.Increment();
            }
            return null;
        }
    }

    /// <summary>
    /// Runs the setup step of every sink. A failed setup with
    /// IgnoreSetupError yields a null entry, keeping the order.
    /// </summary>
    public static GoError? SetupSinks(IReadOnlyList<SinkConfig>? sinks, out List<ISinkEndpoint?>? files)
    {
        files = null;
        var result = new List<ISinkEndpoint?>();
        foreach (SinkConfig sink in sinks ?? [])
        {
            GoError? err = SetupSink(sink, out ISinkEndpoint? file);
            if (err is not null)
            {
                if (!sink.IgnoreSetupError)
                {
                    foreach (ISinkEndpoint? f in result)
                    {
                        // Go leaks the files opened so far; closing them is harmless.
                        f?.Dispose();
                    }
                    return err;
                }
                Log.Warningf($"Ignoring sink setup failure: {err}");
                file = null;
            }
            result.Add(file);
        }
        files = result.Count == 0 && sinks is null ? null : result;
        return null;
    }

    private static GoError? SetupSink(SinkConfig config, out ISinkEndpoint? file)
    {
        file = null;
        GoError? err = FindSinkDesc(config.Name, out SinkDesc? sink);
        if (err is not null)
        {
            return err;
        }
        if (sink!.Setup is null)
        {
            return null;
        }
        return sink.Setup(config.Config, out file);
    }

    /// <summary>Deletes an existing session.</summary>
    public static GoError? Delete(string name)
    {
        lock (SessionsMu)
        {
            return DeleteLocked(name);
        }
    }

    private static GoError? DeleteLocked(string name)
    {
        if (!Sessions.TryGetValue(name, out State? session))
        {
            return new GoError($"session {GoText.Quote(name)} not found");
        }
        session.ClearSink();
        Sessions.Remove(name);
        return null;
    }

    /// <summary>Appends every session, with only its name and sinks filled in.</summary>
    public static void List(List<SessionConfig> output)
    {
        lock (SessionsMu)
        {
            foreach (var (name, state) in Sessions)
            {
                var session = new SessionConfig { Name = name };
                foreach (ISink sink in state.GetSinks())
                {
                    session.Sinks ??= [];
                    session.Sinks.Add(new SinkConfig { Name = sink.Name(), Status = sink.Status() });
                }
                output.Add(session);
            }
        }
    }

    // Preconditions: Initialize has been called.
    private static GoError? FindPointDesc(string name, out PointDesc? desc)
    {
        if (Points.TryGetValue(name, out desc))
        {
            return null;
        }
        return new GoError($"point {GoText.Quote(name)} not found");
    }

    private static GoError? FindField(string name, FieldDesc[]? fields, out FieldDesc desc)
    {
        foreach (FieldDesc f in fields ?? [])
        {
            if (f.Name == name)
            {
                desc = f;
                return null;
            }
        }
        desc = default;
        return new GoError($"field {GoText.Quote(name)} not found");
    }

    private static GoError? SetFields(List<string>? names, FieldDesc[]? fields, bool ignoreMissing, out FieldMask fm)
    {
        fm = default;
        foreach (string name in names ?? [])
        {
            GoError? err = FindField(name, fields, out FieldDesc desc);
            if (err is not null)
            {
                if (ignoreMissing)
                {
                    Log.Warningf($"Skipping field {GoText.Quote(name)}: {err}");
                    continue;
                }
                fm = default;
                return err;
            }
            fm.Add(desc.ID);
        }
        return null;
    }

    private static GoError? FindSinkDesc(string name, out SinkDesc? desc)
    {
        if (Sinks.TryGetValue(name, out desc))
        {
            return null;
        }
        return new GoError($"sink {GoText.Quote(name)} not found");
    }
}
