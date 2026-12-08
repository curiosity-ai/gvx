// Go encoding/json of runsc/sandbox.Sandbox, which runsc saves in every
// container state file, and of the metric registration protobuf it holds
// (encoded by encoding/json through the generated struct's json tags).

using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Specs;
using Gvx.Time;
using MetricProto = Gvx.Metric.Proto;

namespace Gvx.Runsc.Sandbox;

public sealed partial class Sandbox
{
    private static readonly string[] s_fields =
    [
        "id", "podName", "namespace", "pid", "pidIdentity", "netgoferPid", "uid", "gid", "cgroup", "cpuLimits",
        "creating", "originalOomScoreAdj", "registeredMetrics", "metricMetadata", "metricServerAddress",
        "controlSocketPath", "mountHints", "fsRestore", "startTime", "noRootContainer", "checkpointed", "restored",
        "cpuTimeSaved", "wallTimeSaved",
    ];

    /// <summary>json.Marshal of the sandbox.</summary>
    public byte[] MarshalJSON()
    {
        var w = new GoJsonWriter();
        WriteJSON(w);
        return w.ToArray();
    }

    internal void WriteJSON(GoJsonWriter w)
    {
        w.Begin();
        w.Key("id").Str(ID);
        w.Key("podName").Str(PodName);
        w.Key("namespace").Str(Namespace);
        w.Key("pid").Int(Pid.Load());
        if (PidIdentity != 0)
        {
            w.Key("pidIdentity").Uint(PidIdentity);
        }
        w.Key("netgoferPid").Int(NetgoferPid.Load());
        w.Key("uid").Int(UID);
        w.Key("gid").Int(GID);
        w.Key("cgroup").Raw(CgroupJSON.MarshalJSON());
        if (CPULimits is not null)
        {
            w.Key("cpuLimits").Raw(SpecJson.Marshal(CPULimits));
        }
        if (Creating)
        {
            w.Key("creating").Bool(true);
        }
        w.Key("originalOomScoreAdj").Int(OriginalOOMScoreAdj);
        w.Key("registeredMetrics");
        MetricRegistrationJson.Write(w, RegisteredMetrics);
        w.Key("metricMetadata").StringMap(MetricMetadata);
        w.Key("metricServerAddress").Str(MetricServerAddress);
        w.Key("controlSocketPath").Str(ControlSocketPath);
        w.Key("mountHints");
        WriteMountHints(w, MountHints);
        w.Key("fsRestore").Bool(FSRestore);
        w.Key("startTime").Raw(System.Text.Encoding.UTF8.GetBytes(StartTime.MarshalJson()));
        w.Key("noRootContainer").Bool(NoRootContainer);
        w.Key("checkpointed").Bool(Checkpointed);
        w.Key("restored").Bool(Restored);
        (long cpu, long wall) = TimeSaved();
        w.Key("cpuTimeSaved").Int(cpu);
        w.Key("wallTimeSaved").Int(wall);
        w.End();
    }

    /// <summary>json.Unmarshal into the sandbox. Throws with Go's text on errors it shares with Go.</summary>
    public void UnmarshalJSON(ReadOnlySpan<byte> data)
    {
        GoJsonReader.Object(data, s_fields, (field, v) =>
        {
            switch (field)
            {
                case "id": ID = GoJsonReader.String(v, ID); break;
                case "podName": PodName = GoJsonReader.String(v, PodName); break;
                case "namespace": Namespace = GoJsonReader.String(v, Namespace); break;
                case "pid": Pid.Store(GoJsonReader.Int(v, Pid.Load())); break;
                case "pidIdentity": PidIdentity = GoJsonReader.Uint(v, PidIdentity); break;
                case "netgoferPid": NetgoferPid.Store(GoJsonReader.Int(v, NetgoferPid.Load())); break;
                case "uid": UID = GoJsonReader.Int(v, UID); break;
                case "gid": GID = GoJsonReader.Int(v, GID); break;
                case "cgroup":
                    if (CgroupJSON.UnmarshalJSON(v) is { } err)
                    {
                        throw new GoJsonReader.JsonException(err);
                    }
                    break;
                case "cpuLimits":
                    if (GoJsonReader.IsNull(v))
                    {
                        CPULimits = null;
                    }
                    else
                    {
                        CPULimits ??= new CPULimits();
                        if (SpecJson.Unmarshal(v, CPULimits) is { } e)
                        {
                            throw new GoJsonReader.JsonException(e);
                        }
                    }
                    break;
                case "creating": Creating = GoJsonReader.Bool(v, Creating); break;
                case "originalOomScoreAdj": OriginalOOMScoreAdj = GoJsonReader.Int(v, OriginalOOMScoreAdj); break;
                case "registeredMetrics": RegisteredMetrics = MetricRegistrationJson.Read(v, RegisteredMetrics); break;
                case "metricMetadata": MetricMetadata = GoJsonReader.StringMap(v); break;
                case "metricServerAddress": MetricServerAddress = GoJsonReader.String(v, MetricServerAddress); break;
                case "controlSocketPath": ControlSocketPath = GoJsonReader.String(v, ControlSocketPath); break;
                case "mountHints": MountHints = ReadMountHints(v, MountHints); break;
                case "fsRestore": FSRestore = GoJsonReader.Bool(v, FSRestore); break;
                case "startTime":
                    if (!GoJsonReader.IsNull(v))
                    {
                        string s = GoJsonReader.String(v, "");
                        StartTime = GoTime.TryParseRfc3339(s, out GoTime t) ? t : throw new GoJsonReader.JsonException($"parsing time {GoText.Quote(s)} as \"2006-01-02T15:04:05Z07:00\": cannot parse");
                    }
                    break;
                case "noRootContainer": NoRootContainer = GoJsonReader.Bool(v, NoRootContainer); break;
                case "checkpointed": Checkpointed = GoJsonReader.Bool(v, Checkpointed); break;
                case "restored": Restored = GoJsonReader.Bool(v, Restored); break;
                case "cpuTimeSaved": CPUTimeSaved = GoJsonReader.Int(v, CPUTimeSaved); break;
                case "wallTimeSaved": WallTimeSaved = GoJsonReader.Int(v, WallTimeSaved); break;
            }
        });
    }

    // Writes the hints with the sentryapi JSON contract, which gives Go's
    // field order, sorted map keys, and escaping.
    private static void WriteMountHints(GoJsonWriter w, PodMountHints? hints)
    {
        if (hints is null)
        {
            w.Null();
            return;
        }
        var buf = new Gvx.Urpc.GoJsonBuffer();
        Urpc.Urpc.WriteValue(buf, hints, SentryapiJson.Default.PodMountHints);
        w.Raw(buf.WrittenSpan);
    }

    // json.Unmarshal into a *PodMountHints field: null clears the pointer; an
    // object decodes into the existing hints and adds its entries to an
    // existing map, as encoding/json does.
    private static PodMountHints? ReadMountHints(ReadOnlySpan<byte> v, PodMountHints? existing)
    {
        if (GoJsonReader.IsNull(v))
        {
            return null;
        }
        PodMountHints? got;
        try
        {
            got = System.Text.Json.JsonSerializer.Deserialize(v, SentryapiJson.Default.PodMountHints);
        }
        catch (System.Text.Json.JsonException e)
        {
            throw new GoJsonReader.JsonException(e.Message);
        }
        if (existing is null || got is null)
        {
            return got;
        }
        if (!HasMountsKey(v))
        {
            return existing;
        }
        if (got.Mounts is null)
        {
            existing.Mounts = null;
            return existing;
        }
        existing.Mounts ??= new SortedDictionary<string, MountHint?>(StringComparer.Ordinal);
        foreach ((string k, MountHint? h) in got.Mounts)
        {
            existing.Mounts[k] = h;
        }
        return existing;
    }

    private static bool HasMountsKey(ReadOnlySpan<byte> v)
    {
        var r = new System.Text.Json.Utf8JsonReader(v);
        r.Read();
        while (r.Read() && r.TokenType == System.Text.Json.JsonTokenType.PropertyName)
        {
            if (string.Equals(r.GetString(), "mounts", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            r.Read();
            r.Skip();
        }
        return false;
    }
}

/// <summary>encoding/json of metricpb.MetricRegistration through its struct tags.</summary>
internal static class MetricRegistrationJson
{
    public static void Write(GoJsonWriter w, MetricProto.MetricRegistration? r)
    {
        if (r is null)
        {
            w.Null();
            return;
        }
        w.Begin();
        if (r.Metrics.Count > 0)
        {
            w.Key("metrics");
            w.Raw("["u8);
            for (int i = 0; i < r.Metrics.Count; i++)
            {
                if (i > 0)
                {
                    w.Raw(","u8);
                }
                WriteMetadata(w, r.Metrics[i]);
            }
            w.Raw("]"u8);
        }
        if (r.Stages.Count > 0)
        {
            w.Key("stages").StringList(r.Stages);
        }
        w.End();
    }

    private static void WriteMetadata(GoJsonWriter w, MetricProto.MetricMetadata? m)
    {
        if (m is null)
        {
            w.Null();
            return;
        }
        w.Begin();
        if (m.Name.Length > 0)
        {
            w.Key("name").Str(m.Name);
        }
        if (m.PrometheusName.Length > 0)
        {
            w.Key("prometheus_name").Str(m.PrometheusName);
        }
        if (m.Description.Length > 0)
        {
            w.Key("description").Str(m.Description);
        }
        if (m.Cumulative)
        {
            w.Key("cumulative").Bool(true);
        }
        if (m.Sync)
        {
            w.Key("sync").Bool(true);
        }
        if (m.Type != 0)
        {
            w.Key("type").Int((long)m.Type);
        }
        if (m.Units != 0)
        {
            w.Key("units").Int((long)m.Units);
        }
        if (m.Fields.Count > 0)
        {
            w.Key("fields").Raw("["u8);
            for (int i = 0; i < m.Fields.Count; i++)
            {
                if (i > 0)
                {
                    w.Raw(","u8);
                }
                MetricProto.MetricMetadata.Types.Field f = m.Fields[i];
                w.Begin();
                if (f.FieldName.Length > 0)
                {
                    w.Key("field_name").Str(f.FieldName);
                }
                if (f.AllowedValues.Count > 0)
                {
                    w.Key("allowed_values").StringList(f.AllowedValues);
                }
                w.End();
            }
            w.Raw("]"u8);
        }
        if (m.DistributionBucketLowerBounds.Count > 0)
        {
            w.Key("distribution_bucket_lower_bounds").Raw("["u8);
            for (int i = 0; i < m.DistributionBucketLowerBounds.Count; i++)
            {
                if (i > 0)
                {
                    w.Raw(","u8);
                }
                w.Int(m.DistributionBucketLowerBounds[i]);
            }
            w.Raw("]"u8);
        }
        w.End();
    }

    public static MetricProto.MetricRegistration? Read(ReadOnlySpan<byte> v, MetricProto.MetricRegistration? cur)
    {
        if (GoJsonReader.IsNull(v))
        {
            return null;
        }
        MetricProto.MetricRegistration r = cur ?? new MetricProto.MetricRegistration();
        byte[] data = v.ToArray();
        GoJsonReader.Object(data, ["metrics", "stages"], (field, fv) =>
        {
            if (field == "metrics")
            {
                r.Metrics.Clear();
                byte[] arr = fv.ToArray();
                foreach ((int s, int e) in GoJsonReader.Elements(arr))
                {
                    r.Metrics.Add(ReadMetadata(arr.AsSpan(s, e - s)));
                }
            }
            else
            {
                r.Stages.Clear();
                r.Stages.AddRange(GoJsonReader.StringList(fv) ?? []);
            }
        });
        return r;
    }

    private static MetricProto.MetricMetadata ReadMetadata(ReadOnlySpan<byte> v)
    {
        var m = new MetricProto.MetricMetadata();
        GoJsonReader.Object(v, ["name", "prometheus_name", "description", "cumulative", "sync", "type", "units", "fields", "distribution_bucket_lower_bounds"], (field, fv) =>
        {
            switch (field)
            {
                case "name": m.Name = GoJsonReader.String(fv, m.Name); break;
                case "prometheus_name": m.PrometheusName = GoJsonReader.String(fv, m.PrometheusName); break;
                case "description": m.Description = GoJsonReader.String(fv, m.Description); break;
                case "cumulative": m.Cumulative = GoJsonReader.Bool(fv, m.Cumulative); break;
                case "sync": m.Sync = GoJsonReader.Bool(fv, m.Sync); break;
                case "type": m.Type = (MetricProto.MetricMetadata.Types.Type)GoJsonReader.Int(fv, (long)m.Type); break;
                case "units": m.Units = (MetricProto.MetricMetadata.Types.Units)GoJsonReader.Int(fv, (long)m.Units); break;
                case "fields":
                {
                    m.Fields.Clear();
                    byte[] arr = fv.ToArray();
                    foreach ((int s, int e) in GoJsonReader.Elements(arr))
                    {
                        var f = new MetricProto.MetricMetadata.Types.Field();
                        GoJsonReader.Object(arr.AsSpan(s, e - s), ["field_name", "allowed_values"], (ff, x) =>
                        {
                            if (ff == "field_name")
                            {
                                f.FieldName = GoJsonReader.String(x, f.FieldName);
                            }
                            else
                            {
                                f.AllowedValues.Clear();
                                f.AllowedValues.AddRange(GoJsonReader.StringList(x) ?? []);
                            }
                        });
                        m.Fields.Add(f);
                    }
                    break;
                }
                case "distribution_bucket_lower_bounds":
                {
                    m.DistributionBucketLowerBounds.Clear();
                    byte[] arr = fv.ToArray();
                    foreach ((int s, int e) in GoJsonReader.Elements(arr))
                    {
                        m.DistributionBucketLowerBounds.Add(GoJsonReader.Int(arr.AsSpan(s, e - s), 0));
                    }
                    break;
                }
            }
        });
        return m;
    }
}
