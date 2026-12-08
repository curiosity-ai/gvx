// Port of pkg/sentry/control/controlapi/metrics.go.
//
// Go encodes prometheus.Snapshot and the generated pb.MetricRegistration
// struct with encoding/json. The converters below write the same fields in
// the same order: maps with sorted keys, omitempty where Go has it, and
// time.Time in RFC 3339 form.

using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Gvx.Metric.Proto;
using Gvx.Prometheus;
using Gvx.Time;
using PromMetric = Gvx.Prometheus.Metric;

namespace Gvx.Sentry.Control.Controlapi;

/// <summary>Metric registration data (Go: MetricsRegistrationResponse).</summary>
public sealed class MetricsRegistrationResponse
{
    [JsonConverter(typeof(MetricRegistrationJsonConverter))]
    public MetricRegistration? RegisteredMetrics { get; set; }
}

/// <summary>Metric exporting options (Go: MetricsExportOpts).</summary>
public sealed class MetricsExportOpts
{
    private static readonly Lock s_lastOnlyMetricsMu = new();

    // The last OnlyMetrics value and its compiled form. A single scraper
    // usually sends the same filter each time, so the regexp is reused.
    private static string s_lastOnlyMetricsStr = "";
    private static Func<PromMetric, bool>? s_lastOnlyMetrics;

    /// <summary>If set, a regular expression that filters the exported metrics.</summary>
    [JsonPropertyName("only_metrics")]
    public string OnlyMetrics { get; set; } = "";

    /// <summary>
    /// Returns a filter over Prometheus metric names, or null when no filter
    /// is set (Go: FilterFunc). Throws when the expression does not compile.
    /// </summary>
    public Func<PromMetric, bool>? FilterFunc()
    {
        if (OnlyMetrics.Length == 0)
        {
            return null;
        }
        lock (s_lastOnlyMetricsMu)
        {
            if (OnlyMetrics != s_lastOnlyMetricsStr || s_lastOnlyMetrics is null)
            {
                Regex reg = Compile(OnlyMetrics);
                s_lastOnlyMetricsStr = OnlyMetrics;
                // The filter is cached with its regexp, so repeated exports
                // with one filter allocate nothing.
                s_lastOnlyMetrics = m => reg.IsMatch(m.Name);
            }
            return s_lastOnlyMetrics;
        }
    }

    // Go's regexp syntax is RE2. .NET accepts the RE2 forms that matter for
    // metric filters; (?P<name>...) becomes .NET's (?<name>...).
    private static Regex Compile(string expr)
    {
        try
        {
            return new Regex(expr.Replace("(?P<", "(?<", StringComparison.Ordinal), RegexOptions.CultureInvariant);
        }
        catch (ArgumentException e)
        {
            throw new InvalidOperationException($"cannot compile regexp {GoText.Quote(expr)}: {e.Message}", e);
        }
    }

    /// <summary>
    /// Checks that exported data complies with these options; run it on the
    /// client to double-check results (Go: Verify).
    /// </summary>
    public void Verify(MetricsExportData data)
    {
        Func<PromMetric, bool>? filter = FilterFunc();
        if (filter is not null && data.Snapshot is not null)
        {
            foreach (Data d in data.Snapshot.Data)
            {
                if (!filter(d.Metric))
                {
                    throw new InvalidOperationException($"metric &{{{d.Metric.Name} {(long)d.Metric.Type} {d.Metric.Help}}} violated the filter set in export options");
                }
            }
        }
    }
}

/// <summary>Data for all exported metrics (Go: MetricsExportData).</summary>
public sealed class MetricsExportData
{
    [JsonPropertyName("snapshot"), JsonConverter(typeof(SnapshotJsonConverter))]
    public Snapshot? Snapshot { get; set; }
}

/// <summary>Shared helpers for the Go encoding/json forms of map and number types.</summary>
internal static class GoJsonForms
{
    public static void WriteSortedMap(Utf8JsonWriter w, Dictionary<string, string>? m)
    {
        if (m is null)
        {
            w.WriteNullValue();
            return;
        }
        string[] keys = [.. m.Keys];
        Array.Sort(keys, StringComparer.Ordinal);
        w.WriteStartObject();
        foreach (string k in keys)
        {
            w.WriteString(k, m[k]);
        }
        w.WriteEndObject();
    }

    public static Dictionary<string, string>? ReadMap(ref Utf8JsonReader r)
    {
        if (r.TokenType == JsonTokenType.Null)
        {
            return null;
        }
        Expect(ref r, JsonTokenType.StartObject);
        var m = new Dictionary<string, string>();
        while (r.Read() && r.TokenType != JsonTokenType.EndObject)
        {
            string k = r.GetString()!;
            r.Read();
            m[k] = r.TokenType == JsonTokenType.Null ? "" : r.GetString()!;
        }
        return m;
    }

    public static void Expect(ref Utf8JsonReader r, JsonTokenType t)
    {
        if (r.TokenType != t)
        {
            throw new JsonException($"json: unexpected {r.TokenType}, want {t}");
        }
    }

    // Matches a key case-insensitively, as encoding/json does.
    public static bool Is(ref Utf8JsonReader r, string name) =>
        string.Equals(r.GetString(), name, StringComparison.OrdinalIgnoreCase);
}

/// <summary>prometheus.Snapshot in Go's encoding/json form.</summary>
public sealed class SnapshotJsonConverter : JsonConverter<Snapshot>
{
    public override Snapshot? Read(ref Utf8JsonReader r, Type typeToConvert, JsonSerializerOptions options)
    {
        if (r.TokenType == JsonTokenType.Null)
        {
            return null;
        }
        GoJsonForms.Expect(ref r, JsonTokenType.StartObject);
        var s = new Snapshot { When = Timestamp.GoZero };
        while (r.Read() && r.TokenType != JsonTokenType.EndObject)
        {
            if (GoJsonForms.Is(ref r, "when"))
            {
                r.Read();
                s.When = r.TokenType == JsonTokenType.Null ? s.When : ParseTime(r.GetString()!);
            }
            else if (GoJsonForms.Is(ref r, "data"))
            {
                r.Read();
                s.Data.Clear();
                if (r.TokenType == JsonTokenType.Null)
                {
                    continue;
                }
                GoJsonForms.Expect(ref r, JsonTokenType.StartArray);
                while (r.Read() && r.TokenType != JsonTokenType.EndArray)
                {
                    s.Data.Add(ReadData(ref r)!);
                }
            }
            else
            {
                r.Read();
                r.Skip();
            }
        }
        return s;
    }

    public override void Write(Utf8JsonWriter w, Snapshot s, JsonSerializerOptions options)
    {
        w.WriteStartObject();
        w.WriteString("when", FormatTime(s.When));
        if (s.Data.Count > 0)
        {
            w.WritePropertyName("data");
            w.WriteStartArray();
            foreach (Data d in s.Data)
            {
                WriteData(w, d);
            }
            w.WriteEndArray();
        }
        w.WriteEndObject();
    }

    /// <summary>time.Time.MarshalJSON: RFC 3339 with trimmed nanoseconds.</summary>
    internal static string FormatTime(Timestamp t)
    {
        GoTime g = GoTime.FromUnixUtc(t.UnixSeconds, t.Nanoseconds);
        if (t.OffsetSeconds != 0)
        {
            g = g.InFixedZone(t.OffsetSeconds);
        }
        return g.FormatRfc3339Nano();
    }

    internal static Timestamp ParseTime(string s)
    {
        if (!GoTime.TryParseRfc3339(s, out GoTime g))
        {
            throw new JsonException($"parsing time {GoText.Quote(s)} as RFC 3339 failed");
        }
        int off = g.ZoneOffset();
        bool utc = s.EndsWith('Z') || s.EndsWith('z');
        return new Timestamp(g.Unix(), g.Nanosecond(), off, utc ? "UTC" : "");
    }

    private static void WriteData(Utf8JsonWriter w, Data? d)
    {
        if (d is null)
        {
            w.WriteNullValue();
            return;
        }
        w.WriteStartObject();
        w.WritePropertyName("metric");
        if (d.Metric is null)
        {
            w.WriteNullValue();
        }
        else
        {
            w.WriteStartObject();
            w.WriteString("name", d.Metric.Name);
            w.WriteNumber("type", (long)d.Metric.Type);
            w.WriteString("help", d.Metric.Help);
            w.WriteEndObject();
        }
        if (d.Labels is { Count: > 0 })
        {
            w.WritePropertyName("labels");
            GoJsonForms.WriteSortedMap(w, d.Labels);
        }
        if (d.ExternalLabels is { Count: > 0 })
        {
            w.WritePropertyName("external_labels");
            GoJsonForms.WriteSortedMap(w, d.ExternalLabels);
        }
        if (d.Number is { } n)
        {
            w.WritePropertyName("val");
            WriteNumber(w, n);
        }
        if (d.HistogramValue is { } h)
        {
            w.WritePropertyName("histogram");
            w.WriteStartObject();
            w.WritePropertyName("total");
            WriteNumber(w, h.Total);
            w.WritePropertyName("min");
            WriteNumber(w, h.Min);
            w.WritePropertyName("max");
            WriteNumber(w, h.Max);
            w.WritePropertyName("ssd");
            WriteNumber(w, h.SumOfSquaredDeviations);
            if (h.Buckets is { Length: > 0 })
            {
                w.WritePropertyName("buckets");
                w.WriteStartArray();
                foreach (Bucket b in h.Buckets)
                {
                    w.WriteStartObject();
                    w.WritePropertyName("le");
                    WriteNumber(w, b.UpperBound);
                    if (b.Samples != 0)
                    {
                        w.WriteNumber("n", b.Samples);
                    }
                    w.WriteEndObject();
                }
                w.WriteEndArray();
            }
            w.WriteEndObject();
        }
        w.WriteEndObject();
    }

    private static void WriteNumber(Utf8JsonWriter w, Number n)
    {
        w.WriteStartObject();
        if (n.Float != 0)
        {
            w.WriteNumber("float", n.Float);
        }
        if (n.Int != 0)
        {
            w.WriteNumber("int", n.Int);
        }
        w.WriteEndObject();
    }

    private static Number ReadNumber(ref Utf8JsonReader r)
    {
        var n = default(Number);
        if (r.TokenType == JsonTokenType.Null)
        {
            return n;
        }
        GoJsonForms.Expect(ref r, JsonTokenType.StartObject);
        while (r.Read() && r.TokenType != JsonTokenType.EndObject)
        {
            if (GoJsonForms.Is(ref r, "float"))
            {
                r.Read();
                n.Float = r.GetDouble();
            }
            else if (GoJsonForms.Is(ref r, "int"))
            {
                r.Read();
                n.Int = r.GetInt64();
            }
            else
            {
                r.Read();
                r.Skip();
            }
        }
        return n;
    }

    private static Data? ReadData(ref Utf8JsonReader r)
    {
        if (r.TokenType == JsonTokenType.Null)
        {
            return null;
        }
        GoJsonForms.Expect(ref r, JsonTokenType.StartObject);
        var d = new Data();
        while (r.Read() && r.TokenType != JsonTokenType.EndObject)
        {
            if (GoJsonForms.Is(ref r, "metric"))
            {
                r.Read();
                d.Metric = r.TokenType == JsonTokenType.Null ? null! : ReadMetric(ref r);
            }
            else if (GoJsonForms.Is(ref r, "labels"))
            {
                r.Read();
                d.Labels = GoJsonForms.ReadMap(ref r);
            }
            else if (GoJsonForms.Is(ref r, "external_labels"))
            {
                r.Read();
                d.ExternalLabels = GoJsonForms.ReadMap(ref r);
            }
            else if (GoJsonForms.Is(ref r, "val"))
            {
                r.Read();
                d.Number = r.TokenType == JsonTokenType.Null ? null : ReadNumber(ref r);
            }
            else if (GoJsonForms.Is(ref r, "histogram"))
            {
                r.Read();
                d.HistogramValue = r.TokenType == JsonTokenType.Null ? null : ReadHistogram(ref r);
            }
            else
            {
                r.Read();
                r.Skip();
            }
        }
        return d;
    }

    private static PromMetric ReadMetric(ref Utf8JsonReader r)
    {
        GoJsonForms.Expect(ref r, JsonTokenType.StartObject);
        var m = new PromMetric();
        while (r.Read() && r.TokenType != JsonTokenType.EndObject)
        {
            if (GoJsonForms.Is(ref r, "name"))
            {
                r.Read();
                m.Name = r.GetString() ?? "";
            }
            else if (GoJsonForms.Is(ref r, "type"))
            {
                r.Read();
                m.Type = (MetricType)r.GetInt64();
            }
            else if (GoJsonForms.Is(ref r, "help"))
            {
                r.Read();
                m.Help = r.GetString() ?? "";
            }
            else
            {
                r.Read();
                r.Skip();
            }
        }
        return m;
    }

    private static Histogram ReadHistogram(ref Utf8JsonReader r)
    {
        GoJsonForms.Expect(ref r, JsonTokenType.StartObject);
        var h = new Histogram();
        while (r.Read() && r.TokenType != JsonTokenType.EndObject)
        {
            string key = r.GetString()!.ToLowerInvariant();
            r.Read();
            switch (key)
            {
                case "total":
                    h.Total = ReadNumber(ref r);
                    break;
                case "min":
                    h.Min = ReadNumber(ref r);
                    break;
                case "max":
                    h.Max = ReadNumber(ref r);
                    break;
                case "ssd":
                    h.SumOfSquaredDeviations = ReadNumber(ref r);
                    break;
                case "buckets":
                    if (r.TokenType == JsonTokenType.Null)
                    {
                        h.Buckets = null;
                        break;
                    }
                    var bs = new List<Bucket>();
                    while (r.Read() && r.TokenType != JsonTokenType.EndArray)
                    {
                        var b = default(Bucket);
                        while (r.Read() && r.TokenType != JsonTokenType.EndObject)
                        {
                            string bk = r.GetString()!.ToLowerInvariant();
                            r.Read();
                            if (bk == "le")
                            {
                                b.UpperBound = ReadNumber(ref r);
                            }
                            else if (bk == "n")
                            {
                                b.Samples = r.GetUInt64();
                            }
                            else
                            {
                                r.Skip();
                            }
                        }
                        bs.Add(b);
                    }
                    h.Buckets = [.. bs];
                    break;
                default:
                    r.Skip();
                    break;
            }
        }
        return h;
    }
}

/// <summary>
/// The generated Go struct pb.MetricRegistration in encoding/json form:
/// every field has omitempty, and enums are numbers.
/// </summary>
public sealed class MetricRegistrationJsonConverter : JsonConverter<MetricRegistration>
{
    public override MetricRegistration? Read(ref Utf8JsonReader r, Type typeToConvert, JsonSerializerOptions options)
    {
        if (r.TokenType == JsonTokenType.Null)
        {
            return null;
        }
        GoJsonForms.Expect(ref r, JsonTokenType.StartObject);
        var reg = new MetricRegistration();
        while (r.Read() && r.TokenType != JsonTokenType.EndObject)
        {
            string key = r.GetString()!.ToLowerInvariant();
            r.Read();
            switch (key)
            {
                case "metrics" when r.TokenType == JsonTokenType.StartArray:
                    while (r.Read() && r.TokenType != JsonTokenType.EndArray)
                    {
                        reg.Metrics.Add(r.TokenType == JsonTokenType.Null ? new MetricMetadata() : ReadMetadata(ref r));
                    }
                    break;
                case "stages" when r.TokenType == JsonTokenType.StartArray:
                    while (r.Read() && r.TokenType != JsonTokenType.EndArray)
                    {
                        reg.Stages.Add(r.GetString() ?? "");
                    }
                    break;
                default:
                    r.Skip();
                    break;
            }
        }
        return reg;
    }

    private static MetricMetadata ReadMetadata(ref Utf8JsonReader r)
    {
        var m = new MetricMetadata();
        while (r.Read() && r.TokenType != JsonTokenType.EndObject)
        {
            string key = r.GetString()!.ToLowerInvariant();
            r.Read();
            if (r.TokenType == JsonTokenType.Null)
            {
                continue;
            }
            switch (key)
            {
                case "name":
                    m.Name = r.GetString()!;
                    break;
                case "prometheus_name":
                    m.PrometheusName = r.GetString()!;
                    break;
                case "description":
                    m.Description = r.GetString()!;
                    break;
                case "cumulative":
                    m.Cumulative = r.GetBoolean();
                    break;
                case "sync":
                    m.Sync = r.GetBoolean();
                    break;
                case "type":
                    m.Type = (MetricMetadata.Types.Type)r.GetInt32();
                    break;
                case "units":
                    m.Units = (MetricMetadata.Types.Units)r.GetInt32();
                    break;
                case "fields":
                    while (r.Read() && r.TokenType != JsonTokenType.EndArray)
                    {
                        var f = new MetricMetadata.Types.Field();
                        while (r.TokenType != JsonTokenType.Null && r.Read() && r.TokenType != JsonTokenType.EndObject)
                        {
                            string fk = r.GetString()!.ToLowerInvariant();
                            r.Read();
                            if (fk == "field_name" && r.TokenType == JsonTokenType.String)
                            {
                                f.FieldName = r.GetString()!;
                            }
                            else if (fk == "allowed_values" && r.TokenType == JsonTokenType.StartArray)
                            {
                                while (r.Read() && r.TokenType != JsonTokenType.EndArray)
                                {
                                    f.AllowedValues.Add(r.GetString() ?? "");
                                }
                            }
                            else
                            {
                                r.Skip();
                            }
                        }
                        m.Fields.Add(f);
                    }
                    break;
                case "distribution_bucket_lower_bounds":
                    while (r.Read() && r.TokenType != JsonTokenType.EndArray)
                    {
                        m.DistributionBucketLowerBounds.Add(r.GetInt64());
                    }
                    break;
                default:
                    r.Skip();
                    break;
            }
        }
        return m;
    }

    public override void Write(Utf8JsonWriter w, MetricRegistration reg, JsonSerializerOptions options)
    {
        w.WriteStartObject();
        if (reg.Metrics.Count > 0)
        {
            w.WritePropertyName("metrics");
            w.WriteStartArray();
            foreach (MetricMetadata m in reg.Metrics)
            {
                WriteMetadata(w, m);
            }
            w.WriteEndArray();
        }
        if (reg.Stages.Count > 0)
        {
            w.WritePropertyName("stages");
            w.WriteStartArray();
            foreach (string s in reg.Stages)
            {
                w.WriteStringValue(s);
            }
            w.WriteEndArray();
        }
        w.WriteEndObject();
    }

    private static void WriteMetadata(Utf8JsonWriter w, MetricMetadata m)
    {
        w.WriteStartObject();
        if (m.Name.Length > 0)
        {
            w.WriteString("name", m.Name);
        }
        if (m.PrometheusName.Length > 0)
        {
            w.WriteString("prometheus_name", m.PrometheusName);
        }
        if (m.Description.Length > 0)
        {
            w.WriteString("description", m.Description);
        }
        if (m.Cumulative)
        {
            w.WriteBoolean("cumulative", true);
        }
        if (m.Sync)
        {
            w.WriteBoolean("sync", true);
        }
        if (m.Type != 0)
        {
            w.WriteNumber("type", (int)m.Type);
        }
        if (m.Units != 0)
        {
            w.WriteNumber("units", (int)m.Units);
        }
        if (m.Fields.Count > 0)
        {
            w.WritePropertyName("fields");
            w.WriteStartArray();
            foreach (MetricMetadata.Types.Field f in m.Fields)
            {
                w.WriteStartObject();
                if (f.FieldName.Length > 0)
                {
                    w.WriteString("field_name", f.FieldName);
                }
                if (f.AllowedValues.Count > 0)
                {
                    w.WritePropertyName("allowed_values");
                    w.WriteStartArray();
                    foreach (string v in f.AllowedValues)
                    {
                        w.WriteStringValue(v);
                    }
                    w.WriteEndArray();
                }
                w.WriteEndObject();
            }
            w.WriteEndArray();
        }
        if (m.DistributionBucketLowerBounds.Count > 0)
        {
            w.WritePropertyName("distribution_bucket_lower_bounds");
            w.WriteStartArray();
            foreach (long b in m.DistributionBucketLowerBounds)
            {
                w.WriteNumberValue(b);
            }
            w.WriteEndArray();
        }
        w.WriteEndObject();
    }
}
