// encoding/json forms of the Go types that runsc/boot/sentryapi sends over
// urpc: net.IP, *specs.Spec, specs.Mount, *config.Config, and
// seccheck.SessionConfig.

using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;
using Gvx.Sentry.Seccheck;
using Gvx.Specs;
using Gvx.Tcpip;

namespace Gvx.Runsc.Boot.Sentryapi;

/// <summary>
/// net.IP: a byte slice that encodes as its text form ("" for nil) and
/// decodes with net.ParseIP, which gives 16 bytes for every address.
/// </summary>
public sealed class NetIPJsonConverter : JsonConverter<byte[]>
{
    public override bool HandleNull => true;

    public override byte[]? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null)
        {
            return null;
        }
        string s = reader.GetString()!;
        if (s.Length == 0)
        {
            return null;
        }
        return Sentryapi.ParseIP(s) ?? throw new JsonException($"invalid IP address: {s}");
    }

    public override void Write(Utf8JsonWriter writer, byte[]? value, JsonSerializerOptions options) =>
        writer.WriteStringValue(Sentryapi.IPString(value));
}

/// <summary>*specs.Spec through the spec codec.</summary>
public sealed class SpecJsonConverter : JsonConverter<Spec>
{
    public override Spec? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null)
        {
            return null;
        }
        using var doc = JsonDocument.ParseValue(ref reader);
        var spec = new Spec();
        string? err = SpecJson.Unmarshal(Sentryapi.Raw(doc), spec);
        return err is null ? spec : throw new JsonException(err);
    }

    public override void Write(Utf8JsonWriter writer, Spec value, JsonSerializerOptions options) =>
        writer.WriteRawValue(SpecJson.Marshal(value), skipInputValidation: true);
}

/// <summary>specs.Mount (a struct value) through the spec codec.</summary>
public sealed class MountJsonConverter : JsonConverter<Mount>
{
    public override Mount Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var m = new Mount();
        if (reader.TokenType == JsonTokenType.Null)
        {
            return m;
        }
        using var doc = JsonDocument.ParseValue(ref reader);
        string? err = SpecJson.Unmarshal(Sentryapi.Raw(doc), m);
        return err is null ? m : throw new JsonException(err);
    }

    public override void Write(Utf8JsonWriter writer, Mount value, JsonSerializerOptions options) =>
        writer.WriteRawValue(SpecJson.Marshal(value), skipInputValidation: true);
}

/// <summary>
/// *config.Config: every exported field in Go order under its Go name.
/// Enums are numbers and named string types are strings; Overlay2 and
/// SandboxCPUPolicy have only unexported fields, so they are {};
/// XDP is {"Mode":n,"IfaceName":s}. Decoding matches names
/// case-insensitively, as encoding/json does.
/// </summary>
public sealed class ConfigJsonConverter : JsonConverter<Config>
{
    private static readonly FieldInfo[] s_fields = Fields(typeof(Config));

    private static FieldInfo[] Fields([DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicFields)] Type t) =>
        t.GetFields(BindingFlags.Public | BindingFlags.Instance);

    public override Config? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null)
        {
            return null;
        }
        if (reader.TokenType != JsonTokenType.StartObject)
        {
            throw new JsonException("json: cannot unmarshal into Go value of type config.Config");
        }
        var c = new Config();
        while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
        {
            string name = reader.GetString()!;
            reader.Read();
            FieldInfo? f = Array.Find(s_fields, x => string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase));
            if (f is null || reader.TokenType == JsonTokenType.Null)
            {
                reader.Skip();
                continue;
            }
            f.SetValue(c, ReadField(ref reader, f.FieldType));
        }
        return c;
    }

    private static object ReadField(ref Utf8JsonReader reader, Type t)
    {
        if (t == typeof(string))
        {
            return reader.GetString()!;
        }
        if (t == typeof(bool))
        {
            return reader.GetBoolean();
        }
        if (t == typeof(long))
        {
            return reader.GetInt64();
        }
        if (t == typeof(ulong))
        {
            return reader.GetUInt64();
        }
        if (t == typeof(Overlay2))
        {
            reader.Skip();
            return default(Overlay2);
        }
        if (t == typeof(SandboxCPUPolicy))
        {
            reader.Skip();
            return default(SandboxCPUPolicy);
        }
        if (t == typeof(GoferNetworkNamespace))
        {
            return new GoferNetworkNamespace(reader.GetString()!);
        }
        if (t == typeof(SidecarReleasePolicy))
        {
            return new SidecarReleasePolicy(reader.GetString()!);
        }
        if (t == typeof(XDP))
        {
            XDPMode mode = default;
            string iface = "";
            while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
            {
                string k = reader.GetString()!;
                reader.Read();
                if (string.Equals(k, "Mode", StringComparison.OrdinalIgnoreCase))
                {
                    mode = (XDPMode)reader.GetInt64();
                }
                else if (string.Equals(k, "IfaceName", StringComparison.OrdinalIgnoreCase))
                {
                    iface = reader.GetString() ?? "";
                }
                else
                {
                    reader.Skip();
                }
            }
            return new XDP(mode, iface);
        }
        if (t.IsEnum)
        {
            return Enum.ToObject(t, reader.GetInt64());
        }
        throw new JsonException($"unsupported config field type {t}");
    }

    public override void Write(Utf8JsonWriter writer, Config value, JsonSerializerOptions options)
    {
        writer.WriteStartObject();
        foreach (FieldInfo f in s_fields)
        {
            object? v = f.GetValue(value);
            switch (v)
            {
                case string s:
                    writer.WriteString(f.Name, s);
                    break;
                case bool b:
                    writer.WriteBoolean(f.Name, b);
                    break;
                case long l:
                    writer.WriteNumber(f.Name, l);
                    break;
                case ulong u:
                    writer.WriteNumber(f.Name, u);
                    break;
                case Overlay2 or SandboxCPUPolicy:
                    // Only unexported fields: encoding/json writes {}.
                    writer.WriteStartObject(f.Name);
                    writer.WriteEndObject();
                    break;
                case GoferNetworkNamespace g:
                    writer.WriteString(f.Name, g.Value);
                    break;
                case SidecarReleasePolicy p:
                    writer.WriteString(f.Name, p.Value);
                    break;
                case XDP x:
                    writer.WriteStartObject(f.Name);
                    writer.WriteNumber("Mode", (long)x.Mode);
                    writer.WriteString("IfaceName", x.IfaceName);
                    writer.WriteEndObject();
                    break;
                case Enum e:
                    if (Type.GetTypeCode(e.GetType()) == TypeCode.UInt32)
                    {
                        writer.WriteNumber(f.Name, Convert.ToUInt32(e, CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        writer.WriteNumber(f.Name, Convert.ToInt64(e, CultureInfo.InvariantCulture));
                    }
                    break;
                default:
                    throw new JsonException($"unsupported config field {f.Name}");
            }
        }
        writer.WriteEndObject();
    }
}

/// <summary>seccheck.SessionConfig with its Go tags (every field omitempty, except status).</summary>
public sealed class SessionConfigJsonConverter : JsonConverter<SessionConfig>
{
    public override SessionConfig Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        using var doc = JsonDocument.ParseValue(ref reader);
        if (SessionConfig.DecodeLenient(Sentryapi.Raw(doc), out SessionConfig c) is { } err)
        {
            throw new JsonException(err.Message);
        }
        return c;
    }

    public override void Write(Utf8JsonWriter w, SessionConfig c, JsonSerializerOptions options)
    {
        w.WriteStartObject();
        if (c.Name.Length > 0)
        {
            w.WriteString("name", c.Name);
        }
        if (c.Points is { Count: > 0 })
        {
            w.WriteStartArray("points");
            foreach (PointConfig p in c.Points)
            {
                w.WriteStartObject();
                if (p.Name.Length > 0)
                {
                    w.WriteString("name", p.Name);
                }
                WriteStrings(w, "optional_fields", p.OptionalFields);
                WriteStrings(w, "context_fields", p.ContextFields);
                w.WriteEndObject();
            }
            w.WriteEndArray();
        }
        if (c.IgnoreMissing)
        {
            w.WriteBoolean("ignore_missing", true);
        }
        if (c.Sinks is { Count: > 0 })
        {
            w.WriteStartArray("sinks");
            foreach (SinkConfig s in c.Sinks)
            {
                w.WriteStartObject();
                if (s.Name.Length > 0)
                {
                    w.WriteString("name", s.Name);
                }
                if (s.Config is { Count: > 0 })
                {
                    w.WritePropertyName("config");
                    WriteAny(w, s.Config);
                }
                if (s.IgnoreSetupError)
                {
                    w.WriteBoolean("ignore_setup_error", true);
                }
                // omitempty does not apply to struct values.
                w.WriteStartObject("status");
                w.WriteNumber("DroppedCount", s.Status.DroppedCount);
                w.WriteEndObject();
                w.WriteEndObject();
            }
            w.WriteEndArray();
        }
        if (c.Options is { Count: > 0 })
        {
            w.WritePropertyName("options");
            WriteAny(w, c.Options);
        }
        w.WriteEndObject();
    }

    private static void WriteStrings(Utf8JsonWriter w, string name, List<string>? l)
    {
        if (l is { Count: > 0 })
        {
            w.WriteStartArray(name);
            foreach (string s in l)
            {
                w.WriteStringValue(s);
            }
            w.WriteEndArray();
        }
    }

    // Writes a decoded map[string]any value; Go sorts map keys.
    private static void WriteAny(Utf8JsonWriter w, object? v)
    {
        switch (v)
        {
            case null:
                w.WriteNullValue();
                break;
            case bool b:
                w.WriteBooleanValue(b);
                break;
            case string s:
                w.WriteStringValue(s);
                break;
            case double d:
                w.WriteNumberValue(d);
                break;
            case long l:
                w.WriteNumberValue(l);
                break;
            case List<object?> list:
                w.WriteStartArray();
                foreach (object? e in list)
                {
                    WriteAny(w, e);
                }
                w.WriteEndArray();
                break;
            case Dictionary<string, object?> m:
                string[] keys = [.. m.Keys];
                Array.Sort(keys, StringComparer.Ordinal);
                w.WriteStartObject();
                foreach (string k in keys)
                {
                    w.WritePropertyName(k);
                    WriteAny(w, m[k]);
                }
                w.WriteEndObject();
                break;
            default:
                throw new JsonException($"unsupported value type {v.GetType()}");
        }
    }
}
