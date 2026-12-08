// JSON forms of the Go types controlapi embeds: auth.KUID, auth.KGID, and
// auth.CapabilitySet are plain integers in Go, and log.Level has its own
// MarshalJSON and UnmarshalJSON (pkg/log/json.go).

using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Gvx.Sentry.Kernel.Auth;

namespace Gvx.Sentry.Control.Controlapi;

/// <summary>auth.KUID as a JSON number.</summary>
public sealed class KuidJsonConverter : JsonConverter<KUID>
{
    public override KUID Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) => new(reader.GetUInt32());

    public override void Write(Utf8JsonWriter writer, KUID value, JsonSerializerOptions options) => writer.WriteNumberValue(value.Value);
}

/// <summary>auth.KGID as a JSON number.</summary>
public sealed class KgidJsonConverter : JsonConverter<KGID>
{
    public override KGID Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) => new(reader.GetUInt32());

    public override void Write(Utf8JsonWriter writer, KGID value, JsonSerializerOptions options) => writer.WriteNumberValue(value.Value);
}

/// <summary>[]auth.KGID as a JSON array of numbers, or null.</summary>
public sealed class KgidArrayJsonConverter : JsonConverter<KGID[]>
{
    public override KGID[]? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null)
        {
            return null;
        }
        if (reader.TokenType != JsonTokenType.StartArray)
        {
            throw new JsonException("json: cannot unmarshal into Go value of type []auth.KGID");
        }
        var list = new List<KGID>();
        while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
        {
            list.Add(new KGID(reader.GetUInt32()));
        }
        return [.. list];
    }

    public override void Write(Utf8JsonWriter writer, KGID[] value, JsonSerializerOptions options)
    {
        writer.WriteStartArray();
        foreach (KGID g in value)
        {
            writer.WriteNumberValue(g.Value);
        }
        writer.WriteEndArray();
    }
}

/// <summary>*auth.TaskCapabilities as a JSON object of five integers, or null.</summary>
public sealed class TaskCapabilitiesJsonConverter : JsonConverter<TaskCapabilities>
{
    public override TaskCapabilities? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null)
        {
            return null;
        }
        if (reader.TokenType != JsonTokenType.StartObject)
        {
            throw new JsonException("json: cannot unmarshal into Go value of type auth.TaskCapabilities");
        }
        var caps = new TaskCapabilities();
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            string name = reader.GetString()!;
            reader.Read();
            if (reader.TokenType == JsonTokenType.Null)
            {
                continue;
            }
            if (reader.TokenType != JsonTokenType.Number)
            {
                reader.Skip();
                continue;
            }
            var v = new CapabilitySet(reader.GetUInt64());
            switch (name.ToLowerInvariant())
            {
                case "permittedcaps": caps.PermittedCaps = v; break;
                case "inheritablecaps": caps.InheritableCaps = v; break;
                case "effectivecaps": caps.EffectiveCaps = v; break;
                case "boundingcaps": caps.BoundingCaps = v; break;
                case "ambientcaps": caps.AmbientCaps = v; break;
            }
        }
        return caps;
    }

    public override void Write(Utf8JsonWriter writer, TaskCapabilities value, JsonSerializerOptions options)
    {
        writer.WriteStartObject();
        writer.WriteNumber("PermittedCaps"u8, value.PermittedCaps.Value);
        writer.WriteNumber("InheritableCaps"u8, value.InheritableCaps.Value);
        writer.WriteNumber("EffectiveCaps"u8, value.EffectiveCaps.Value);
        writer.WriteNumber("BoundingCaps"u8, value.BoundingCaps.Value);
        writer.WriteNumber("AmbientCaps"u8, value.AmbientCaps.Value);
        writer.WriteEndObject();
    }
}

/// <summary>
/// log.Level: "warning", "info", or "debug"; 0, 1, and 2 also decode.
/// Encoding another value fails with Go's error text.
/// </summary>
public sealed class LogLevelJsonConverter : JsonConverter<LogLevel>
{
    public override LogLevel Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        ReadOnlySpan<byte> raw = reader.HasValueSequence ? System.Buffers.BuffersExtensions.ToArray(reader.ValueSequence) : reader.ValueSpan;
        byte[] token = reader.TokenType == JsonTokenType.String ? [(byte)'"', .. raw, (byte)'"'] : raw.ToArray();
        try
        {
            return LogFormat.ParseLevelJson(token);
        }
        catch (FormatException e)
        {
            throw new JsonException(e.Message);
        }
    }

    public override void Write(Utf8JsonWriter writer, LogLevel value, JsonSerializerOptions options)
    {
        string json;
        try
        {
            json = LogFormat.LevelJson(value);
        }
        catch (FormatException e)
        {
            throw new JsonException("json: error calling MarshalJSON for type *log.Level: " + e.Message);
        }
        writer.WriteRawValue(Encoding.UTF8.GetBytes(json), skipInputValidation: true);
    }
}
