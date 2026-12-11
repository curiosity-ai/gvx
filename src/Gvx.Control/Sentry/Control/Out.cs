// Result holders for urpc methods whose Go result is a pointer to a plain
// value (*string, *uint32, *bool). The urpc server needs reference types;
// the converters write and read the bare value, as Go's encoding/json does.

using System.Text.Json;
using System.Text.Json.Serialization;

namespace Gvx.Sentry.Control;

/// <summary>A urpc string result (Go: *string).</summary>
[JsonConverter(typeof(StringResultConverter))]
public sealed class StringResult
{
    public string Value { get; set; } = "";

    private sealed class StringResultConverter : JsonConverter<StringResult>
    {
        public override StringResult Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            new() { Value = reader.TokenType == JsonTokenType.Null ? "" : reader.GetString()! };

        public override void Write(Utf8JsonWriter writer, StringResult value, JsonSerializerOptions options) =>
            writer.WriteStringValue(value.Value);
    }
}

/// <summary>A urpc uint32 result (Go: *uint32).</summary>
[JsonConverter(typeof(UInt32ResultConverter))]
public sealed class UInt32Result
{
    public uint Value { get; set; }

    private sealed class UInt32ResultConverter : JsonConverter<UInt32Result>
    {
        public override UInt32Result Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            new() { Value = reader.TokenType == JsonTokenType.Null ? 0 : reader.GetUInt32() };

        public override void Write(Utf8JsonWriter writer, UInt32Result value, JsonSerializerOptions options) =>
            writer.WriteNumberValue(value.Value);
    }
}

/// <summary>A urpc bool result (Go: *bool).</summary>
[JsonConverter(typeof(BoolResultConverter))]
public sealed class BoolResult
{
    public bool Value { get; set; }

    private sealed class BoolResultConverter : JsonConverter<BoolResult>
    {
        public override BoolResult Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            new() { Value = reader.TokenType != JsonTokenType.Null && reader.GetBoolean() };

        public override void Write(Utf8JsonWriter writer, BoolResult value, JsonSerializerOptions options) =>
            writer.WriteBooleanValue(value.Value);
    }
}

/// <summary>A urpc int result (Go: *int).</summary>
[JsonConverter(typeof(Int64ResultConverter))]
public sealed class Int64Result
{
    public long Value { get; set; }

    private sealed class Int64ResultConverter : JsonConverter<Int64Result>
    {
        public override Int64Result Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            new() { Value = reader.TokenType == JsonTokenType.Null ? 0 : reader.GetInt64() };

        public override void Write(Utf8JsonWriter writer, Int64Result value, JsonSerializerOptions options) =>
            writer.WriteNumberValue(value.Value);
    }
}
