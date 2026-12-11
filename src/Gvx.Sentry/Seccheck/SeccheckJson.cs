// Decoding of trace session JSON with Go encoding/json semantics, as runsc
// applies them to seccheck.SessionConfig (runsc/cmd/trace/create.go and
// runsc/boot/sentryapi/seccheck.go): case-insensitive field names, unknown
// fields rejected, null leaving scalars alone, later duplicate keys winning,
// and JSON numbers in opaque maps decoding to float64 (double).
//
// Error texts are not Go's; docs/port/divergences.md records this.

using System.Globalization;
using System.Text.Json;
using Gvx.Errors;

namespace Gvx.Sentry.Seccheck;

internal static class SeccheckJson
{
    // A parsed JSON value: null, bool, string, RawNumber, List<object?>, or
    // List<KeyValuePair<string, object?>> (an object with keys in input order).
    private readonly record struct RawNumber(string Text);

    private sealed class JsonObject : List<KeyValuePair<string, object?>>;

    private sealed class DecodeError(string message) : Exception(message);

    public static GoError? DecodeSession(ReadOnlySpan<byte> json, bool disallowUnknownFields, out SessionConfig config)
    {
        config = new SessionConfig();
        try
        {
            object? root = ParseFirst(json);
            if (root is null)
            {
                return null;
            }
            if (root is not JsonObject obj)
            {
                throw TypeError(root, "seccheck.SessionConfig");
            }
            DecodeSessionObject(obj, config, disallowUnknownFields);
            return null;
        }
        catch (DecodeError e)
        {
            return new GoError(e.Message);
        }
    }

    public static GoError? DecodeSinks(ReadOnlySpan<byte> json, out List<SinkConfig>? sinks)
    {
        sinks = null;
        try
        {
            object? root = ParseFirst(json);
            sinks = DecodeList<SinkConfig>(root, null, "[]seccheck.SinkConfig", (o, existing) => DecodeSink(o, existing, disallow: false));
            return null;
        }
        catch (DecodeError e)
        {
            return new GoError(e.Message);
        }
    }

    // ------------------------------------------------------------- parsing

    private static object? ParseFirst(ReadOnlySpan<byte> json)
    {
        var reader = new Utf8JsonReader(json, new JsonReaderOptions { MaxDepth = 10000 });
        try
        {
            if (!reader.Read())
            {
                throw new DecodeError("EOF");
            }
            return ParseValue(ref reader);
        }
        catch (JsonException e)
        {
            throw new DecodeError("invalid JSON: " + e.Message);
        }
        catch (InvalidOperationException e)
        {
            throw new DecodeError("invalid JSON string: " + e.Message);
        }
    }

    private static object? ParseValue(ref Utf8JsonReader reader)
    {
        switch (reader.TokenType)
        {
            case JsonTokenType.Null:
                return null;
            case JsonTokenType.True:
                return true;
            case JsonTokenType.False:
                return false;
            case JsonTokenType.String:
                return reader.GetString();
            case JsonTokenType.Number:
                return new RawNumber(System.Text.Encoding.UTF8.GetString(reader.ValueSpan));
            case JsonTokenType.StartArray:
                var list = new List<object?>();
                while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
                {
                    list.Add(ParseValue(ref reader));
                }
                return list;
            case JsonTokenType.StartObject:
                var obj = new JsonObject();
                while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
                {
                    string key = reader.GetString()!;
                    reader.Read();
                    obj.Add(new(key, ParseValue(ref reader)));
                }
                return obj;
            default:
                throw new DecodeError("unexpected JSON token " + reader.TokenType);
        }
    }

    // ------------------------------------------------------------ decoding

    private static string Kind(object? v) => v switch
    {
        null => "null",
        bool => "bool",
        string => "string",
        RawNumber => "number",
        JsonObject => "object",
        _ => "array",
    };

    private static DecodeError TypeError(object? v, string type) =>
        new($"json: cannot unmarshal {Kind(v)} into Go value of type {type}");

    private static bool Match(string key, string name) => string.Equals(key, name, StringComparison.OrdinalIgnoreCase);

    private static DecodeError Unknown(string key) => new($"json: unknown field \"{key}\"");

    private static void DecodeSessionObject(JsonObject obj, SessionConfig c, bool disallow)
    {
        foreach (var (key, v) in obj)
        {
            if (Match(key, "name"))
            {
                c.Name = DecodeString(v, c.Name);
            }
            else if (Match(key, "points"))
            {
                c.Points = DecodeList(v, c.Points, "[]seccheck.PointConfig", (o, existing) => DecodePoint(o, existing, disallow));
            }
            else if (Match(key, "ignore_missing"))
            {
                c.IgnoreMissing = DecodeBool(v, c.IgnoreMissing);
            }
            else if (Match(key, "sinks"))
            {
                c.Sinks = DecodeList(v, c.Sinks, "[]seccheck.SinkConfig", (o, existing) => DecodeSink(o, existing, disallow));
            }
            else if (Match(key, "options"))
            {
                c.Options = DecodeMap(v, c.Options);
            }
            else if (disallow)
            {
                throw Unknown(key);
            }
        }
    }

    private static PointConfig DecodePoint(object? v, PointConfig? existing, bool disallow)
    {
        var p = existing ?? new PointConfig();
        if (v is null)
        {
            return p;
        }
        if (v is not JsonObject obj)
        {
            throw TypeError(v, "seccheck.PointConfig");
        }
        foreach (var (key, val) in obj)
        {
            if (Match(key, "name"))
            {
                p.Name = DecodeString(val, p.Name);
            }
            else if (Match(key, "optional_fields"))
            {
                p.OptionalFields = DecodeList(val, p.OptionalFields, "[]string", (o, e) => DecodeString(o, e ?? ""));
            }
            else if (Match(key, "context_fields"))
            {
                p.ContextFields = DecodeList(val, p.ContextFields, "[]string", (o, e) => DecodeString(o, e ?? ""));
            }
            else if (disallow)
            {
                throw Unknown(key);
            }
        }
        return p;
    }

    private static SinkConfig DecodeSink(object? v, SinkConfig? existing, bool disallow)
    {
        var s = existing ?? new SinkConfig();
        if (v is null)
        {
            return s;
        }
        if (v is not JsonObject obj)
        {
            throw TypeError(v, "seccheck.SinkConfig");
        }
        foreach (var (key, val) in obj)
        {
            if (Match(key, "name"))
            {
                s.Name = DecodeString(val, s.Name);
            }
            else if (Match(key, "config"))
            {
                s.Config = DecodeMap(val, s.Config);
            }
            else if (Match(key, "ignore_setup_error"))
            {
                s.IgnoreSetupError = DecodeBool(val, s.IgnoreSetupError);
            }
            else if (Match(key, "status"))
            {
                s.Status = DecodeStatus(val, s.Status, disallow);
            }
            else if (disallow)
            {
                throw Unknown(key);
            }
        }
        return s;
    }

    private static SinkStatus DecodeStatus(object? v, SinkStatus st, bool disallow)
    {
        if (v is null)
        {
            return st;
        }
        if (v is not JsonObject obj)
        {
            throw TypeError(v, "seccheck.SinkStatus");
        }
        foreach (var (key, val) in obj)
        {
            if (Match(key, "DroppedCount"))
            {
                if (val is null)
                {
                    continue;
                }
                if (val is not RawNumber n || !ulong.TryParse(n.Text, NumberStyles.None, CultureInfo.InvariantCulture, out ulong count))
                {
                    throw TypeError(val, "uint64");
                }
                st.DroppedCount = count;
            }
            else if (disallow)
            {
                throw Unknown(key);
            }
        }
        return st;
    }

    private static string DecodeString(object? v, string old) => v switch
    {
        null => old,
        string s => s,
        _ => throw TypeError(v, "string"),
    };

    private static bool DecodeBool(object? v, bool old) => v switch
    {
        null => old,
        bool b => b,
        _ => throw TypeError(v, "bool"),
    };

    // Go reuses the elements of an existing slice when a key repeats.
    private static List<T>? DecodeList<T>(object? v, List<T>? existing, string type, Func<object?, T?, T> element)
    {
        if (v is null)
        {
            return null;
        }
        if (v is not List<object?> arr)
        {
            throw TypeError(v, type);
        }
        var result = new List<T>(arr.Count);
        for (int i = 0; i < arr.Count; i++)
        {
            T? old = existing is not null && i < existing.Count ? existing[i] : default;
            result.Add(element(arr[i], old));
        }
        return result;
    }

    // map[string]any: a repeated key merges into the existing map.
    private static Dictionary<string, object?>? DecodeMap(object? v, Dictionary<string, object?>? existing)
    {
        if (v is null)
        {
            return null;
        }
        if (v is not JsonObject obj)
        {
            throw TypeError(v, "map[string]interface {}");
        }
        var map = existing ?? [];
        foreach (var (key, val) in obj)
        {
            map[key] = ToAny(val);
        }
        return map;
    }

    // interface{}: objects become fresh maps, numbers float64.
    private static object? ToAny(object? v)
    {
        switch (v)
        {
            case RawNumber n:
                double d = double.Parse(n.Text, NumberStyles.Float, CultureInfo.InvariantCulture);
                if (double.IsInfinity(d))
                {
                    throw new DecodeError($"json: cannot unmarshal number {n.Text} into Go value of type float64");
                }
                return d;
            case List<object?> list:
                var l = new List<object?>(list.Count);
                foreach (object? e in list)
                {
                    l.Add(ToAny(e));
                }
                return l;
            case JsonObject obj:
                var m = new Dictionary<string, object?>();
                foreach (var (key, val) in obj)
                {
                    m[key] = ToAny(val);
                }
                return m;
            default:
                return v;
        }
    }
}
