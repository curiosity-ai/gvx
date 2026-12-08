// Port of the field types of pkg/metric/metric.go (FieldValue, Field,
// fieldMapper) and pkg/metric/metric_custom.go.

using System.Runtime.CompilerServices;
using Gvx.Metric.Proto;

namespace Gvx.Metric;

/// <summary>
/// A string that can be used as a value for a <see cref="Field"/>. Metrics
/// compare field values by reference: callers must pass the same instance
/// that was given to <see cref="Field.New"/> (Go: *FieldValue).
/// </summary>
public sealed class FieldValue(string value)
{
    public string Value { get; } = value;

    public override string ToString() => Value;
}

/// <summary>A metric field name and its allowed values (Go: metric.Field).</summary>
public readonly struct Field
{
    /// <summary>
    /// Field sizes up to this use a linear scan; larger fields use a lookup
    /// table (Go: fieldMapperSearchThreshold, where it switches to a binary
    /// search over addresses).
    /// </summary>
    internal const int SearchThreshold = 48;

    internal readonly string Name;
    internal readonly FieldValue[] Values;
    internal readonly Dictionary<FieldValue, int>? Index;

    private Field(string name, FieldValue[] values, Dictionary<FieldValue, int>? index)
    {
        Name = name;
        Values = values;
        Index = index;
    }

    /// <summary>
    /// Defines a field. Allowed values must hold unique strings; throws like
    /// Go's panic otherwise (Go: NewField).
    /// </summary>
    public static Field New(string name, params FieldValue[] allowedValues)
    {
        var seen = new HashSet<string>(allowedValues.Length, StringComparer.Ordinal);
        foreach (var v in allowedValues)
        {
            if (!seen.Add(v.Value))
            {
                throw new InvalidOperationException($"found duplicate field value: &{{{GoQuote(v.Value)}}}");
            }
        }
        var values = (FieldValue[])allowedValues.Clone();
        if (values.Length <= SearchThreshold)
        {
            return new Field(name, values, null);
        }
        var index = new Dictionary<FieldValue, int>(values.Length, ReferenceEqualityComparer.Instance);
        for (int i = 0; i < values.Length; i++)
        {
            index.Add(values[i], i);
        }
        return new Field(name, values, index);
    }

    /// <summary>The field's proto definition for metric metadata (Go: Field.toProto).</summary>
    internal MetricMetadata.Types.Field ToProto()
    {
        var f = new MetricMetadata.Types.Field { FieldName = Name };
        foreach (var v in Values)
        {
            f.AllowedValues.Add(v.Value);
        }
        return f;
    }

    /// <summary>Go strconv.Quote for the ASCII and printable text field values hold.</summary>
    internal static string GoQuote(string s)
    {
        var sb = new System.Text.StringBuilder(s.Length + 2).Append('"');
        foreach (var r in s.EnumerateRunes())
        {
            int c = r.Value;
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\a': sb.Append("\\a"); break;
                case '\b': sb.Append("\\b"); break;
                case '\f': sb.Append("\\f"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                case '\v': sb.Append("\\v"); break;
                default:
                    if (c < 0x20 || c == 0x7f)
                    {
                        sb.Append("\\x").Append(c.ToString("x2", System.Globalization.CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        sb.Append(r.ToString());
                    }
                    break;
            }
        }
        return sb.Append('"').ToString();
    }
}

/// <summary>Maps field value combinations to dense integer keys (Go: fieldMapper).</summary>
internal readonly struct FieldMapper
{
    internal readonly Field[] Fields;
    internal readonly long NumFieldCombinations;

    private FieldMapper(Field[] fields, long n)
    {
        Fields = fields;
        NumFieldCombinations = n;
    }

    /// <summary>Go: newFieldMapper. Returns an error for empty or oversized field sets.</summary>
    internal static Errors.GoError? Create(Field[] fields, out FieldMapper m)
    {
        long n = 1;
        foreach (var f in fields)
        {
            if (f.Values.Length == 0)
            {
                m = default;
                return Metric.ErrFieldHasNoAllowedValues;
            }
            n *= f.Values.Length;
            if (n > uint.MaxValue || n < 0)
            {
                m = default;
                return Metric.ErrTooManyFieldCombinations;
            }
        }
        m = new FieldMapper(fields, n);
        return null;
    }

    internal long NumKeys => NumFieldCombinations;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private long LookupSingle(int fieldIndex, FieldValue v, long idx, ref long bucket)
    {
        ref readonly Field field = ref Fields[fieldIndex];
        var values = field.Values;
        int valIdx = -1;
        if (field.Index is null)
        {
            // Compare references only, as Go compares pointers.
            for (int i = 0; i < values.Length; i++)
            {
                if (ReferenceEquals(values[i], v))
                {
                    valIdx = i;
                    break;
                }
            }
        }
        else if (v is not null && field.Index.TryGetValue(v, out int i))
        {
            valIdx = i;
        }
        if (valIdx < 0)
        {
            ThrowInvalidValue();
        }
        bucket /= values.Length;
        return idx + bucket * valIdx;
    }

    /// <summary>Go: fieldMapper.lookupConcat.</summary>
    internal long LookupConcat(ReadOnlySpan<FieldValue> fields1, ReadOnlySpan<FieldValue> fields2)
    {
        if (fields1.Length + fields2.Length != Fields.Length)
        {
            ThrowDepth();
        }
        long idx = 0;
        long bucket = NumFieldCombinations;
        for (int i = 0; i < fields1.Length; i++)
        {
            idx = LookupSingle(i, fields1[i], idx, ref bucket);
        }
        int n1 = fields1.Length;
        for (int i = 0; i < fields2.Length; i++)
        {
            idx = LookupSingle(i + n1, fields2[i], idx, ref bucket);
        }
        return idx;
    }

    /// <summary>Go: fieldMapper.lookup.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal long Lookup(ReadOnlySpan<FieldValue> fields)
    {
        if (fields.Length == 0 && Fields.Length == 0)
        {
            return 0;
        }
        return LookupConcat(fields, default);
    }

    /// <summary>Go: fieldMapper.keyToMultiField.</summary>
    internal string[]? KeyToMultiField(long key)
    {
        int depth = Fields.Length;
        if (depth == 0 && key == 0)
        {
            return null;
        }
        var values = new string[depth];
        long bucket = NumFieldCombinations;
        for (int i = 0; i < depth; i++)
        {
            bucket /= Fields[i].Values.Length;
            values[i] = Fields[i].Values[key / bucket].Value;
            key %= bucket;
        }
        return values;
    }

    /// <summary>Go: fieldMapper.keyToMultiFieldInPlace.</summary>
    internal void KeyToMultiFieldInPlace(long key, Span<FieldValue> values)
    {
        int depth = Fields.Length;
        long bucket = NumFieldCombinations;
        for (int i = 0; i < depth; i++)
        {
            bucket /= Fields[i].Values.Length;
            values[i] = Fields[i].Values[key / bucket];
            key %= bucket;
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowInvalidValue() =>
        throw new InvalidOperationException("invalid field value or did not reuse the same FieldValue pointer as passed in NewField");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowDepth() => throw new InvalidOperationException("invalid field lookup depth");
}
