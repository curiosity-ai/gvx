// The value model of the rungvx --format template engine. Go's template_eval.go
// walks reflect.Values; the port walks values of the Gvx.Specs type model:
// GoStruct classes, lists, string-keyed maps, scalars, and GoTime.

using System.Collections;
using System.Numerics;
using Gvx.Specs;
using Gvx.Time;

namespace Gvx.Rungvx.Template;

/// <summary>A Go type that the spec model has no class for: float64 and complex128 literals.</summary>
internal sealed class TemplateLiteralType(GoKind kind, string name) : GoType(kind)
{
    public override string Name { get; } = name;
}

/// <summary>A typed value (Go: reflect.Value). An invalid value has no type.</summary>
internal readonly record struct TV(GoType? T, object? V)
{
    public static readonly GoType IntType = new GoScalar(GoKind.Int, "int", typeof(long), 64);
    public static readonly GoType Int64Type = new GoScalar(GoKind.Int, "int64", typeof(long), 64);
    public static readonly GoType Uint64Type = new GoScalar(GoKind.Uint, "uint64", typeof(ulong), 64);
    public static readonly GoType StringType = new GoScalar(GoKind.String, "string", typeof(string), 0);
    public static readonly GoType BoolType = new GoScalar(GoKind.Bool, "bool", typeof(bool), 0);
    public static readonly GoType Float64Type = new TemplateLiteralType(GoKind.Float, "float64");
    public static readonly GoType Complex128Type = new TemplateLiteralType(GoKind.Complex, "complex128");
    public static readonly GoType StringSliceType = new GoSlice(StringType, typeof(List<string>));
    public static readonly GoType TimeType = GoLeaf.Time;

    public static readonly TV Invalid = default;

    public bool IsValid => T is not null;

    public GoKind Kind => T!.Kind;

    public static TV Int(long v) => new(IntType, v);

    public static TV Str(string v) => new(StringType, v);

    public static TV Bool(bool v) => new(BoolType, v);

    /// <summary>Wraps a struct for evaluation.</summary>
    public static TV Of(GoStruct v) => new(GoTypes.StructOf(v.GetType()), v);

    /// <summary>Whether the value is a nil pointer, slice, map, or interface.</summary>
    public bool IsNil => T is not null && T.Kind is GoKind.Ptr or GoKind.Slice or GoKind.Map or GoKind.Any or GoKind.Bytes or GoKind.Raw && V is null;

    public long AsInt() => GoScalar.ToInt(V!);

    public ulong AsUint() => GoScalar.ToUint(V!);

    public double AsFloat() => (double)V!;

    public Complex AsComplex() => (Complex)V!;

    public string AsString() => (string)V!;

    /// <summary>The number of elements (Go: reflect.Value.Len).</summary>
    public int Len() => T!.Kind switch
    {
        GoKind.String => System.Text.Encoding.UTF8.GetByteCount((string)V!),
        GoKind.Slice => V is null ? 0 : ((IList)V).Count,
        GoKind.Map => V is null ? 0 : ((IDictionary)V).Count,
        GoKind.Bytes or GoKind.Raw => V is null ? 0 : ((byte[])V).Length,
        GoKind.ByteArray => 16,
        _ => throw new InvalidOperationException("Len of " + T.Name),
    };

    /// <summary>The value an interface{} holds, typed by its CLR class.</summary>
    public static TV FromAny(object? v) => v switch
    {
        null => Invalid,
        string s => Str(s),
        bool b => Bool(b),
        double d => new(Float64Type, d),
        long l => new(Int64Type, l),
        int i => Int(i),
        ulong u => new(Uint64Type, u),
        GoTime t => new(TimeType, t),
        GoStruct s => Of(s),
        List<object?> l => new(new GoSlice(GoAnyType.Instance, typeof(List<object?>)), l),
        Dictionary<string, object?> m => new(new GoMap(GoAnyType.Instance, typeof(Dictionary<string, object?>)), m),
        List<string> l => new(StringSliceType, l),
        _ => throw new InvalidOperationException("unsupported interface value " + v.GetType().Name),
    };

    /// <summary>The zero value of type t.</summary>
    public static object? Zero(GoType t) => t switch
    {
        GoScalar s => s.Zero,
        GoStructType st => st.New(),
        { Kind: GoKind.Time } => default(GoTime),
        { Kind: GoKind.Float } => 0.0,
        { Kind: GoKind.Complex } => Complex.Zero,
        _ => null,
    };
}
