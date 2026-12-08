// Type metadata and the type registry: the C# side of pkg/state/types.go.
//
// Go looks types up by reflect.Type and by registered name. The port keeps
// one StateType per savable type, created by generated code and registered
// from a module initializer, so lookups need no reflection.

using System.Collections.Concurrent;
using System.Numerics;
using System.Text;
using Gvx.State.Wire;
using WType = Gvx.State.Wire.Type;

namespace Gvx.State;

/// <summary>Metadata of a savable or primitive type (typeEntry, wire.Type).</summary>
public abstract class StateType
{
    private protected StateType(string name, string[] fields)
    {
        Name = name;
        Fields = fields;
        var wireFields = new ByteString[fields.Length];
        for (int i = 0; i < fields.Length; i++)
        {
            wireFields[i] = ByteString.FromString(fields[i]);
        }
        WireType = new WType { Name = ByteString.FromString(name), Fields = wireFields };
    }

    /// <summary>The Go registered type name.</summary>
    public string Name { get; }

    /// <summary>The saved field names, in slot order.</summary>
    public string[] Fields { get; }

    /// <summary>The type record written to the stream.</summary>
    internal WType WireType { get; }

    /// <summary>The C# type.</summary>
    public abstract System.Type ClrType { get; }

    /// <summary>The Go reflect.Type string used in Go error text, such as "statefixture.Node".</summary>
    internal string GoTypeString
    {
        get
        {
            int slash = Name.LastIndexOf('/');
            return slash < 0 ? Name : Name[(slash + 1)..];
        }
    }

    /// <summary>Encodes a boxed value held in an interface (encodeAsValue).</summary>
    internal abstract IObject EncodeBoxed(Encoder e, object value);

    /// <summary>The type spec of a value held in an interface.</summary>
    internal abstract ITypeSpec FindBoxedType(Encoder e);

    /// <summary>Decodes a value held in an interface into a new box.</summary>
    internal abstract object? DecodeBoxed(Decoder d, ObjectDecodeState ods, ITypeSpec spec, IObject encoded);

    /// <summary>Visits the references of a boxed value held in an interface.</summary>
    internal abstract void WalkBoxed(object value, Walker w);

    /// <summary>The object codec of instances, for classes.</summary>
    internal virtual ObjectCodec? RootCodec => null;

    /// <summary>The Go type (reflect.Type of the struct or predeclared type).</summary>
    public abstract GoType GoType { get; }

    /// <summary>The Go type of values held in interfaces: *T for classes.</summary>
    internal virtual GoType BoxedGoType => GoType;

    /// <summary>Encodes a boxed value held in an interface (graph engine encodeDynamic).</summary>
    internal abstract void GraphEncodeBoxed(GraphEncoder e, object value);

    /// <summary>Decodes a value held in an interface whose dynamic type is dyn.</summary>
    internal abstract object? GraphDecodeBoxed(GraphDecoder d, GoType dyn);

    /// <summary>Prints a value held in an interface.</summary>
    internal abstract void GraphPrintBoxed(GraphPrinter p, object value, int depth);

    /// <summary>The object codec of arrays of inline instances, for classes.</summary>
    internal virtual ObjectCodec? InlineArrayCodec => null;
}

/// <summary>Metadata of a savable type T.</summary>
public abstract class StateType<T> : StateType
{
    private protected StateType(string name, string[] fields)
        : base(name, fields)
    {
    }

    public override System.Type ClrType => typeof(T);
}

/// <summary>Metadata of a savable class.</summary>
public sealed class ClassStateType<T> : StateType<T> where T : class, IStateClass<T>
{
    private readonly Func<T> _create;
    private readonly Func<T, string, object?>? _child;
    private readonly Action<T, Walker>? _walk;
    private ClassObjectCodec<T>? _codec;
    private ArrayObjectCodec<T>? _arrayCodec;

    /// <summary>
    /// Creates the metadata. create makes an instance with its inline
    /// fields allocated; child returns an inline field by Go name; walk
    /// visits the references. zeroSized is true when the Go struct has no
    /// fields at all.
    /// </summary>
    public ClassStateType(string name, string[] fields, Func<T> create, Func<T, string, object?>? child, Action<T, Walker>? walk, bool zeroSized)
        : this(name, fields, create, child, walk, zeroSized, "", false, null, null)
    {
    }

    /// <summary>
    /// Creates the metadata with the Go layout: goPackage is the Go package
    /// path, noHooks is true for types without BeforeSave and AfterLoad
    /// (RegisterNoHooks), goFields returns the Go struct fields in order,
    /// and print prints the Go fields for PrintGraph.
    /// </summary>
    public ClassStateType(string name, string[] fields, Func<T> create, Func<T, string, object?>? child, Action<T, Walker>? walk, bool zeroSized,
        string goPackage, bool noHooks, Func<GoField[]>? goFields, Action<T, GraphPrinter, int>? print)
        : base(name, fields)
    {
        _create = create;
        _child = child;
        _walk = walk;
        ZeroSized = zeroSized;
        _print = print;
        GoType = GoType.ForState(this, goPackage, goFields ?? (() => []), noHooks);
    }

    private readonly Action<T, GraphPrinter, int>? _print;

    public override GoType GoType { get; }

    internal override GoType BoxedGoType => GoType.PointerTo(GoType);

    internal void PrintFields(T value, GraphPrinter p, int depth) => _print?.Invoke(value, p, depth);

    internal override void GraphEncodeBoxed(GraphEncoder e, object value) => e.EncodePointer(value, GoType, ObjectCodec);

    internal override object? GraphDecodeBoxed(GraphDecoder d, GoType dyn)
    {
        if (dyn.Kind == GoKind.Pointer)
        {
            ulong v = d.In.Uvarint();
            return v == 0 ? null : d.PtrRef(GoType, dyn, v);
        }
        // Go held the struct by value; the port has only references.
        T copy = Create();
        InlineCodec<T>.Instance.GraphDecode(d, ref copy);
        return copy;
    }

    internal override void GraphPrintBoxed(GraphPrinter p, object value, int depth) => p.Write(p.Ref(value, GoType));

    /// <summary>The Go struct occupies no memory, so all heap instances share one address.</summary>
    public bool ZeroSized { get; }

    internal ClassObjectCodec<T> ObjectCodec => _codec ??= new ClassObjectCodec<T>(this);

    internal override ObjectCodec? RootCodec => ObjectCodec;

    internal override ObjectCodec? InlineArrayCodec => _arrayCodec ??= new ArrayObjectCodec<T>(InlineCodec<T>.Instance);

    internal T Create() => _create();

    /// <summary>Creates an instance with its inline fields allocated (used by generated code).</summary>
    public static T New() => ((ClassStateType<T>)T.StateType).Create();

    internal object? Child(T obj, string field) => _child?.Invoke(obj, field);

    internal void Walk(T obj, Walker w) => _walk?.Invoke(obj, w);

    internal override IObject EncodeBoxed(Encoder e, object value)
    {
        // A class in an interface is a Go pointer.
        var r = new Ref();
        e.Resolve(value, ObjectCodec, r);
        return r;
    }

    internal override ITypeSpec FindBoxedType(Encoder e) => new TypeSpecPointer { Type = e.FindType(this) };

    internal override object? DecodeBoxed(Decoder d, ObjectDecodeState ods, ITypeSpec spec, IObject encoded)
    {
        if (spec is not TypeSpecPointer)
        {
            // Go held the struct by value; the port has only references.
            T copy = Create();
            if (encoded is Struct s)
            {
                d.DecodeStruct(ods, this, copy, s);
            }
            return copy;
        }
        if (encoded is Ref r && r.Root != 0)
        {
            return d.Register(r, ObjectCodec, 0);
        }
        return null;
    }

    internal override void WalkBoxed(object value, Walker w) => w.Reach(value, ObjectCodec);
}

/// <summary>Metadata of a savable struct.</summary>
public sealed class StructStateType<T> : StateType<T> where T : struct, IStateStruct<T>
{
    public StructStateType(string name, string[] fields)
        : this(name, fields, "", false, null, null)
    {
    }

    /// <summary>Creates the metadata with the Go layout; see <see cref="ClassStateType{T}"/>.</summary>
    public StructStateType(string name, string[] fields, string goPackage, bool noHooks, Func<GoField[]>? goFields, PrintStruct? print)
        : base(name, fields)
    {
        _print = print;
        GoType = GoType.ForState(this, goPackage, goFields ?? (() => []), noHooks);
    }

    /// <summary>Prints the Go fields of a struct value for PrintGraph.</summary>
    public delegate void PrintStruct(ref T value, GraphPrinter p, int depth);

    private readonly PrintStruct? _print;

    public override GoType GoType { get; }

    internal void PrintFields(ref T value, GraphPrinter p, int depth) => _print?.Invoke(ref value, p, depth);

    internal override void GraphEncodeBoxed(GraphEncoder e, object value) => StructCodec<T>.Instance.GraphEncode(e, (T)value);

    internal override object? GraphDecodeBoxed(GraphDecoder d, GoType dyn)
    {
        T value = default;
        StructCodec<T>.Instance.GraphDecode(d, ref value);
        return value;
    }

    internal override void GraphPrintBoxed(GraphPrinter p, object value, int depth) => StructCodec<T>.Instance.GraphPrint(p, (T)value, depth);

    internal override IObject EncodeBoxed(Encoder e, object value) => StructCodec<T>.Instance.Encode(e, (T)value, true);

    internal override ITypeSpec FindBoxedType(Encoder e) => e.FindType(this);

    internal override object? DecodeBoxed(Decoder d, ObjectDecodeState ods, ITypeSpec spec, IObject encoded)
    {
        T value = default;
        StructCodec<T>.Instance.Decode(d, ods, ref value, encoded);
        return value;
    }

    internal override void WalkBoxed(object value, Walker w)
    {
        T v = (T)value;
        T.StateWalk(ref v, w);
    }
}

/// <summary>A predeclared Go type (primitiveTypeDatabase) or the interface type.</summary>
internal sealed class PrimitiveStateType<T>(string name, Codec<T> codec) : StateType<T>(name, [])
{
    public override GoType GoType => codec.GoType;

    internal override void GraphEncodeBoxed(GraphEncoder e, object value) => codec.GraphEncode(e, (T)value);

    internal override object? GraphDecodeBoxed(GraphDecoder d, GoType dyn)
    {
        T value = default!;
        codec.GraphDecode(d, ref value);
        return value;
    }

    internal override void GraphPrintBoxed(GraphPrinter p, object value, int depth) => codec.GraphPrint(p, (T)value, depth);

    internal override IObject EncodeBoxed(Encoder e, object value) => codec.Encode(e, (T)value, true);

    internal override ITypeSpec FindBoxedType(Encoder e) => e.FindType(this);

    internal override object? DecodeBoxed(Decoder d, ObjectDecodeState ods, ITypeSpec spec, IObject encoded)
    {
        T value = default!;
        codec.Decode(d, ods, ref value, encoded);
        return value;
    }

    internal override void WalkBoxed(object value, Walker w)
    {
    }
}

/// <summary>Go's int, which has no distinct C# type; use it for interface values.</summary>
public readonly record struct GoInt(long Value);

/// <summary>Go's uint, for interface values.</summary>
public readonly record struct GoUint(ulong Value);

/// <summary>Go's uintptr, for interface values.</summary>
public readonly record struct GoUintptr(ulong Value);

/// <summary>The registered types (globalTypeDatabase and primitiveTypeDatabase).</summary>
public static class StateRegistry
{
    /// <summary>The name of Go's interface types.</summary>
    internal const string InterfaceType = "interface";

    private static readonly ConcurrentDictionary<string, StateType> s_byName = new(StringComparer.Ordinal);
    private static readonly ConcurrentDictionary<System.Type, StateType> s_byClr = new();
    private static readonly Dictionary<string, StateType> s_primitives = [];

    /// <summary>The interface type: findType of an interface-typed element.</summary>
    internal static readonly StateType Interface = new PrimitiveStateType<object?>(InterfaceType, InterfaceCodec<object?>.Instance);

    static StateRegistry()
    {
        AddPrimitive("bool", Codecs.Bool);
        AddPrimitive("int", Codecs.GoInt);
        AddPrimitive("int8", Codecs.Int8);
        AddPrimitive("int16", Codecs.Int16);
        AddPrimitive("int32", Codecs.Int32);
        AddPrimitive("int64", Codecs.Int64);
        AddPrimitive("uint", Codecs.GoUint);
        AddPrimitive("uintptr", Codecs.GoUintptr);
        AddPrimitive("uint8", Codecs.Uint8);
        AddPrimitive("uint16", Codecs.Uint16);
        AddPrimitive("uint32", Codecs.Uint32);
        AddPrimitive("uint64", Codecs.Uint64);
        AddPrimitive("string", Codecs.String);
        AddPrimitive("float32", Codecs.Float32);
        AddPrimitive("float64", Codecs.Float64);
        AddPrimitive("complex64", Codecs.Complex64);
        AddPrimitive("complex128", Codecs.Complex128);
    }

    private static void AddPrimitive<T>(string name, Codec<T> codec)
    {
        var t = new PrimitiveStateType<T>(name, codec);
        s_primitives[name] = t;
        s_byClr[typeof(T)] = t;
    }

    /// <summary>
    /// Registers a savable type (state.Register). Generated module
    /// initializers call it. A second registration of a name throws.
    /// </summary>
    public static void Register(StateType type)
    {
        if (s_primitives.ContainsKey(type.Name) || type.Name == InterfaceType)
        {
            throw new InvalidOperationException($"conflicting name for {type.ClrType}: matches a predeclared type");
        }
        if (!s_byName.TryAdd(type.Name, type) && !ReferenceEquals(s_byName[type.Name], type))
        {
            throw new InvalidOperationException($"conflicting globalTypeDatabase entries for {type.ClrType}: name conflict");
        }
        s_byClr[type.ClrType] = type;
        Volatile.Write(ref s_fingerprint, 0);
    }

    private static ulong s_fingerprint;

    /// <summary>
    /// The hash of the Go schemas of all registered types (schemaFingerprint).
    /// Graph streams load only where it matches the saving binary's.
    /// </summary>
    internal static ulong Fingerprint
    {
        get
        {
            ulong f = Volatile.Read(ref s_fingerprint);
            if (f != 0)
            {
                return f;
            }
            foreach (StateType t in s_byName.Values)
            {
                f += GoType.SchemaHash(t);
            }
            f += GoType.TimeSchemaHash();
            f |= 1;
            Volatile.Write(ref s_fingerprint, f);
            return f;
        }
    }

    /// <summary>The type of values held in interfaces with dynamic Go type dyn.</summary>
    internal static StateType? ByGoType(GoType dyn)
    {
        if (dyn.State is { } st)
        {
            return st;
        }
        if (dyn.Kind == GoKind.Pointer && dyn.Elem!.State is { RootCodec: not null } pst)
        {
            return pst;
        }
        return dyn.IsBuiltin && s_primitives.TryGetValue(dyn.Name, out StateType? p) ? p : null;
    }

    /// <summary>Looks a type up by Go name: registered, predeclared, or the interface type.</summary>
    internal static StateType? ByName(string name)
    {
        if (s_byName.TryGetValue(name, out StateType? t) || s_primitives.TryGetValue(name, out t))
        {
            return t;
        }
        return name == InterfaceType ? Interface : null;
    }

    /// <summary>Looks the type of a value held in an interface up.</summary>
    internal static StateType? ByClrType(System.Type type) => s_byClr.TryGetValue(type, out StateType? t) ? t : null;
}

/// <summary>Formatting helpers for Go error text.</summary>
internal static class GoFmt
{
    /// <summary>fmt's %v of a []string: [a b c].</summary>
    public static string List(IEnumerable<string> items) => "[" + string.Join(" ", items) + "]";

    /// <summary>fmt's %q of a string.</summary>
    public static string Q(string s) => Statefile.GoQuote.Quote(Encoding.UTF8.GetBytes(s));

    /// <summary>fmt's %v of a float64 (strconv 'g' with the shortest digits, exponent past 21).</summary>
    public static string Float(double f, int bits = 64)
    {
        if (double.IsNaN(f))
        {
            return "NaN";
        }
        if (double.IsInfinity(f))
        {
            return f > 0 ? "+Inf" : "-Inf";
        }
        if (f == 0)
        {
            return BitConverter.DoubleToUInt64Bits(f) >> 63 != 0 ? "-0" : "0";
        }
        // "R" gives the shortest digits that round-trip, like strconv.
        string r = bits == 32
            ? ((float)f).ToString("R", System.Globalization.CultureInfo.InvariantCulture)
            : f.ToString("R", System.Globalization.CultureInfo.InvariantCulture);
        // Normalize to digits and a decimal exponent.
        bool neg = r[0] == '-';
        if (neg)
        {
            r = r[1..];
        }
        int exp = 0;
        int e = r.IndexOfAny(['E', 'e']);
        if (e >= 0)
        {
            exp = int.Parse(r[(e + 1)..], System.Globalization.CultureInfo.InvariantCulture);
            r = r[..e];
        }
        int dot = r.IndexOf('.');
        string digits = dot < 0 ? r : r[..dot] + r[(dot + 1)..];
        int pointPos = (dot < 0 ? r.Length : dot) + exp;
        int lead = 0;
        while (lead < digits.Length - 1 && digits[lead] == '0')
        {
            lead++;
            pointPos--;
        }
        digits = digits[lead..].TrimEnd('0');
        if (digits.Length == 0)
        {
            digits = "0";
        }
        int x = pointPos - 1;
        string s;
        if (x < -4 || x >= 21)
        {
            s = digits[..1] + (digits.Length > 1 ? "." + digits[1..] : "") + "e" + (x < 0 ? "-" : "+") + Math.Abs(x).ToString("D2", System.Globalization.CultureInfo.InvariantCulture);
        }
        else if (pointPos <= 0)
        {
            s = "0." + new string('0', -pointPos) + digits;
        }
        else if (pointPos >= digits.Length)
        {
            s = digits + new string('0', pointPos - digits.Length);
        }
        else
        {
            s = digits[..pointPos] + "." + digits[pointPos..];
        }
        return neg ? "-" + s : s;
    }

    /// <summary>fmt's %v of a complex128: (re+imi).</summary>
    public static string Complex(Complex c, int bits = 64)
    {
        string im = Float(c.Imaginary, bits);
        if (!im.StartsWith('-') && !im.StartsWith('+'))
        {
            im = "+" + im;
        }
        return "(" + Float(c.Real, bits) + im + "i)";
    }
}
