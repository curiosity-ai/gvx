// A small Go type model for the OCI runtime spec types
// (github.com/opencontainers/runtime-spec/specs-go v1.2.1).
//
// Spec types are plain classes whose fields mirror the Go struct fields in Go
// order. The model maps each field to its Go type so that one codec can give
// Go's encoding/json output and errors, fmt's %#v text, and
// reflect.DeepEqual. C# field types map to Go types this way:
//
//   string, bool, long, ulong, uint, int, ushort    string, bool, int64, ...
//   T? (value type)                                 *T
//   class deriving GoStruct, not nullable           a struct value
//   class deriving GoStruct, nullable               a pointer to a struct
//   List<T>?                                        []T (null is nil)
//   Dictionary<string, T>?                          map[string]T (null is nil)
//   object?                                         interface{}
//   byte[]?                                         []byte (base64 in JSON)
//   byte[]? with [GoType("json.RawMessage")]        json.RawMessage
//   GoTime                                          time.Time
//
// [GoType] names a scalar type whose Go name differs from the default (int,
// uint, or a named string type). [Embedded] marks an embedded struct field.

using System.Collections;
using System.Diagnostics.CodeAnalysis;
using System.Reflection;

namespace Gvx.Specs;

/// <summary>The Go type name of a struct class, such as "specs.Spec".</summary>
[AttributeUsage(AttributeTargets.Class)]
public sealed class GoNameAttribute(string name) : Attribute
{
    public string Name { get; } = name;
}

/// <summary>The encoding/json tag of a field.</summary>
[AttributeUsage(AttributeTargets.Field)]
public sealed class JsonAttribute(string name, bool omitEmpty = false) : Attribute
{
    public string Name { get; } = name;

    public bool OmitEmpty { get; } = omitEmpty;
}

/// <summary>The Go name of a scalar field type (or slice, map, or pointer element type).</summary>
[AttributeUsage(AttributeTargets.Field)]
public sealed class GoTypeAttribute(string name) : Attribute
{
    public string Name { get; } = name;
}

/// <summary>Marks an embedded struct field. encoding/json flattens its fields.</summary>
[AttributeUsage(AttributeTargets.Field)]
public sealed class EmbeddedAttribute : Attribute;

/// <summary>Base of classes that model a Go struct.</summary>
[DynamicallyAccessedMembers(Members)]
public abstract class GoStruct
{
    // The trimmer keeps these members on every derived spec class, which the
    // reflection in GoTypes reads.
    internal const DynamicallyAccessedMemberTypes Members =
        DynamicallyAccessedMemberTypes.PublicFields | DynamicallyAccessedMemberTypes.PublicParameterlessConstructor;

    /// <summary>
    /// A Go struct copy: struct-valued fields are copied, while pointers,
    /// slices, and maps are shared with the original.
    /// </summary>
    public T Copy<T>()
        where T : GoStruct => (T)GoTypes.CopyStruct(this);

    /// <summary>A deep copy that shares nothing with the original (Go: deepcopy.Copy).</summary>
    public T DeepCopy<T>()
        where T : GoStruct => (T)GoTypes.DeepCopy(this, GoTypes.StructOf(GetType()))!;

    /// <summary>reflect.DeepEqual of two values of the same struct type.</summary>
    public bool DeepEquals(GoStruct? other) =>
        other is not null && other.GetType() == GetType() && GoTypes.DeepEqual(this, other, GoTypes.StructOf(GetType()));
}

internal enum GoKind : byte
{
    String,
    Bool,
    Int,
    Uint,
    Ptr,
    Slice,
    Map,
    Struct,
    Any,
    Bytes,
    Raw,
    Time,
    ByteArray,
}

/// <summary>A Go type as the codec sees it.</summary>
internal abstract class GoType(GoKind kind)
{
    public GoKind Kind { get; } = kind;

    /// <summary>The Go type string, such as "[]specs.Mount".</summary>
    public abstract string Name { get; }
}

internal sealed class GoScalar(GoKind kind, string name, Type clr, int bits) : GoType(kind)
{
    public override string Name { get; } = name;

    public Type Clr { get; } = clr;

    /// <summary>Bit width for integer kinds.</summary>
    public int Bits { get; } = bits;

    public object Zero { get; } = Type.GetTypeCode(clr) switch
    {
        TypeCode.String => "",
        TypeCode.Boolean => false,
        TypeCode.Int64 => 0L,
        TypeCode.Int32 => 0,
        TypeCode.Int16 => (short)0,
        TypeCode.SByte => (sbyte)0,
        TypeCode.UInt64 => 0UL,
        TypeCode.UInt32 => 0U,
        TypeCode.UInt16 => (ushort)0,
        TypeCode.Byte => (byte)0,
        _ => throw new InvalidOperationException(clr.Name),
    };

    /// <summary>Converts a long or ulong to the field's CLR type.</summary>
    public object FromInt(long v) => Type.GetTypeCode(Clr) switch
    {
        TypeCode.Int64 => v,
        TypeCode.Int32 => (int)v,
        TypeCode.Int16 => (short)v,
        TypeCode.SByte => (sbyte)v,
        TypeCode.UInt64 => (ulong)v,
        TypeCode.UInt32 => (uint)v,
        TypeCode.UInt16 => (ushort)v,
        TypeCode.Byte => (byte)v,
        _ => throw new InvalidOperationException(Clr.Name),
    };

    public static long ToInt(object v) => v switch
    {
        long l => l,
        int i => i,
        short s => s,
        sbyte b => b,
        _ => throw new InvalidOperationException(v.GetType().Name),
    };

    public static ulong ToUint(object v) => v switch
    {
        ulong l => l,
        uint i => i,
        ushort s => s,
        byte b => b,
        _ => throw new InvalidOperationException(v.GetType().Name),
    };
}

internal sealed class GoPtr(GoType elem) : GoType(GoKind.Ptr)
{
    public GoType Elem { get; } = elem;

    public override string Name => "*" + Elem.Name;
}

internal sealed class GoSlice(GoType elem, Type clr) : GoType(GoKind.Slice)
{
    public GoType Elem { get; } = elem;

    public override string Name => "[]" + Elem.Name;

    public IList New() => (IList)GoTypes.NewCollection(clr);
}

internal sealed class GoMap(GoType elem, Type clr) : GoType(GoKind.Map)
{
    public GoType Elem { get; } = elem;

    public override string Name => "map[string]" + Elem.Name;

    public IDictionary New() => (IDictionary)GoTypes.NewCollection(clr);
}

/// <summary>[]byte, json.RawMessage, or time.Time: types with their own JSON form.</summary>
internal sealed class GoLeaf(GoKind kind, string name) : GoType(kind)
{
    public static readonly GoLeaf Bytes = new(GoKind.Bytes, "[]uint8");
    public static readonly GoLeaf Raw = new(GoKind.Raw, "json.RawMessage");
    public static readonly GoLeaf Time = new(GoKind.Time, "time.Time");
    public static readonly GoLeaf Array16 = new(GoKind.ByteArray, "[16]uint8");

    public override string Name { get; } = name;
}

internal sealed class GoAnyType() : GoType(GoKind.Any)
{
    public static readonly GoAnyType Instance = new();

    public override string Name => "interface {}";
}

internal sealed class GoField(string goName, string jsonName, bool omitEmpty, bool embedded, GoType type, FieldInfo info)
{
    public string GoName { get; } = goName;

    public string JsonName { get; } = jsonName;

    public bool OmitEmpty { get; } = omitEmpty;

    public bool Embedded { get; } = embedded;

    public GoType Type { get; } = type;

    public object? Get(object o) => info.GetValue(o);

    public void Set(object o, object? v) => info.SetValue(o, v);
}

internal sealed class GoStructType(string name, [DynamicallyAccessedMembers(GoStruct.Members)] Type clr) : GoType(GoKind.Struct)
{
    public override string Name { get; } = name;

    [DynamicallyAccessedMembers(GoStruct.Members)]
    public Type Clr { get; } = clr;

    public GoField[] Fields { get; set; } = [];

    /// <summary>The name without its package, as Go's error paths print it.</summary>
    public string ShortName => Name[(Name.LastIndexOf('.') + 1)..];

    public object New() => Activator.CreateInstance(Clr)!;
}

/// <summary>Builds and caches the Go types of spec classes.</summary>
internal static class GoTypes
{
    private static readonly Dictionary<Type, GoStructType> s_structs = [];
    private static readonly Lock s_lock = new();
    private static readonly NullabilityInfoContext s_nullability = new();

    // Native AOT has no metadata tokens; it lists fields in declaration order already.
    private static IEnumerable<FieldInfo> DeclarationOrder(FieldInfo[] fields) =>
        fields.Length > 0 && fields[0].HasMetadataToken() ? fields.OrderBy(f => f.MetadataToken) : fields;

    public static GoStructType StructOf([DynamicallyAccessedMembers(GoStruct.Members)] Type t)
    {
        lock (s_lock)
        {
            return StructOfLocked(t);
        }
    }

    private static GoStructType StructOfLocked([DynamicallyAccessedMembers(GoStruct.Members)] Type t)
    {
        if (s_structs.TryGetValue(t, out GoStructType? st))
        {
            return st;
        }
        string name = t.GetCustomAttribute<GoNameAttribute>()?.Name ?? throw new InvalidOperationException($"{t.Name} has no GoName");
        st = new GoStructType(name, t);
        s_structs[t] = st;
        var fields = new List<GoField>();
        foreach (FieldInfo f in DeclarationOrder(t.GetFields(BindingFlags.Public | BindingFlags.Instance)))
        {
            JsonAttribute? json = f.GetCustomAttribute<JsonAttribute>();
            if (json is null)
            {
                continue;
            }
            string? scalar = f.GetCustomAttribute<GoTypeAttribute>()?.Name;
            GoType type = TypeOf(f.FieldType, s_nullability.Create(f), scalar);
            fields.Add(new GoField(f.Name, json.Name, json.OmitEmpty, f.GetCustomAttribute<EmbeddedAttribute>() is not null, type, f));
        }
        st.Fields = [.. fields];
        return st;
    }

    // Field types of spec classes are spec classes, whose members GoStruct's
    // annotation keeps, or collections that NewCollection lists.
    [UnconditionalSuppressMessage("Trimming", "IL2072", Justification = "GoStruct's DynamicallyAccessedMembers keeps the fields and constructors of every derived spec class.")]
    [UnconditionalSuppressMessage("Trimming", "IL2062", Justification = "GoStruct's DynamicallyAccessedMembers keeps the fields and constructors of every derived spec class.")]
    [UnconditionalSuppressMessage("Trimming", "IL2067", Justification = "GoStruct's DynamicallyAccessedMembers keeps the fields and constructors of every derived spec class.")]
    private static GoType TypeOf(Type t, NullabilityInfo n, string? scalar)
    {
        if (Nullable.GetUnderlyingType(t) is { } u)
        {
            return new GoPtr(TypeOf(u, n, scalar));
        }
        if (t == typeof(string))
        {
            return new GoScalar(GoKind.String, scalar ?? "string", t, 0);
        }
        if (t == typeof(bool))
        {
            return new GoScalar(GoKind.Bool, scalar ?? "bool", t, 0);
        }
        if (t == typeof(object))
        {
            return GoAnyType.Instance;
        }
        if (t == typeof(byte[]))
        {
            return scalar switch
            {
                "json.RawMessage" => GoLeaf.Raw,
                "[16]uint8" => GoLeaf.Array16,
                _ => GoLeaf.Bytes,
            };
        }
        if (t == typeof(Gvx.Time.GoTime))
        {
            return GoLeaf.Time;
        }
        switch (Type.GetTypeCode(t))
        {
            case TypeCode.Int64: return new GoScalar(GoKind.Int, scalar ?? "int64", t, 64);
            case TypeCode.Int32: return new GoScalar(GoKind.Int, scalar ?? "int32", t, 32);
            case TypeCode.Int16: return new GoScalar(GoKind.Int, scalar ?? "int16", t, 16);
            case TypeCode.SByte: return new GoScalar(GoKind.Int, scalar ?? "int8", t, 8);
            case TypeCode.UInt64: return new GoScalar(GoKind.Uint, scalar ?? "uint64", t, 64);
            case TypeCode.UInt32: return new GoScalar(GoKind.Uint, scalar ?? "uint32", t, 32);
            case TypeCode.UInt16: return new GoScalar(GoKind.Uint, scalar ?? "uint16", t, 16);
            case TypeCode.Byte: return new GoScalar(GoKind.Uint, scalar ?? "uint8", t, 8);
        }
        if (t.IsGenericType && t.GetGenericTypeDefinition() == typeof(List<>))
        {
            return new GoSlice(TypeOf(t.GetGenericArguments()[0], n.GenericTypeArguments[0], scalar), t);
        }
        if (t.IsGenericType && t.GetGenericTypeDefinition() == typeof(Dictionary<,>))
        {
            return new GoMap(TypeOf(t.GetGenericArguments()[1], n.GenericTypeArguments[1], scalar), t);
        }
        if (t.IsSubclassOf(typeof(GoStruct)))
        {
            GoStructType st = StructOfLocked(t);
            return n.ReadState == NullabilityState.Nullable ? new GoPtr(st) : st;
        }
        throw new InvalidOperationException($"no Go type for {t}");
    }

    // The collections that spec fields use, created without Activator so
    // that ahead-of-time compilation needs no runtime code generation.
    private static readonly Dictionary<Type, Func<object>> s_collections = new()
    {
        [typeof(List<string>)] = () => new List<string>(),
        [typeof(List<uint>)] = () => new List<uint>(),
        [typeof(List<byte>)] = () => new List<byte>(),
        [typeof(List<Mount>)] = () => new List<Mount>(),
        [typeof(List<LinuxIDMapping>)] = () => new List<LinuxIDMapping>(),
        [typeof(List<Hook>)] = () => new List<Hook>(),
        [typeof(List<POSIXRlimit>)] = () => new List<POSIXRlimit>(),
        [typeof(List<LinuxNamespace>)] = () => new List<LinuxNamespace>(),
        [typeof(List<LinuxDevice>)] = () => new List<LinuxDevice>(),
        [typeof(List<LinuxDeviceCgroup>)] = () => new List<LinuxDeviceCgroup>(),
        [typeof(List<LinuxHugepageLimit>)] = () => new List<LinuxHugepageLimit>(),
        [typeof(List<LinuxWeightDevice>)] = () => new List<LinuxWeightDevice>(),
        [typeof(List<LinuxThrottleDevice>)] = () => new List<LinuxThrottleDevice>(),
        [typeof(List<LinuxInterfacePriority>)] = () => new List<LinuxInterfacePriority>(),
        [typeof(List<SolarisAnet>)] = () => new List<SolarisAnet>(),
        [typeof(List<WindowsDevice>)] = () => new List<WindowsDevice>(),
        [typeof(List<WindowsCPUGroupAffinity>)] = () => new List<WindowsCPUGroupAffinity>(),
        [typeof(List<LinuxSyscall>)] = () => new List<LinuxSyscall>(),
        [typeof(List<LinuxSeccompArg>)] = () => new List<LinuxSeccompArg>(),
        [typeof(List<ZOSNamespace>)] = () => new List<ZOSNamespace>(),
        [typeof(List<Runsc.Cgroup.DeviceRule>)] = () => new List<Runsc.Cgroup.DeviceRule>(),
        [typeof(Dictionary<string, string>)] = () => new Dictionary<string, string>(StringComparer.Ordinal),
        [typeof(Dictionary<string, bool>)] = () => new Dictionary<string, bool>(StringComparer.Ordinal),
        [typeof(Dictionary<string, LinuxRdma>)] = () => new Dictionary<string, LinuxRdma>(StringComparer.Ordinal),
        [typeof(Dictionary<string, LinuxTimeOffset>)] = () => new Dictionary<string, LinuxTimeOffset>(StringComparer.Ordinal),
    };

    /// <summary>Registers the factory of a collection type that a spec value uses.</summary>
    public static void RegisterCollection(Type t, Func<object> make)
    {
        lock (s_lock)
        {
            s_collections[t] = make;
        }
    }

    public static object NewCollection(Type t)
    {
        lock (s_lock)
        {
            return s_collections.TryGetValue(t, out Func<object>? make) ? make() : throw new InvalidOperationException($"no factory for {t}");
        }
    }

    /// <summary>The zero value of a Go type: null for nil-able kinds.</summary>
    public static object? Zero(GoType t) => t switch
    {
        GoScalar s => s.Zero,
        GoLeaf { Kind: GoKind.Time } => default(Gvx.Time.GoTime),
        GoLeaf { Kind: GoKind.ByteArray } => new byte[16],
        GoStructType st => st.New(),
        _ => null,
    };

    public static GoStruct CopyStruct(GoStruct s)
    {
        GoStructType st = StructOf(s.GetType());
        var c = (GoStruct)st.New();
        foreach (GoField f in st.Fields)
        {
            object? v = f.Get(s);
            f.Set(c, f.Type is GoStructType && v is GoStruct inner ? CopyStruct(inner) : v);
        }
        return c;
    }

    /// <summary>Copies a value of type t, sharing nothing with it.</summary>
    public static object? DeepCopy(object? v, GoType t)
    {
        switch (t)
        {
            case GoScalar:
                return v;
            case GoLeaf:
                return v is byte[] b ? b.Clone() : v;
            case GoPtr p:
                return v is null ? null : DeepCopy(v, p.Elem);
            case GoSlice sl:
            {
                if (v is null)
                {
                    return null;
                }
                IList c = sl.New();
                foreach (object? e in (IList)v)
                {
                    c.Add(DeepCopy(e, sl.Elem));
                }
                return c;
            }
            case GoMap m:
            {
                if (v is null)
                {
                    return null;
                }
                IDictionary c = m.New();
                foreach (DictionaryEntry e in (IDictionary)v)
                {
                    c[e.Key] = DeepCopy(e.Value, m.Elem);
                }
                return c;
            }
            case GoStructType st:
            {
                object c = st.New();
                foreach (GoField f in st.Fields)
                {
                    f.Set(c, DeepCopy(f.Get(v!), f.Type));
                }
                return c;
            }
            default:
                return AnyCopy(v);
        }
    }

    private static object? AnyCopy(object? v) => v switch
    {
        List<object?> l => l.Select(AnyCopy).ToList(),
        Dictionary<string, object?> d => d.ToDictionary(kv => kv.Key, kv => AnyCopy(kv.Value), StringComparer.Ordinal),
        _ => v,
    };

    /// <summary>reflect.DeepEqual of two values of type t.</summary>
    public static bool DeepEqual(object? a, object? b, GoType t)
    {
        switch (t)
        {
            case GoScalar:
                return Equals(a ?? Zero(t), b ?? Zero(t));
            case GoLeaf { Kind: GoKind.Time }:
                return Equals(a ?? Zero(t), b ?? Zero(t));
            case GoLeaf:
                return a is null || b is null ? a is null && b is null : ((byte[])a).AsSpan().SequenceEqual((byte[])b);
            case GoPtr p:
                if (a is null || b is null)
                {
                    return a is null && b is null;
                }
                return DeepEqual(a, b, p.Elem);
            case GoSlice sl:
            {
                if (a is null || b is null)
                {
                    return a is null && b is null;
                }
                var la = (IList)a;
                var lb = (IList)b;
                if (la.Count != lb.Count)
                {
                    return false;
                }
                for (int i = 0; i < la.Count; i++)
                {
                    if (!DeepEqual(la[i], lb[i], sl.Elem))
                    {
                        return false;
                    }
                }
                return true;
            }
            case GoMap m:
            {
                if (a is null || b is null)
                {
                    return a is null && b is null;
                }
                var da = (IDictionary)a;
                var db = (IDictionary)b;
                if (da.Count != db.Count)
                {
                    return false;
                }
                foreach (DictionaryEntry e in da)
                {
                    if (!db.Contains(e.Key) || !DeepEqual(e.Value, db[e.Key], m.Elem))
                    {
                        return false;
                    }
                }
                return true;
            }
            case GoStructType st:
                foreach (GoField f in st.Fields)
                {
                    if (!DeepEqual(f.Get(a!), f.Get(b!), f.Type))
                    {
                        return false;
                    }
                }
                return true;
            default:
                return AnyEqual(a, b);
        }
    }

    private static bool AnyEqual(object? a, object? b)
    {
        switch (a)
        {
            case null:
                return b is null;
            case List<object?> la:
                return b is List<object?> lb && la.Count == lb.Count && la.Zip(lb).All(p => AnyEqual(p.First, p.Second));
            case Dictionary<string, object?> da:
                return b is Dictionary<string, object?> db && da.Count == db.Count &&
                    da.All(kv => db.TryGetValue(kv.Key, out object? v) && AnyEqual(kv.Value, v));
            default:
                return a.Equals(b);
        }
    }
}
