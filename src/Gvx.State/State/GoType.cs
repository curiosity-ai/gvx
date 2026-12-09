// The Go type model of the graph engine: the parts of reflect.Type and of
// pkg/state's typeInfo (graph_typeinfo_unsafe.go) and schemaFingerprint
// (graph_typecache_unsafe.go) that the stream format depends on.
//
// Graph streams record byte offsets inside Go objects and a hash of every
// registered type's Go signature, so the port describes each savable type
// with its Go layout. Generated code builds the descriptors; this file
// computes sizes, offsets, and the typeInfo flags with Go's rules.

using System.Collections.Concurrent;

namespace Gvx.State;

/// <summary>A Go reflect.Kind, with Go's numbering (written to graph streams).</summary>
public enum GoKind : byte
{
    Invalid,
    Bool,
    Int,
    Int8,
    Int16,
    Int32,
    Int64,
    Uint,
    Uint8,
    Uint16,
    Uint32,
    Uint64,
    Uintptr,
    Float32,
    Float64,
    Complex64,
    Complex128,
    Array,
    Chan,
    Func,
    Interface,
    Map,
    Pointer,
    Slice,
    String,
    Struct,
    UnsafePointer,
}

/// <summary>The struct classes of typeInfo (structKind).</summary>
internal enum StructKind : byte
{
    Unsupported,
    Empty,
    SaverLoader,
    Binary,
}

/// <summary>A field of a Go struct type (reflect.StructField).</summary>
public sealed class GoField(string name, GoType type, string tag)
{
    /// <summary>The Go field name.</summary>
    public string Name { get; } = name;

    /// <summary>The Go field type.</summary>
    public GoType Type { get; } = type;

    /// <summary>The raw struct tag, such as <c>state:"nosave"</c>.</summary>
    public string Tag { get; } = tag;

    /// <summary>The byte offset in the struct.</summary>
    public ulong Offset { get; internal set; }

    /// <summary>The value of the "state" key of the tag (reflect.StructTag.Get).</summary>
    internal string StateTag { get; } = TagGet(tag, "state");

    /// <summary>reflect.StructTag.Get.</summary>
    private static string TagGet(string tag, string key)
    {
        int i = 0;
        while (i < tag.Length)
        {
            while (i < tag.Length && tag[i] == ' ')
            {
                i++;
            }
            if (i >= tag.Length)
            {
                break;
            }
            int start = i;
            while (i < tag.Length && tag[i] > ' ' && tag[i] != ':' && tag[i] != '"' && tag[i] != 0x7f)
            {
                i++;
            }
            if (i == start || i + 1 >= tag.Length || tag[i] != ':' || tag[i + 1] != '"')
            {
                break;
            }
            string name = tag[start..i];
            i++;
            int q = i;
            i++;
            while (i < tag.Length && tag[i] != '"')
            {
                if (tag[i] == '\\')
                {
                    i++;
                }
                i++;
            }
            if (i >= tag.Length)
            {
                break;
            }
            string quoted = tag[q..(i + 1)];
            i++;
            if (name == key)
            {
                return quoted[1..^1].Replace("\\\"", "\"", StringComparison.Ordinal).Replace("\\\\", "\\", StringComparison.Ordinal);
            }
        }
        return "";
    }
}

/// <summary>
/// A Go type: its reflect signature and layout, and the typeInfo flags
/// that pkg/state's graph engine derives from them.
/// </summary>
public sealed class GoType
{
    private static int s_nextId;
    private static readonly ConcurrentDictionary<(GoType, ulong), GoType> s_arrays = new();
    private static readonly ConcurrentDictionary<(GoType, GoType), GoType> s_maps = new();
    private static readonly ConcurrentDictionary<(string, string), GoType> s_named = new();
    private static readonly GoType?[] s_builtins = new GoType?[(int)GoKind.UnsafePointer + 1];

    private readonly Func<GoField[]>? _fieldsFn;
    private GoField[]? _fields;
    private GoType? _ptrTo;
    private GoType? _sliceOf;
    private ulong _size;
    private ulong _align;
    private int _state; // 0 new, 1 computing, 2 laid out, 3 flags done
    private readonly object _lock = new();

    // typeInfo flags.
    private bool _pod;
    private bool _inlineStruct;
    private bool _partial;
    private StructKind _structKind;

    private GoType(GoKind kind, string pkgPath, string name, string str)
    {
        Id = Interlocked.Increment(ref s_nextId);
        Kind = kind;
        PkgPath = pkgPath;
        Name = name;
        TypeString = str;
    }

    private GoType(GoKind kind, string pkgPath, string name, string str, ulong size, ulong align)
        : this(kind, pkgPath, name, str)
    {
        _size = size;
        _align = align;
        _state = 2;
    }

    /// <summary>A unique small integer.</summary>
    internal int Id { get; }

    /// <summary>reflect.Type.Kind.</summary>
    public GoKind Kind { get; }

    /// <summary>reflect.Type.PkgPath: empty for unnamed types.</summary>
    public string PkgPath { get; }

    /// <summary>reflect.Type.Name: empty for unnamed types.</summary>
    public string Name { get; }

    /// <summary>reflect.Type.String.</summary>
    public string TypeString { get; }

    /// <summary>The element type of pointers, slices, arrays, and maps.</summary>
    public GoType? Elem { get; private init; }

    /// <summary>The key type of maps.</summary>
    public GoType? Key { get; private init; }

    /// <summary>The length of arrays.</summary>
    public ulong Length { get; private init; }

    /// <summary>The number of methods of interface types.</summary>
    public int NumMethod { get; private init; }

    /// <summary>The savable type of registered structs.</summary>
    public StateType? State { get; private init; }

    /// <summary>The struct is registered with RegisterNoHooks.</summary>
    internal bool NoHooks { get; private init; }

    /// <summary>The struct's layout is not known (an opaque named type).</summary>
    internal bool IsOpaque { get; private init; }

    /// <summary>reflect.Type.Size.</summary>
    public ulong Size
    {
        get
        {
            Layout();
            return _size;
        }
    }

    /// <summary>reflect.Type.Align.</summary>
    public ulong Align
    {
        get
        {
            Layout();
            return _align;
        }
    }

    /// <summary>The struct fields, with offsets.</summary>
    public GoField[] Fields
    {
        get
        {
            Layout();
            return _fields ?? [];
        }
    }

    /// <summary>The type is registered (typeInfo.registered).</summary>
    internal bool Registered => State is not null;

    /// <summary>The registered name (typeInfo.name), or empty.</summary>
    internal string StateName => State?.Name ?? "";

    /// <summary>Saved as its raw memory representation (typeInfo.pod).</summary>
    internal bool Pod
    {
        get
        {
            Flags();
            return _pod;
        }
    }

    /// <summary>Contains inline structs with StateSave methods (typeInfo.inlineStruct).</summary>
    internal bool InlineStruct
    {
        get
        {
            Flags();
            return _inlineStruct;
        }
    }

    /// <summary>Decode may leave unsaved memory untouched (typeInfo.partial).</summary>
    internal bool Partial
    {
        get
        {
            Flags();
            return _partial;
        }
    }

    /// <summary>The struct class (typeInfo.structKind).</summary>
    internal StructKind StructKind
    {
        get
        {
            Flags();
            return _structKind;
        }
    }

    /// <summary>StateLoad may run non-generated code (typeInfo.hooks).</summary>
    internal bool Hooks => !Registered || !NoHooks;

    /// <summary>An interface with no methods (typeInfo.emptyIface).</summary>
    internal bool EmptyIface => Kind == GoKind.Interface && NumMethod == 0;

    /// <summary>Contains or points to non-empty interfaces or maps (typeInfo.needsExact).</summary>
    internal bool NeedsExact => Kind switch
    {
        GoKind.Map => true,
        GoKind.Interface => NumMethod != 0,
        GoKind.Pointer or GoKind.Slice or GoKind.Array => Elem!.NeedsExact,
        _ => false,
    };

    /// <summary>The type is a predeclared basic type (builtinTypes[kind] == typ).</summary>
    internal bool IsBuiltin => ReferenceEquals(this, Builtin(Kind));

    // Predeclared types.
    public static readonly GoType Bool = Basic(GoKind.Bool, "bool", 1, 1);
    public static readonly GoType Int = Basic(GoKind.Int, "int", 8, 8);
    public static readonly GoType Int8 = Basic(GoKind.Int8, "int8", 1, 1);
    public static readonly GoType Int16 = Basic(GoKind.Int16, "int16", 2, 2);
    public static readonly GoType Int32 = Basic(GoKind.Int32, "int32", 4, 4);
    public static readonly GoType Int64 = Basic(GoKind.Int64, "int64", 8, 8);
    public static readonly GoType Uint = Basic(GoKind.Uint, "uint", 8, 8);
    public static readonly GoType Uint8 = Basic(GoKind.Uint8, "uint8", 1, 1);
    public static readonly GoType Uint16 = Basic(GoKind.Uint16, "uint16", 2, 2);
    public static readonly GoType Uint32 = Basic(GoKind.Uint32, "uint32", 4, 4);
    public static readonly GoType Uint64 = Basic(GoKind.Uint64, "uint64", 8, 8);
    public static readonly GoType Uintptr = Basic(GoKind.Uintptr, "uintptr", 8, 8);
    public static readonly GoType Float32 = Basic(GoKind.Float32, "float32", 4, 4);
    public static readonly GoType Float64 = Basic(GoKind.Float64, "float64", 8, 8);
    public static readonly GoType Complex64 = Basic(GoKind.Complex64, "complex64", 8, 4);
    public static readonly GoType Complex128 = Basic(GoKind.Complex128, "complex128", 16, 8);
    public static readonly GoType String = Basic(GoKind.String, "string", 16, 8);

    /// <summary>The empty interface, any.</summary>
    public static readonly GoType Any = new(GoKind.Interface, "", "", "interface {}", 16, 8);

    /// <summary>The empty struct, struct{}.</summary>
    public static readonly GoType EmptyStruct = new(GoKind.Struct, "", "", "struct {}", 0, 1) { _fields = [] };

    private static GoType Basic(GoKind kind, string name, ulong size, ulong align)
    {
        var t = new GoType(kind, "", name, name, size, align);
        s_builtins[(int)kind] = t;
        return t;
    }

    /// <summary>The predeclared type with the given name, such as "int64".</summary>
    public static GoType ByName(string name)
    {
        foreach (GoType? t in s_builtins)
        {
            if (t is not null && t.Name == name)
            {
                return t;
            }
        }
        throw new ArgumentException($"unknown predeclared Go type {name}", nameof(name));
    }

    /// <summary>The predeclared type of kind k (builtinTypes), or null.</summary>
    internal static GoType? Builtin(GoKind k) => (int)k < s_builtins.Length ? s_builtins[(int)k] : null;

    /// <summary>The type *elem.</summary>
    public static GoType PointerTo(GoType elem)
    {
        GoType? t = Volatile.Read(ref elem._ptrTo);
        if (t is null)
        {
            t = new GoType(GoKind.Pointer, "", "", "*" + elem.TypeString, 8, 8) { Elem = elem };
            t = Interlocked.CompareExchange(ref elem._ptrTo, t, null) ?? t;
        }
        return t;
    }

    /// <summary>The type []elem.</summary>
    public static GoType SliceOf(GoType elem)
    {
        GoType? t = Volatile.Read(ref elem._sliceOf);
        if (t is null)
        {
            t = new GoType(GoKind.Slice, "", "", "[]" + elem.TypeString, 24, 8) { Elem = elem };
            t = Interlocked.CompareExchange(ref elem._sliceOf, t, null) ?? t;
        }
        return t;
    }

    /// <summary>The type [length]elem.</summary>
    public static GoType ArrayOf(ulong length, GoType elem) =>
        s_arrays.GetOrAdd((elem, length), static k => new GoType(GoKind.Array, "", "", $"[{k.Item2}]{k.Item1.TypeString}") { Elem = k.Item1, Length = k.Item2 });

    /// <summary>The type map[key]elem.</summary>
    public static GoType MapOf(GoType key, GoType elem) =>
        s_maps.GetOrAdd((key, elem), static k => new GoType(GoKind.Map, "", "", $"map[{k.Item1.TypeString}]{k.Item2.TypeString}", 8, 8) { Key = k.Item1, Elem = k.Item2 });

    /// <summary>
    /// A named interface type. str is its reflect String, such as
    /// "fs.Inode"; numMethod is its method count.
    /// </summary>
    public static GoType Interface(string pkgPath, string str, int numMethod)
    {
        string name = str[(str.LastIndexOf('.') + 1)..];
        return s_named.GetOrAdd((pkgPath, name), _ => new GoType(GoKind.Interface, pkgPath, name, str, 16, 8) { NumMethod = numMethod });
    }

    /// <summary>
    /// A named type whose layout the port does not model, such as
    /// sync.Mutex. Fields of such types must not be saved.
    /// </summary>
    public static GoType Opaque(string pkgPath, string str, GoKind kind, ulong size, ulong align)
    {
        string name = str[(str.LastIndexOf('.') + 1)..];
        return s_named.GetOrAdd((pkgPath, name), _ => new GoType(kind, pkgPath, name, str, size, align) { IsOpaque = true, _fields = [] });
    }

    /// <summary>The struct type of a savable type.</summary>
    internal static GoType ForState(StateType state, string pkgPath, Func<GoField[]> fields, bool noHooks)
    {
        string str = state.GoTypeString;
        string name = str[(str.LastIndexOf('.') + 1)..];
        return new GoType(GoKind.Struct, pkgPath, name, str, fields) { State = state, NoHooks = noHooks };
    }

    /// <summary>A registered named type that is not a struct, with the shape of underlying.</summary>
    internal static GoType ForNamed(StateType state, string pkgPath, GoType underlying)
    {
        string str = state.GoTypeString;
        string name = str[(str.LastIndexOf('.') + 1)..];
        return new GoType(underlying.Kind, pkgPath, name, str, underlying.Size, underlying.Align)
        {
            State = state,
            Elem = underlying.Elem,
            Key = underlying.Key,
            Length = underlying.Length,
            NumMethod = underlying.NumMethod,
        };
    }

    private GoType(GoKind kind, string pkgPath, string name, string str, Func<GoField[]> fields)
        : this(kind, pkgPath, name, str) => _fieldsFn = fields;

    /// <inheritdoc/>
    public override string ToString() => TypeString;

    /// <summary>Computes the size, alignment, and field offsets.</summary>
    private void Layout()
    {
        if (Volatile.Read(ref _state) >= 2)
        {
            return;
        }
        lock (_lock)
        {
            if (_state >= 2)
            {
                return;
            }
            if (_state == 1)
            {
                throw new InvalidOperationException($"recursive Go type {TypeString}");
            }
            _state = 1;
            if (Kind == GoKind.Array)
            {
                _align = Elem!.Align;
                _size = Elem.Size * Length;
            }
            else if (Kind == GoKind.Struct)
            {
                GoField[] fields = _fieldsFn?.Invoke() ?? [];
                ulong off = 0;
                ulong align = 1;
                bool lastZero = false;
                foreach (GoField f in fields)
                {
                    ulong a = f.Type.Align;
                    off = (off + a - 1) & ~(a - 1);
                    f.Offset = off;
                    off += f.Type.Size;
                    align = Math.Max(align, a);
                    lastZero = f.Type.Size == 0;
                }
                if (off > 0 && lastZero)
                {
                    // Go pads a trailing zero-sized field so that its address
                    // stays inside the struct.
                    off++;
                }
                _size = (off + align - 1) & ~(align - 1);
                _align = align;
                _fields = fields;
            }
            Volatile.Write(ref _state, 2);
        }
    }

    /// <summary>Computes the typeInfo flags (buildTypeInfo).</summary>
    private void Flags()
    {
        if (Volatile.Read(ref _state) >= 3)
        {
            return;
        }
        Layout();
        lock (_lock)
        {
            if (_state >= 3)
            {
                return;
            }
            switch (Kind)
            {
                case GoKind.Int or GoKind.Int8 or GoKind.Int16 or GoKind.Int32 or GoKind.Int64
                    or GoKind.Uint or GoKind.Uint8 or GoKind.Uint16 or GoKind.Uint32 or GoKind.Uint64 or GoKind.Uintptr
                    or GoKind.Float32 or GoKind.Float64 or GoKind.Complex64 or GoKind.Complex128:
                    _pod = true;
                    break;
                case GoKind.Array:
                    _pod = Elem!.Pod;
                    _inlineStruct = Length > 0 && Elem.InlineStruct;
                    _partial = Elem.Partial;
                    break;
                case GoKind.Struct:
                    if (State is not null)
                    {
                        _structKind = StructKind.SaverLoader;
                        _inlineStruct = true;
                        if (!Hooks && PlainFields())
                        {
                            _pod = true;
                            _inlineStruct = false;
                        }
                    }
                    else if (!IsOpaque && Fields.Length == 0)
                    {
                        _structKind = StructKind.Empty;
                        _pod = Size == 0;
                    }
                    _partial = !_pod;
                    break;
            }
            Volatile.Write(ref _state, 3);
        }
    }

    /// <summary>
    /// Reports whether all fields are saved plain data without padding, so
    /// the struct's memory is its encoding (plainFields).
    /// </summary>
    private bool PlainFields()
    {
        ulong off = 0;
        foreach (GoField f in Fields)
        {
            if (f.Offset != off)
            {
                return false;
            }
            if (f.Name == "_")
            {
                if (f.Type.Size != 0)
                {
                    return false;
                }
                continue;
            }
            string tag = f.StateTag;
            if (tag != "" && tag != "wait")
            {
                return false;
            }
            switch (f.Type.Kind)
            {
                case GoKind.Int or GoKind.Int8 or GoKind.Int16 or GoKind.Int32 or GoKind.Int64
                    or GoKind.Uint or GoKind.Uint8 or GoKind.Uint16 or GoKind.Uint32 or GoKind.Uint64 or GoKind.Uintptr
                    or GoKind.Float32 or GoKind.Float64 or GoKind.Complex64 or GoKind.Complex128:
                    break;
                case GoKind.Array or GoKind.Struct:
                    if (!f.Type.Pod)
                    {
                        return false;
                    }
                    break;
                default:
                    return false;
            }
            off += f.Type.Size;
        }
        return off == Size;
    }

    // FNV-1a over length-prefixed strings and uint64s (hashStr, hashUint).
    private const ulong FnvOffset = 14695981039346656037;
    private const ulong FnvPrime = 1099511628211;

    private static ulong HashStr(ulong h, string s)
    {
        // Go hashes the bytes of the string; names here are ASCII or UTF-8.
        byte[] b = System.Text.Encoding.UTF8.GetBytes(s);
        h = (h ^ (ulong)b.Length) * FnvPrime;
        foreach (byte c in b)
        {
            h = (h ^ c) * FnvPrime;
        }
        return h;
    }

    private static ulong HashUint(ulong h, ulong v)
    {
        h = (h ^ v) * FnvPrime;
        return (h ^ (v >> 32)) * FnvPrime;
    }

    /// <summary>hashTypeSig.</summary>
    private static ulong HashTypeSig(ulong h, GoType t, int depth, List<GoType> seen)
    {
        h = HashUint(h, (ulong)t.Kind);
        h = HashUint(h, t.Size);
        h = HashStr(h, t.PkgPath);
        h = HashStr(h, t.Name);
        if (depth >= 32)
        {
            return h;
        }
        int mark = seen.Count;
        if (t.Name.Length > 0)
        {
            if (depth > 0 && t.Kind == GoKind.Struct)
            {
                return h;
            }
            if (seen.Contains(t))
            {
                return h;
            }
            seen.Add(t);
        }
        try
        {
            switch (t.Kind)
            {
                case GoKind.Pointer or GoKind.Slice:
                    return HashTypeSig(h, t.Elem!, depth + 1, seen);
                case GoKind.Array:
                    return HashTypeSig(HashUint(h, t.Length), t.Elem!, depth + 1, seen);
                case GoKind.Map:
                    return HashTypeSig(HashTypeSig(h, t.Key!, depth + 1, seen), t.Elem!, depth + 1, seen);
                case GoKind.Struct:
                    GoField[] fields = t.Fields;
                    h = HashUint(h, (ulong)fields.Length);
                    foreach (GoField f in fields)
                    {
                        h = HashStr(h, f.Name);
                        h = HashUint(h, f.Offset);
                        h = HashStr(h, f.Tag);
                        h = HashTypeSig(h, f.Type, depth + 1, seen);
                    }
                    return h;
                case GoKind.Interface:
                    h = HashUint(h, (ulong)t.NumMethod);
                    return HashStr(h, t.TypeString);
                default:
                    return h;
            }
        }
        finally
        {
            // Go passes seen by value: appends in callees are not visible here.
            seen.RemoveRange(mark, seen.Count - mark);
        }
    }

    /// <summary>The schema hash of one registered type (one term of schemaFingerprint).</summary>
    internal static ulong SchemaHash(StateType st)
    {
        GoType t = st.GoType;
        ulong h = HashStr(FnvOffset, st.Name);
        ulong flags = t.NoHooks ? 1UL : 0;
        h = HashTypeSig(HashUint(h, flags), t, 0, []);
        if (t.Kind == GoKind.Struct)
        {
            h = HashUint(h, (ulong)st.Fields.Length);
            foreach (string f in st.Fields)
            {
                h = HashStr(h, f);
            }
        }
        return h;
    }

    /// <summary>
    /// The schema hash of time.Time, which pkg/state always registers as a
    /// binary type (registerBinary in types.go): flag 2, no state fields.
    /// </summary>
    internal static ulong TimeSchemaHash()
    {
        GoType location = Opaque("time", "time.Location", GoKind.Struct, 104, 8);
        var time = new GoType(GoKind.Struct, "time", "Time", "time.Time", () =>
        [
            new GoField("wall", Uint64, ""),
            new GoField("ext", Int64, ""),
            new GoField("loc", PointerTo(location), ""),
        ]);
        ulong h = HashStr(FnvOffset, "time.Time");
        return HashTypeSig(HashUint(h, 2), time, 0, []);
    }
}
