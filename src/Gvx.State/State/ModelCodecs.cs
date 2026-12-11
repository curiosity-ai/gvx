// Codecs for Go shapes that the Sentry state model needs and C# types do
// not express directly: the anonymous empty struct (map[K]struct{} values),
// pointers to primitive objects (*T where T is a named integer), and
// pointers to array objects (*[N]T). Their wire encodings follow
// pkg/state/encode.go: struct{} is an unregistered empty wire.Struct, and
// pointers are references to objects encoded with encodeDefault.

using Gvx.State.Wire;

namespace Gvx.State;

/// <summary>The Go anonymous empty struct, struct{}.</summary>
public readonly struct GoEmpty : IEquatable<GoEmpty>
{
    /// <inheritdoc/>
    public bool Equals(GoEmpty other) => true;

    /// <inheritdoc/>
    public override bool Equals(object? obj) => obj is GoEmpty;

    /// <inheritdoc/>
    public override int GetHashCode() => 0;

    /// <summary>Always true.</summary>
    public static bool operator ==(GoEmpty a, GoEmpty b) => true;

    /// <summary>Always false.</summary>
    public static bool operator !=(GoEmpty a, GoEmpty b) => false;
}

/// <summary>
/// A typed nil pointer held in an interface, such as Go's
/// <c>taskRunState((*runApp)(nil))</c>. Interfaces that hold it are not nil.
/// </summary>
public sealed class GoNilPointer
{
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<StateType, GoNilPointer> s_byType = new();

    private GoNilPointer(StateType type) => Type = type;

    /// <summary>The pointed-to type.</summary>
    public StateType Type { get; }

    /// <summary>The typed nil pointer to type.</summary>
    public static GoNilPointer Of(StateType type) => s_byType.GetOrAdd(type, t => new GoNilPointer(t));

    /// <summary>The typed nil pointer to the savable class T.</summary>
    public static GoNilPointer Of<T>() where T : class, IStateClass<T> => Of(T.StateType);

    /// <inheritdoc/>
    public override string ToString() => $"(*{Type.Name})(nil)";
}

/// <summary>
/// A savable class instance that an interface holds by value (Go T rather
/// than *T). Decoding gives it for fields of type object; other interface
/// fields receive the instance itself.
/// </summary>
public sealed class GoValue(object value)
{
    /// <summary>The instance.</summary>
    public object Value { get; } = value;
}

/// <summary>A heap object holding one Go primitive, the target of a Go *T.</summary>
/// <typeparam name="T">The C# type of the primitive.</typeparam>
public sealed class GoBox<T>
{
    /// <summary>The value.</summary>
    public T Value = default!;
}

/// <summary>Codec of struct{}: an empty wire.Struct (encodeStruct of an unregistered empty struct).</summary>
internal sealed class EmptyCodec : Codec<GoEmpty>
{
    internal override ZeroKind ZeroKind => ZeroKind.Never;

    internal override bool IsZero(GoEmpty value) => false;

    internal override IObject Encode(Encoder e, GoEmpty value, bool asValue)
    {
        var s = new Struct();
        s.Alloc(0);
        return s;
    }

    internal override void Decode(Decoder d, ObjectDecodeState ods, ref GoEmpty target, IObject encoded)
    {
        switch (encoded)
        {
            case Nil:
            case Struct:
                break;
            default:
                WrongKind(encoded, "struct {}");
                break;
        }
    }

    // An anonymous struct has no type entry; Go never asks for its type
    // spec unless an interface holds it, which Go cannot restore either.
    internal override ITypeSpec FindType(Encoder e) => throw new NotSupportedException("struct {} has no type spec");

    internal override string GoKind => "struct";

    public override GoType GoType => GoType.EmptyStruct;

    internal override void GraphEncode(GraphEncoder e, GoEmpty value)
    {
    }

    internal override void GraphDecode(GraphDecoder d, ref GoEmpty target)
    {
    }

    internal override void GraphPrint(GraphPrinter p, GoEmpty value, int depth) => p.Write("struct {}{}");
}

/// <summary>The object codec of a <see cref="GoBox{T}"/>.</summary>
internal sealed class BoxObjectCodec<T>(Codec<T> elem) : ObjectCodec
{
    internal override IObject Encode(Encoder e, object obj, bool mapAsValue) => elem.Encode(e, ((GoBox<T>)obj).Value, false);

    internal override void Decode(Decoder d, ObjectDecodeState ods, object obj, IObject encoded) =>
        elem.Decode(d, ods, ref ((GoBox<T>)obj).Value, encoded);

    internal override ITypeSpec FindType(Encoder e, object obj) => elem.FindType(e);

    internal override object Create(ulong length) => new GoBox<T>();

    internal override bool IsZeroSized(object obj) => false;

    internal override object? Child(object obj, IDot dot) => null;

    internal override void Walk(object obj, Walker w) => elem.Walk(((GoBox<T>)obj).Value, w);

    internal override string GoTypeString(object obj) => elem.GoType.ToString();

    internal override void EncodeValue(GraphEncoder e, object obj) => elem.GraphEncode(e, ((GoBox<T>)obj).Value);

    internal override void DecodeValue(GraphDecoder d, object obj) => elem.GraphDecode(d, ref ((GoBox<T>)obj).Value);

    internal override void Print(GraphPrinter p, object obj) => elem.GraphPrint(p, ((GoBox<T>)obj).Value, 0);
}

/// <summary>Codec of a Go pointer to a primitive object (*T).</summary>
public sealed class BoxRefCodec<T> : Codec<GoBox<T>?>
{
    private readonly Codec<T> _elem;
    private readonly BoxObjectCodec<T> _object;

    /// <summary>Creates the codec of *T, where elem is the codec of T.</summary>
    public BoxRefCodec(Codec<T> elem)
    {
        _elem = elem;
        _object = new BoxObjectCodec<T>(elem);
    }

    internal override bool IsZero(GoBox<T>? value) => value is null;

    internal override IObject Encode(Encoder e, GoBox<T>? value, bool asValue)
    {
        if (value is null)
        {
            return asValue ? new Ref() : Boxes.Nil;
        }
        var r = new Ref();
        e.Resolve(value, _object, r);
        return r;
    }

    internal override void Decode(Decoder d, ObjectDecodeState ods, ref GoBox<T>? target, IObject encoded)
    {
        switch (encoded)
        {
            case Nil:
                break;
            case Ref r:
                if (r.Root != 0)
                {
                    target = (GoBox<T>)d.Register(r, _object, 0);
                }
                break;
            default:
                WrongKind(encoded, "ptr");
                break;
        }
    }

    internal override ITypeSpec FindType(Encoder e) => new TypeSpecPointer { Type = _elem.FindType(e) };

    internal override void Walk(GoBox<T>? value, Walker w)
    {
        if (value is not null)
        {
            w.Reach(value, _object);
        }
    }

    internal override bool CanReach => true;

    internal override string GoKind => "ptr";

    private GoType? _goType;

    public override GoType GoType => _goType ??= GoType.PointerTo(_elem.GoType);

    internal override void GraphEncode(GraphEncoder e, GoBox<T>? value) => e.EncodePointer(value, GoType.Elem!, _object);

    internal override void GraphDecode(GraphDecoder d, ref GoBox<T>? target)
    {
        ulong v = d.In.Uvarint();
        if (v == 0)
        {
            if (!d.KeepZero)
            {
                target = null;
            }
            return;
        }
        if (d.PtrRef(GoType.Elem!, GoType, v, _object, 0) is not GoBox<T> box)
        {
            State.Failf($"{GoType} refers to an incompatible object");
            return;
        }
        target = box;
    }
}

/// <summary>Codec of a Go pointer to an array object (*[N]T), held as a C# array of length N.</summary>
public sealed class ArrayRefCodec<T> : Codec<T[]?>
{
    private readonly Codec<T> _elem;
    private readonly int _length;
    private readonly ArrayObjectCodec<T> _array;

    /// <summary>Creates the codec of *[length]T, where elem is the codec of T.</summary>
    public ArrayRefCodec(Codec<T> elem, int length)
    {
        _elem = elem;
        _length = length;
        _array = new ArrayObjectCodec<T>(elem);
    }

    internal override bool CanReach => true;

    internal override bool IsZero(T[]? value) => value is null;

    internal override IObject Encode(Encoder e, T[]? value, bool asValue)
    {
        if (value is null)
        {
            return asValue ? new Ref() : Boxes.Nil;
        }
        if (value.Length != _length)
        {
            State.Failf($"array of {value.Length} elements for *[{_length}]{_elem.GoType}");
        }
        var r = new Ref();
        e.Resolve(value, _array, r);
        return r;
    }

    internal override void Decode(Decoder d, ObjectDecodeState ods, ref T[]? target, IObject encoded)
    {
        switch (encoded)
        {
            case Nil:
                break;
            case Ref r:
                if (r.Root == 0)
                {
                    return;
                }
                object v = d.Register(r, _array, (ulong)_length);
                if (v is not T[] arr || arr.Length != _length)
                {
                    State.Failf($"*[{_length}] refers to an incompatible object");
                    return;
                }
                target = arr;
                break;
            default:
                WrongKind(encoded, "ptr");
                break;
        }
    }

    internal override ITypeSpec FindType(Encoder e) =>
        new TypeSpecPointer { Type = new TypeSpecArray { Count = (ulong)_length, Type = _elem.FindType(e) } };

    internal override void Walk(T[]? value, Walker w)
    {
        if (value is not null)
        {
            w.Reach(value, _array);
        }
    }

    internal override string GoKind => "ptr";

    private GoType? _goType;

    public override GoType GoType => _goType ??= GoType.PointerTo(GoType.ArrayOf((ulong)_length, _elem.GoType));

    internal override void GraphEncode(GraphEncoder e, T[]? value) => e.EncodePointer(value, GoType.Elem!, _array);

    internal override void GraphDecode(GraphDecoder d, ref T[]? target)
    {
        ulong v = d.In.Uvarint();
        if (v == 0)
        {
            if (!d.KeepZero)
            {
                target = null;
            }
            return;
        }
        if (d.PtrRef(GoType.Elem!, GoType, v, _array, (ulong)_length) is not T[] arr || arr.Length != _length)
        {
            State.Failf($"*[{_length}] refers to an incompatible object");
            return;
        }
        target = arr;
    }
}

/// <summary>
/// A Go slice that may be shorter than its backing array and may start
/// inside it: <see cref="Length"/> elements of <see cref="Array"/> from
/// <see cref="Offset"/>. The capacity runs to the end of the array, as in
/// a Go slice taken with s[i:j].
/// </summary>
/// <typeparam name="T">The element type.</typeparam>
public readonly struct GoSlice<T>
{
    /// <summary>A slice of the first length elements of array.</summary>
    public GoSlice(T[]? array, int length)
        : this(array, 0, length)
    {
    }

    /// <summary>A slice of length elements of array from offset.</summary>
    public GoSlice(T[]? array, int offset, int length)
    {
        if (array is not null && ((uint)offset > (uint)array.Length || (uint)length > (uint)(array.Length - offset)))
        {
            throw new ArgumentOutOfRangeException(nameof(length), $"slice [{offset}:{offset + length}] of array of {array.Length}");
        }
        Array = array;
        Offset = array is null ? 0 : offset;
        Length = length;
    }

    /// <summary>The backing array, or null for a nil slice.</summary>
    public T[]? Array { get; }

    /// <summary>The index in <see cref="Array"/> of the first element.</summary>
    public int Offset { get; }

    /// <summary>The slice length.</summary>
    public int Length { get; }

    /// <summary>The slice capacity: the elements from <see cref="Offset"/> to the end of the array.</summary>
    public int Capacity => Array is null ? 0 : Array.Length - Offset;

    /// <summary>A full slice of array.</summary>
    public static implicit operator GoSlice<T>(T[]? array) => new(array, array?.Length ?? 0);

    /// <summary>The elements of the slice.</summary>
    public Span<T> Span => Array is null ? default : Array.AsSpan(Offset, Length);
}

/// <summary>Codec of a Go slice that may be shorter than its capacity.</summary>
public sealed class GoSliceCodec<T> : Codec<GoSlice<T>>
{
    private readonly Codec<T> _elem;
    private readonly ArrayObjectCodec<T> _array;

    /// <summary>Creates the codec of []T, where elem is the codec of T.</summary>
    public GoSliceCodec(Codec<T> elem)
    {
        _elem = elem;
        _array = new ArrayObjectCodec<T>(elem);
    }

    internal override bool CanReach => _elem.CanReach;

    internal override bool IsZero(GoSlice<T> value) => value.Array is null;

    internal override IObject Encode(Encoder e, GoSlice<T> value, bool asValue)
    {
        if (value.Array is null)
        {
            return asValue ? new Slice() : Boxes.Nil;
        }
        var s = new Slice { Capacity = (ulong)value.Capacity, Length = (ulong)value.Length };
        if (value.Length < value.Capacity)
        {
            // Go's arrayFromSlice clears the unused capacity of the live
            // slice before it saves the array.
            e.ClearSpare(value.Array, value.Offset, value.Length);
        }
        if (value.Offset != 0)
        {
            e.ResolveSliceView(value.Array, value.Offset, _elem.GoType, _array, s.Ref);
            return s;
        }
        e.Resolve(value.Array, _array, s.Ref);
        return s;
    }

    internal override void Decode(Decoder d, ObjectDecodeState ods, ref GoSlice<T> target, IObject encoded)
    {
        switch (encoded)
        {
            case Nil:
                break;
            case Slice s:
                if (s.Ref.Root == 0)
                {
                    return;
                }
                if (s.Length > s.Capacity || s.Capacity > (ulong)System.Array.MaxLength)
                {
                    State.Failf($"invalid slice length {s.Length} capacity {s.Capacity}");
                }
                object v = d.Register(s.Ref, _array, s.Capacity);
                if (v is not T[] arr || arr.Length != (int)s.Capacity)
                {
                    State.Failf($"slice of {s.Capacity} elements refers to an incompatible object");
                    return;
                }
                target = new GoSlice<T>(arr, (int)s.Length);
                break;
            default:
                WrongKind(encoded, "slice");
                break;
        }
    }

    internal override ITypeSpec FindType(Encoder e) => new TypeSpecSlice { Type = _elem.FindType(e) };

    internal override void Walk(GoSlice<T> value, Walker w)
    {
        if (value.Array is not null && _elem.CanReach)
        {
            w.Reach(value.Array, _array);
        }
    }

    internal override string GoKind => "slice";

    private GoType? _goType;

    public override GoType GoType => _goType ??= GoType.SliceOf(_elem.GoType);

    internal override void GraphEncode(GraphEncoder e, GoSlice<T> value) => e.EncodeSlice(value.Array, (ulong)value.Offset, (ulong)value.Length, _elem.GoType, _array);

    internal override void GraphDecode(GraphDecoder d, ref GoSlice<T> target)
    {
        T[]? arr = target.Array;
        d.DecodeSlice(_elem.GoType, ref arr, _array, true, out ulong offset, out ulong length);
        target = arr is null ? default : new GoSlice<T>(arr, (int)offset, (int)length);
    }
}
