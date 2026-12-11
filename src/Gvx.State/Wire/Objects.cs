// Port of pkg/state/wire/wire.go: the wire object model and its encoding.
//
// Go names are kept, so String, Array, and Type shadow the System types
// inside this namespace. Scalar objects are readonly structs and box when
// stored as IObject, as Go boxes them into its Object interface. Composite
// objects are classes, matching Go's pointer receivers.

namespace Gvx.State.Wire;

/// <summary>A wire object (wire.Object). Only this assembly implements it.</summary>
public interface IObject
{
    /// <summary>The wire tag that precedes the payload.</summary>
    internal ulong Tag { get; }

    /// <summary>Writes the payload without its tag (Object.save).</summary>
    internal void SavePayload(Writer w);
}

/// <summary>A reference traversal step (wire.Dot): <see cref="Index"/> or <see cref="FieldName"/>.</summary>
public interface IDot
{
}

/// <summary>A type dereference (wire.TypeSpec).</summary>
public interface ITypeSpec
{
}

/// <summary>Wire tags of objects. Part of the wire format; never reorder.</summary>
internal static class Tags
{
    public const ulong Bool = 0;
    public const ulong Int = 1;
    public const ulong Uint = 2;
    public const ulong Float32 = 3;
    public const ulong Float64 = 4;
    public const ulong Nil = 5;
    public const ulong Ref = 6;
    public const ulong String = 7;
    public const ulong Slice = 8;
    public const ulong Array = 9;
    public const ulong Map = 10;
    public const ulong Struct = 11;
    public const ulong NoObjects = 12;
    public const ulong MultipleObjects = 13;
    public const ulong Interface = 14;
    public const ulong Complex64 = 15;
    public const ulong Complex128 = 16;
    public const ulong Type = 17;

    // TypeSpec tags have their own namespace.
    public const ulong TypeSpecTypeID = 0;
    public const ulong TypeSpecPointer = 1;
    public const ulong TypeSpecArray = 2;
    public const ulong TypeSpecSlice = 3;
    public const ulong TypeSpecMap = 4;
    public const ulong TypeSpecNil = 5;
}

/// <summary>A boolean (wire.Bool). Encoded as Uint 1 or 0; any value other than 1 loads as false.</summary>
public readonly record struct Bool(bool Value) : IObject
{
    ulong IObject.Tag => Tags.Bool;

    void IObject.SavePayload(Writer w) => w.WriteUint(Value ? 1UL : 0UL);
}

/// <summary>A signed integer (wire.Int), zigzag varint encoded.</summary>
public readonly record struct Int(long Value) : IObject
{
    ulong IObject.Tag => Tags.Int;

    void IObject.SavePayload(Writer w) => w.WriteInt(Value);
}

/// <summary>An unsigned integer (wire.Uint), varint encoded.</summary>
public readonly record struct Uint(ulong Value) : IObject
{
    ulong IObject.Tag => Tags.Uint;

    void IObject.SavePayload(Writer w) => w.WriteUint(Value);
}

/// <summary>A 32-bit float (wire.Float32), encoded as the Uint of its bits.</summary>
public readonly record struct Float32(float Value) : IObject
{
    ulong IObject.Tag => Tags.Float32;

    void IObject.SavePayload(Writer w) => w.WriteUint(BitConverter.SingleToUInt32Bits(Value));
}

/// <summary>A 64-bit float (wire.Float64), encoded as the Uint of its bits.</summary>
public readonly record struct Float64(double Value) : IObject
{
    ulong IObject.Tag => Tags.Float64;

    void IObject.SavePayload(Writer w) => w.WriteUint(BitConverter.DoubleToUInt64Bits(Value));
}

/// <summary>A 64-bit complex number (wire.Complex64).</summary>
public readonly record struct Complex64(float Real, float Imag) : IObject
{
    ulong IObject.Tag => Tags.Complex64;

    void IObject.SavePayload(Writer w)
    {
        w.WriteUint(BitConverter.SingleToUInt32Bits(Real));
        w.WriteUint(BitConverter.SingleToUInt32Bits(Imag));
    }
}

/// <summary>A 128-bit complex number (wire.Complex128).</summary>
public readonly record struct Complex128(double Real, double Imag) : IObject
{
    ulong IObject.Tag => Tags.Complex128;

    void IObject.SavePayload(Writer w)
    {
        w.WriteUint(BitConverter.DoubleToUInt64Bits(Real));
        w.WriteUint(BitConverter.DoubleToUInt64Bits(Imag));
    }
}

/// <summary>A primitive zero value of any type (wire.Nil). It has no payload.</summary>
public readonly record struct Nil : IObject
{
    ulong IObject.Tag => Tags.Nil;

    void IObject.SavePayload(Writer w)
    {
    }
}

/// <summary>A byte string (wire.String): a Uint length, then the bytes.</summary>
public readonly record struct String(ByteString Value) : IObject
{
    ulong IObject.Tag => Tags.String;

    void IObject.SavePayload(Writer w)
    {
        w.WriteUint((ulong)Value.Length);
        w.WriteBytes(Value.Span);
    }
}

/// <summary>A reference resolution by index (wire.Index).</summary>
public readonly record struct Index(uint Value) : IDot;

/// <summary>A reference resolution by field name (wire.FieldName).</summary>
public readonly record struct FieldName(ByteString Value) : IDot;

/// <summary>A reference to an object (wire.Ref).</summary>
public sealed class Ref : IObject
{
    /// <summary>The root object.</summary>
    public ulong Root;

    /// <summary>The traversals from the root, stored in reverse order.</summary>
    public IDot[] Dots = [];

    /// <summary>The root object's base type. Non-null exactly when Dots is not empty.</summary>
    public ITypeSpec? Type;

    ulong IObject.Tag => Tags.Ref;

    void IObject.SavePayload(Writer w) => Save(w);

    internal void Save(Writer w)
    {
        w.WriteUint(Root);
        w.WriteUint((ulong)Dots.Length);
        foreach (IDot d in Dots)
        {
            // Index values are non-negative; field names write their
            // negated length, then their bytes. An empty name writes 0 and
            // so loads as Index 0, as in Go.
            switch (d)
            {
                case Index x:
                    w.WriteInt(x.Value);
                    break;
                case FieldName x:
                    w.WriteInt(-(long)x.Value.Length);
                    w.WriteBytes(x.Value.Span);
                    break;
                default:
                    throw new WireException("unknown dot implementation");
            }
        }
        if (Dots.Length != 0)
        {
            Wire.SaveTypeSpec(w, Type);
        }
    }
}

/// <summary>A slice value (wire.Slice).</summary>
public sealed class Slice : IObject
{
    public ulong Length;
    public ulong Capacity;
    public Ref Ref = new();

    ulong IObject.Tag => Tags.Slice;

    void IObject.SavePayload(Writer w)
    {
        w.WriteUint(Length);
        w.WriteUint(Capacity);
        Ref.Save(w);
    }
}

/// <summary>
/// A homogeneous array value (wire.Array). Only the first element carries a
/// tag; later elements write their payload alone, so a heterogeneous array
/// does not load back as written (as in Go).
/// </summary>
public sealed class Array : IObject
{
    public IObject[] Contents = [];

    ulong IObject.Tag => Tags.Array;

    void IObject.SavePayload(Writer w)
    {
        IObject[] c = Contents;
        w.WriteUint((ulong)c.Length);
        if (c.Length == 0)
        {
            return;
        }
        Wire.Save(w, c[0]);
        for (int i = 1; i < c.Length; i++)
        {
            c[i].SavePayload(w);
        }
    }
}

/// <summary>A map value (wire.Map). Keys and values are each homogeneous, like <see cref="Array"/>.</summary>
public sealed class Map : IObject
{
    public IObject[] Keys = [];
    public IObject[] Values = [];

    ulong IObject.Tag => Tags.Map;

    void IObject.SavePayload(Writer w)
    {
        IObject[] k = Keys, v = Values;
        if (k.Length != v.Length)
        {
            throw WireException.MismatchedMap(k.Length, v.Length);
        }
        w.WriteUint((ulong)k.Length);
        if (k.Length == 0)
        {
            return;
        }
        Wire.Save(w, k[0]);
        Wire.Save(w, v[0]);
        for (int i = 1; i < k.Length; i++)
        {
            k[i].SavePayload(w);
            v[i].SavePayload(w);
        }
    }
}

/// <summary>A concrete type ID (wire.TypeID).</summary>
public readonly record struct TypeID(ulong Value) : ITypeSpec;

/// <summary>A pointer type (wire.TypeSpecPointer).</summary>
public sealed class TypeSpecPointer : ITypeSpec
{
    public ITypeSpec? Type;
}

/// <summary>An array type (wire.TypeSpecArray).</summary>
public sealed class TypeSpecArray : ITypeSpec
{
    public ulong Count;
    public ITypeSpec? Type;
}

/// <summary>A slice type (wire.TypeSpecSlice).</summary>
public sealed class TypeSpecSlice : ITypeSpec
{
    public ITypeSpec? Type;
}

/// <summary>A map type (wire.TypeSpecMap).</summary>
public sealed class TypeSpecMap : ITypeSpec
{
    public ITypeSpec? Key;
    public ITypeSpec? Value;
}

/// <summary>An empty type (wire.TypeSpecNil).</summary>
public readonly record struct TypeSpecNil : ITypeSpec;

/// <summary>An interface value (wire.Interface).</summary>
public sealed class Interface : IObject
{
    public ITypeSpec? Type;
    public IObject? Value;

    ulong IObject.Tag => Tags.Interface;

    void IObject.SavePayload(Writer w)
    {
        Wire.SaveTypeSpec(w, Type);
        Wire.Save(w, Value);
    }
}

/// <summary>Type information (wire.Type): a name and field names.</summary>
public sealed class Type : IObject
{
    public ByteString Name;
    public ByteString[] Fields = [];

    ulong IObject.Tag => Tags.Type;

    void IObject.SavePayload(Writer w)
    {
        w.WriteUint((ulong)Name.Length);
        w.WriteBytes(Name.Span);
        w.WriteUint((ulong)Fields.Length);
        foreach (ByteString f in Fields)
        {
            w.WriteUint((ulong)f.Length);
            w.WriteBytes(f.Span);
        }
    }
}

/// <summary>The field list of a struct with no fields (noObjects).</summary>
internal readonly struct NoObjects : IObject
{
    /// <summary>The boxed value stored in struct slots.</summary>
    public static readonly IObject Boxed = new NoObjects();

    ulong IObject.Tag => Tags.NoObjects;

    void IObject.SavePayload(Writer w)
    {
    }
}

/// <summary>The field list of a struct with two or more fields (multipleObjects).</summary>
internal sealed class MultipleObjects(IObject?[] items) : IObject
{
    public readonly IObject?[] Items = items;

    ulong IObject.Tag => Tags.MultipleObjects;

    void IObject.SavePayload(Writer w)
    {
        w.WriteUint((ulong)Items.Length);
        foreach (IObject? o in Items)
        {
            Wire.Save(w, o);
        }
    }
}

/// <summary>A basic composite value (wire.Struct): a type ID and its fields.</summary>
public sealed class Struct : IObject
{
    /// <summary>The type ID.</summary>
    public ulong TypeID;

    // Go keeps one Object: noObjects, *multipleObjects, or the single field.
    // The port stores two or more fields as a bare array in _many, which
    // saves the multipleObjects allocation; the encoding is the same.
    private IObject? _fields;
    private IObject?[]? _many;

    public Struct()
    {
    }

    internal Struct(ulong typeID, IObject? fields)
    {
        TypeID = typeID;
        if (fields is MultipleObjects m)
        {
            _many = m.Items;
        }
        else
        {
            _fields = fields;
        }
    }

    internal Struct(ulong typeID, IObject?[] many)
    {
        TypeID = typeID;
        _many = many;
    }

    /// <summary>The raw field slot, for tests and dumps.</summary>
    internal IObject? FieldsObject => _many is not null ? new MultipleObjects(_many) : _fields;

    /// <summary>
    /// Allocates the given number of fields. Call it before Field and Save.
    /// One slot leaves the struct as it is, as in Go.
    /// </summary>
    public void Alloc(int slots)
    {
        if (slots == 0)
        {
            _many = null;
            _fields = NoObjects.Boxed;
        }
        else if (slots > 1)
        {
            _many = new IObject?[slots];
        }
        else if (slots < 0)
        {
            throw new WireException($"Alloc called with negative slots {slots}?");
        }
    }

    /// <summary>
    /// Returns a reference to field slot i. A struct with one slot returns
    /// that slot for any i, as in Go.
    /// </summary>
    public ref IObject? Field(int i)
    {
        if (_many is not null)
        {
            return ref _many[i];
        }
        if (_fields is NoObjects)
        {
            throw new WireException("Field called inappropriately, wrong Alloc?");
        }
        return ref _fields;
    }

    /// <summary>Returns the number of fields.</summary>
    public int Fields() => _many is not null ? _many.Length : _fields is NoObjects ? 0 : 1;

    ulong IObject.Tag => Tags.Struct;

    void IObject.SavePayload(Writer w)
    {
        w.WriteUint(TypeID);
        if (_many is null)
        {
            Wire.Save(w, _fields);
            return;
        }
        // Wire.Save of *multipleObjects.
        w.Enter();
        try
        {
            w.WriteUint(Tags.MultipleObjects);
            w.WriteUint((ulong)_many.Length);
            foreach (IObject? o in _many)
            {
                Wire.Save(w, o);
            }
        }
        finally
        {
            w.Exit();
        }
    }
}
