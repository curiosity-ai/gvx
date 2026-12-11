// Per-type encoding and decoding: the type switches of encodeObject and
// decodeObject in pkg/state/encode.go and decode.go, split by C# type.
//
// Generated code holds one codec per field type. Fields encode with
// encodeDefault (primitive zero values become wire.Nil); array elements,
// map entries, and interface values encode as values.

using System.Numerics;
using Gvx.State.Wire;
using WArray = Gvx.State.Wire.Array;
using WString = Gvx.State.Wire.String;

namespace Gvx.State;

/// <summary>How a codec's zero values encode in encodeDefault (isPrimitiveZero).</summary>
internal enum ZeroKind
{
    /// <summary>Never wire.Nil: structs.</summary>
    Never,

    /// <summary>wire.Nil when the value is zero.</summary>
    Zero,
}

/// <summary>Encodes and decodes values of the C# type T.</summary>
public abstract class Codec<T>
{
    /// <summary>Whether zero values may encode as wire.Nil.</summary>
    internal virtual ZeroKind ZeroKind => ZeroKind.Zero;

    /// <summary>Reports whether value is the Go zero value (floats: positive zero only).</summary>
    internal abstract bool IsZero(T value);

    /// <summary>encodeObject with encodeDefault (asValue false) or encodeAsValue.</summary>
    internal abstract IObject Encode(Encoder e, T value, bool asValue);

    /// <summary>decodeObject into target.</summary>
    internal abstract void Decode(Decoder d, ObjectDecodeState ods, ref T target, IObject encoded);

    /// <summary>findType of T.</summary>
    internal abstract ITypeSpec FindType(Encoder e);

    /// <summary>Visits the references in value; see <see cref="Walker"/>.</summary>
    internal virtual void Walk(T value, Walker w)
    {
    }

    /// <summary>Whether values can refer to other objects, so walks must visit them.</summary>
    internal virtual bool CanReach => false;

    /// <summary>A new element for arrays of T: inline structs are allocated.</summary>
    internal virtual T NewElement() => default!;

    /// <summary>The Go kind name, for reflect panic text.</summary>
    internal virtual string GoKind => typeof(T).Name;

    /// <summary>Applies encodeDefault's zero check.</summary>
    private protected bool EncodeAsNil(T value, bool asValue) => !asValue && ZeroKind == ZeroKind.Zero && IsZero(value);

    private protected static void WrongKind(IObject encoded, string kind) =>
        State.Failf($"unknown object {WireText.Of(encoded)} for {GoText.Quote(kind)}");

    /// <summary>The Go type of values (reflect.Type of the field).</summary>
    public abstract GoType GoType { get; }

    /// <summary>encodeValue for the graph engine.</summary>
    internal virtual void GraphEncode(GraphEncoder e, T value) =>
        throw new NotSupportedException($"the graph engine cannot save {GoType}");

    /// <summary>Encodes plain data as its memory representation (pod structs and arrays).</summary>
    internal virtual void GraphEncodeRaw(GraphEncoder e, T value) => GraphEncode(e, value);

    /// <summary>decodeValue for the graph engine.</summary>
    internal virtual void GraphDecode(GraphDecoder d, ref T target) =>
        throw new NotSupportedException($"the graph engine cannot load {GoType}");

    /// <summary>Decodes plain data from its memory representation.</summary>
    internal virtual void GraphDecodeRaw(GraphDecoder d, ref T target) => GraphDecode(d, ref target);

    /// <summary>Prints a value for PrintGraph.</summary>
    internal virtual void GraphPrint(GraphPrinter p, T value, int depth) => p.Write("(" + GoType + ")");
}

/// <summary>Codecs of the predeclared types.</summary>
public static class Codecs
{
    public static readonly Codec<bool> Bool = new BoolCodec();
    public static readonly Codec<long> Int = new IntCodec<long>("int");
    public static readonly Codec<sbyte> Int8 = new IntCodec<sbyte>("int8");
    public static readonly Codec<short> Int16 = new IntCodec<short>("int16");
    public static readonly Codec<int> Int32 = new IntCodec<int>("int32");
    public static readonly Codec<long> Int64 = new IntCodec<long>("int64");
    public static readonly Codec<ulong> Uint = new UintCodec<ulong>("uint");
    public static readonly Codec<byte> Uint8 = new UintCodec<byte>("uint8");
    public static readonly Codec<ushort> Uint16 = new UintCodec<ushort>("uint16");
    public static readonly Codec<uint> Uint32 = new UintCodec<uint>("uint32");
    public static readonly Codec<ulong> Uint64 = new UintCodec<ulong>("uint64");
    public static readonly Codec<ulong> Uintptr = new UintCodec<ulong>("uintptr");
    public static readonly Codec<float> Float32 = new Float32Codec();
    public static readonly Codec<double> Float64 = new Float64Codec();
    public static readonly Codec<Complex64> Complex64 = new Complex64Codec();
    public static readonly Codec<Complex> Complex128 = new Complex128Codec();
    public static readonly Codec<ByteString> String = new StringCodec();
    public static readonly Codec<GoInt> GoInt = new MappedCodec<GoInt, long>(Int, v => v.Value, v => new GoInt(v));
    public static readonly Codec<GoUint> GoUint = new MappedCodec<GoUint, ulong>(Uint, v => v.Value, v => new GoUint(v));
    public static readonly Codec<GoUintptr> GoUintptr = new MappedCodec<GoUintptr, ulong>(Uintptr, v => v.Value, v => new GoUintptr(v));
    public static readonly Codec<GoEmpty> Empty = new EmptyCodec();
}

internal sealed class BoolCodec : Codec<bool>
{
    internal override bool IsZero(bool value) => !value;

    internal override IObject Encode(Encoder e, bool value, bool asValue) => EncodeAsNil(value, asValue) ? Boxes.Nil : Boxes.Bool(value);

    internal override void Decode(Decoder d, ObjectDecodeState ods, ref bool target, IObject encoded)
    {
        switch (encoded)
        {
            case Nil:
                break;
            case Bool b:
                target = b.Value;
                break;
            default:
                Mismatch(encoded, "bool");
                break;
        }
    }

    internal static void Mismatch(IObject encoded, string kind)
    {
        string method = encoded switch
        {
            Bool => "SetBool",
            Int => "SetInt",
            Uint => "SetUint",
            Float32 or Float64 => "SetFloat",
            Complex64 or Complex128 => "SetComplex",
            WString => "SetString",
            _ => "",
        };
        if (method.Length > 0)
        {
            State.Failf($"reflect: call of reflect.Value.{method} on {kind} Value");
        }
        State.Failf($"unknown object {WireText.Of(encoded)} for {GoText.Quote(kind)}");
    }

    internal override ITypeSpec FindType(Encoder e) => e.FindPrimitive("bool");

    internal override string GoKind => "bool";

    public override GoType GoType => GoType.Bool;

    internal override void GraphEncode(GraphEncoder e, bool value) => e.Out.Byte(value ? (byte)1 : (byte)0);

    internal override void GraphDecode(GraphDecoder d, ref bool target)
    {
        byte v = d.In.Byte();
        if (v > 1)
        {
            State.Failf($"invalid bool {v}");
        }
        if (v != 0 || !d.KeepZero)
        {
            target = v != 0;
        }
    }

    internal override void GraphPrint(GraphPrinter p, bool value, int depth) => p.Write(value ? "true" : "false");
}

internal sealed class IntCodec<T>(string kind) : Codec<T> where T : struct, IBinaryInteger<T>, ISignedNumber<T>
{
    internal override bool IsZero(T value) => T.IsZero(value);

    internal override IObject Encode(Encoder e, T value, bool asValue) =>
        EncodeAsNil(value, asValue) ? Boxes.Nil : Boxes.Int(long.CreateTruncating(value));

    internal override void Decode(Decoder d, ObjectDecodeState ods, ref T target, IObject encoded)
    {
        switch (encoded)
        {
            case Nil:
                break;
            case Int x:
                T t = T.CreateTruncating(x.Value);
                if (long.CreateTruncating(t) != x.Value)
                {
                    State.Failf($"signed integer truncated from {x.Value} to {long.CreateTruncating(t)}");
                }
                target = t;
                break;
            default:
                BoolCodec.Mismatch(encoded, kind);
                break;
        }
    }

    internal override ITypeSpec FindType(Encoder e) => e.FindPrimitive(kind);

    internal override string GoKind => kind;

    private readonly GoType _goType = GoType.ByName(kind);
    private static readonly int s_size = T.Zero.GetByteCount();

    public override GoType GoType => _goType;

    internal override void GraphEncode(GraphEncoder e, T value)
    {
        if (s_size == 1)
        {
            e.Out.Byte(byte.CreateTruncating(value));
            return;
        }
        e.Out.Varint(long.CreateTruncating(value));
    }

    internal override void GraphEncodeRaw(GraphEncoder e, T value) => e.Out.Raw(ulong.CreateTruncating(value), s_size);

    internal override void GraphDecode(GraphDecoder d, ref T target)
    {
        if (s_size == 1)
        {
            byte b = d.In.Byte();
            if (b != 0 || !d.KeepZero)
            {
                target = T.CreateTruncating((sbyte)b);
            }
            return;
        }
        long v = d.In.Varint();
        T t = T.CreateTruncating(v);
        if (long.CreateTruncating(t) != v)
        {
            State.Failf($"signed integer {v} overflows {kind}");
        }
        if (v != 0 || !d.KeepZero)
        {
            target = t;
        }
    }

    internal override void GraphDecodeRaw(GraphDecoder d, ref T target)
    {
        T v = T.CreateTruncating(d.In.Raw(s_size));
        if (!T.IsZero(v) || !d.KeepZero)
        {
            target = v;
        }
    }

    internal override void GraphPrint(GraphPrinter p, T value, int depth) =>
        p.Write(long.CreateTruncating(value).ToString(System.Globalization.CultureInfo.InvariantCulture));
}

internal sealed class UintCodec<T>(string kind) : Codec<T> where T : struct, IBinaryInteger<T>, IUnsignedNumber<T>
{
    internal override bool IsZero(T value) => T.IsZero(value);

    internal override IObject Encode(Encoder e, T value, bool asValue) =>
        EncodeAsNil(value, asValue) ? Boxes.Nil : Boxes.Uint(ulong.CreateTruncating(value));

    internal override void Decode(Decoder d, ObjectDecodeState ods, ref T target, IObject encoded)
    {
        switch (encoded)
        {
            case Nil:
                break;
            case Uint x:
                T t = T.CreateTruncating(x.Value);
                if (ulong.CreateTruncating(t) != x.Value)
                {
                    State.Failf($"unsigned integer truncated from {x.Value} to {ulong.CreateTruncating(t)}");
                }
                target = t;
                break;
            default:
                BoolCodec.Mismatch(encoded, kind);
                break;
        }
    }

    internal override ITypeSpec FindType(Encoder e) => e.FindPrimitive(kind);

    internal override string GoKind => kind;

    private readonly GoType _goType = GoType.ByName(kind);
    private static readonly int s_size = T.Zero.GetByteCount();

    public override GoType GoType => _goType;

    internal override void GraphEncode(GraphEncoder e, T value)
    {
        if (s_size == 1)
        {
            e.Out.Byte(byte.CreateTruncating(value));
            return;
        }
        e.Out.Uvarint(ulong.CreateTruncating(value));
    }

    internal override void GraphEncodeRaw(GraphEncoder e, T value) => e.Out.Raw(ulong.CreateTruncating(value), s_size);

    internal override void GraphDecode(GraphDecoder d, ref T target)
    {
        if (s_size == 1)
        {
            byte b = d.In.Byte();
            if (b != 0 || !d.KeepZero)
            {
                target = T.CreateTruncating(b);
            }
            return;
        }
        ulong v = d.In.Uvarint();
        T t = T.CreateTruncating(v);
        if (ulong.CreateTruncating(t) != v)
        {
            State.Failf($"unsigned integer {v} overflows {kind}");
        }
        if (v != 0 || !d.KeepZero)
        {
            target = t;
        }
    }

    internal override void GraphDecodeRaw(GraphDecoder d, ref T target)
    {
        T v = T.CreateTruncating(d.In.Raw(s_size));
        if (!T.IsZero(v) || !d.KeepZero)
        {
            target = v;
        }
    }

    internal override void GraphPrint(GraphPrinter p, T value, int depth) =>
        p.Write(ulong.CreateTruncating(value).ToString(System.Globalization.CultureInfo.InvariantCulture) + "u");
}

internal sealed class Float32Codec : Codec<float>
{
    internal override bool IsZero(float value) => BitConverter.SingleToUInt32Bits(value) == 0;

    internal override IObject Encode(Encoder e, float value, bool asValue) => EncodeAsNil(value, asValue) ? Boxes.Nil : new Float32(value);

    internal override void Decode(Decoder d, ObjectDecodeState ods, ref float target, IObject encoded)
    {
        switch (encoded)
        {
            case Nil:
                break;
            case Float32 x:
                target = x.Value;
                break;
            case Float64 x:
                target = (float)x.Value;
                break;
            default:
                BoolCodec.Mismatch(encoded, "float32");
                break;
        }
    }

    internal override ITypeSpec FindType(Encoder e) => e.FindPrimitive("float32");

    internal override string GoKind => "float32";

    public override GoType GoType => GoType.Float32;

    internal override void GraphEncode(GraphEncoder e, float value) => e.Out.Uint32(BitConverter.SingleToUInt32Bits(value));

    internal override void GraphDecode(GraphDecoder d, ref float target)
    {
        uint v = d.In.Uint32();
        if (v != 0 || !d.KeepZero)
        {
            target = BitConverter.UInt32BitsToSingle(v);
        }
    }

    internal override void GraphPrint(GraphPrinter p, float value, int depth) => p.Write(GoText.FormatFloatV(value));
}

internal sealed class Float64Codec : Codec<double>
{
    internal override bool IsZero(double value) => BitConverter.DoubleToUInt64Bits(value) == 0;

    internal override IObject Encode(Encoder e, double value, bool asValue) => EncodeAsNil(value, asValue) ? Boxes.Nil : new Float64(value);

    internal override void Decode(Decoder d, ObjectDecodeState ods, ref double target, IObject encoded)
    {
        switch (encoded)
        {
            case Nil:
                break;
            case Float64 x:
                target = x.Value;
                break;
            case Float32 x:
                target = x.Value;
                break;
            default:
                BoolCodec.Mismatch(encoded, "float64");
                break;
        }
    }

    internal override ITypeSpec FindType(Encoder e) => e.FindPrimitive("float64");

    internal override string GoKind => "float64";

    public override GoType GoType => GoType.Float64;

    internal override void GraphEncode(GraphEncoder e, double value) => e.Out.Uint64(BitConverter.DoubleToUInt64Bits(value));

    internal override void GraphDecode(GraphDecoder d, ref double target)
    {
        ulong v = d.In.Uint64();
        if (v != 0 || !d.KeepZero)
        {
            target = BitConverter.UInt64BitsToDouble(v);
        }
    }

    internal override void GraphPrint(GraphPrinter p, double value, int depth) => p.Write(GoText.FormatFloatV(value));
}

internal sealed class Complex64Codec : Codec<Complex64>
{
    internal override bool IsZero(Complex64 value) =>
        BitConverter.SingleToUInt32Bits(value.Real) == 0 && BitConverter.SingleToUInt32Bits(value.Imag) == 0;

    internal override IObject Encode(Encoder e, Complex64 value, bool asValue) => EncodeAsNil(value, asValue) ? Boxes.Nil : value;

    internal override void Decode(Decoder d, ObjectDecodeState ods, ref Complex64 target, IObject encoded)
    {
        switch (encoded)
        {
            case Nil:
                break;
            case Complex64 x:
                target = x;
                break;
            default:
                BoolCodec.Mismatch(encoded, "complex64");
                break;
        }
    }

    internal override ITypeSpec FindType(Encoder e) => e.FindPrimitive("complex64");

    internal override string GoKind => "complex64";

    public override GoType GoType => GoType.Complex64;

    internal override void GraphEncode(GraphEncoder e, Complex64 value)
    {
        e.Out.Uint32(BitConverter.SingleToUInt32Bits(value.Real));
        e.Out.Uint32(BitConverter.SingleToUInt32Bits(value.Imag));
    }

    internal override void GraphDecode(GraphDecoder d, ref Complex64 target)
    {
        ReadOnlySpan<byte> b = d.In.Next(8);
        ulong bits = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(b);
        if (!d.KeepZero || bits != 0)
        {
            target = new Complex64(
                BitConverter.UInt32BitsToSingle(System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(b)),
                BitConverter.UInt32BitsToSingle(System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(b[4..])));
        }
    }

    internal override void GraphPrint(GraphPrinter p, Complex64 value, int depth) => p.Write(GoText.FormatComplex(new Complex(value.Real, value.Imag)));
}

internal sealed class Complex128Codec : Codec<Complex>
{
    internal override bool IsZero(Complex value) =>
        BitConverter.DoubleToUInt64Bits(value.Real) == 0 && BitConverter.DoubleToUInt64Bits(value.Imaginary) == 0;

    internal override IObject Encode(Encoder e, Complex value, bool asValue) =>
        EncodeAsNil(value, asValue) ? Boxes.Nil : new Complex128(value.Real, value.Imaginary);

    internal override void Decode(Decoder d, ObjectDecodeState ods, ref Complex target, IObject encoded)
    {
        switch (encoded)
        {
            case Nil:
                break;
            case Complex128 x:
                target = new Complex(x.Real, x.Imag);
                break;
            default:
                BoolCodec.Mismatch(encoded, "complex128");
                break;
        }
    }

    internal override ITypeSpec FindType(Encoder e) => e.FindPrimitive("complex128");

    internal override string GoKind => "complex128";

    public override GoType GoType => GoType.Complex128;

    internal override void GraphEncode(GraphEncoder e, Complex value)
    {
        e.Out.Uint64(BitConverter.DoubleToUInt64Bits(value.Real));
        e.Out.Uint64(BitConverter.DoubleToUInt64Bits(value.Imaginary));
    }

    internal override void GraphDecode(GraphDecoder d, ref Complex target)
    {
        ReadOnlySpan<byte> b = d.In.Next(16);
        ulong re = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(b);
        ulong im = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(b[8..]);
        if (!d.KeepZero || (re | im) != 0)
        {
            target = new Complex(BitConverter.UInt64BitsToDouble(re), BitConverter.UInt64BitsToDouble(im));
        }
    }

    internal override void GraphPrint(GraphPrinter p, Complex value, int depth) => p.Write(GoText.FormatComplex(value));
}

internal sealed class StringCodec : Codec<ByteString>
{
    internal override bool IsZero(ByteString value) => value.IsEmpty;

    internal override IObject Encode(Encoder e, ByteString value, bool asValue) => EncodeAsNil(value, asValue) ? Boxes.Nil : new WString(value);

    internal override void Decode(Decoder d, ObjectDecodeState ods, ref ByteString target, IObject encoded)
    {
        switch (encoded)
        {
            case Nil:
                break;
            case WString x:
                target = x.Value;
                break;
            default:
                BoolCodec.Mismatch(encoded, "string");
                break;
        }
    }

    internal override ITypeSpec FindType(Encoder e) => e.FindPrimitive("string");

    internal override string GoKind => "string";

    public override GoType GoType => GoType.String;

    internal override void GraphEncode(GraphEncoder e, ByteString value) => e.Out.String(value.Span);

    internal override void GraphDecode(GraphDecoder d, ref ByteString target)
    {
        int n = d.In.ByteLength();
        if (n != 0)
        {
            target = new ByteString(d.In.Next(n));
        }
        else if (!d.KeepZero)
        {
            target = ByteString.Empty;
        }
    }

    internal override void GraphPrint(GraphPrinter p, ByteString value, int depth) => p.Text(GoText.Quote(value.Span));
}

/// <summary>A wrapper type that encodes as its underlying value (GoInt and friends).</summary>
internal sealed class MappedCodec<T, TBase>(Codec<TBase> inner, Func<T, TBase> unwrap, Func<TBase, T> wrap) : Codec<T>
{
    internal override bool CanReach => inner.CanReach;

    internal override bool IsZero(T value) => inner.IsZero(unwrap(value));

    internal override IObject Encode(Encoder e, T value, bool asValue) => inner.Encode(e, unwrap(value), asValue);

    internal override void Decode(Decoder d, ObjectDecodeState ods, ref T target, IObject encoded)
    {
        TBase v = unwrap(target);
        inner.Decode(d, ods, ref v, encoded);
        target = wrap(v);
    }

    internal override ITypeSpec FindType(Encoder e) => inner.FindType(e);

    internal override string GoKind => inner.GoKind;

    public override GoType GoType => inner.GoType;

    internal override void GraphEncode(GraphEncoder e, T value) => inner.GraphEncode(e, unwrap(value));

    internal override void GraphEncodeRaw(GraphEncoder e, T value) => inner.GraphEncodeRaw(e, unwrap(value));

    internal override void GraphDecode(GraphDecoder d, ref T target)
    {
        TBase v = unwrap(target);
        inner.GraphDecode(d, ref v);
        target = wrap(v);
    }

    internal override void GraphDecodeRaw(GraphDecoder d, ref T target)
    {
        TBase v = unwrap(target);
        inner.GraphDecodeRaw(d, ref v);
        target = wrap(v);
    }

    internal override void GraphPrint(GraphPrinter p, T value, int depth) => inner.GraphPrint(p, unwrap(value), depth);
}

/// <summary>A field of savable class type: a Go pointer *T.</summary>
public sealed class RefCodec<T> : Codec<T?> where T : class, IStateClass<T>
{
    internal override bool CanReach => true;

    public static readonly RefCodec<T> Instance = new();

    internal override bool IsZero(T? value) => value is null;

    internal override IObject Encode(Encoder e, T? value, bool asValue)
    {
        if (value is null)
        {
            // A nil pointer in a value context is a reference to object 0.
            return asValue ? new Ref() : Boxes.Nil;
        }
        var r = new Ref();
        e.Resolve(value, ((ClassStateType<T>)T.StateType).ObjectCodec, r);
        return r;
    }

    internal override void Decode(Decoder d, ObjectDecodeState ods, ref T? target, IObject encoded)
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
                object v = d.Register(r, ((ClassStateType<T>)T.StateType).ObjectCodec, 0);
                if (v is not T t)
                {
                    State.Failf($"reference to {v.GetType().Name} is not a {T.StateType.GoTypeString}");
                    return;
                }
                target = t;
                break;
            default:
                WrongKind(encoded, "*" + T.StateType.GoTypeString);
                break;
        }
    }

    internal override ITypeSpec FindType(Encoder e) => new TypeSpecPointer { Type = e.FindType(T.StateType) };

    internal override void Walk(T? value, Walker w)
    {
        if (value is not null)
        {
            w.Reach(value, _objCodec ??= Type.ObjectCodec);
        }
    }

    internal override string GoKind => "ptr";

    private GoType? _goType;

    private static ClassStateType<T> Type => (ClassStateType<T>)T.StateType;

    public override GoType GoType => _goType ??= GoType.PointerTo(T.StateType.GoType);

    private GoType? _elemTi;
    private ObjectCodec? _objCodec;

    internal override void GraphEncode(GraphEncoder e, T? value)
    {
        if (value is null)
        {
            e.Out.Byte(0);
            return;
        }
        e.EncodePointer(value, _elemTi ??= T.StateType.GoType, _objCodec ??= Type.ObjectCodec);
    }

    internal override void GraphDecode(GraphDecoder d, ref T? target)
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
        object o = d.PtrRef(_elemTi ??= T.StateType.GoType, GoType, v);
        if (o is not T t)
        {
            State.Failf($"pointer {GoType} refers to a {o.GetType().Name}");
            return;
        }
        target = t;
    }

    internal override void GraphPrint(GraphPrinter p, T? value, int depth)
    {
        if (value is null)
        {
            p.Write("nil");
            return;
        }
        p.Write(p.Ref(value, T.StateType.GoType));
    }
}

/// <summary>A field of savable class type held by value ([Inline]): a Go struct T.</summary>
public sealed class InlineCodec<T> : Codec<T> where T : class, IStateClass<T>
{
    internal override bool CanReach => true;

    public static readonly InlineCodec<T> Instance = new();

    private static ClassStateType<T> Type => (ClassStateType<T>)T.StateType;

    internal override ZeroKind ZeroKind => ZeroKind.Never;

    internal override bool IsZero(T value) => false;

    internal override IObject Encode(Encoder e, T value, bool asValue) => e.EncodeStruct(value ?? Type.Create(), Type);

    internal override void Decode(Decoder d, ObjectDecodeState ods, ref T target, IObject encoded)
    {
        switch (encoded)
        {
            case Nil:
                break;
            case Struct s:
                target ??= Type.Create();
                d.DecodeStruct(ods, Type, target, s);
                break;
            default:
                WrongKind(encoded, Type.GoTypeString);
                break;
        }
    }

    internal override ITypeSpec FindType(Encoder e) => e.FindType(Type);

    internal override T NewElement() => Type.Create();

    internal override void Walk(T value, Walker w)
    {
        if (value is not null)
        {
            w.Inline(value, Type.ObjectCodec);
        }
    }

    internal override string GoKind => "struct";

    private GoType? _ti;

    public override GoType GoType => _ti ??= T.StateType.GoType;

    internal override void GraphEncode(GraphEncoder e, T value)
    {
        value ??= Type.Create();
        GoType ti = GoType;
        if (e.TrySplice(value, ti))
        {
            return;
        }
        value.StateSave(new Sink(e, ti.Pod));
    }

    internal override void GraphDecode(GraphDecoder d, ref T target)
    {
        target ??= Type.Create();
        GoType ti = GoType;
        if (ti.Pod)
        {
            target.StateLoad(new Source(d, true));
            return;
        }
        d.DecodeClass(ti, target);
        d.LastRef = -1;
    }

    internal override void GraphPrint(GraphPrinter p, T value, int depth) => p.Struct(value, Type, depth);
}

/// <summary>A savable struct: a Go struct nothing points to.</summary>
public sealed class StructCodec<T> : Codec<T> where T : struct, IStateStruct<T>
{
    internal override bool CanReach => true;

    public static readonly StructCodec<T> Instance = new();

    internal override ZeroKind ZeroKind => ZeroKind.Never;

    internal override bool IsZero(T value) => false;

    internal override IObject Encode(Encoder e, T value, bool asValue) => e.EncodeValueStruct(ref value);

    internal override void Decode(Decoder d, ObjectDecodeState ods, ref T target, IObject encoded)
    {
        switch (encoded)
        {
            case Nil:
                break;
            case Struct s:
                d.DecodeValueStruct(ods, ref target, s);
                break;
            default:
                WrongKind(encoded, T.StateType.GoTypeString);
                break;
        }
    }

    internal override ITypeSpec FindType(Encoder e) => e.FindType(T.StateType);

    internal override void Walk(T value, Walker w) => T.StateWalk(ref value, w);

    internal override string GoKind => "struct";

    public override GoType GoType => T.StateType.GoType;

    internal override void GraphEncode(GraphEncoder e, T value) => T.StateSave(ref value, new Sink(e, T.StateType.GoType.Pod));

    internal override void GraphDecode(GraphDecoder d, ref T target)
    {
        GoType ti = T.StateType.GoType;
        if (ti.Pod)
        {
            T.StateLoad(ref target, new Source(d, true));
            return;
        }
        d.DecodeStruct(ti, ref target);
        d.LastRef = -1;
    }

    internal override void GraphPrint(GraphPrinter p, T value, int depth) => p.ValueStruct(value, (StructStateType<T>)T.StateType, depth);
}

/// <summary>An interface field (Go any or a named interface).</summary>
public sealed class InterfaceCodec<T> : Codec<T>
{
    internal override bool CanReach => true;

    public static readonly InterfaceCodec<T> Instance = new(GoType.Any);

    private readonly GoType _goType;

    /// <summary>Creates the codec of an interface field of Go type goType (any or a named interface).</summary>
    public InterfaceCodec(GoType goType) => _goType = goType;

    public override GoType GoType => _goType;

    internal override void GraphEncode(GraphEncoder e, T value) => e.EncodeInterface(value);

    internal override void GraphDecode(GraphDecoder d, ref T target)
    {
        if (!d.DecodeInterface(out object? v))
        {
            return;
        }
        if (v is null)
        {
            target = default!;
            return;
        }
        if (v is GoValue gv && typeof(T) != typeof(object))
        {
            v = gv.Value;
        }
        if (v is not T t)
        {
            State.Failf($"reflect.Set: value of type {StateRegistry.ByClrType(v.GetType())?.BoxedGoType} is not assignable to type {_goType}");
            return;
        }
        target = t;
    }

    internal override void GraphPrint(GraphPrinter p, T value, int depth) => p.Interface(value, depth);

    internal override bool IsZero(T value) => value is null;

    internal override IObject Encode(Encoder e, T value, bool asValue)
    {
        if (value is null)
        {
            return asValue ? new Interface { Type = Boxes.TypeSpecNil, Value = Boxes.Nil } : Boxes.Nil;
        }
        if (value is GoNilPointer n)
        {
            return new Interface { Type = n.Type.FindBoxedType(e), Value = new Ref() };
        }
        if (value is GoValue gv)
        {
            StateType vt = StateRegistry.ByClrType(gv.Value.GetType())!;
            var vi = new Interface { Type = e.FindType(vt) };
            vi.Value = vt.EncodeByValue(e, gv.Value);
            return vi;
        }
        StateType? st = StateRegistry.ByClrType(value.GetType());
        if (st is null)
        {
            State.Failf($"type {GoText.Quote(value.GetType().FullName ?? value.GetType().Name)} is not known");
        }
        // Go finds the type before it encodes the value.
        var i = new Interface { Type = st!.FindBoxedType(e) };
        i.Value = st.EncodeBoxed(e, value);
        return i;
    }

    internal override void Decode(Decoder d, ObjectDecodeState ods, ref T target, IObject encoded)
    {
        switch (encoded)
        {
            case Nil:
                break;
            case Interface i:
                if (i.Type is TypeSpecNil)
                {
                    return;
                }
                StateType st = d.FindInterfaceType(i.Type!);
                object? value = st.DecodeBoxed(d, ods, i.Type!, i.Value!);
                if (value is null)
                {
                    // A typed nil pointer, such as Go's (*runApp)(nil).
                    if (i.Type is TypeSpecPointer && GoNilPointer.Of(st) is T tn)
                    {
                        target = tn;
                    }
                    return;
                }
                if (i.Type is TypeID && st.RootCodec is not null && typeof(T) == typeof(object))
                {
                    // Go held a struct by value; keep that apart from pointers.
                    value = new GoValue(value);
                }
                if (value is not T t)
                {
                    State.Failf($"reflect.Set: value of type {st.GoTypeString} is not assignable to type {typeof(T).Name}");
                    return;
                }
                target = t;
                break;
            default:
                WrongKind(encoded, "interface");
                break;
        }
    }

    internal override ITypeSpec FindType(Encoder e) => e.FindType(StateRegistry.Interface);

    internal override void Walk(T value, Walker w)
    {
        object? v = value is GoValue gv ? gv.Value : value;
        if (v is not null && StateRegistry.ByClrType(v.GetType()) is StateType st)
        {
            st.WalkBoxed(v, w);
        }
    }

    internal override string GoKind => "interface";
}

/// <summary>A Go slice []T as a C# array whose length is the slice capacity.</summary>
public sealed class SliceCodec<T>(Codec<T> elem) : Codec<T[]?>
{
    internal override bool CanReach => elem.CanReach;

    private readonly ArrayObjectCodec<T> _array = new(elem);

    internal override bool IsZero(T[]? value) => value is null;

    internal override IObject Encode(Encoder e, T[]? value, bool asValue)
    {
        if (value is null)
        {
            return asValue ? new Slice() : Boxes.Nil;
        }
        var s = new Slice { Capacity = (ulong)value.Length, Length = (ulong)value.Length };
        e.Resolve(value, _array, s.Ref);
        return s;
    }

    internal override void Decode(Decoder d, ObjectDecodeState ods, ref T[]? target, IObject encoded)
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
                if (s.Length != s.Capacity)
                {
                    State.Failf($"slice length {s.Length} differs from capacity {s.Capacity}; a C# array holds only full slices");
                }
                if (s.Capacity > (ulong)System.Array.MaxLength)
                {
                    State.Failf($"slice capacity {s.Capacity} is too large");
                }
                object v = d.Register(s.Ref, _array, s.Capacity);
                if (v is not T[] arr || arr.Length != (int)s.Capacity)
                {
                    State.Failf($"slice of {s.Capacity} elements refers to an incompatible object");
                    return;
                }
                target = arr;
                break;
            default:
                WrongKind(encoded, "slice");
                break;
        }
    }

    internal override ITypeSpec FindType(Encoder e) => new TypeSpecSlice { Type = elem.FindType(e) };

    internal override void Walk(T[]? value, Walker w)
    {
        if (value is not null && elem.CanReach)
        {
            w.Reach(value, _array);
        }
    }

    internal override string GoKind => "slice";

    private GoType? _goType;

    public override GoType GoType => _goType ??= GoType.SliceOf(elem.GoType);

    internal override void GraphEncode(GraphEncoder e, T[]? value) => e.EncodeSlice(value, elem.GoType, _array);

    internal override void GraphDecode(GraphDecoder d, ref T[]? target) => d.DecodeSlice(elem.GoType, ref target, _array);

    internal override void GraphPrint(GraphPrinter p, T[]? value, int depth)
    {
        if (value is null)
        {
            p.Write("nil");
            return;
        }
        p.Write($"{p.SliceRef(value, elem.GoType)}[:{value.Length}:{value.Length}]");
    }
}

/// <summary>A Go array [N]T held by value ([GoArray(N)]).</summary>
public sealed class FixedArrayCodec<T>(Codec<T> elem, int length) : Codec<T[]>
{
    internal override bool CanReach => elem.CanReach;

    internal override ZeroKind ZeroKind => elem.ZeroKind;

    internal override bool IsZero(T[] value)
    {
        if (value is null)
        {
            return true;
        }
        foreach (T v in value)
        {
            if (!elem.IsZero(v))
            {
                return false;
            }
        }
        return true;
    }

    internal override IObject Encode(Encoder e, T[] value, bool asValue)
    {
        value ??= NewArray();
        if (EncodeAsNil(value, asValue))
        {
            return Boxes.Nil;
        }
        return ArrayObjectCodec<T>.EncodeElements(e, elem, value);
    }

    private T[] NewArray()
    {
        var a = new T[length];
        for (int i = 0; i < a.Length; i++)
        {
            a[i] = elem.NewElement();
        }
        return a;
    }

    internal override void Decode(Decoder d, ObjectDecodeState ods, ref T[] target, IObject encoded)
    {
        if (target is null || target.Length != length)
        {
            target = NewArray();
        }
        switch (encoded)
        {
            case Nil:
                break;
            case WArray a:
                ArrayObjectCodec<T>.DecodeElements(d, ods, elem, target, a);
                break;
            default:
                WrongKind(encoded, "array");
                break;
        }
    }

    internal override ITypeSpec FindType(Encoder e) => new TypeSpecArray { Count = (ulong)length, Type = elem.FindType(e) };

    internal override T[] NewElement() => NewArray();

    internal override void Walk(T[] value, Walker w)
    {
        if (value is null)
        {
            return;
        }
        // Go slices may point into the array, as into any field.
        w.InlineArray(value);
        if (!elem.CanReach)
        {
            return;
        }
        for (int i = 0; i < value.Length; i++)
        {
            w.EnterIndex((uint)i);
            elem.Walk(value[i], w);
            w.Exit();
        }
    }

    internal override string GoKind => "array";

    private GoType? _goType;

    public override GoType GoType => _goType ??= GoType.ArrayOf((ulong)length, elem.GoType);

    internal override void GraphEncode(GraphEncoder e, T[] value)
    {
        value ??= NewArray();
        bool pod = elem.GoType.Pod;
        for (int i = 0; i < value.Length; i++)
        {
            if (pod)
            {
                elem.GraphEncodeRaw(e, value[i]);
            }
            else
            {
                elem.GraphEncode(e, value[i]);
            }
        }
    }

    internal override void GraphEncodeRaw(GraphEncoder e, T[] value)
    {
        value ??= NewArray();
        for (int i = 0; i < value.Length; i++)
        {
            elem.GraphEncodeRaw(e, value[i]);
        }
    }

    internal override void GraphDecode(GraphDecoder d, ref T[] target)
    {
        if (target is null || target.Length != length)
        {
            target = NewArray();
        }
        if (elem.GoType.Pod)
        {
            for (int i = 0; i < target.Length; i++)
            {
                elem.GraphDecodeRaw(d, ref target[i]);
            }
            return;
        }
        for (int i = 0; i < target.Length; i++)
        {
            d.LastRef = -1;
            elem.GraphDecode(d, ref target[i]);
            if (d.LastRef >= 0)
            {
                d.Wait(d.Cur, d.LastRef);
            }
        }
        d.LastRef = -1;
    }

    internal override void GraphDecodeRaw(GraphDecoder d, ref T[] target)
    {
        if (target is null || target.Length != length)
        {
            target = NewArray();
        }
        for (int i = 0; i < target.Length; i++)
        {
            elem.GraphDecodeRaw(d, ref target[i]);
        }
    }

    internal override void GraphPrint(GraphPrinter p, T[] value, int depth) => p.Array(value ?? NewArray(), elem, depth);
}

/// <summary>A Go map as a Dictionary; entries save in enumeration order.</summary>
public sealed class MapCodec<TKey, TValue>(Codec<TKey> key, Codec<TValue> value) : Codec<Dictionary<TKey, TValue>?>
    where TKey : notnull
{
    internal override bool CanReach => key.CanReach || value.CanReach;

    private readonly MapObjectCodec<TKey, TValue> _map = new(key, value);

    internal override bool IsZero(Dictionary<TKey, TValue>? v) => v is null;

    internal override IObject Encode(Encoder e, Dictionary<TKey, TValue>? v, bool asValue)
    {
        if (v is null && !asValue)
        {
            return Boxes.Nil;
        }
        var r = new Ref();
        if (v is not null)
        {
            e.ResolveMap(v, _map, r);
        }
        return r;
    }

    internal override void Decode(Decoder d, ObjectDecodeState ods, ref Dictionary<TKey, TValue>? target, IObject encoded)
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
                target = (Dictionary<TKey, TValue>)d.Register(r, _map, 0);
                break;
            default:
                WrongKind(encoded, "map");
                break;
        }
    }

    internal override ITypeSpec FindType(Encoder e) => new TypeSpecMap { Key = key.FindType(e), Value = value.FindType(e) };

    internal override void Walk(Dictionary<TKey, TValue>? v, Walker w)
    {
        if (v is not null && CanReach)
        {
            w.Reach(v, _map);
        }
    }

    internal override string GoKind => "map";

    private GoType? _goType;

    public override GoType GoType => _goType ??= GoType.MapOf(key.GoType, value.GoType);

    internal override void GraphEncode(GraphEncoder e, Dictionary<TKey, TValue>? v) => e.EncodeMapRef(v, GoType, _map);

    internal override void GraphDecode(GraphDecoder d, ref Dictionary<TKey, TValue>? target)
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
        target = (Dictionary<TKey, TValue>)d.MapRef(GoType, v, _map);
    }

    internal override void GraphPrint(GraphPrinter p, Dictionary<TKey, TValue>? v, int depth)
    {
        if (v is null)
        {
            p.Write("nil");
            return;
        }
        p.Write(p.MapRef(v));
    }
}

/// <summary>Encodes and decodes an object that has its own ID: a struct, an array, or a map.</summary>
public abstract class ObjectCodec
{
    /// <summary>Encodes the object (encodeObject of the pointee).</summary>
    internal abstract IObject Encode(Encoder e, object obj, bool mapAsValue);

    /// <summary>Decodes into the object.</summary>
    internal abstract void Decode(Decoder d, ObjectDecodeState ods, object obj, IObject encoded);

    /// <summary>The type spec of the object, for references with dots.</summary>
    internal abstract ITypeSpec FindType(Encoder e, object obj);

    /// <summary>Creates a new object; length is the array length.</summary>
    internal abstract object Create(ulong length);

    /// <summary>Whether the object occupies no memory.</summary>
    internal abstract bool IsZeroSized(object obj);

    /// <summary>The child for one traversal step (walkChild).</summary>
    internal abstract object? Child(object obj, IDot dot);

    /// <summary>Visits the references in the object.</summary>
    internal abstract void Walk(object obj, Walker w);

    /// <summary>A key for zero-sized objects of the same Go type.</summary>
    internal virtual object ZeroKey => this;

    /// <summary>The Go reflect type string, for error text.</summary>
    internal abstract string GoTypeString(object obj);

    /// <summary>The element type of backing arrays.</summary>
    internal virtual GoType? ElemGoType => null;

    /// <summary>Encodes a value object (graph engine).</summary>
    internal virtual void EncodeValue(GraphEncoder e, object obj) => throw new NotSupportedException();

    /// <summary>Encodes elements [start, start+count) of an array object.</summary>
    internal virtual void EncodeElems(GraphEncoder e, object arr, ulong start, ulong count) => throw new NotSupportedException();

    /// <summary>Encodes the entries of a map object and returns their number.</summary>
    internal virtual int EncodeMap(GraphEncoder e, object m) => throw new NotSupportedException();

    /// <summary>Decodes a value object.</summary>
    internal virtual void DecodeValue(GraphDecoder d, object obj) => throw new NotSupportedException();

    /// <summary>Decodes elements [start, start+count) of an array object.</summary>
    internal virtual void DecodeElems(GraphDecoder d, object arr, ulong start, ulong count) => throw new NotSupportedException();

    /// <summary>Decodes n map entries.</summary>
    internal virtual void DecodeMap(GraphDecoder d, object m, int n) => throw new NotSupportedException();

    /// <summary>Prints the object for PrintGraph.</summary>
    internal virtual void Print(GraphPrinter p, object obj) => throw new NotSupportedException();
}

/// <summary>The object codec of a savable class.</summary>
internal sealed class ClassObjectCodec<T>(ClassStateType<T> type) : ObjectCodec where T : class, IStateClass<T>
{
    internal ClassStateType<T> Type => type;

    internal override IObject Encode(Encoder e, object obj, bool mapAsValue) => e.EncodeStruct((T)obj, type);

    internal override void Decode(Decoder d, ObjectDecodeState ods, object obj, IObject encoded)
    {
        switch (encoded)
        {
            case Nil:
                break;
            case Struct s:
                d.DecodeStruct(ods, type, (T)obj, s);
                break;
            default:
                State.Failf($"unknown object {WireText.Of(encoded)} for {GoText.Quote(type.GoTypeString)}");
                break;
        }
    }

    internal override ITypeSpec FindType(Encoder e, object obj) => e.FindType(type);

    internal override object Create(ulong length) => type.Create();

    internal override bool IsZeroSized(object obj) => type.ZeroSized;

    internal override object? Child(object obj, IDot dot) =>
        dot is FieldName f ? type.Child((T)obj, f.Value.ToString()) : null;

    internal override void Walk(object obj, Walker w) => type.Walk((T)obj, w);

    internal override object ZeroKey => type;

    internal override string GoTypeString(object obj) => type.GoTypeString;

    internal override void EncodeValue(GraphEncoder e, object obj) => InlineCodec<T>.Instance.GraphEncode(e, (T)obj);

    internal override void DecodeValue(GraphDecoder d, object obj)
    {
        T t = (T)obj;
        InlineCodec<T>.Instance.GraphDecode(d, ref t);
    }

    internal override void Print(GraphPrinter p, object obj) => p.Struct((T)obj, type, 0);
}

/// <summary>The object codec of a slice's backing array [cap]T.</summary>
internal sealed class ArrayObjectCodec<T> : ObjectCodec
{
    private readonly Codec<T> elem;

    public ArrayObjectCodec(Codec<T> elem)
    {
        this.elem = elem;
        ArrayCodecs.Add(this);
    }

    internal override GoType? ElemGoType => elem.GoType;

    // An array object a pointer refers to (*[N]T) encodes as its elements.
    internal override void EncodeValue(GraphEncoder e, object obj) => EncodeElems(e, obj, 0, (ulong)((T[])obj).Length);

    internal override void DecodeValue(GraphDecoder d, object obj) => DecodeElems(d, obj, 0, (ulong)((T[])obj).Length);

    internal override void EncodeElems(GraphEncoder e, object obj, ulong start, ulong count)
    {
        if (elem is UintCodec<byte>)
        {
            // A byte's raw form is the byte itself: copy the run at once.
            e.Out.Bytes(((byte[])obj).AsSpan((int)start, (int)count));
            return;
        }
        var arr = (T[])obj;
        bool pod = elem.GoType.Pod;
        for (ulong i = start; i < start + count; i++)
        {
            if (pod)
            {
                elem.GraphEncodeRaw(e, arr[i]);
            }
            else
            {
                elem.GraphEncode(e, arr[i]);
            }
        }
    }

    internal override void DecodeElems(GraphDecoder d, object obj, ulong start, ulong count)
    {
        var arr = (T[])obj;
        if (elem.GoType.Pod)
        {
            for (ulong i = start; i < start + count; i++)
            {
                elem.GraphDecodeRaw(d, ref arr[i]);
            }
            return;
        }
        for (ulong i = start; i < start + count; i++)
        {
            d.LastRef = -1;
            elem.GraphDecode(d, ref arr[i]);
            if (d.LastRef >= 0)
            {
                d.Wait(d.Cur, d.LastRef);
            }
        }
        d.LastRef = -1;
    }

    internal override void Print(GraphPrinter p, object obj) => p.Array((T[])obj, elem, 0);

    internal override IObject Encode(Encoder e, object obj, bool mapAsValue)
    {
        var arr = (T[])obj;
        // encodeDefault: an array of primitive zeros is wire.Nil.
        if (elem.ZeroKind == ZeroKind.Zero)
        {
            bool zero = true;
            foreach (T v in arr)
            {
                if (!elem.IsZero(v))
                {
                    zero = false;
                    break;
                }
            }
            if (zero)
            {
                return Boxes.Nil;
            }
        }
        return EncodeElements(e, elem, arr);
    }

    internal static WArray EncodeElements(Encoder e, Codec<T> elem, T[] arr)
    {
        var contents = new IObject[arr.Length];
        var a = new WArray { Contents = contents };
        for (int i = 0; i < arr.Length; i++)
        {
            contents[i] = elem.Encode(e, arr[i], true);
        }
        return a;
    }

    internal override void Decode(Decoder d, ObjectDecodeState ods, object obj, IObject encoded)
    {
        switch (encoded)
        {
            case Nil:
                break;
            case WArray a:
                DecodeElements(d, ods, elem, (T[])obj, a);
                break;
            default:
                State.Failf($"unknown object {WireText.Of(encoded)} for {GoText.Quote("array")}");
                break;
        }
    }

    internal static void DecodeElements(Decoder d, ObjectDecodeState ods, Codec<T> elem, T[] arr, WArray a)
    {
        if (a.Contents.Length != arr.Length)
        {
            State.Failf($"mismatching array length expect={arr.Length}, actual={a.Contents.Length}");
        }
        for (int i = 0; i < a.Contents.Length; i++)
        {
            elem.Decode(d, ods, ref arr[i], a.Contents[i]);
            d.WaitObject(ods, a.Contents[i], null);
        }
    }

    internal override ITypeSpec FindType(Encoder e, object obj) =>
        new TypeSpecArray { Count = (ulong)((T[])obj).Length, Type = elem.FindType(e) };

    internal override object Create(ulong length)
    {
        var a = new T[length];
        for (int i = 0; i < a.Length; i++)
        {
            a[i] = elem.NewElement();
        }
        return a;
    }

    /// <summary>
    /// Only <see cref="System.Array.Empty{T}"/> stands for Go's zero-sized allocation
    /// (runtime.zerobase). Other empty arrays are the ends of Go arrays, such
    /// as s[len(s):], which Go saves as objects of their own.
    /// </summary>
    internal override bool IsZeroSized(object obj) => ReferenceEquals(obj, System.Array.Empty<T>());

    /// <summary>Go keys zero-length arrays by type, so all empty slices of T share one object.</summary>
    internal override object ZeroKey => typeof(T[]);

    internal override object? Child(object obj, IDot dot)
    {
        var arr = (T[])obj;
        return dot is Wire.Index i && i.Value < (uint)arr.Length ? arr[i.Value] : null;
    }

    internal override void Walk(object obj, Walker w)
    {
        var arr = (T[])obj;
        for (int i = 0; i < arr.Length; i++)
        {
            w.EnterIndex((uint)i);
            elem.Walk(arr[i], w);
            w.Exit();
        }
    }

    internal override string GoTypeString(object obj) => $"[{((T[])obj).Length}]{elem.GoKind}";
}

/// <summary>The object codec of a map.</summary>
internal sealed class MapObjectCodec<TKey, TValue>(Codec<TKey> key, Codec<TValue> value) : ObjectCodec where TKey : notnull
{
    internal override IObject Encode(Encoder e, object obj, bool mapAsValue)
    {
        var m = (Dictionary<TKey, TValue>)obj;
        var keys = new IObject[m.Count];
        var values = new IObject[m.Count];
        var wm = new Map { Keys = keys, Values = values };
        int i = 0;
        foreach (KeyValuePair<TKey, TValue> kv in m)
        {
            keys[i] = key.Encode(e, kv.Key, true);
            values[i] = value.Encode(e, kv.Value, true);
            i++;
        }
        return wm;
    }

    internal override void Decode(Decoder d, ObjectDecodeState ods, object obj, IObject encoded)
    {
        switch (encoded)
        {
            case Nil:
                break;
            case Map wm:
                var m = (Dictionary<TKey, TValue>)obj;
                for (int i = 0; i < wm.Keys.Length; i++)
                {
                    TKey k = key.NewElement();
                    TValue v = value.NewElement();
                    key.Decode(d, ods, ref k, wm.Keys[i]);
                    value.Decode(d, ods, ref v, wm.Values[i]);
                    d.WaitObject(ods, wm.Keys[i], null);
                    d.WaitObject(ods, wm.Values[i], null);
                    m[k] = v;
                }
                break;
            default:
                State.Failf($"unknown object {WireText.Of(encoded)} for {GoText.Quote("map")}");
                break;
        }
    }

    internal override ITypeSpec FindType(Encoder e, object obj) => new TypeSpecMap { Key = key.FindType(e), Value = value.FindType(e) };

    internal override object Create(ulong length) => new Dictionary<TKey, TValue>((int)Math.Min(length, 1UL << 16));

    internal override bool IsZeroSized(object obj) => false;

    internal override object? Child(object obj, IDot dot) => null;

    internal override void Walk(object obj, Walker w)
    {
        foreach (KeyValuePair<TKey, TValue> kv in (Dictionary<TKey, TValue>)obj)
        {
            key.Walk(kv.Key, w);
            value.Walk(kv.Value, w);
        }
    }

    internal override string GoTypeString(object obj) => $"map[{key.GoKind}]{value.GoKind}";

    internal override int EncodeMap(GraphEncoder e, object obj)
    {
        var m = (Dictionary<TKey, TValue>)obj;
        int count = 0;
        foreach (KeyValuePair<TKey, TValue> kv in m)
        {
            key.GraphEncode(e, kv.Key);
            value.GraphEncode(e, kv.Value);
            count++;
        }
        return count;
    }

    internal override void DecodeMap(GraphDecoder d, object obj, int n)
    {
        var m = (Dictionary<TKey, TValue>)obj;
        for (int i = 0; i < n; i++)
        {
            TKey k = key.NewElement();
            TValue v = value.NewElement();
            ulong deferred = d.Deferred;
            d.LastRef = -1;
            key.GraphDecode(d, ref k);
            if (d.LastRef >= 0)
            {
                d.Wait(d.Cur, d.LastRef);
            }
            d.LastRef = -1;
            value.GraphDecode(d, ref v);
            if (d.LastRef >= 0)
            {
                d.Wait(d.Cur, d.LastRef);
            }
            if (!d.NoCallbacks && d.Deferred != deferred)
            {
                TKey kk = k;
                TValue vv = v;
                d.AddCallback(d.Cur, new DecodeCallback { Fn = () => m[kk] = vv, Waiter = -1 });
            }
            else
            {
                m[k] = v;
            }
        }
        d.LastRef = -1;
    }

    internal override void Print(GraphPrinter p, object obj) => p.Map((Dictionary<TKey, TValue>)obj, key, value, 0);
}
