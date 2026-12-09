// Registered Go named types that are not structs, such as
// pkg/sentry/socket/control.RightsFiles (a named slice). pkg/state/types.go
// (Register) lets non-struct types register with no fields; an interface
// holding a pointer to one encodes as a pointer type spec to the named
// type, and the pointee encodes as its underlying value (encodeObject).

using Gvx.State.Wire;

namespace Gvx.State;

/// <summary>
/// A heap object of a registered Go named type that is not a struct. Interfaces
/// hold it by pointer.
/// </summary>
/// <typeparam name="T">The C# type of the underlying Go type.</typeparam>
public class GoNamed<T>
{
    /// <summary>The value.</summary>
    public T Value = default!;
}

/// <summary>
/// Metadata of a registered Go named type that is not a struct. The type
/// record has no fields; the object encodes as its underlying value.
/// </summary>
/// <typeparam name="TBox">The C# type of the heap object.</typeparam>
/// <typeparam name="T">The C# type of the underlying Go type.</typeparam>
public sealed class NamedStateType<TBox, T> : StateType<TBox> where TBox : GoNamed<T>, new()
{
    private readonly NamedObjectCodec<TBox, T> _codec;

    /// <summary>
    /// Creates the metadata of the registered name (such as
    /// "pkg/sentry/socket/control.RightsFiles") in the Go package goPackage,
    /// whose underlying type has codec.
    /// </summary>
    public NamedStateType(string name, string goPackage, Codec<T> codec)
        : base(name, [])
    {
        Codec = codec;
        _codec = new NamedObjectCodec<TBox, T>(this);
        GoType = GoType.ForNamed(this, goPackage, codec.GoType);
    }

    internal Codec<T> Codec { get; }

    public override GoType GoType { get; }

    internal override GoType BoxedGoType => GoType.PointerTo(GoType);

    internal override ObjectCodec? RootCodec => _codec;

    internal override IObject EncodeBoxed(Encoder e, object value)
    {
        // The interface holds a Go pointer.
        var r = new Ref();
        e.Resolve(value, _codec, r);
        return r;
    }

    internal override ITypeSpec FindBoxedType(Encoder e) => new TypeSpecPointer { Type = e.FindType(this) };

    internal override object? DecodeBoxed(Decoder d, ObjectDecodeState ods, ITypeSpec spec, IObject encoded)
    {
        if (spec is not TypeSpecPointer)
        {
            State.Failf($"{GoText.Quote(GoTypeString)} held by value is not supported");
        }
        return encoded is Ref r && r.Root != 0 ? d.Register(r, _codec, 0) : null;
    }

    internal override void WalkBoxed(object value, Walker w) => w.Reach(value, _codec);

    internal override void GraphEncodeBoxed(GraphEncoder e, object value) => e.EncodePointer(value, GoType, _codec);

    internal override object? GraphDecodeBoxed(GraphDecoder d, GoType dyn)
    {
        if (dyn.Kind != GoKind.Pointer)
        {
            State.Failf($"{GoText.Quote(GoTypeString)} held by value is not supported");
        }
        ulong v = d.In.Uvarint();
        return v == 0 ? null : d.PtrRef(GoType, dyn, v);
    }

    internal override void GraphPrintBoxed(GraphPrinter p, object value, int depth) => p.Write(p.Ref(value, GoType));
}

/// <summary>The object codec of a <see cref="GoNamed{T}"/>: the object encodes as its value.</summary>
internal sealed class NamedObjectCodec<TBox, T>(NamedStateType<TBox, T> type) : ObjectCodec where TBox : GoNamed<T>, new()
{
    internal override IObject Encode(Encoder e, object obj, bool mapAsValue) => type.Codec.Encode(e, ((TBox)obj).Value, false);

    internal override void Decode(Decoder d, ObjectDecodeState ods, object obj, IObject encoded) =>
        type.Codec.Decode(d, ods, ref ((TBox)obj).Value, encoded);

    internal override ITypeSpec FindType(Encoder e, object obj) => e.FindType(type);

    internal override object Create(ulong length) => new TBox();

    internal override bool IsZeroSized(object obj) => type.GoType.Size == 0;

    internal override object? Child(object obj, IDot dot) => null;

    internal override void Walk(object obj, Walker w) => type.Codec.Walk(((TBox)obj).Value, w);

    internal override object ZeroKey => type;

    internal override string GoTypeString(object obj) => type.GoTypeString;

    internal override void EncodeValue(GraphEncoder e, object obj) => type.Codec.GraphEncode(e, ((TBox)obj).Value);

    internal override void DecodeValue(GraphDecoder d, object obj) => type.Codec.GraphDecode(d, ref ((TBox)obj).Value);

    internal override void Print(GraphPrinter p, object obj) => type.Codec.GraphPrint(p, ((TBox)obj).Value, 0);
}
