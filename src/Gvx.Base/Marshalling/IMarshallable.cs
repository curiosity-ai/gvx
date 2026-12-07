// Port of the dynamic half of pkg/marshal (marshal.Marshallable).

namespace Gvx.Marshalling;

/// <summary>
/// A type with a variable-size wire format (Go: +marshal dynamic). Fixed-layout
/// structs use the generic <see cref="Marshaller"/> methods instead.
/// </summary>
public interface IMarshallable
{
    /// <summary>Returns the marshalled size in bytes.</summary>
    int SizeBytes();

    /// <summary>Writes the value to dst and returns the unused remainder.</summary>
    Span<byte> MarshalBytes(Span<byte> dst);

    /// <summary>Reads the value from src and returns the unused remainder.</summary>
    ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src);
}

/// <summary>Copy helpers for <see cref="IMarshallable"/> values.</summary>
public static class MarshallableExtensions
{
    /// <summary>Marshals m into a new array.</summary>
    public static byte[] Marshal<T>(this T m) where T : IMarshallable, allows ref struct
    {
        var b = new byte[m.SizeBytes()];
        m.MarshalBytes(b);
        return b;
    }

    /// <summary>Copies m to guest memory (CopyOut).</summary>
    public static Errors.Errno CopyOut<T>(this ICopyContext cc, Addr addr, T m, out int n) where T : IMarshallable, allows ref struct
    {
        Span<byte> buf = cc.CopyScratchBuffer(m.SizeBytes())[..m.SizeBytes()];
        m.MarshalBytes(buf);
        return cc.CopyOutBytes(addr, buf, out n);
    }

    /// <summary>Copies m in from guest memory (CopyIn). m keeps its current size.</summary>
    public static Errors.Errno CopyIn<T>(this ICopyContext cc, Addr addr, T m, out int n) where T : IMarshallable, allows ref struct
    {
        Span<byte> buf = cc.CopyScratchBuffer(m.SizeBytes())[..m.SizeBytes()];
        var e = cc.CopyInBytes(addr, buf, out n);
        // Go unmarshals even on a partial copy; callers check the error.
        m.UnmarshalBytes(buf);
        return e;
    }
}
