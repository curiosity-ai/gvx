// The io.Reader and io.Writer contracts of the Go standard library, in the
// Errno form used on kernel paths (see Gvx.Errors.GoErr for io.EOF and
// io.ErrShortWrite).

using Gvx.Errors;

namespace Gvx.Io;

/// <summary>Go io.Reader. n is the count read even on error; GoErr.EOF marks the end.</summary>
public interface IReader
{
    Errno Read(Span<byte> p, out int n);
}

/// <summary>Go io.Writer. n is the count written even on error.</summary>
public interface IWriter
{
    Errno Write(ReadOnlySpan<byte> p, out int n);
}
