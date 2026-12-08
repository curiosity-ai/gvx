// Port of pkg/sentry/arch/fpu/fpu.go (ErrLoadingState) and the io.ReadFull
// semantics that the ptrace register setters rely on.

using Gvx.Errors;
using Gvx.Io;

namespace Gvx.Sentry.Arch.Fpu;

/// <summary>
/// Thrown when restored floating point state uses features the host lacks
/// (Go <c>fpu.ErrLoadingState</c>, raised with panic).
/// </summary>
public sealed class ErrLoadingState(ulong supportedFeatures, ulong savedFeatures)
    : Exception($"floating point state contains unsupported features; supported: {GoHex(supportedFeatures)} saved: {GoHex(savedFeatures)}")
{
    /// <summary>The supported floating point features.</summary>
    public ulong SupportedFeatures { get; } = supportedFeatures;

    /// <summary>The saved floating point features.</summary>
    public ulong SavedFeatures { get; } = savedFeatures;

    /// <summary>Formats v like Go's %#x.</summary>
    internal static string GoHex(ulong v) => "0x" + v.ToString("x");
}

/// <summary>Go io helpers on the Errno reader contract.</summary>
internal static class GoIo
{
    /// <summary>
    /// Go <c>io.ReadFull</c>: reads until dst is full. Returns GoErr.EOF when
    /// nothing was read and GoErr.UnexpectedEOF on a partial read.
    /// </summary>
    internal static Errno ReadFull(IReader src, Span<byte> dst, out int n)
    {
        n = 0;
        Errno err = Errno.NOERRNO;
        while (n < dst.Length && err == Errno.NOERRNO)
        {
            err = src.Read(dst[n..], out int nn);
            n += nn;
        }
        if (n >= dst.Length)
        {
            return Errno.NOERRNO;
        }
        if (n > 0 && err == GoErr.EOF)
        {
            return GoErr.UnexpectedEOF;
        }
        return err;
    }
}
