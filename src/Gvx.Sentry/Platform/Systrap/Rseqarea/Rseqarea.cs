// Port of pkg/sentry/platform/systrap/rseqarea/rseqarea_cgo_xplat.go and
// rseqarea_nocgo_xplat.go.

namespace Gvx.Sentry.Platform.Systrap.Rseqarea;

/// <summary>Package-level members of rseqarea.</summary>
public static class Rseqarea
{
    /// <summary>
    /// Returns the address and size of the rseq area that the C library
    /// registered for the calling thread, or (0, 0) when there is none.
    /// </summary>
    public static (ulong Area, uint Size) Thread() => Interop.RseqHost.Thread();
}
