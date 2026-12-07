// Host-pointer primitives for pkg/safemem and pkg/safecopy.
//
// Go's safecopy recovers from SIGSEGV and SIGBUS only on Linux hosts; its
// non-Linux build (safecopy_xplat.go) copies directly. .NET cannot resume
// after a fault in managed code, so every host follows the non-Linux build.

using System.Runtime.CompilerServices;

namespace Gvx.Interop;

/// <summary>Views and atomics over raw host addresses.</summary>
public static unsafe class HostMemory
{
    /// <summary>Returns a span over [ptr, ptr+length). The caller owns the lifetime.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Span<byte> Span(nint ptr, int length) => new((void*)ptr, length);

    /// <summary>Returns a reference to the T at ptr. ptr must be aligned for atomics.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ref T Ref<T>(nint ptr) where T : unmanaged => ref Unsafe.AsRef<T>((void*)ptr);
}
