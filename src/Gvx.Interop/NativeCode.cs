// Calls of machine code that a platform maps itself, such as cputicks of
// pkg/sentry/platform/systrap/lib_amd64.s. .NET has no RDTSC intrinsic.
//
// Why unsafe: the call goes through an unmanaged function pointer to code
// that the caller mapped executable.

namespace Gvx.Interop;

/// <summary>Calls of machine code at raw addresses.</summary>
public static unsafe class NativeCode
{
    /// <summary>
    /// Calls the function at entry, which takes no arguments, returns a
    /// 64-bit value in rax, touches no memory, and does not block. The call
    /// skips the GC transition, so it costs about as much as the code itself.
    /// </summary>
    public static long CallLeaf(nint entry) => ((delegate* unmanaged[SuppressGCTransition]<long>)entry)();
}
