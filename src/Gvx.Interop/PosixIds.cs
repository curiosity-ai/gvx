// geteuid(2) for os.Geteuid on Linux and macOS (pkg/gvx/control peer
// credential checks and runtime socket directories).
//
// Why unsafe: none beyond the libc call; the class is unsafe partial.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

public static unsafe partial class Posix
{
    /// <summary>os.Geteuid: the effective user id, or -1 on Windows.</summary>
    public static int Geteuid() => OperatingSystem.IsWindows() ? -1 : (int)geteuid();

    [LibraryImport(Libc, EntryPoint = "geteuid")]
    private static partial uint geteuid();
}
