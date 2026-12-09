// getrandom(2) for pkg/rand (rand_linux.go), which reads host randomness
// through the system call rather than a library CSPRNG.
//
// Why unsafe: the call takes the address of a fixed span.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

public static unsafe partial class Posix
{
    /// <summary>
    /// getrandom(2) with no flags. Returns the number of bytes written or the
    /// negated host errno.
    /// </summary>
    public static long Getrandom(Span<byte> b)
    {
        fixed (byte* p = b)
        {
            return Ret(getrandom(p, (nuint)b.Length, 0));
        }
    }

    [LibraryImport(Libc, SetLastError = true)]
    private static partial nint getrandom(byte* buf, nuint count, uint flags);
}
