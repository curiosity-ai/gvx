// libc path calls that build on Linux and macOS alike: mkdir, unlink, rmdir,
// and chmod (pkg/gvx/control endpoint_unix.go). The syscall-number wrappers
// in PosixFs.cs exist only on Linux.
//
// Why unsafe: the calls take NUL-terminated paths from fixed spans.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

public static unsafe partial class Posix
{
    /// <summary>mkdir(2). path is NUL-terminated. Returns 0 or the negated host errno.</summary>
    public static int MkdirPath(ReadOnlySpan<byte> path, uint mode)
    {
        fixed (byte* p = path)
        {
            return (int)Ret(mkdir(p, OperatingSystem.IsMacOS() ? (ushort)mode : mode));
        }
    }

    /// <summary>unlink(2). Returns 0 or the negated host errno.</summary>
    public static int UnlinkPath(ReadOnlySpan<byte> path)
    {
        fixed (byte* p = path)
        {
            return (int)Ret(unlink(p));
        }
    }

    /// <summary>rmdir(2). Returns 0 or the negated host errno.</summary>
    public static int RmdirPath(ReadOnlySpan<byte> path)
    {
        fixed (byte* p = path)
        {
            return (int)Ret(rmdir(p));
        }
    }

    /// <summary>chmod(2). Returns 0 or the negated host errno.</summary>
    public static int ChmodPath(ReadOnlySpan<byte> path, uint mode)
    {
        fixed (byte* p = path)
        {
            return (int)Ret(chmod(p, OperatingSystem.IsMacOS() ? (ushort)mode : mode));
        }
    }

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int mkdir(byte* path, uint mode);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int unlink(byte* path);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int rmdir(byte* path);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int chmod(byte* path, uint mode);
}
