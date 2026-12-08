// The os.File methods that Sentry code calls on host descriptors that
// memutil.CreateMemFD returns: a file descriptor on Linux and macOS, and a
// HANDLE on Windows (Go: os.File.Truncate and os.File.Close).

using System.Buffers.Binary;
using Gvx.Errors;
using Gvx.Interop;

namespace Gvx.Host;

/// <summary>Truncate and close for host file descriptors and Windows handles.</summary>
public static class HostFile
{
    private const int FileEndOfFileInfo = 6;

    /// <summary>Sets the size of the file (Go: os.File.Truncate).</summary>
    public static Errno Truncate(long file, long size)
    {
        if (OperatingSystem.IsWindows())
        {
            Span<byte> info = stackalloc byte[8];
            BinaryPrimitives.WriteInt64LittleEndian(info, size);
            return HostErrno.FromWindows(Win32Lockdown.SetFileInformationByHandle((nint)file, FileEndOfFileInfo, info));
        }
        return HostErrno.FromResult(Posix.Ftruncate((int)file, size));
    }

    /// <summary>Closes the file (Go: os.File.Close).</summary>
    public static Errno Close(long file)
    {
        if (OperatingSystem.IsWindows())
        {
            return HostErrno.FromWindows(Win32.Close((nint)file));
        }
        return HostErrno.FromResult(Posix.Close((int)file));
    }
}
