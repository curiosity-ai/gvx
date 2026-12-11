using System.Globalization;
using System.Runtime.CompilerServices;
using Gvx.Errors;

namespace Gvx.Erofs;

/// <summary>
/// Cold error paths. Formatting lives here so hot methods keep small stack
/// frames and stay inlinable. Templates use string.Format holes over ulong
/// arguments; formatting runs only when warnings are enabled.
/// </summary>
internal static class Cold
{
    [MethodImpl(MethodImplOptions.NoInlining)]
    public static Errno Warn(Errno e, string template, ulong a = 0, ulong b = 0, ulong c = 0,
        [CallerFilePath] string file = "", [CallerLineNumber] int line = 0)
    {
        if (Log.IsLogging(LogLevel.Warning))
        {
            Log.Emit(LogLevel.Warning, string.Format(CultureInfo.InvariantCulture, template, a, b, c), file, line);
        }
        return e;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static Errno InvalidRange(ulong off, ulong n, ulong size) =>
        Warn(Errno.EFAULT, "Invalid byte range (off: 0x{0:x}, n: 0x{1:x}) for image (size: 0x{2:x})", off, n, size);
}
