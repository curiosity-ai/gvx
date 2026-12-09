// Debug instrumentation for host descriptor closes. Off unless the
// GVX_FD_TRACE environment variable names a log file. GVX_FD_TRACE_ALL=1
// also logs every close. Closes of negative numbers are not logged.

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Gvx.Interop;

/// <summary>
/// Records the stack of every raw close made through Posix.Close and
/// UnixSocket.Close when GVX_FD_TRACE is set, and logs closes of descriptors
/// that are already closed, with the stack of the earlier close.
/// </summary>
internal static partial class FdTrace
{
    /// <summary>The log path, or null when tracing is off.</summary>
    internal static readonly string? Path = Environment.GetEnvironmentVariable("GVX_FD_TRACE");

    private static readonly ConcurrentDictionary<int, string> s_last = new();
    private static readonly Lock s_logLock = new();

    [LibraryImport("libc", EntryPoint = "fcntl", SetLastError = true)]
    private static partial int fcntl_getfd(int fd, int cmd, int arg);

    /// <summary>Checks fd before a raw close. Call only when Path is set.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static void BeforeClose(int fd)
    {
        if (fd < 0)
        {
            return;
        }
        string stack = new StackTrace(2, false).ToString();
        bool open = fcntl_getfd(fd, 1, 0) >= 0;
        if (!open)
        {
            s_last.TryGetValue(fd, out string? prev);
            Log($"CLOSE-OF-CLOSED fd={fd} tid={Environment.CurrentManagedThreadId}\n{stack}--- previous close:\n{prev}\n");
        }
        s_last[fd] = $"{DateTime.UtcNow:HH:mm:ss.ffffff}\n{stack}";
        if (Environment.GetEnvironmentVariable("GVX_FD_TRACE_ALL") != null)
        {
            Log($"close fd={fd}\n{stack}");
        }
    }

    private static void Log(string text)
    {
        lock (s_logLock)
        {
            File.AppendAllText(Path!, $"[{DateTime.UtcNow:HH:mm:ss.ffffff}] {text}\n");
        }
    }
}
