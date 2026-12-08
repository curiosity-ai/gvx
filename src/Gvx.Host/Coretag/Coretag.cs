// Port of pkg/coretag/coretag.go and coretag_unsafe.go. Linux 5.14 and later
// with CONFIG_SCHED_CORE; other hosts report ENOSYS.

using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;

namespace Gvx.Coretag;

/// <summary>A failed coretag call, with Go's message and the host errno.</summary>
public sealed class CoretagException(string message, Errno errno) : IOException(message)
{
    /// <summary>The wrapped errno.</summary>
    public Errno Errno { get; } = errno;
}

/// <summary>Core scheduling tags (Go: package coretag).</summary>
public static class Coretag
{
    internal const ulong PR_SCHED_CORE = 62;
    internal const ulong PR_SCHED_CORE_GET = 0;
    internal const ulong PR_SCHED_CORE_CREATE = 1;
    internal const ulong PR_SCHED_CORE_SHARE_TO = 2;
    internal const ulong PR_SCHED_CORE_SCOPE_THREAD = 0;
    internal const ulong PR_SCHED_CORE_SCOPE_THREAD_GROUP = 1;

    /// <summary>
    /// Creates a core tag and gives it to every thread of the process, then
    /// returns it. Throws <see cref="CoretagException"/> with Go's message.
    /// </summary>
    /// <remarks>
    /// Go creates the cookie on a locked thread and makes every thread pull it
    /// with AllThreadsSyscall6 (PR_SCHED_CORE_SHARE_FROM), which stops the
    /// world. .NET cannot run code on every thread, so the creating thread
    /// pushes the cookie to the whole thread group with PR_SCHED_CORE_SHARE_TO
    /// and PR_SCHED_CORE_SCOPE_THREAD_GROUP. Threads created later inherit the
    /// cookie from their creator in both versions.
    /// </remarks>
    public static ulong Enable()
    {
        if (!OperatingSystem.IsLinux())
        {
            throw new CoretagException("core tagging needs Linux", Errno.ENOSYS);
        }
        long tid = Posix.RawSyscall6(Sysno.Gettid, 0, 0, 0, 0, 0, 0);
        long r = Posix.Syscall6(Sysno.Prctl, PR_SCHED_CORE, PR_SCHED_CORE_CREATE, (ulong)tid, PR_SCHED_CORE_SCOPE_THREAD, 0, 0);
        if (r < 0)
        {
            Errno e = HostErrno.FromResult(r);
            throw new CoretagException($"failed to create core tag on thread {tid}: {e}", e);
        }
        r = Posix.Syscall6(Sysno.Prctl, PR_SCHED_CORE, PR_SCHED_CORE_SHARE_TO, (ulong)Environment.ProcessId, PR_SCHED_CORE_SCOPE_THREAD_GROUP, 0, 0);
        if (r < 0)
        {
            Errno e = HostErrno.FromResult(r);
            throw new CoretagException($"failed to share core tag from thread {tid}: {e}", e);
        }
        return GetCoreTag(tid);
    }

    /// <summary>Returns the core tag of the calling thread, or 0 if it has none.</summary>
    public static ulong Get() => GetCoreTag(0);

    /// <summary>Returns the core tag of thread tid (0 for the caller). Linux 5.14 and later.</summary>
    public static ulong GetCoreTag(long tid)
    {
        if (!OperatingSystem.IsLinux())
        {
            throw new CoretagException("core tagging needs Linux", Errno.ENOSYS);
        }
        Span<byte> cookie = stackalloc byte[8];
        cookie.Clear();
        long r = Posix.Syscall6(Sysno.Prctl, PR_SCHED_CORE, PR_SCHED_CORE_GET, (ulong)tid, PR_SCHED_CORE_SCOPE_THREAD, cookie);
        if (r < 0)
        {
            Errno e = HostErrno.FromResult(r);
            throw new CoretagException($"prctl(PR_SCHED_CORE, PR_SCHED_CORE_GET, {tid}, PR_SCHED_CORE_SCOPE_THREAD): {e}", e);
        }
        return BitConverter.ToUInt64(cookie);
    }
}
