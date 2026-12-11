// Host calls for the runsc gofer command (runsc/cmd/gofer.go) that the other
// Posix files do not cover: chroot, getgroups, and a process-wide setgroups.
// Linux only, except getgroups, which goes through libc on macOS.
//
// Why unsafe: the calls take pointers to spans pinned by `fixed` for the
// length of the call. Paths must be NUL-terminated. SetgroupsAllThreads goes
// through libc, which applies setgroups to every thread of the process, as
// Go's syscall.Setgroups does with AllThreadsSyscall.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

public static unsafe partial class Posix
{
    private static readonly long s_nrChroot = IsX64 ? 161 : 51;
    private static readonly long s_nrGetgroups = IsX64 ? 115 : 158;

    /// <summary>chroot(2). Returns 0 or the negated errno.</summary>
    public static int Chroot(ReadOnlySpan<byte> path)
    {
        fixed (byte* p = path)
        {
            return (int)Ret(syscall_u(s_nrChroot, (ulong)p, 0, 0, 0, 0, 0));
        }
    }

    /// <summary>getgroups(2) of the calling thread. Returns the group count or the negated errno.</summary>
    public static int Getgroups(Span<uint> gids)
    {
        fixed (uint* g = gids)
        {
            if (!OperatingSystem.IsLinux())
            {
                // libc getgroups on macOS (Go: os.Getgroups); raw Linux numbers mean other calls there.
                int r = getgroups((int)Math.Min(gids.Length, int.MaxValue), gids.IsEmpty ? null : g);
                return r == -1 ? -Marshal.GetLastPInvokeError() : r;
            }
            return (int)Ret(syscall_u(s_nrGetgroups, (ulong)gids.Length, gids.IsEmpty ? 0 : (ulong)g, 0, 0, 0, 0));
        }
    }

    /// <summary>setgroups(3) for every thread of the process (Go: syscall.Setgroups). Returns 0 or the negated errno.</summary>
    public static int SetgroupsAllThreads(ReadOnlySpan<uint> gids)
    {
        fixed (uint* g = gids)
        {
            int r = setgroups((nuint)gids.Length, gids.IsEmpty ? null : g);
            return r == -1 ? -Marshal.GetLastPInvokeError() : r;
        }
    }

    [LibraryImport(Libc, EntryPoint = "getgroups", SetLastError = true)]
    private static partial int getgroups(int size, uint* list);

    [LibraryImport(Libc, EntryPoint = "setgroups", SetLastError = true)]
    private static partial int setgroups(nuint size, uint* list);
}
