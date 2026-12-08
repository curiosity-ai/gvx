// Port of pkg/hostsyscall/hostsyscall.go and hostsyscall_{amd64,arm64}.s.
//
// Go issues the SYSCALL or SVC instruction directly, without telling the
// scheduler. The port calls glibc's syscall(3) through a P/Invoke without a
// GC transition, the closest .NET twin. A call that blocks therefore stalls
// the GC, as Go's raw calls stall their P. Linux only.

using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;

namespace Gvx.Hostsyscall;

/// <summary>Raw host system calls (Go: package hostsyscall).</summary>
public static class Hostsyscall
{
    /// <summary>
    /// Go: RawSyscall6. On failure r1 is ^0 and the errno is returned, as in
    /// the assembly, which treats kernel results in [-4095, -1] as errors.
    /// </summary>
    public static Errno RawSyscall6(ulong trap, ulong a1, ulong a2, ulong a3, ulong a4, ulong a5, ulong a6, out ulong r1)
    {
        long r = Posix.RawSyscall6((long)trap, a1, a2, a3, a4, a5, a6);
        if (r < 0 && r >= -4095)
        {
            r1 = ulong.MaxValue;
            return HostErrno.FromHost((int)-r);
        }
        r1 = (ulong)r;
        return Errno.NOERRNO;
    }

    /// <summary>Go: RawSyscall, which passes zero for the last three arguments.</summary>
    public static Errno RawSyscall(ulong trap, ulong a1, ulong a2, ulong a3, out ulong r1) =>
        RawSyscall6(trap, a1, a2, a3, 0, 0, 0, out r1);

    /// <summary>Go: RawSyscallErrno6. Returns only the errno, or NOERRNO.</summary>
    public static Errno RawSyscallErrno6(ulong trap, ulong a1, ulong a2, ulong a3, ulong a4, ulong a5, ulong a6) =>
        RawSyscall6(trap, a1, a2, a3, a4, a5, a6, out _);

    /// <summary>Go: RawSyscallErrno.</summary>
    public static Errno RawSyscallErrno(ulong trap, ulong a1, ulong a2, ulong a3) =>
        RawSyscall6(trap, a1, a2, a3, 0, 0, 0, out _);
}
