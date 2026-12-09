// libc socket calls for host-backed sentry sockets (pkg/sentry/socket/hostinet
// socket_unsafe.go and netlink.go). Results are the call result or the
// negated errno, as elsewhere in Posix. Empty spans pass NULL pointers, as Go's
// firstBytePtr does.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

public static unsafe partial class Posix
{
    /// <summary>
    /// accept4(2). With an empty addr no peer address is requested; otherwise
    /// addrLen holds the full address length, which may exceed addr.
    /// </summary>
    public static int Accept4Addr(int fd, Span<byte> addr, out int addrLen, int flags)
    {
        uint l = (uint)addr.Length;
        int r;
        fixed (byte* p = addr)
        {
            r = (int)Ret(accept4_h(fd, addr.IsEmpty ? null : p, addr.IsEmpty ? null : &l, flags));
        }
        addrLen = (int)l;
        return r;
    }

    /// <summary>getpeername(2). On success len holds the address length, which may exceed addr.</summary>
    public static int Getpeername(int fd, Span<byte> addr, out int len)
    {
        uint l = (uint)addr.Length;
        int r;
        fixed (byte* p = addr)
        {
            r = (int)Ret(getpeername_h(fd, p, &l));
        }
        len = (int)l;
        return r;
    }

    /// <summary>sendto(2). An empty to sends without an address.</summary>
    public static long Sendto(int fd, ReadOnlySpan<byte> buf, int flags, ReadOnlySpan<byte> to)
    {
        fixed (byte* b = buf)
        fixed (byte* t = to)
        {
            return Ret(sendto_h(fd, b, (nuint)buf.Length, flags, to.IsEmpty ? null : t, (uint)to.Length));
        }
    }

    /// <summary>
    /// recvfrom(2). With an empty from no address is requested; otherwise
    /// fromLen holds the full address length.
    /// </summary>
    public static long Recvfrom(int fd, Span<byte> buf, int flags, Span<byte> from, out int fromLen)
    {
        uint l = (uint)from.Length;
        long r;
        fixed (byte* b = buf)
        fixed (byte* f = from)
        {
            r = Ret(recvfrom_h(fd, b, (nuint)buf.Length, flags, from.IsEmpty ? null : f, from.IsEmpty ? null : &l));
        }
        fromLen = (int)l;
        return r;
    }

    /// <summary>
    /// sendmsg(2) over iovecs that hold absolute, pinned addresses. to and
    /// control are pinned for the call; empty spans pass NULL.
    /// </summary>
    public static long SendmsgIov(int fd, ReadOnlySpan<Iovec> iovs, ReadOnlySpan<byte> to, ReadOnlySpan<byte> control, int flags)
    {
        fixed (Iovec* v = iovs)
        fixed (byte* t = to)
        fixed (byte* c = control)
        {
            Msghdr msg = default;
            if (!iovs.IsEmpty)
            {
                msg.Iov = (nint)v;
                msg.Iovlen = (ulong)iovs.Length;
            }
            if (!to.IsEmpty)
            {
                msg.Name = (nint)t;
                msg.Namelen = (uint)to.Length;
            }
            if (!control.IsEmpty)
            {
                msg.Control = (nint)c;
                msg.Controllen = (ulong)control.Length;
            }
            return Ret(sendmsg(fd, &msg, flags));
        }
    }

    /// <summary>
    /// recvmsg(2) over iovecs that hold absolute, pinned addresses. name and
    /// control are pinned for the call; empty spans pass NULL. On success
    /// nameLen, controlLen, and msgFlags hold the kernel's msg_namelen,
    /// msg_controllen, and msg_flags.
    /// </summary>
    public static long RecvmsgIov(int fd, ReadOnlySpan<Iovec> iovs, Span<byte> name, Span<byte> control, int flags,
        out int nameLen, out int controlLen, out int msgFlags)
    {
        fixed (Iovec* v = iovs)
        fixed (byte* nm = name)
        fixed (byte* c = control)
        {
            Msghdr msg = default;
            if (!iovs.IsEmpty)
            {
                msg.Iov = (nint)v;
                msg.Iovlen = (ulong)iovs.Length;
            }
            if (!name.IsEmpty)
            {
                msg.Name = (nint)nm;
                msg.Namelen = (uint)name.Length;
            }
            if (!control.IsEmpty)
            {
                msg.Control = (nint)c;
                msg.Controllen = (ulong)control.Length;
            }
            long r = Ret(recvmsg(fd, &msg, flags));
            nameLen = (int)msg.Namelen;
            controlLen = (int)msg.Controllen;
            msgFlags = msg.Flags;
            return r;
        }
    }

    /// <summary>ioctl(2) whose argument is an int the kernel fills (TIOCINQ, TIOCOUTQ).</summary>
    public static int IoctlInt(int fd, ulong req, out int val)
    {
        int v = 0;
        int r = Ioctl(fd, req, &v);
        val = v;
        return r;
    }

    [LibraryImport(Libc, EntryPoint = "accept4", SetLastError = true)]
    private static partial int accept4_h(int fd, byte* addr, uint* len, int flags);

    [LibraryImport(Libc, EntryPoint = "getpeername", SetLastError = true)]
    private static partial int getpeername_h(int fd, byte* addr, uint* len);

    [LibraryImport(Libc, EntryPoint = "sendto", SetLastError = true)]
    private static partial nint sendto_h(int fd, byte* buf, nuint len, int flags, byte* to, uint tolen);

    [LibraryImport(Libc, EntryPoint = "recvfrom", SetLastError = true)]
    private static partial nint recvfrom_h(int fd, byte* buf, nuint len, int flags, byte* from, uint* fromlen);
}
