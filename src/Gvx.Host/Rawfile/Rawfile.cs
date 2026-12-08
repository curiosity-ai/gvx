// Port of pkg/rawfile/rawfile_unsafe.go (Linux), rawfile_darwin.go,
// rawfile_windows.go, and the blockingpoll_*.go and blockingpoll_*.s files.
//
// Go's BlockingPoll assembly calls runtime.entersyscallblock so the scheduler
// hands the P to other goroutines while ppoll blocks. A .NET P/Invoke already
// switches the thread to preemptive mode, so a plain ppoll call is the twin.
//
// Iovec and MMsgHdr hold raw addresses. Buffers they point at must be pinned
// (GC.AllocateArray(pinned: true), a pinned handle, or native memory) for as
// long as the kernel can use them.

using System.Runtime.InteropServices;
using System.Text;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;

namespace Gvx.Rawfile;

/// <summary>Raw host file helpers (Go: package rawfile).</summary>
public static class Rawfile
{
    /// <summary>The size of an Iovec in bytes.</summary>
    public const long SizeofIovec = 16;

    /// <summary>UIO_MAXIOV, the most iovecs one host system call takes.</summary>
    public const long MaxIovs = 1024;

    /// <summary>The size of an MMsgHdr in bytes.</summary>
    public const long SizeofMMsgHdr = 64;

    private const short PollIn = 0x1;
    private const short PollErr = 0x8;
    private const short PollHup = 0x10;
    private const int MsgDontwait = 0x40;
    private const int DarwinMsgDontwait = 0x80;

    private static readonly bool s_windows = OperatingSystem.IsWindows();
    private static readonly bool s_darwin = OperatingSystem.IsMacOS();

    /// <summary>
    /// Returns an Iovec over pinned[offset, offset+length). The array must be
    /// pinned. On Linux an empty range throws, as Go's &amp;bs[0] panics; other
    /// hosts return a zero Iovec.
    /// </summary>
    public static Iovec IovecFromBytes(byte[] pinned, int offset, int length)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan((uint)offset + (uint)length, (uint)pinned.Length, nameof(length));
        if (length == 0)
        {
            if (!s_windows && !s_darwin)
            {
                throw new IndexOutOfRangeException("index out of range [0] with length 0");
            }
            return default;
        }
        return new Iovec { Base = Marshal.UnsafeAddrOfPinnedArrayElement(pinned, offset), Len = (ulong)length };
    }

    /// <summary>Returns an Iovec over the whole pinned array.</summary>
    public static Iovec IovecFromBytes(byte[] pinned) => IovecFromBytes(pinned, 0, pinned.Length);

    /// <summary>
    /// Go: AppendIovecFromBytes. Appends an Iovec for bs unless bs is empty.
    /// When iovs already holds max entries, the last entry is replaced by one
    /// over a new pinned array holding its bytes followed by bs; that array
    /// is added to keepAlive, which the caller holds until the write ends.
    /// </summary>
    public static void AppendIovecFromBytes(List<Iovec> iovs, byte[] pinned, int offset, int length, long max, List<byte[]> keepAlive)
    {
        if (length == 0)
        {
            return;
        }
        if (iovs.Count < max)
        {
            iovs.Add(IovecFromBytes(pinned, offset, length));
            return;
        }
        Iovec last = iovs[^1];
        byte[] merged = GC.AllocateUninitializedArray<byte>((int)last.Len + length, pinned: true);
        if (last.Len > 0)
        {
            Posix.SpanAt(last.Base, (int)last.Len).CopyTo(merged);
        }
        pinned.AsSpan(offset, length).CopyTo(merged.AsSpan((int)last.Len));
        keepAlive.Add(merged);
        iovs[^1] = IovecFromBytes(merged);
    }

    /// <summary>Returns the MTU of a network device (SIOCGIFMTU). Windows reports 1500.</summary>
    public static Errno GetMTU(string name, out uint mtu)
    {
        mtu = 0;
        if (s_windows)
        {
            mtu = 1500;
            return Errno.NOERRNO;
        }
        int fd = Posix.Socket(1 /* AF_UNIX */, 2 /* SOCK_DGRAM */, 0);
        if (fd < 0)
        {
            return HostErrno.FromResult(fd);
        }
        try
        {
            // struct { name [16]byte; mtu int32; _ [20]byte }
            Span<byte> ifreq = stackalloc byte[40];
            ifreq.Clear();
            byte[] nb = Encoding.UTF8.GetBytes(name);
            nb.AsSpan(0, Math.Min(nb.Length, 16)).CopyTo(ifreq);
            ulong req = s_darwin ? 0xc0206933UL : 0x8921UL;
            int r = Posix.Ioctl(fd, req, ifreq);
            if (r < 0)
            {
                return HostErrno.FromResult(r);
            }
            mtu = (uint)MemoryMarshal.Read<int>(ifreq[16..]);
            return Errno.NOERRNO;
        }
        finally
        {
            Posix.Close(fd);
        }
    }

    /// <summary>Writes buf to fd with one write(2). A partial write is not an error.</summary>
    public static Errno NonBlockingWrite(int fd, ReadOnlySpan<byte> buf)
    {
        if (s_windows)
        {
            int e = Win32.Write(fd, buf, out _);
            return HostErrno.FromWindows(e);
        }
        return HostErrno.FromResult(Posix.RawWrite(fd, buf));
    }

    /// <summary>Writes iovec to fd with one writev(2). Linux throws on an empty list, as Go panics.</summary>
    public static Errno NonBlockingWriteIovec(int fd, ReadOnlySpan<Iovec> iovec)
    {
        if (s_windows)
        {
            foreach (Iovec iov in iovec)
            {
                Errno err = NonBlockingWrite(fd, iov.Len == 0 ? default : Posix.SpanAt(iov.Base, (int)iov.Len));
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            return Errno.NOERRNO;
        }
        if (iovec.IsEmpty)
        {
            if (s_darwin)
            {
                return NonBlockingWrite(fd, default);
            }
            throw new IndexOutOfRangeException("index out of range [0] with length 0");
        }
        return HostErrno.FromResult(Posix.RawWritev(fd, iovec));
    }

    /// <summary>sendmmsg(2) with MSG_DONTWAIT. n is -1 on error. macOS sends one message at a time.</summary>
    public static Errno NonBlockingSendMMsg(int fd, Span<MMsgHdr> msgHdrs, out long n)
    {
        if (s_windows)
        {
            n = 0;
            return Errno.ENOSYS;
        }
        if (s_darwin)
        {
            long sent = 0;
            for (int i = 0; i < msgHdrs.Length; i++)
            {
                long r = Posix.Sendmsg(fd, ref msgHdrs[i].Msg, DarwinMsgDontwait);
                if (r < 0)
                {
                    n = sent > 0 ? sent : 0;
                    return sent > 0 ? Errno.NOERRNO : HostErrno.FromResult(r);
                }
                msgHdrs[i].Len = (uint)r;
                sent++;
            }
            n = sent;
            return Errno.NOERRNO;
        }
        if (msgHdrs.IsEmpty)
        {
            throw new IndexOutOfRangeException("index out of range [0] with length 0");
        }
        int ret = Posix.Sendmmsg(fd, msgHdrs, MsgDontwait);
        n = ret < 0 ? -1 : ret;
        return HostErrno.FromResult(ret);
    }

    /// <summary>
    /// ppoll(2) (poll(2) on macOS). An empty timeout blocks. n is -1 on error.
    /// Windows returns ENOSYS.
    /// </summary>
    public static Errno BlockingPoll(Span<PollEvent> fds, ReadOnlySpan<Timespec> timeout, out long n)
    {
        if (s_windows)
        {
            n = 0;
            return Errno.ENOSYS;
        }
        int r;
        if (s_darwin)
        {
            int ms = timeout.IsEmpty ? -1 : (int)Math.Min(int.MaxValue, timeout[0].Sec * 1000 + timeout[0].Nsec / 1_000_000);
            r = Posix.Poll(fds, ms);
        }
        else
        {
            r = Posix.Ppoll(fds, timeout);
        }
        n = r < 0 ? -1 : r;
        return HostErrno.FromResult(r);
    }

    /// <summary>
    /// Reads from a non-blocking fd, polling until it is readable. Linux
    /// throws on an empty buffer, as Go panics; other hosts return -1 on error.
    /// </summary>
    public static Errno BlockingRead(int fd, Span<byte> b, out long n)
    {
        if (s_windows)
        {
            int e = Win32.Read(fd, b, out int done);
            if (e == 109)
            {
                n = 0;
                return Errno.NOERRNO;
            }
            n = e != 0 ? -1 : done;
            return HostErrno.FromWindows(e);
        }
        if (b.IsEmpty && !s_darwin)
        {
            throw new IndexOutOfRangeException("index out of range [0] with length 0");
        }
        Span<PollEvent> ev = stackalloc PollEvent[1];
        while (true)
        {
            long r = Posix.RawRead(fd, b);
            if (r >= 0)
            {
                n = r;
                return Errno.NOERRNO;
            }
            Errno e = HostErrno.FromResult(r);
            if (s_darwin)
            {
                if (e == Errno.EINTR)
                {
                    continue;
                }
                if (e != Errno.EAGAIN)
                {
                    n = -1;
                    return e;
                }
            }
            ev[0] = new PollEvent { FD = fd, Events = PollIn };
            e = BlockingPoll(ev, default, out _);
            if (e != Errno.NOERRNO && e != Errno.EINTR)
            {
                n = s_darwin ? -1 : 0;
                return e;
            }
        }
    }

    /// <summary>
    /// readv(2) on a non-blocking fd, polling until it is readable or efd is
    /// signaled. n is -1 when stopped.
    /// </summary>
    public static Errno BlockingReadvUntilStopped(int efd, int fd, ReadOnlySpan<Iovec> iovecs, out long n)
    {
        if (s_windows)
        {
            n = -1;
            return Errno.ENOSYS;
        }
        if (iovecs.IsEmpty)
        {
            if (!s_darwin)
            {
                throw new IndexOutOfRangeException("index out of range [0] with length 0");
            }
            iovecs = new Iovec[1];
        }
        while (true)
        {
            long r = Posix.RawReadv(fd, iovecs);
            if (r >= 0)
            {
                n = r;
                return Errno.NOERRNO;
            }
            Errno e = HostErrno.FromResult(r);
            if (s_darwin && e == Errno.EINTR)
            {
                continue;
            }
            if (e != Errno.EAGAIN)
            {
                n = 0;
                return e;
            }
            bool stopped = BlockingPollUntilStopped(efd, fd, PollIn, out e);
            if (stopped)
            {
                n = -1;
                return e;
            }
            if (e != Errno.NOERRNO && e != Errno.EINTR)
            {
                n = 0;
                return e;
            }
        }
    }

    /// <summary>
    /// recvmmsg(2) with MSG_DONTWAIT, polling until fd is readable or efd is
    /// signaled. n is -1 when stopped. macOS receives one message per call.
    /// </summary>
    public static Errno BlockingRecvMMsgUntilStopped(int efd, int fd, Span<MMsgHdr> msgHdrs, out long n)
    {
        if (s_windows)
        {
            n = -1;
            return Errno.ENOSYS;
        }
        if (msgHdrs.IsEmpty)
        {
            if (s_darwin)
            {
                n = 0;
                return Errno.NOERRNO;
            }
            throw new IndexOutOfRangeException("index out of range [0] with length 0");
        }
        while (true)
        {
            long r;
            if (s_darwin)
            {
                r = Posix.Recvmsg(fd, ref msgHdrs[0].Msg, DarwinMsgDontwait);
                if (r >= 0)
                {
                    msgHdrs[0].Len = (uint)r;
                    n = 1;
                    return Errno.NOERRNO;
                }
            }
            else
            {
                r = Posix.Recvmmsg(fd, msgHdrs, MsgDontwait);
                if (r >= 0)
                {
                    n = r;
                    return Errno.NOERRNO;
                }
            }
            Errno e = HostErrno.FromResult(r);
            if (s_darwin && e == Errno.EINTR)
            {
                continue;
            }
            if (e != Errno.EAGAIN)
            {
                n = 0;
                return e;
            }
            bool stopped = BlockingPollUntilStopped(efd, fd, PollIn, out e);
            if (stopped)
            {
                n = -1;
                return e;
            }
            if (e != Errno.NOERRNO && e != Errno.EINTR)
            {
                n = 0;
                return e;
            }
        }
    }

    /// <summary>
    /// Polls fd for events, or until efd is readable. Returns true when
    /// stopped. POLLHUP or POLLERR on fd reports ECONNRESET.
    /// </summary>
    public static bool BlockingPollUntilStopped(int efd, int fd, short events, out Errno errno)
    {
        if (s_windows)
        {
            errno = Errno.ENOSYS;
            return true;
        }
        Span<PollEvent> pevents = stackalloc PollEvent[2];
        pevents[0] = new PollEvent { FD = efd, Events = PollIn };
        pevents[1] = new PollEvent { FD = fd, Events = events };
        errno = BlockingPoll(pevents, default, out _);
        if (errno != Errno.NOERRNO)
        {
            return (pevents[0].Revents & PollIn) != 0;
        }
        if ((pevents[1].Revents & PollHup) != 0 || (pevents[1].Revents & PollErr) != 0)
        {
            errno = Errno.ECONNRESET;
        }
        return (pevents[0].Revents & PollIn) != 0;
    }
}
