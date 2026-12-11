// Host calls behind pkg/unet (unet.go, unet_unsafe.go) and the parts of
// internal/xsys/unix they use: AF_UNIX sockets, sendmsg and recvmsg with
// SCM_RIGHTS, poll, and an eventfd (a pipe on Apple hosts) for wakeups.
//
// Linux, Android, and macOS only. Every method returns 0 or a Linux errno
// value; Apple errnos are translated. Control message helpers follow the
// host's cmsghdr layout (16-byte header and 8-byte alignment on 64-bit
// Linux, 12 bytes and 4 on Apple), as x/sys/unix does.

using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;

namespace Gvx.Interop;

/// <summary>Unix domain socket system calls for unet.</summary>
public static unsafe partial class UnixSocket
{
    /// <summary>Reports whether the host supports these calls.</summary>
    public static bool IsSupported => OperatingSystem.IsLinux() || OperatingSystem.IsAndroid() || IsApple;

    private static bool IsApple => OperatingSystem.IsMacOS() || OperatingSystem.IsMacCatalyst();

    private static long NrPpoll => RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 271 : 73;

    private static long NrEventfd2 => RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 290 : 19;

    private const int AF_UNIX = 1;
    private const int SOCK_STREAM = 1;
    private const int SOCK_SEQPACKET = 5;
    private const int SOCK_CLOEXEC_LINUX = 0x80000;
    private const int F_GETFL = 3;
    private const int F_SETFL = 4;
    private const int F_SETFD = 2;
    private const int FD_CLOEXEC = 1;
    private const short POLLIN = 1;
    private const short POLLOUT = 4;
    private const int EINTR = 4;
    private const int EINVAL = 22;
    private const int ENOSYS = 38;

    /// <summary>SOL_SOCKET on the host.</summary>
    public static int SolSocket => IsApple ? 0xffff : 1;

    /// <summary>SCM_RIGHTS.</summary>
    public const int ScmRights = 1;

    /// <summary>SHUT_RDWR.</summary>
    public const int ShutRdwr = 2;

    private static int ONonblock => IsApple ? 0x4 : 0x800;

    private static int MsgDontwait => IsApple ? 0x80 : 0x40;

    private static int MsgTrunc => IsApple ? 0x10 : 0x20;

    private static int MsgNosignal => IsApple ? 0 : 0x4000;

    private static int LastErrno()
    {
        int e = Marshal.GetLastPInvokeError();
        return IsApple ? AppleToLinux(e) : e;
    }

    /// <summary>Maps an Apple errno to the Linux value with the same meaning.</summary>
    internal static int AppleToLinux(int e) => e switch
    {
        35 => 11, // EAGAIN
        36 => 115, // EINPROGRESS
        37 => 114, // EALREADY
        38 => 88, // ENOTSOCK
        39 => 89, // EDESTADDRREQ
        40 => 90, // EMSGSIZE
        41 => 91, // EPROTOTYPE
        42 => 92, // ENOPROTOOPT
        43 => 93, // EPROTONOSUPPORT
        45 => 95, // EOPNOTSUPP
        47 => 97, // EAFNOSUPPORT
        48 => 98, // EADDRINUSE
        49 => 99, // EADDRNOTAVAIL
        50 => 100, // ENETDOWN
        53 => 103, // ECONNABORTED
        54 => 104, // ECONNRESET
        55 => 105, // ENOBUFS
        56 => 106, // EISCONN
        57 => 107, // ENOTCONN
        60 => 110, // ETIMEDOUT
        61 => 111, // ECONNREFUSED
        63 => 36, // ENAMETOOLONG
        66 => 39, // ENOTEMPTY
        78 => 38, // ENOSYS
        _ => e,
    };

    private static int Check(int r) => r < 0 ? LastErrno() : 0;

    // Apple has no SOCK_CLOEXEC or MSG_NOSIGNAL: set FD_CLOEXEC and SO_NOSIGPIPE instead.
    private static int Prepare(int fd)
    {
        if (!IsApple)
        {
            return 0;
        }
        if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0)
        {
            return LastErrno();
        }
        int one = 1;
        const int SO_NOSIGPIPE = 0x1022;
        return Check(setsockopt(fd, 0xffff, SO_NOSIGPIPE, &one, sizeof(int)));
    }

    private static int SockType(bool packet) =>
        (packet ? SOCK_SEQPACKET : SOCK_STREAM) | (IsApple ? 0 : SOCK_CLOEXEC_LINUX);

    /// <summary>socket(AF_UNIX, SOCK_STREAM or SOCK_SEQPACKET, close-on-exec).</summary>
    public static int Socket(bool packet, out int fd)
    {
        fd = socket(AF_UNIX, SockType(packet), 0);
        if (fd < 0)
        {
            return LastErrno();
        }
        int e = Prepare(fd);
        if (e != 0)
        {
            close(fd);
            fd = -1;
        }
        return e;
    }

    /// <summary>socketpair(AF_UNIX, ...).</summary>
    public static int SocketPair(bool packet, out int fd0, out int fd1)
    {
        int* fds = stackalloc int[2];
        fd0 = fd1 = -1;
        if (socketpair(AF_UNIX, SockType(packet), 0, fds) < 0)
        {
            return LastErrno();
        }
        int e = Prepare(fds[0]);
        if (e == 0)
        {
            e = Prepare(fds[1]);
        }
        if (e != 0)
        {
            close(fds[0]);
            close(fds[1]);
            return e;
        }
        fd0 = fds[0];
        fd1 = fds[1];
        return 0;
    }

    // Port of SockaddrUnix.sockaddr for Linux and BSD.
    private static int Sockaddr(string path, Span<byte> sa, out int len)
    {
        byte[] name = Encoding.UTF8.GetBytes(path);
        int n = name.Length;
        sa.Clear();
        len = 0;
        if (IsApple)
        {
            // struct sockaddr_un { u8 len; u8 family; char path[104]; }
            if (n >= 104)
            {
                return EINVAL;
            }
            sa[0] = (byte)(3 + n);
            sa[1] = AF_UNIX;
            name.CopyTo(sa[2..]);
            len = 3 + n;
            return 0;
        }
        // struct sockaddr_un { u16 family; char path[108]; }
        if (n > 108 || (n == 108 && name[0] != '@'))
        {
            return EINVAL;
        }
        BinaryPrimitives.WriteUInt16LittleEndian(sa, AF_UNIX);
        name.CopyTo(sa[2..]);
        len = 2;
        if (n > 0)
        {
            len += n + 1;
        }
        if (sa[2] == '@' || (sa[2] == 0 && len > 3))
        {
            sa[2] = 0;
            len--;
        }
        return 0;
    }

    /// <summary>connect(2) to a Unix socket path ('@' prefix: abstract name on Linux).</summary>
    public static int Connect(int fd, string path)
    {
        byte* sa = stackalloc byte[112];
        int e = Sockaddr(path, new Span<byte>(sa, 112), out int len);
        if (e != 0)
        {
            return e;
        }
        while (true)
        {
            if (connect(fd, sa, len) == 0)
            {
                return 0;
            }
            e = LastErrno();
            if (e != EINTR)
            {
                return e;
            }
        }
    }

    /// <summary>bind(2) to a Unix socket path.</summary>
    public static int Bind(int fd, string path)
    {
        byte* sa = stackalloc byte[112];
        int e = Sockaddr(path, new Span<byte>(sa, 112), out int len);
        return e != 0 ? e : Check(bind(fd, sa, len));
    }

    /// <summary>listen(2).</summary>
    public static int Listen(int fd, int backlog) => Check(listen(fd, backlog));

    /// <summary>accept(2); the new descriptor is close-on-exec.</summary>
    public static int Accept(int fd, out int nfd)
    {
        while (true)
        {
            nfd = IsApple ? accept(fd, null, null) : accept4(fd, null, null, SOCK_CLOEXEC_LINUX);
            if (nfd >= 0)
            {
                int e = Prepare(nfd);
                if (e != 0)
                {
                    close(nfd);
                    nfd = -1;
                }
                return e;
            }
            int err = LastErrno();
            if (err != EINTR)
            {
                return err;
            }
        }
    }

    /// <summary>close(2).</summary>
    public static int Close(int fd) => Check(close(fd));

    /// <summary>shutdown(2).</summary>
    public static int Shutdown(int fd, int how) => Check(shutdown(fd, how));

    /// <summary>Sets O_NONBLOCK.</summary>
    public static int SetNonblock(int fd)
    {
        int fl = fcntl(fd, F_GETFL, 0);
        if (fl < 0)
        {
            return LastErrno();
        }
        return Check(fcntl(fd, F_SETFL, fl | ONonblock));
    }

    private struct Iovec
    {
        public void* Base;
        public nuint Len;
    }

    private struct MsghdrLinux
    {
        public void* Name;
        public uint Namelen;
        public Iovec* Iov;
        public nuint Iovlen;
        public void* Control;
        public nuint Controllen;
        public int Flags;
    }

    private struct MsghdrApple
    {
        public void* Name;
        public uint Namelen;
        public Iovec* Iov;
        public int Iovlen;
        public void* Control;
        public uint Controllen;
        public int Flags;
    }

    private static nint DoMsg(bool send, int fd, Iovec* iov, int iovcnt, byte* control, int controlLen, int flags, out int controlOut) =>
        DoMsg(send, fd, iov, iovcnt, control, controlLen, flags, out controlOut, out _);

    private static nint DoMsg(bool send, int fd, Iovec* iov, int iovcnt, byte* control, int controlLen, int flags, out int controlOut, out int msgFlags)
    {
        nint n;
        controlOut = controlLen;
        if (IsApple)
        {
            var m = new MsghdrApple { Iov = iovcnt > 0 ? iov : null, Iovlen = iovcnt, Control = controlLen > 0 ? control : null, Controllen = (uint)controlLen };
            n = send ? sendmsg(fd, &m, flags) : recvmsg(fd, &m, flags);
            controlOut = (int)m.Controllen;
            msgFlags = m.Flags;
        }
        else
        {
            var m = new MsghdrLinux { Iov = iovcnt > 0 ? iov : null, Iovlen = (nuint)iovcnt, Control = controlLen > 0 ? control : null, Controllen = (nuint)controlLen };
            n = send ? sendmsg(fd, &m, flags) : recvmsg(fd, &m, flags);
            controlOut = (int)m.Controllen;
            msgFlags = m.Flags;
        }
        return n;
    }

    /// <summary>MSG_PEEK.</summary>
    public const int MsgPeek = 0x2;

    /// <summary>MSG_CTRUNC on the host.</summary>
    public static int MsgCtrunc => IsApple ? 0x20 : 0x8;

    /// <summary>Single-buffer form of <see cref="RecvMsgFlags(int, ReadOnlySpan{Memory{byte}}, Span{byte}, int, out int, out int)"/>.</summary>
    public static long RecvMsgFlags(int fd, Span<byte> buf, Span<byte> control, int extra, out int controlLen, out int msgFlags)
    {
        fixed (byte* b = buf)
        fixed (byte* c = control)
        {
            var iov = new Iovec { Base = b, Len = (nuint)buf.Length };
            nint r = DoMsg(false, fd, &iov, buf.IsEmpty ? 0 : 1, c, control.Length, MsgDontwait | MsgTrunc | extra, out controlLen, out msgFlags);
            return r < 0 ? -LastErrno() : r;
        }
    }

    /// <summary>
    /// One non-blocking recvmsg(2) over every non-empty buffer, with
    /// MSG_DONTWAIT and MSG_TRUNC plus extra (MSG_PEEK). Returns the count or
    /// a negated errno. msgFlags is the msg_flags field the host returned.
    /// At most 1024 buffers are used.
    /// </summary>
    public static long RecvMsgFlags(int fd, ReadOnlySpan<Memory<byte>> bufs, Span<byte> control, int extra, out int controlLen, out int msgFlags)
    {
        MemoryHandle[] pins = ArrayPool<MemoryHandle>.Shared.Rent(Math.Max(1, bufs.Length));
        Iovec* iov = stackalloc Iovec[Math.Max(1, Math.Min(bufs.Length, 1024))];
        int cnt = 0;
        try
        {
            for (int i = 0; i < bufs.Length && cnt < 1024; i++)
            {
                if (bufs[i].IsEmpty)
                {
                    continue;
                }
                pins[cnt] = bufs[i].Pin();
                iov[cnt] = new Iovec { Base = pins[cnt].Pointer, Len = (nuint)bufs[i].Length };
                cnt++;
            }
            fixed (byte* c = control)
            {
                nint r = DoMsg(false, fd, iov, cnt, c, control.Length, MsgDontwait | MsgTrunc | extra, out controlLen, out msgFlags);
                return r < 0 ? -LastErrno() : r;
            }
        }
        finally
        {
            for (int i = 0; i < cnt; i++)
            {
                pins[i].Dispose();
            }
            ArrayPool<MemoryHandle>.Shared.Return(pins, clearArray: true);
        }
    }

    /// <summary>
    /// One non-blocking sendmsg(2) with MSG_DONTWAIT and MSG_NOSIGNAL.
    /// Returns EINTR and EAGAIN to the caller, as unet's loop expects.
    /// </summary>
    public static int SendMsg(int fd, ReadOnlySpan<byte> buf, ReadOnlySpan<byte> control, out long n)
    {
        fixed (byte* b = buf)
        fixed (byte* c = control)
        {
            var iov = new Iovec { Base = b, Len = (nuint)buf.Length };
            nint r = DoMsg(true, fd, &iov, buf.IsEmpty ? 0 : 1, c, control.Length, MsgDontwait | MsgNosignal, out _);
            n = r;
            return r < 0 ? LastErrno() : 0;
        }
    }

    /// <summary>
    /// One non-blocking recvmsg(2) with MSG_DONTWAIT and MSG_TRUNC. n is the
    /// full message length for packet sockets (Linux). controlLen is the
    /// returned control length.
    /// </summary>
    public static int RecvMsg(int fd, Span<byte> buf, Span<byte> control, out long n, out int controlLen)
    {
        fixed (byte* b = buf)
        fixed (byte* c = control)
        {
            var iov = new Iovec { Base = b, Len = (nuint)buf.Length };
            nint r = DoMsg(false, fd, &iov, buf.IsEmpty ? 0 : 1, c, control.Length, MsgDontwait | MsgTrunc, out controlLen);
            n = r;
            return r < 0 ? LastErrno() : 0;
        }
    }

    /// <summary>Vectored form of <see cref="SendMsg(int, ReadOnlySpan{byte}, ReadOnlySpan{byte}, out long)"/>. Empty buffers are skipped.</summary>
    public static int SendMsgVec(int fd, ReadOnlySpan<ReadOnlyMemory<byte>> bufs, ReadOnlySpan<byte> control, out long n)
    {
        MemoryHandle[] pins = ArrayPool<MemoryHandle>.Shared.Rent(Math.Max(1, bufs.Length));
        Iovec* iov = stackalloc Iovec[Math.Max(1, Math.Min(bufs.Length, 1024))];
        int cnt = 0;
        try
        {
            for (int i = 0; i < bufs.Length && cnt < 1024; i++)
            {
                if (bufs[i].IsEmpty)
                {
                    continue;
                }
                pins[cnt] = bufs[i].Pin();
                iov[cnt] = new Iovec { Base = pins[cnt].Pointer, Len = (nuint)bufs[i].Length };
                cnt++;
            }
            fixed (byte* c = control)
            {
                nint r = DoMsg(true, fd, iov, cnt, c, control.Length, MsgDontwait | MsgNosignal, out _);
                n = r;
                return r < 0 ? LastErrno() : 0;
            }
        }
        finally
        {
            for (int i = 0; i < cnt; i++)
            {
                pins[i].Dispose();
            }
            ArrayPool<MemoryHandle>.Shared.Return(pins, clearArray: true);
        }
    }

    /// <summary>Vectored form of <see cref="RecvMsg"/>. Empty buffers are skipped.</summary>
    public static int RecvMsgVec(int fd, ReadOnlySpan<Memory<byte>> bufs, Span<byte> control, out long n, out int controlLen)
    {
        MemoryHandle[] pins = ArrayPool<MemoryHandle>.Shared.Rent(Math.Max(1, bufs.Length));
        Iovec* iov = stackalloc Iovec[Math.Max(1, Math.Min(bufs.Length, 1024))];
        int cnt = 0;
        try
        {
            for (int i = 0; i < bufs.Length && cnt < 1024; i++)
            {
                if (bufs[i].IsEmpty)
                {
                    continue;
                }
                pins[cnt] = bufs[i].Pin();
                iov[cnt] = new Iovec { Base = pins[cnt].Pointer, Len = (nuint)bufs[i].Length };
                cnt++;
            }
            fixed (byte* c = control)
            {
                nint r = DoMsg(false, fd, iov, cnt, c, control.Length, MsgDontwait | MsgTrunc, out controlLen);
                n = r;
                return r < 0 ? LastErrno() : 0;
            }
        }
        finally
        {
            for (int i = 0; i < cnt; i++)
            {
                pins[i].Dispose();
            }
            ArrayPool<MemoryHandle>.Shared.Return(pins, clearArray: true);
        }
    }

    private struct PollFd
    {
        public int Fd;
        public short Events;
        public short Revents = 0;

        public PollFd() { }
    }

    /// <summary>
    /// Blocks until fd is readable (or writable when write is set) or the
    /// event descriptor efd is readable. closing reports the latter. Returns
    /// EINTR to the caller.
    /// </summary>
    public static int Poll(int fd, int efd, bool write, out bool closing)
    {
        PollFd* p = stackalloc PollFd[2];
        p[0] = new PollFd { Fd = fd, Events = write ? POLLOUT : POLLIN };
        p[1] = new PollFd { Fd = efd, Events = POLLIN };
        closing = false;
        if (IsApple)
        {
            if (poll(p, 2, -1) < 0)
            {
                return LastErrno();
            }
        }
        else
        {
            // Go: unix.Syscall6(SYS_PPOLL, fds, 2, 0, 0, 0, 0). The gofer's
            // seccomp filter allows ppoll, not poll.
            long r = Posix.Syscall6(NrPpoll, (ulong)p, 2, 0, 0, 0, 0);
            if (r < 0)
            {
                return (int)-r;
            }
        }
        closing = (p[1].Revents & POLLIN) == POLLIN;
        return 0;
    }

    /// <summary>
    /// Creates a non-blocking wakeup object: an eventfd on Linux (both fds
    /// equal), a pipe on Apple hosts.
    /// </summary>
    public static int CreateEvent(out int readFd, out int writeFd)
    {
        readFd = writeFd = -1;
        if (!IsApple)
        {
            // Go: eventfd.Create, eventfd2(0, 0) and then SetNonblock. The
            // gofer's seccomp filter allows eventfd2 only with flags 0.
            long fd = Posix.Syscall6(NrEventfd2, 0, 0, 0, 0, 0, 0);
            if (fd < 0)
            {
                return (int)-fd;
            }
            int e = SetNonblock((int)fd);
            if (e != 0)
            {
                close((int)fd);
                return e;
            }
            readFd = writeFd = (int)fd;
            return 0;
        }
        int* fds = stackalloc int[2];
        if (pipe(fds) < 0)
        {
            return LastErrno();
        }
        for (int i = 0; i < 2; i++)
        {
            int e = fcntl(fds[i], F_SETFD, FD_CLOEXEC) < 0 ? LastErrno() : SetNonblock(fds[i]);
            if (e != 0)
            {
                close(fds[0]);
                close(fds[1]);
                return e;
            }
        }
        readFd = fds[0];
        writeFd = fds[1];
        return 0;
    }

    /// <summary>Signals an event made by <see cref="CreateEvent"/> (Go: Eventfd.Notify).</summary>
    public static int NotifyEvent(int writeFd)
    {
        ulong one = 1;
        nint r = write(writeFd, &one, IsApple ? 1u : 8u);
        return r < 0 ? LastErrno() : 0;
    }

    /// <summary>Closes an event made by <see cref="CreateEvent"/>.</summary>
    public static int CloseEvent(int readFd, int writeFd)
    {
        int e = Close(readFd);
        if (writeFd != readFd)
        {
            int e2 = Close(writeFd);
            if (e == 0)
            {
                e = e2;
            }
        }
        return e;
    }

    /// <summary>getsockopt(2); len is the returned option length.</summary>
    public static int GetSockOpt(int fd, int level, int name, Span<byte> buf, out uint len)
    {
        uint l = (uint)buf.Length;
        fixed (byte* b = buf)
        {
            int r = getsockopt(fd, level, name, b, &l);
            len = l;
            return Check(r);
        }
    }

    /// <summary>setsockopt(2).</summary>
    public static int SetSockOpt(int fd, int level, int name, ReadOnlySpan<byte> buf)
    {
        fixed (byte* b = buf)
        {
            return Check(setsockopt(fd, level, name, b, (uint)buf.Length));
        }
    }

    /// <summary>getsockname(2); len is the full address length, which may exceed buf.</summary>
    public static int GetSockName(int fd, Span<byte> buf, out uint len)
    {
        uint l = (uint)buf.Length;
        fixed (byte* b = buf)
        {
            int r = getsockname(fd, b, &l);
            len = l;
            return Check(r);
        }
    }

    /// <summary>getpeername(2); len is the full address length, which may exceed buf.</summary>
    public static int GetPeerName(int fd, Span<byte> buf, out uint len)
    {
        uint l = (uint)buf.Length;
        fixed (byte* b = buf)
        {
            int r = getpeername(fd, b, &l);
            len = l;
            return Check(r);
        }
    }

    /// <summary>unix.SizeofSockaddrAny on the host.</summary>
    public static int SizeofSockaddrAny => IsApple ? 0x6c : 0x70;

    // Control messages (x/sys/unix sockcmsg_unix.go).

    private static int CmsgAlign => IsApple ? 4 : 8;

    private static int SizeofCmsghdr => IsApple ? 12 : 16;

    private static long CmsgAlignOf(long salen) => (salen + CmsgAlign - 1) & ~(long)(CmsgAlign - 1);

    /// <summary>CMSG_LEN.</summary>
    public static long CmsgLen(long datalen) => CmsgAlignOf(SizeofCmsghdr) + datalen;

    /// <summary>CMSG_SPACE.</summary>
    public static long CmsgSpace(long datalen) => CmsgAlignOf(SizeofCmsghdr) + CmsgAlignOf(datalen);

    /// <summary>unix.UnixRights: an SCM_RIGHTS control message holding fds.</summary>
    public static byte[] UnixRights(ReadOnlySpan<int> fds)
    {
        long datalen = fds.Length * 4L;
        byte[] b = new byte[CmsgSpace(datalen)];
        WriteHeader(b, (ulong)CmsgLen(datalen), SolSocket, ScmRights);
        int off = (int)CmsgAlignOf(SizeofCmsghdr);
        for (int i = 0; i < fds.Length; i++)
        {
            BinaryPrimitives.WriteInt32LittleEndian(b.AsSpan(off + 4 * i), fds[i]);
        }
        return b;
    }

    private static void WriteHeader(Span<byte> b, ulong len, int level, int type)
    {
        if (IsApple)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(b, (uint)len);
            BinaryPrimitives.WriteInt32LittleEndian(b[4..], level);
            BinaryPrimitives.WriteInt32LittleEndian(b[8..], type);
        }
        else
        {
            BinaryPrimitives.WriteUInt64LittleEndian(b, len);
            BinaryPrimitives.WriteInt32LittleEndian(b[8..], level);
            BinaryPrimitives.WriteInt32LittleEndian(b[12..], type);
        }
    }

    /// <summary>
    /// unix.ParseSocketControlMessage followed by unix.ParseUnixRights for
    /// each message, appending every fd (negative ones included) to fds.
    /// Returns EINVAL for a malformed header or a message that is not
    /// SCM_RIGHTS; fds then holds the fds of earlier messages. A data length
    /// that is not a multiple of 4 throws IndexOutOfRangeException, where Go
    /// panics with an index error.
    /// </summary>
    public static int ParseUnixRights(ReadOnlySpan<byte> b, List<int> fds)
    {
        long hdr = SizeofCmsghdr;
        long i = 0;
        // First pass: Go parses every header before reading any rights.
        while (i + CmsgLen(0) <= b.Length)
        {
            ReadHeader(b[(int)i..], out ulong len, out _, out _);
            if (len < (ulong)hdr || len > (ulong)(b.Length - i))
            {
                return EINVAL;
            }
            i += CmsgAlignOf((long)len);
        }
        i = 0;
        while (i + CmsgLen(0) <= b.Length)
        {
            ReadHeader(b[(int)i..], out ulong len, out int level, out int type);
            if (level != SolSocket || type != ScmRights)
            {
                return EINVAL;
            }
            ReadOnlySpan<byte> data = b[(int)(i + CmsgAlignOf(hdr))..(int)(i + (long)len)];
            int count = data.Length >> 2;
            for (int k = 0, j = 0; k < data.Length; k += 4, j++)
            {
                if (j >= count)
                {
                    throw new IndexOutOfRangeException($"index out of range [{j}] with length {count}");
                }
                fds.Add(BinaryPrimitives.ReadInt32LittleEndian(data[k..]));
            }
            i += CmsgAlignOf((long)len);
        }
        return 0;
    }

    private static void ReadHeader(ReadOnlySpan<byte> b, out ulong len, out int level, out int type)
    {
        if (IsApple)
        {
            len = BinaryPrimitives.ReadUInt32LittleEndian(b);
            level = BinaryPrimitives.ReadInt32LittleEndian(b[4..]);
            type = BinaryPrimitives.ReadInt32LittleEndian(b[8..]);
        }
        else
        {
            len = BinaryPrimitives.ReadUInt64LittleEndian(b);
            level = BinaryPrimitives.ReadInt32LittleEndian(b[8..]);
            type = BinaryPrimitives.ReadInt32LittleEndian(b[12..]);
        }
    }

    [LibraryImport("libc", SetLastError = true)]
    private static partial int socket(int domain, int type, int protocol);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int socketpair(int domain, int type, int protocol, int* sv);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int connect(int fd, byte* addr, int len);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int bind(int fd, byte* addr, int len);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int listen(int fd, int backlog);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int accept(int fd, byte* addr, uint* len);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int accept4(int fd, byte* addr, uint* len, int flags);

    [LibraryImport("libc", EntryPoint = "close", SetLastError = true)]
    private static partial int close_libc(int fd);

    private static int close(int fd)
    {
        if (FdTrace.Path != null)
        {
            FdTrace.BeforeClose(fd);
        }
        return close_libc(fd);
    }

    [LibraryImport("libc", SetLastError = true)]
    private static partial int shutdown(int fd, int how);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int fcntl(int fd, int cmd, int arg);

    [LibraryImport("libc", SetLastError = true)]
    private static partial nint sendmsg(int fd, void* msg, int flags);

    [LibraryImport("libc", SetLastError = true)]
    private static partial nint recvmsg(int fd, void* msg, int flags);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int poll(PollFd* fds, nuint n, int timeout);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int pipe(int* fds);

    [LibraryImport("libc", SetLastError = true)]
    private static partial nint write(int fd, void* buf, nuint n);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int getsockopt(int fd, int level, int name, byte* val, uint* len);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int setsockopt(int fd, int level, int name, void* val, uint len);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int getsockname(int fd, byte* addr, uint* len);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int getpeername(int fd, byte* addr, uint* len);

    /// <summary>ENOSYS, returned by callers on unsupported hosts.</summary>
    public const int Enosys = ENOSYS;
}
