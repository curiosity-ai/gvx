// Port of pkg/sentry/syscalls/linux/sys_socket.go: socket(2), socketpair(2),
// connect(2), accept(2), bind(2), listen(2), shutdown(2), the socket option
// calls, the name calls, and the send and receive families.
//
// Go imports SCM_RIGHTS that carry host fds as host files (fsimpl/host).
// That package is not ported, so the port closes such fds and reports
// MSG_CTRUNC, as Go does when an import fails (docs/port/divergences.md).

using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Socket;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using static Gvx.Abi.Linux;
using ControlPkg = Gvx.Sentry.Socket.Control.Control;
using ISCMCredentials = Gvx.Sentry.Socket.Control.ISCMCredentials;
using ISCMRights = Gvx.Sentry.Socket.Control.ISCMRights;
using KTask = Gvx.Sentry.Kernel.Task;
using KTime = Gvx.Sentry.Ktime.Time;
using Memberships = Gvx.Sentry.Socket.Netlink.Socket.Memberships;
using RightsFiles = Gvx.Sentry.Socket.Control.RightsFiles;
using SocketControlMessages = Gvx.Sentry.Socket.ControlMessages;
using SocketPkg = Gvx.Sentry.Socket.Socket;
using SockType = Gvx.Abi.SockType;
using ISockAddr = Gvx.Abi.ISockAddr;
using SysErr = Gvx.Syserr.Error;

namespace Gvx.Sentry.Syscalls.Linux;

/// <summary>The 64-bit msghdr of recvmsg(2) and sendmsg(2) (Go: MessageHeader64).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public struct MessageHeader64
{
    /// <summary>The optional address buffer.</summary>
    public ulong Name;

    /// <summary>The length of the address buffer.</summary>
    public uint NameLen;
    private readonly uint _pad0;

    /// <summary>The io vector array.</summary>
    public ulong Iov;

    /// <summary>The length of the io vector array.</summary>
    public ulong IovLen;

    /// <summary>The optional control buffer.</summary>
    public ulong Control;

    /// <summary>The length of the control buffer.</summary>
    public ulong ControlLen;

    /// <summary>The flags of the message.</summary>
    public int Flags;
    private readonly int _pad1;
}

public static partial class Linux
{
    // The largest socket address accepted.
    private const uint MaxAddrLen = 200;

    // The largest socket option value accepted.
    private const int MaxOptLen = 1024 * 1024;

    // The largest msg_control buffer accepted.
    private const ulong MaxControlLen = 10 * 1024 * 1024;

    // The largest listen backlog.
    private const uint MaxListenBacklog = 1024;

    // Offsets of fields in MessageHeader64.
    private const ulong NameLenOffset = 8;
    private const ulong ControlLenOffset = 40;
    private const ulong FlagsOffset = 48;

    // sizeof(struct msghdr) and sizeof(struct mmsghdr).
    private const ulong MessageHeader64Len = 56;
    private const ulong MultipleMessageHeader64Len = 64;

    // The flags recvmsg(2), recvmmsg(2), and recvfrom(2) all accept.
    private const int BaseRecvFlags = MSG_OOB | MSG_DONTROUTE | MSG_DONTWAIT | MSG_NOSIGNAL | MSG_WAITALL | MSG_TRUNC | MSG_CTRUNC;

    // linuxerr.ConvertIntr(err, ERESTARTSYS).
    private static Errno ConvertIntr(Errno err) => err == Errno.EINTR ? Errno.ERESTARTSYS : err;

    /// <summary>Copies a socket address in from the task (Go: CaptureAddress).</summary>
    public static Errno CaptureAddress(KTask t, Addr addr, uint addrlen, out byte[]? buf)
    {
        buf = null;
        if (addrlen > MaxAddrLen)
        {
            return Errno.EINVAL;
        }
        var b = new byte[addrlen];
        Errno err = t.CopyInBytes(addr, b, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        buf = b;
        return Errno.NOERRNO;
    }

    // Writes a sockaddr and its length, truncating the address to the
    // buffer (Go: writeAddress).
    private static Errno WriteAddress(KTask t, ISockAddr? addr, uint addrLen, Addr addrPtr, Addr addrLenPtr)
    {
        Errno err = t.CopyIn(addrLenPtr, out uint bufLen);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if ((int)bufLen < 0)
        {
            return Errno.EINVAL;
        }
        // Write the length unconditionally.
        err = t.CopyOut(addrLenPtr, addrLen);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (addr is null)
        {
            return Errno.NOERRNO;
        }
        bufLen = Math.Min(bufLen, addrLen);
        Span<byte> encoded = stackalloc byte[addr.SizeBytes()];
        addr.MarshalBytes(encoded);
        bufLen = Math.Min(bufLen, (uint)encoded.Length);
        return t.CopyOutBytes(addrPtr, encoded[..(int)bufLen], out _);
    }

    // The socket of fd, with a reference on its file (EBADF or ENOTSOCK).
    private static Errno GetSocket(KTask t, int fd, out FileDescription? file, out ISocket? s)
    {
        s = null;
        file = t.GetFile(fd);
        if (file is null)
        {
            return Errno.EBADF;
        }
        if (file.Impl() is not ISocket sock)
        {
            file.DecRef(t);
            file = null;
            return Errno.ENOTSOCK;
        }
        s = sock;
        return Errno.NOERRNO;
    }

    // The deadline of a socket timeout; a negative timeout adds MSG_DONTWAIT.
    private static void TimeoutDeadline(KTask t, long dl, ref int flags, out bool haveDeadline, out KTime deadline)
    {
        haveDeadline = false;
        deadline = default;
        if (dl > 0)
        {
            deadline = t.Kernel().MonotonicClock().Now().Add(dl);
            haveDeadline = true;
        }
        else if (dl < 0)
        {
            flags |= MSG_DONTWAIT;
        }
    }

    /// <summary>socket(2).</summary>
    public static Errno Socket(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int domain = args[0].Int();
        int stype = args[1].Int();
        int protocol = args[2].Int();
        if ((stype & ~(0xf | SOCK_NONBLOCK | SOCK_CLOEXEC)) != 0)
        {
            return Errno.EINVAL;
        }
        SysErr? e = SocketPkg.New(t, domain, (SockType)(stype & 0xf), protocol, out FileDescription? s);
        if (e is not null)
        {
            return e.ToError();
        }
        try
        {
            Errno err = s!.SetStatusFlags(t, t.Credentials(), (uint)(stype & SOCK_NONBLOCK));
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = t.NewFDFrom(0, s, new FDFlags((stype & SOCK_CLOEXEC) != 0), out int fd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rval = (ulong)fd;
            return Errno.NOERRNO;
        }
        finally
        {
            s!.DecRef(t);
        }
    }

    /// <summary>socketpair(2).</summary>
    public static Errno SocketPair(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int domain = args[0].Int();
        int stype = args[1].Int();
        int protocol = args[2].Int();
        Addr addr = args[3].Pointer();
        if ((stype & ~(0xf | SOCK_NONBLOCK | SOCK_CLOEXEC)) != 0)
        {
            return Errno.EINVAL;
        }
        SysErr? e = SocketPkg.Pair(t, domain, (SockType)(stype & 0xf), protocol, out FileDescription? s1, out FileDescription? s2);
        if (e is not null)
        {
            return e.ToError();
        }
        try
        {
            uint nonblocking = (uint)(stype & SOCK_NONBLOCK);
            Errno err = s1!.SetStatusFlags(t, t.Credentials(), nonblocking);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = s2!.SetStatusFlags(t, t.Credentials(), nonblocking);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = t.NewFDs(0, [s1, s2], new FDFlags((stype & SOCK_CLOEXEC) != 0), out int[]? fds);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = t.CopyOutSpan<int>(addr, fds, out _);
            if (err != Errno.NOERRNO)
            {
                foreach (int fd in fds!)
                {
                    t.FDTable()!.Remove(t, fd)?.DecRef(t);
                }
                return err;
            }
            return Errno.NOERRNO;
        }
        finally
        {
            s1!.DecRef(t);
            s2!.DecRef(t);
        }
    }

    /// <summary>connect(2).</summary>
    public static Errno Connect(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        Errno err = GetSocket(t, args[0].Int(), out FileDescription? file, out ISocket? s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = CaptureAddress(t, args[1].Pointer(), args[2].Uint(), out byte[]? a);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            bool blocking = (file!.StatusFlags() & SOCK_NONBLOCK) == 0;
            return ConvertIntr(s!.Connect(t, a, blocking).ToError());
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    // accept(2) and accept4(2) (Go: accept).
    private static Errno AcceptImpl(KTask t, int fd, Addr addr, Addr addrLen, int flags, out ulong rval)
    {
        rval = 0;
        if ((flags & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) != 0)
        {
            return Errno.EINVAL;
        }
        Errno err = GetSocket(t, fd, out FileDescription? file, out ISocket? s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            bool blocking = (file!.StatusFlags() & SOCK_NONBLOCK) == 0;
            bool peerRequested = addrLen.Value != 0;
            SysErr? e = s!.Accept(t, peerRequested, flags, blocking, out int nfd, out ISockAddr? peer, out uint peerLen);
            if (e is not null)
            {
                return ConvertIntr(e.ToError());
            }
            if (peerRequested)
            {
                // Linux reports no error when the address cannot be written.
                if (WriteAddress(t, peer, peerLen, addr, addrLen) == Errno.EINVAL)
                {
                    return Errno.EINVAL;
                }
            }
            rval = (ulong)nfd;
            return Errno.NOERRNO;
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    /// <summary>accept4(2).</summary>
    public static Errno Accept4(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        return AcceptImpl(t, args[0].Int(), args[1].Pointer(), args[2].Pointer(), args[3].Int(), out rval);
    }

    /// <summary>accept(2).</summary>
    public static Errno Accept(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        return AcceptImpl(t, args[0].Int(), args[1].Pointer(), args[2].Pointer(), 0, out rval);
    }

    /// <summary>bind(2).</summary>
    public static Errno Bind(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        Errno err = GetSocket(t, args[0].Int(), out FileDescription? file, out ISocket? s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = CaptureAddress(t, args[1].Pointer(), args[2].Uint(), out byte[]? a);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return s!.Bind(t, a).ToError();
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    /// <summary>listen(2).</summary>
    public static Errno Listen(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        Errno err = GetSocket(t, args[0].Int(), out FileDescription? file, out ISocket? s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            // Linux caps the backlog at somaxconn, then accepts one more
            // connection than the backlog.
            uint backlog = Math.Min(args[1].Uint(), MaxListenBacklog);
            backlog++;
            return s!.Listen(t, backlog).ToError();
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    /// <summary>shutdown(2).</summary>
    public static Errno Shutdown(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        Errno err = GetSocket(t, args[0].Int(), out FileDescription? file, out ISocket? s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            int how = args[1].Int();
            if (how is not (SHUT_RD or SHUT_WR or SHUT_RDWR))
            {
                return Errno.EINVAL;
            }
            return s!.Shutdown(t, how).ToError();
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    /// <summary>getsockopt(2).</summary>
    public static Errno GetSockOpt(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int level = args[1].Int();
        int name = args[2].Int();
        Addr optValAddr = args[3].Pointer();
        Addr optLenAddr = args[4].Pointer();
        Errno err = GetSocket(t, args[0].Int(), out FileDescription? file, out ISocket? s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = t.CopyIn(optLenAddr, out int optLen);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (optLen < 0)
            {
                return Errno.EINVAL;
            }
            SysErr? e = GetSockOptImpl(t, s!, level, name, optValAddr, optLen, out IMarshallable? v);
            if (e is not null)
            {
                return e.ToError();
            }
            int size = v!.SizeBytes();
            err = t.CopyOut(optLenAddr, size);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (optLen != 0)
            {
                int n = Math.Min(optLen, size);
                if (v is Memberships m)
                {
                    n = m.CopyOutLimit(n);
                }
                var buf = new byte[size];
                v.MarshalBytes(buf);
                err = t.CopyOutBytes(optValAddr, buf.AsSpan(0, n), out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            return Errno.NOERRNO;
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    // Handles the common socket options or dispatches to the socket (Go: getSockOpt).
    private static SysErr? GetSockOptImpl(KTask t, ISocket s, int level, int name, Addr optValAddr, int len, out IMarshallable? value)
    {
        value = null;
        if (level == SOL_SOCKET)
        {
            switch (name)
            {
                case SO_TYPE:
                case SO_DOMAIN:
                case SO_PROTOCOL:
                {
                    if (len < 4)
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    var (family, skType, protocol) = s.Type();
                    long v = name switch
                    {
                        SO_TYPE => (long)skType,
                        SO_DOMAIN => family,
                        _ => protocol,
                    };
                    value = OptBytes.Int32((int)v);
                    return null;
                }
            }
        }
        return s.GetSockOpt(t, level, name, optValAddr, len, out value);
    }

    /// <summary>setsockopt(2). Enabling SO_PASSCRED does not autobind, unlike Linux.</summary>
    public static Errno SetSockOpt(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int level = args[1].Int();
        int name = args[2].Int();
        Addr optValAddr = args[3].Pointer();
        int optLen = args[4].Int();
        Errno err = GetSocket(t, args[0].Int(), out FileDescription? file, out ISocket? s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if (optLen < 0 || optLen > MaxOptLen)
            {
                return Errno.EINVAL;
            }
            var buf = new byte[optLen];
            err = t.CopyInBytes(optValAddr, buf, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return s!.SetSockOpt(t, level, name, buf).ToError();
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    /// <summary>getsockname(2).</summary>
    public static Errno GetSockName(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        NameImpl(t, args, false, out rval, out ctrl);

    /// <summary>getpeername(2).</summary>
    public static Errno GetPeerName(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        NameImpl(t, args, true, out rval, out ctrl);

    private static Errno NameImpl(KTask t, in SyscallArguments args, bool peer, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        Addr addr = args[1].Pointer();
        Addr addrlen = args[2].Pointer();
        Errno err = GetSocket(t, args[0].Int(), out FileDescription? file, out ISocket? s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            SysErr? e = peer ? s!.GetPeerName(t, out ISockAddr? v, out uint vl) : s!.GetSockName(t, out v, out vl);
            if (e is not null)
            {
                return e.ToError();
            }
            return WriteAddress(t, v, vl, addr, addrlen);
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    /// <summary>recvmsg(2).</summary>
    public static Errno RecvMsg(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        Addr msgPtr = args[1].Pointer();
        int flags = args[2].Int();
        if (t.Arch().Width() != 8)
        {
            return Errno.EINVAL;
        }
        Errno err = GetSocket(t, args[0].Int(), out FileDescription? file, out ISocket? s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if ((flags & ~(BaseRecvFlags | MSG_PEEK | MSG_CMSG_CLOEXEC | MSG_ERRQUEUE)) != 0)
            {
                return Errno.EINVAL;
            }
            if ((file!.StatusFlags() & SOCK_NONBLOCK) != 0)
            {
                flags |= MSG_DONTWAIT;
            }
            TimeoutDeadline(t, s!.RecvTimeout(), ref flags, out bool haveDeadline, out KTime deadline);
            return RecvSingleMsg(t, s, msgPtr, flags, haveDeadline, deadline, out rval);
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    /// <summary>recvmmsg(2).</summary>
    public static Errno RecvMMsg(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        Addr msgPtr = args[1].Pointer();
        uint vlen = args[2].Uint();
        int flags = args[3].Int();
        Addr toPtr = args[4].Pointer();
        if (t.Arch().Width() != 8)
        {
            return Errno.EINVAL;
        }
        vlen = Math.Min(vlen, (uint)UIO_MAXIOV);
        if ((flags & ~(BaseRecvFlags | MSG_CMSG_CLOEXEC | MSG_ERRQUEUE)) != 0)
        {
            return Errno.EINVAL;
        }
        Errno err = GetSocket(t, args[0].Int(), out FileDescription? file, out ISocket? s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if ((file!.StatusFlags() & SOCK_NONBLOCK) != 0)
            {
                flags |= MSG_DONTWAIT;
            }
            bool haveDeadline = false;
            KTime deadline = default;
            if (toPtr.Value != 0)
            {
                err = t.CopyIn(toPtr, out Gvx.Abi.Timespec ts);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (!ts.Valid())
                {
                    return Errno.EINVAL;
                }
                deadline = t.Kernel().MonotonicClock().Now().Add(ts.ToDuration());
                haveDeadline = true;
            }
            if (!haveDeadline)
            {
                TimeoutDeadline(t, s!.RecvTimeout(), ref flags, out haveDeadline, out deadline);
            }
            uint count = 0;
            err = Errno.NOERRNO;
            for (ulong i = 0; i < vlen; i++)
            {
                Addr mp = msgPtr.AddLength(i * MultipleMessageHeader64Len, out bool ok);
                if (!ok)
                {
                    return Errno.EFAULT;
                }
                err = RecvSingleMsg(t, s!, mp, flags, haveDeadline, deadline, out ulong n);
                if (err != Errno.NOERRNO)
                {
                    break;
                }
                Addr lp = mp.AddLength(MessageHeader64Len, out ok);
                if (!ok)
                {
                    return Errno.EFAULT;
                }
                err = t.CopyOut(lp, (uint)n);
                if (err != Errno.NOERRNO)
                {
                    break;
                }
                count++;
            }
            if (count == 0)
            {
                return err;
            }
            rval = count;
            return Errno.NOERRNO;
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    // Receives one message described by the msghdr at msgPtr (Go: recvSingleMsg).
    private static Errno RecvSingleMsg(KTask t, ISocket s, Addr msgPtr, int flags, bool haveDeadline, KTime deadline, out ulong rval)
    {
        rval = 0;
        Errno err = t.CopyIn(msgPtr, out MessageHeader64 msg);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (msg.IovLen > UIO_MAXIOV)
        {
            return Errno.EMSGSIZE;
        }
        err = t.IovecsIOSequence(new Addr(msg.Iov), (int)msg.IovLen, default, out IOSequence dst);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        // The fast path without control or name buffers.
        if (msg.ControlLen == 0 && msg.NameLen == 0)
        {
            SysErr? fe = s.RecvMsg(t, dst, flags, haveDeadline, deadline, false, 0, out long fn, out long fflags, out _, out _, out SocketControlMessages fcms);
            if (!fcms.Unix.Empty())
            {
                fflags |= MSG_CTRUNC;
                fcms.Release(t);
            }
            if (fe is not null)
            {
                return ConvertIntr(fe.ToError());
            }
            if (msg.Flags != (int)fflags)
            {
                err = t.CopyOut(msgPtr.AddLength(FlagsOffset, out _), (int)fflags);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            rval = (ulong)fn;
            return Errno.NOERRNO;
        }

        if (msg.ControlLen > MaxControlLen)
        {
            return Errno.ENOBUFS;
        }
        SysErr? e = s.RecvMsg(t, dst, flags, haveDeadline, deadline, msg.NameLen != 0, msg.ControlLen,
            out long n, out long mflags, out ISockAddr? sender, out uint senderLen, out SocketControlMessages cms);
        try
        {
            if (e is not null)
            {
                return ConvertIntr(e.ToError());
            }
            var controlData = new byte[msg.ControlLen];
            int clen = ControlPkg.PackControlMessages(t, cms, controlData, 0);
            if (s is ICredentialer cr && cr.Passcred())
            {
                clen = ControlPkg.PackCredentials(t, cms.Unix.Credentials as ISCMCredentials, controlData, clen, ref mflags);
            }
            if (cms.Unix.Rights is not null)
            {
                ISCMRights rights = GetSCMRights(t, cms.Unix.Rights, out bool trunc);
                cms.Unix.Rights = rights;
                if (trunc)
                {
                    mflags |= MSG_CTRUNC;
                }
                clen = ControlPkg.PackRights(t, rights, (flags & MSG_CMSG_CLOEXEC) != 0, controlData, clen, ref mflags);
            }

            // Copy the address to the caller.
            if (msg.NameLen != 0)
            {
                err = WriteAddress(t, sender, senderLen, new Addr(msg.Name), msgPtr.AddLength(NameLenOffset, out _));
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            // Copy the control data to the caller.
            err = t.CopyOut(msgPtr.AddLength(ControlLenOffset, out _), (ulong)clen);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (clen > 0)
            {
                err = t.CopyOutBytes(new Addr(msg.Control), controlData.AsSpan(0, clen), out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            // Copy the flags to the caller.
            err = t.CopyOut(msgPtr.AddLength(FlagsOffset, out _), (int)mflags);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rval = (ulong)n;
            return Errno.NOERRNO;
        }
        finally
        {
            cms.Release(t);
        }
    }

    // Converts rights to SCMRights; true when some rights were lost (Go:
    // getSCMRights). Host fds cannot be imported, so they are closed.
    private static ISCMRights GetSCMRights(KTask t, IRightsControlMessage rights, out bool trunc)
    {
        switch (rights)
        {
            case ISCMRights v:
                trunc = false;
                return v;
            case SCMRights host:
                trunc = host.FDs is { Length: > 0 };
                host.Release(t);
                return new RightsFiles([]);
            default:
                throw new InvalidOperationException($"rights of type {rights.GetType()} must be SCMRights or implement ISCMRights");
        }
    }

    // recvfrom(2) and recv(2) (Go: recvFrom).
    private static Errno RecvFromImpl(KTask t, int fd, Addr bufPtr, ulong bufLen, int flags, Addr namePtr, Addr nameLenPtr, out ulong rval)
    {
        rval = 0;
        if ((long)bufLen < 0)
        {
            return Errno.EINVAL;
        }
        if ((flags & ~(BaseRecvFlags | MSG_PEEK | MSG_CONFIRM)) != 0)
        {
            return Errno.EINVAL;
        }
        Errno err = GetSocket(t, fd, out FileDescription? file, out ISocket? s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if ((file!.StatusFlags() & SOCK_NONBLOCK) != 0)
            {
                flags |= MSG_DONTWAIT;
            }
            err = t.SingleIOSequence(bufPtr, (long)bufLen, default, out IOSequence dst);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            TimeoutDeadline(t, s!.RecvTimeout(), ref flags, out bool haveDeadline, out KTime deadline);
            bool nameRequested = nameLenPtr.Value != 0;
            SysErr? e = s.RecvMsg(t, dst, flags, haveDeadline, deadline, nameRequested, 0,
                out long n, out _, out ISockAddr? sender, out uint senderLen, out SocketControlMessages cm);
            cm.Release(t);
            if (e is not null)
            {
                return ConvertIntr(e.ToError());
            }
            if (nameRequested)
            {
                err = WriteAddress(t, sender, senderLen, namePtr, nameLenPtr);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            rval = (ulong)n;
            return Errno.NOERRNO;
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    /// <summary>recvfrom(2).</summary>
    public static Errno RecvFrom(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        return RecvFromImpl(t, args[0].Int(), args[1].Pointer(), args[2].Uint64(), args[3].Int(), args[4].Pointer(), args[5].Pointer(), out rval);
    }

    private const int SendFlags = MSG_DONTWAIT | MSG_EOR | MSG_MORE | MSG_NOSIGNAL;

    /// <summary>sendmsg(2).</summary>
    public static Errno SendMsg(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        Addr msgPtr = args[1].Pointer();
        int flags = args[2].Int();
        if (t.Arch().Width() != 8)
        {
            return Errno.EINVAL;
        }
        Errno err = GetSocket(t, args[0].Int(), out FileDescription? file, out ISocket? s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if ((flags & ~SendFlags) != 0)
            {
                return Errno.EINVAL;
            }
            if ((file!.StatusFlags() & SOCK_NONBLOCK) != 0)
            {
                flags |= MSG_DONTWAIT;
            }
            return SendSingleMsg(t, s!, file, msgPtr, flags, out rval);
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    /// <summary>sendmmsg(2).</summary>
    public static Errno SendMMsg(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        Addr msgPtr = args[1].Pointer();
        uint vlen = args[2].Uint();
        int flags = args[3].Int();
        if (t.Arch().Width() != 8)
        {
            return Errno.EINVAL;
        }
        vlen = Math.Min(vlen, (uint)UIO_MAXIOV);
        Errno err = GetSocket(t, args[0].Int(), out FileDescription? file, out ISocket? s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if ((flags & ~SendFlags) != 0)
            {
                return Errno.EINVAL;
            }
            if ((file!.StatusFlags() & SOCK_NONBLOCK) != 0)
            {
                flags |= MSG_DONTWAIT;
            }
            uint count = 0;
            err = Errno.NOERRNO;
            for (ulong i = 0; i < vlen; i++)
            {
                Addr mp = msgPtr.AddLength(i * MultipleMessageHeader64Len, out bool ok);
                if (!ok)
                {
                    return Errno.EFAULT;
                }
                err = SendSingleMsg(t, s!, file, mp, flags, out ulong n);
                if (err != Errno.NOERRNO)
                {
                    break;
                }
                Addr lp = mp.AddLength(MessageHeader64Len, out ok);
                if (!ok)
                {
                    return Errno.EFAULT;
                }
                err = t.CopyOut(lp, (uint)n);
                if (err != Errno.NOERRNO)
                {
                    break;
                }
                count++;
            }
            if (count == 0)
            {
                return err;
            }
            rval = count;
            return Errno.NOERRNO;
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    // Sends one message described by the msghdr at msgPtr (Go: sendSingleMsg).
    private static Errno SendSingleMsg(KTask t, ISocket s, FileDescription file, Addr msgPtr, int flags, out ulong rval)
    {
        rval = 0;
        Errno err = t.CopyIn(msgPtr, out MessageHeader64 msg);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        byte[] controlData = [];
        if (msg.ControlLen > 0)
        {
            // Bound the allocation.
            if (msg.ControlLen > MaxControlLen)
            {
                return Errno.ENOBUFS;
            }
            controlData = new byte[msg.ControlLen];
            err = t.CopyInBytes(new Addr(msg.Control), controlData, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        byte[]? to = null;
        if (msg.NameLen != 0)
        {
            err = CaptureAddress(t, new Addr(msg.Name), msg.NameLen, out to);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        if (msg.IovLen > UIO_MAXIOV)
        {
            return Errno.EMSGSIZE;
        }
        err = t.IovecsIOSequence(new Addr(msg.Iov), (int)msg.IovLen, default, out IOSequence src);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = ControlPkg.Parse(t, s, controlData, (ulong)t.Arch().Width(), out SocketControlMessages controlMessages);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        TimeoutDeadline(t, s.SendTimeout(), ref flags, out bool haveDeadline, out KTime deadline);
        SysErr? e = s.SendMsg(t, src, to, flags, haveDeadline, deadline, controlMessages, out long n);
        err = HandleIOError(t, n != 0, e.ToError(), Errno.ERESTARTSYS, "sendmsg", file);
        // Release the rights the socket did not take; a socket that takes
        // them clears them in controlMessages.
        if (n == 0 || err != Errno.NOERRNO)
        {
            controlMessages.Release(t);
        }
        rval = (ulong)n;
        return err;
    }

    // sendto(2) and send(2) (Go: sendTo).
    private static Errno SendToImpl(KTask t, int fd, Addr bufPtr, ulong bufLen, int flags, Addr namePtr, uint nameLen, out ulong rval)
    {
        rval = 0;
        long bl = (long)bufLen;
        if (bl < 0)
        {
            return Errno.EINVAL;
        }
        Errno err = GetSocket(t, fd, out FileDescription? file, out ISocket? s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if ((file!.StatusFlags() & SOCK_NONBLOCK) != 0)
            {
                flags |= MSG_DONTWAIT;
            }
            byte[]? to = null;
            if (namePtr.Value != 0)
            {
                err = CaptureAddress(t, namePtr, nameLen, out to);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            err = t.SingleIOSequence(bufPtr, bl, default, out IOSequence src);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            TimeoutDeadline(t, s!.SendTimeout(), ref flags, out bool haveDeadline, out KTime deadline);
            var cms = new SocketControlMessages { Unix = ControlPkg.New(t, s) };
            SysErr? e = s.SendMsg(t, src, to, flags, haveDeadline, deadline, cms, out long n);
            rval = (ulong)n;
            return HandleIOError(t, n != 0, e.ToError(), Errno.ERESTARTSYS, "sendto", file);
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    /// <summary>sendto(2).</summary>
    public static Errno SendTo(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        return SendToImpl(t, args[0].Int(), args[1].Pointer(), args[2].Uint64(), args[3].Int(), args[4].Pointer(), args[5].Uint(), out rval);
    }
}
