// Port of pkg/sentry/socket/hostinet/socket.go, socket_unsafe.go, and
// sockopt.go: sockets backed by host sockets, their I/O, socket options,
// ioctls, and the provider that creates them. Save and restore
// (save_restore.go) are in HostinetState.cs.
//
// The host socket is always non-blocking; the sentry emulates blocking by
// waiting on fdnotifier events. Go hands block addresses straight to the
// host. Here array-backed blocks are pinned for the length of each call.

using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Marshalling;
using Gvx.Safemem;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using FdnotifierPkg = Gvx.Fdnotifier.Fdnotifier;
using HostfdPkg = Gvx.Sentry.Hostfd.Hostfd;
using InetPkg = Gvx.Sentry.Inet.Inet;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using KTime = Gvx.Sentry.Ktime.Time;
using ReadOptions = Gvx.Sentry.Vfs.ReadOptions;
using SockfsPkg = Gvx.Sentry.Fsimpl.Sockfs.Sockfs;
using SocketPkg = Gvx.Sentry.Socket.Socket;
using SysErr = Gvx.Syserr.Error;
using WriteOptions = Gvx.Sentry.Vfs.WriteOptions;

namespace Gvx.Sentry.Socket.Hostinet;

/// <summary>A socket backed by a host socket (Go: hostinet.Socket).</summary>
public sealed partial class Socket : FileDescriptionImpl, ISocket
{
    // The size of the largest socket address hostinet supports
    // (sizeof(sockaddr_in6)).
    internal const int SizeofSockaddr = 28;

    // The largest control message buffer of a host recvmsg or sendmsg.
    internal const int MaxControlLen = 1024;

    private const long AllowedRecvMsgFlags = Linux.MSG_CTRUNC | Linux.MSG_DONTWAIT | Linux.MSG_ERRQUEUE | Linux.MSG_NOSIGNAL |
        Linux.MSG_OOB | Linux.MSG_PEEK | Linux.MSG_TRUNC | Linux.MSG_WAITALL;

    private const long AllowedSendMsgFlags = Linux.MSG_DONTWAIT | Linux.MSG_EOR | Linux.MSG_FASTOPEN | Linux.MSG_MORE |
        Linux.MSG_NOSIGNAL | Linux.MSG_OOB;

    // Linux values of x/sys/unix constants that pkg/abi/linux lacks.
    private const int IP_RECVERR = 11, IPV6_RECVERR = 25;
    private const int SOCK_NONBLOCK = 0x800, SOCK_CLOEXEC = 0x80000;

    /// <summary>The file description.</summary>
    public readonly FileDescription Vfsfd = new();

    private readonly SendReceiveTimeout _timeouts = new();
    private readonly long _family;
    private readonly SockType _stype;
    private readonly long _protocol;
    private readonly Queue _queue = new();

    // persistentEventMask holds the events EventRegister has made fdnotifier
    // watch for; bits are never cleared. _persistentEntry is a no-op waiter
    // registered for them once the mask is non-zero. Both are guarded by
    // _persistentEventMu; the mask is also read atomically.
    private readonly Lock _persistentEventMu = new();
    private ulong _persistentEventMask;
    private readonly Entry _persistentEntry = new();

    // The host socket. It has O_NONBLOCK.
    private int _fd;

    // Set by shutdown(SHUT_RD or SHUT_RDWR).
    private int _recvClosed;

    // The backlog of the most recent listen(2).
    private int _listenBacklog;

    private Socket(long family, SockType stype, long protocol, int fd)
    {
        _family = family;
        _stype = stype;
        _protocol = protocol;
        _fd = fd;
        InitLocks(new FileLocks());
    }

    /// <summary>The host socket descriptor, or -1.</summary>
    public int HostFD => _fd;

    /// <summary>The backlog of the most recent listen(2).</summary>
    public int ListenBacklog => Volatile.Read(ref _listenBacklog);

    // Go: newSocket.
    internal static SysErr? NewSocket(KTask t, long family, SockType stype, long protocol, int fd, uint flags, out FileDescription? file)
    {
        file = null;
        Mount mnt = t.Kernel().SocketMount()!;
        Dentry d = SockfsPkg.NewDentry(t, mnt);
        try
        {
            var s = new Socket(family, stype, protocol, fd);
            Errno err = FdnotifierPkg.AddFD(fd, s._queue);
            if (err != Errno.NOERRNO)
            {
                return Syserr.FromError(err);
            }
            err = s.Vfsfd.Init(s, (uint)Linux.O_RDWR | (flags & (uint)Linux.O_NONBLOCK), t.Credentials(), mnt, d, new FileDescriptionOptions
            {
                DenyPRead = true,
                DenyPWrite = true,
                UseDentryMetadata = true,
                SpecialFile = true,
            });
            if (err != Errno.NOERRNO)
            {
                FdnotifierPkg.RemoveFD(fd);
                return Syserr.FromError(err);
            }
            file = s.Vfsfd;
            return null;
        }
        finally
        {
            d.DecRef(t);
        }
    }

    public override void Release(IContext ctx)
    {
        KernelT.KernelFromContext(ctx)?.DeleteSocket(Vfsfd);
        if (_fd < 0)
        {
            return;
        }
        FdnotifierPkg.RemoveFD(_fd);
        Posix.Close(_fd);
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    public override bool Epollable() => true;

    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result)
    {
        result = 0;
        if (_fd < 0)
        {
            return Errno.ECONNRESET;
        }
        return HostIoctl(ctx, _fd, uio, args);
    }

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.ESPIPE;
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        // Flags other than RWF_NOWAIT are ignored; RWF_NOWAIT is unsupported.
        if (opts.Flags != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        if (_fd < 0)
        {
            return Errno.ECONNRESET;
        }
        FdIO io = FdIO.Get(_fd);
        Errno err = dst.CopyOutFrom(ctx, io, out n);
        FdIO.Put(io);
        return err;
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.ESPIPE;
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        if (_family == Linux.AF_PACKET)
        {
            // AF_PACKET sockets do not allow Write.
            return Errno.EACCES;
        }
        if (opts.Flags != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        if (_fd < 0)
        {
            if (_stype == Linux.SOCK_STREAM || _stype == Linux.SOCK_SEQPACKET)
            {
                Linux.SignalNoInfoFuncFromContext(ctx)?.Invoke(new Signal(Linux.SIGPIPE));
                return Errno.EPIPE;
            }
            return Errno.ECONNRESET;
        }
        if (IsOversizedPing(src.NumBytes))
        {
            return Errno.EMSGSIZE;
        }
        FdIO io = FdIO.Get(_fd);
        Errno err = src.CopyInTo(ctx, io, out n);
        FdIO.Put(io);
        return err;
    }

    // Go: isOversizedPing.
    private bool IsOversizedPing(long length) => Hostinet.IsOversizedPing(_family, _stype.Value, _protocol, length);

    public override EventMask Readiness(EventMask mask)
    {
        if (_fd < 0)
        {
            return EventMask.EventHUp | EventMask.EventErr | EventMask.EventRdHUp;
        }
        return FdnotifierPkg.NonBlockingPoll(_fd, mask);
    }

    public override Errno EventRegister(Entry e)
    {
        if (_fd < 0)
        {
            _queue.EventRegister(e);
            return Errno.NOERRNO;
        }
        EventMask em = e.Mask;
        if ((em & ~(EventMask)Volatile.Read(ref _persistentEventMask)) != 0)
        {
            Errno err = AddPersistentEvents(em);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        _queue.EventRegister(e);
        return Errno.NOERRNO;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private Errno AddPersistentEvents(EventMask em)
    {
        lock (_persistentEventMu)
        {
            var pem = (EventMask)_persistentEventMask;
            EventMask newMask = pem | em;
            if (pem != newMask)
            {
                if (pem == 0)
                {
                    _persistentEntry.Init(NoopListener.Instance, newMask);
                    _queue.EventRegister(_persistentEntry);
                }
                else
                {
                    _persistentEntry.SetQueuedMask(_queue, newMask);
                }
                Errno err = FdnotifierPkg.UpdateFD(_fd);
                if (err != Errno.NOERRNO)
                {
                    if (pem == 0)
                    {
                        _queue.EventUnregister(_persistentEntry);
                    }
                    return err;
                }
                Volatile.Write(ref _persistentEventMask, (ulong)newMask);
            }
        }
        return Errno.NOERRNO;
    }

    public override void EventUnregister(Entry e) => _queue.EventUnregister(e);

    // Go: eventRegisterTransient. Unlike EventRegister, the events stop being
    // watched after eventUnregisterTransient.
    private Errno EventRegisterTransient(Entry e)
    {
        _queue.EventRegister(e);
        Errno err = FdnotifierPkg.UpdateFD(_fd);
        if (err != Errno.NOERRNO)
        {
            _queue.EventUnregister(e);
        }
        return err;
    }

    // Go: eventUnregisterTransient.
    private void EventUnregisterTransient(Entry e)
    {
        _queue.EventUnregister(e);
        Errno err = FdnotifierPkg.UpdateFD(_fd);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException(err.ToString());
        }
    }

    public SysErr? Connect(KTask t, ReadOnlySpan<byte> sockaddr, bool blocking)
    {
        if (_fd < 0)
        {
            return Syserr.ErrConnectionAborted;
        }
        if (sockaddr.Length > SizeofSockaddr)
        {
            sockaddr = sockaddr[..SizeofSockaddr];
        }
        int r = Posix.ConnectRaw(_fd, sockaddr);
        if (r == 0)
        {
            return null;
        }
        Errno errno = HostErrno.FromResult(r);
        // The host socket is non-blocking, so a blocking connect returns
        // EINPROGRESS and waits below.
        if (errno != Errno.EINPROGRESS || !blocking)
        {
            return Syserr.FromError(Hostinet.TranslateIOSyscallError(errno));
        }
        // Wait for writability, then read SO_ERROR (connect(2)).
        const EventMask writableMask = EventMask.WritableEvents;
        Entry e = Entry.NewChannelEntry(writableMask, out Sync.Notification ch);
        EventRegisterTransient(e);
        try
        {
            if ((Readiness(writableMask) & writableMask) == 0)
            {
                Errno berr = t.Block(ch);
                if (berr != Errno.NOERRNO)
                {
                    return Syserr.FromError(berr);
                }
            }
        }
        finally
        {
            EventUnregisterTransient(e);
        }
        Span<byte> v = stackalloc byte[4];
        r = Posix.Getsockopt(_fd, Linux.SOL_SOCKET, Linux.SO_ERROR, v, out _);
        if (r < 0)
        {
            return Syserr.FromError(HostErrno.FromResult(r));
        }
        int val = BinaryPrimitives.ReadInt32LittleEndian(v);
        if (val != 0)
        {
            return Syserr.FromError((Errno)(uint)val);
        }
        // Linux leaves a completed non-blocking connect in the CONNECTING
        // socket state. A second connect moves it to CONNECTED, so that a
        // later connect from the application fails as on a blocking socket.
        r = Posix.ConnectRaw(_fd, sockaddr);
        if (r < 0)
        {
            errno = HostErrno.FromResult(r);
            if (errno != Errno.EALREADY)
            {
                return Syserr.FromError(Hostinet.TranslateIOSyscallError(errno));
            }
        }
        return null;
    }

    public SysErr? Accept(KTask t, bool peerRequested, long flags, bool blocking, out int fd, out ISockAddr? peerAddr, out uint peerAddrLen)
    {
        fd = 0;
        peerAddr = null;
        peerAddrLen = 0;
        if (_fd < 0)
        {
            return Syserr.ErrConnectionAborted;
        }
        byte[]? peerAddrBuf = peerRequested ? new byte[SizeofSockaddr] : null;
        int afd = Accept4(peerAddrBuf, out int addrLen, out Errno syscallErr);
        if (blocking && syscallErr == Errno.EWOULDBLOCK)
        {
            Entry e = Entry.NewChannelEntry(EventMask.ReadableEvents | EventMask.EventHUp | EventMask.EventErr, out Sync.Notification ch);
            EventRegister(e);
            try
            {
                afd = Accept4(peerAddrBuf, out addrLen, out syscallErr);
                while (syscallErr == Errno.EWOULDBLOCK)
                {
                    syscallErr = t.Block(ch);
                    if (syscallErr != Errno.NOERRNO)
                    {
                        break;
                    }
                    afd = Accept4(peerAddrBuf, out addrLen, out syscallErr);
                }
            }
            finally
            {
                EventUnregister(e);
            }
        }
        if (peerRequested)
        {
            peerAddrLen = (uint)addrLen;
            peerAddr = SocketPkg.UnmarshalSockAddr(_family, peerAddrBuf.AsSpan(0, Math.Min(addrLen, SizeofSockaddr)));
        }
        if (syscallErr != Errno.NOERRNO)
        {
            return Syserr.FromError(syscallErr);
        }
        SysErr? err = NewSocket(t, _family, _stype, _protocol, afd, (uint)(flags & SOCK_NONBLOCK), out FileDescription? f);
        if (err is not null)
        {
            Posix.Close(afd);
            peerAddr = null;
            peerAddrLen = 0;
            return err;
        }
        try
        {
            Errno kerr = t.NewFDFrom(0, f!, new FDFlags { CloseOnExec = (flags & SOCK_CLOEXEC) != 0 }, out fd);
            t.Kernel().RecordSocket(f!);
            return Syserr.FromError(kerr);
        }
        finally
        {
            f!.DecRef(t);
        }
    }

    // Go: accept4. The host call is non-blocking and close-on-exec.
    private int Accept4(byte[]? addr, out int addrLen, out Errno err)
    {
        int r = Posix.Accept4Addr(_fd, addr, out addrLen, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (r < 0)
        {
            err = Hostinet.TranslateIOSyscallError(HostErrno.FromResult(r));
            addrLen = addr?.Length ?? 0;
            return 0;
        }
        err = Errno.NOERRNO;
        return r;
    }

    public SysErr? Bind(KTask t, ReadOnlySpan<byte> sockaddr)
    {
        if (_fd < 0)
        {
            return Syserr.ErrConnectionAborted;
        }
        if (sockaddr.Length > SizeofSockaddr)
        {
            sockaddr = sockaddr[..SizeofSockaddr];
        }
        int r = Posix.BindRaw(_fd, sockaddr);
        return r < 0 ? Syserr.FromError(HostErrno.FromResult(r)) : null;
    }

    public SysErr? Listen(KTask t, long backlog)
    {
        if (_fd < 0)
        {
            return Syserr.ErrConnectionAborted;
        }
        int r = Posix.ListenRaw(_fd, (int)backlog);
        if (r < 0)
        {
            return Syserr.FromError(HostErrno.FromResult(r));
        }
        Volatile.Write(ref _listenBacklog, (int)backlog);
        return null;
    }

    public SysErr? Shutdown(KTask t, long how)
    {
        if (_fd < 0)
        {
            return Syserr.ErrConnectionAborted;
        }
        switch (how)
        {
            case Linux.SHUT_RD:
            case Linux.SHUT_RDWR:
                // Mark the socket closed for reading.
                Volatile.Write(ref _recvClosed, 1);
                goto case Linux.SHUT_WR;
            case Linux.SHUT_WR:
                {
                    int r = Posix.Shutdown(_fd, (int)how);
                    return r < 0 ? Syserr.FromError(HostErrno.FromResult(r)) : null;
                }
            default:
                return Syserr.ErrInvalidArgument;
        }
    }

    public SysErr? GetSockOpt(KTask t, long level, long name, Addr outPtr, long outLen, out IMarshallable? value)
    {
        value = null;
        if (outLen < 0)
        {
            return Syserr.ErrInvalidArgument;
        }
        // Send and receive timeouts are handled in the sentry.
        if (level == Linux.SOL_SOCKET)
        {
            switch (name)
            {
                case Linux.SO_RCVTIMEO:
                    value = OptBytes.Of(Linux.NsecToTimeval(RecvTimeout()));
                    return null;
                case Linux.SO_SNDTIMEO:
                    value = OptBytes.Of(Linux.NsecToTimeval(SendTimeout()));
                    return null;
            }
        }
        SysErr? err = Hostinet.CheckGetSockOpt(level, name, outLen, _fd >= 0, out int bufLen, out int keep, out bool reset);
        if (err is not null)
        {
            return err;
        }
        if (reset)
        {
            // Reading SO_ERROR after EPOLLERR must still succeed.
            value = OptBytes.Int32((int)Errno.ECONNRESET);
            return null;
        }
        var opt = new byte[bufLen];
        int r = Posix.Getsockopt(_fd, (int)level, (int)name, opt, out int got);
        if (r < 0)
        {
            return Syserr.FromError(HostErrno.FromResult(r));
        }
        // A smaller buffer is allowed for some options: truncate to it.
        int len = Math.Min(got, bufLen);
        if (LookupSize(level, name) is ulong size && (ulong)outLen < size)
        {
            len = (int)outLen;
        }
        value = new OptBytes(len == opt.Length ? opt : opt.AsSpan(0, len).ToArray());
        return null;
    }

    private static ulong? LookupSize(long level, long name) =>
        Hostinet.LookupSockOpt(level, name, out SockOpt o) ? o.Size : null;

    public SysErr? SetSockOpt(KTask t, long level, long name, ReadOnlySpan<byte> opt)
    {
        if (level == Linux.SOL_TLS || (level == Linux.SOL_TCP && name == Linux.TCP_ULP))
        {
            return Syserr.ErrProtocolNotAvailable;
        }
        // Send and receive timeouts are handled in the sentry.
        if (level == Linux.SOL_SOCKET && (name == Linux.SO_RCVTIMEO || name == Linux.SO_SNDTIMEO))
        {
            Timeval v = MemoryMarshal.Read<Timeval>(opt[..Linux.SizeOfTimeval]);
            if (v.Usec < 0 || v.Usec >= 1_000_000)
            {
                return Syserr.ErrDomain;
            }
            if (name == Linux.SO_RCVTIMEO)
            {
                SetRecvTimeout(v.ToNsecCapped());
            }
            else
            {
                SetSendTimeout(v.ToNsecCapped());
            }
            return null;
        }
        SysErr? err = Hostinet.CheckSetSockOpt(level, name, opt.Length, _fd >= 0, t.HasRootCapability(Linux.CAP_NET_ADMIN), out bool pass, out int len);
        if (err is not null || !pass)
        {
            return err;
        }
        int r = Posix.Setsockopt(_fd, (int)level, (int)name, opt[..len]);
        return r < 0 ? Syserr.FromError(HostErrno.FromResult(r)) : null;
    }

    public SysErr? GetSockName(KTask t, out ISockAddr? addr, out uint addrLen)
    {
        addr = null;
        addrLen = 0;
        if (_fd < 0)
        {
            return Syserr.ErrConnectionAborted;
        }
        Span<byte> buf = stackalloc byte[SizeofSockaddr];
        buf.Clear();
        int r = Posix.Getsockname(_fd, buf, out int len);
        if (r < 0)
        {
            return Syserr.FromError(HostErrno.FromResult(r));
        }
        addr = SocketPkg.UnmarshalSockAddr(_family, buf);
        addrLen = (uint)len;
        return null;
    }

    public SysErr? GetPeerName(KTask t, out ISockAddr? addr, out uint addrLen)
    {
        addr = null;
        addrLen = 0;
        if (_fd < 0)
        {
            return Syserr.ErrConnectionAborted;
        }
        Span<byte> buf = stackalloc byte[SizeofSockaddr];
        buf.Clear();
        int r = Posix.Getpeername(_fd, buf, out int len);
        if (r < 0)
        {
            return Syserr.FromError(HostErrno.FromResult(r));
        }
        addr = SocketPkg.UnmarshalSockAddr(_family, buf);
        addrLen = (uint)len;
        return null;
    }

    public SysErr? GetPeerCreds(KTask t, out IMarshallable? creds)
    {
        creds = null;
        return Gvx.Tcpip.SyserrNetstack.ErrNotSupported;
    }

    public SysErr? RecvMsg(KTask t, IOSequence dst, long flags, bool haveDeadline, KTime deadline, bool senderRequested, ulong controlDataLen,
        out long n, out long msgFlags, out ISockAddr? senderAddr, out uint senderAddrLen, out ControlMessages controlMessages)
    {
        n = 0;
        msgFlags = 0;
        senderAddr = null;
        senderAddrLen = 0;
        controlMessages = default;
        // Only allow known and safe flags.
        if ((flags & ~AllowedRecvMsgFlags) != 0)
        {
            return Syserr.ErrInvalidArgument;
        }
        if (_fd < 0)
        {
            return Syserr.ErrConnectionReset;
        }
        RecvMsgReader rd = RecvMsgReader.Get(_fd, (int)flags, senderRequested, controlDataLen, dst.NumBytes);
        try
        {
            Errno err = rd.CopyToDst(t, dst, out n);
            // recv*(MSG_ERRQUEUE) never blocks, even without MSG_DONTWAIT.
            if ((flags & (Linux.MSG_DONTWAIT | Linux.MSG_ERRQUEUE)) == 0 && err == Errno.EWOULDBLOCK)
            {
                err = BlockingRecv(t, rd, dst, haveDeadline, deadline, err, out n);
            }
            if (err != Errno.NOERRNO)
            {
                n = 0;
                return Syserr.FromError(err);
            }
            // The sender address is empty in some cases, such as MSG_PEEK.
            if (senderRequested && rd.NameLen > 0)
            {
                senderAddr = SocketPkg.UnmarshalSockAddr(_family, rd.Name.AsSpan(0, Math.Min(rd.NameLen, SizeofSockaddr)));
            }
            senderAddrLen = (uint)rd.NameLen;
            msgFlags = rd.MsgFlags;
            if (!Hostinet.ParseControlMessages(rd.Control.AsSpan(0, rd.ControlLen), out controlMessages.IP))
            {
                n = 0;
                msgFlags = 0;
                senderAddr = null;
                senderAddrLen = 0;
                return Syserr.FromError(Errno.EINVAL);
            }
            return null;
        }
        finally
        {
            RecvMsgReader.Put(rd);
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private Errno BlockingRecv(KTask t, RecvMsgReader rd, IOSequence dst, bool haveDeadline, KTime deadline, Errno err, out long n)
    {
        n = 0;
        Entry? e = null;
        Sync.Notification? ch = null;
        try
        {
            while (err == Errno.EWOULDBLOCK)
            {
                // Blocking comes only from the host call, which then returned
                // no data.
                if (n != 0)
                {
                    throw new InvalidOperationException($"CopyOutFrom: got ({n}, {err}), wanted (0, {err})");
                }
                // A socket closed for reading has nothing more to read.
                if (Volatile.Read(ref _recvClosed) != 0)
                {
                    break;
                }
                if (ch is not null)
                {
                    err = t.BlockWithDeadline(ch, haveDeadline, deadline);
                    if (err != Errno.NOERRNO)
                    {
                        if (err == Errno.ETIMEDOUT)
                        {
                            err = Errno.EWOULDBLOCK;
                        }
                        break;
                    }
                }
                else
                {
                    e = Entry.NewChannelEntry(EventMask.ReadableEvents | EventMask.EventRdHUp | EventMask.EventHUp | EventMask.EventErr, out ch);
                    EventRegister(e);
                }
                err = rd.CopyToDst(t, dst, out n);
            }
        }
        finally
        {
            if (e is not null)
            {
                EventUnregister(e);
            }
        }
        return err;
    }

    public SysErr? SendMsg(KTask t, IOSequence src, ReadOnlySpan<byte> to, long flags, bool haveDeadline, KTime deadline, ControlMessages controlMessages, out long n)
    {
        n = 0;
        if (_family == Linux.AF_PACKET)
        {
            // AF_PACKET sockets do not allow SendMsg.
            return Syserr.ErrPermissionDenied;
        }
        // Only allow known and safe flags.
        if ((flags & ~AllowedSendMsgFlags) != 0)
        {
            return Syserr.ErrInvalidArgument;
        }
        if (_fd < 0)
        {
            if (_stype == Linux.SOCK_STREAM || _stype == Linux.SOCK_SEQPACKET)
            {
                t.SendSignal(Signals.SignalInfoNoInfo(new Signal(Linux.SIGPIPE), t, t));
                return Syserr.ErrBrokenPipe;
            }
            return Syserr.ErrConnectionReset;
        }
        if (IsOversizedPing(src.NumBytes))
        {
            return Syserr.ErrMessageTooLong;
        }
        int sysflags = (int)flags | Linux.MSG_DONTWAIT;
        // A zero-length src goes to sendto with a null buffer, which still
        // generates poll and epoll notifications.
        if (src.NumBytes == 0)
        {
            long r = Posix.Sendto(_fd, default, sysflags, to);
            if (r < 0)
            {
                return Syserr.FromError(HostErrno.FromResult(r));
            }
            n = r;
            return null;
        }
        SendMsgWriter w = SendMsgWriter.Get(_fd, sysflags, src.NumBytes, to);
        try
        {
            int space = Math.Min(Control.Control.CmsgsSpace(t, controlMessages), MaxControlLen);
            if (space > 0)
            {
                w.ControlLen = Control.Control.PackControlMessages(t, controlMessages, w.ControlBuffer(space), 0);
            }
            Errno err = src.CopyInTo(t, w, out n);
            if ((flags & Linux.MSG_DONTWAIT) == 0 && err == Errno.EWOULDBLOCK)
            {
                err = BlockingSend(t, w, src, haveDeadline, deadline, err, ref n);
            }
            return Syserr.FromError(err);
        }
        finally
        {
            SendMsgWriter.Put(w);
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private Errno BlockingSend(KTask t, SendMsgWriter w, IOSequence src, bool haveDeadline, KTime deadline, Errno err, ref long n)
    {
        Entry? e = null;
        Sync.Notification? ch = null;
        try
        {
            while (err == Errno.EWOULDBLOCK)
            {
                // Blocking comes only from the host call, which then sent
                // no data.
                if (n != 0)
                {
                    throw new InvalidOperationException($"CopyInTo: got ({n}, {err}), wanted (0, {err})");
                }
                if (ch is not null)
                {
                    err = t.BlockWithDeadline(ch, haveDeadline, deadline);
                    if (err != Errno.NOERRNO)
                    {
                        if (err == Errno.ETIMEDOUT)
                        {
                            err = Errno.EWOULDBLOCK;
                        }
                        break;
                    }
                }
                else
                {
                    e = Entry.NewChannelEntry(EventMask.WritableEvents | EventMask.EventHUp | EventMask.EventErr, out ch);
                    EventRegister(e);
                }
                err = src.CopyInTo(t, w, out n);
            }
        }
        finally
        {
            if (e is not null)
            {
                EventUnregister(e);
            }
        }
        return err;
    }

    public uint State()
    {
        if (_fd < 0)
        {
            return _stype == Linux.SOCK_STREAM ? (uint)Linux.TCP_CLOSE : 0;
        }
        Span<byte> buf = stackalloc byte[Linux.SizeOfTCPInfo];
        int r = Posix.Getsockopt(_fd, Linux.SOL_TCP, Linux.TCP_INFO, buf, out int len);
        if (r < 0)
        {
            Errno err = HostErrno.FromResult(r);
            if (err != Errno.ENOPROTOOPT)
            {
                Log.Warningf($"Failed to get TCP socket info from fd {_fd}: {err}");
            }
            // For non-TCP sockets, silently ignore the failure.
            return 0;
        }
        if (len != Linux.SizeOfTCPInfo)
        {
            Log.Warningf($"Failed to get TCP socket info from fd {_fd}: getsockopt(2) returned {len} bytes, expecting {Linux.SizeOfTCPInfo} bytes.");
            return 0;
        }
        // tcpi_state is the first byte of struct tcp_info.
        return buf[0];
    }

    public (long Family, SockType Type, long Protocol) Type() => (_family, _stype, _protocol);

    public void SetRecvTimeout(long nanoseconds) => _timeouts.SetRecvTimeout(nanoseconds);

    public long RecvTimeout() => _timeouts.RecvTimeout();

    public void SetSendTimeout(long nanoseconds) => _timeouts.SetSendTimeout(nanoseconds);

    public long SendTimeout() => _timeouts.SendTimeout();

    // Go: ioctl (socket_unsafe.go).
    private static Errno HostIoctl(IContext ctx, int fd, IIO io, in SyscallArguments args)
    {
        ulong cmd = (ulong)(uint)args[1].Int();
        switch (Hostinet.ClassifyIoctl(cmd))
        {
            case Hostinet.IoctlKind.QueueSize:
                {
                    int r = Posix.IoctlInt(fd, cmd, out int val);
                    if (r < 0)
                    {
                        return Hostinet.TranslateIOSyscallError(HostErrno.FromResult(r));
                    }
                    Span<byte> buf = stackalloc byte[4];
                    BinaryPrimitives.WriteInt32LittleEndian(buf, val);
                    return io.CopyOut(ctx, args[2].Pointer(), buf, default, out _);
                }
            case Hostinet.IoctlKind.IfReq:
                {
                    var ifr = default(IFReq);
                    Span<byte> b = Marshaller.AsBytes(ref ifr);
                    Errno err = io.CopyIn(ctx, args[2].Pointer(), b, default, out _);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    int r = Posix.Ioctl(fd, cmd, b);
                    if (r < 0)
                    {
                        return Hostinet.TranslateIOSyscallError(HostErrno.FromResult(r));
                    }
                    return io.CopyOut(ctx, args[2].Pointer(), b, default, out _);
                }
            case Hostinet.IoctlKind.IfConf:
                return IfConfIoctl(ctx, fd, io, cmd, args[2].Pointer());
            case Hostinet.IoctlKind.Ethtool:
                return EthtoolIoctl(ctx, io, args[2].Pointer());
            default:
                return Errno.ENOTTY;
        }
    }

    // The SIOCGIFCONF case of ioctl. A non-null guest buffer gets a sentry
    // buffer of the same size for the host call.
    private static Errno IfConfIoctl(IContext ctx, int fd, IIO io, ulong cmd, Addr addr)
    {
        var ifc = default(IFConf);
        Errno err = io.CopyIn(ctx, addr, Marshaller.AsBytes(ref ifc), default, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var nested = new IFConf { Len = ifc.Len };
        byte[]? ifcBuf = null;
        if (ifc.Ptr != 0 && ifc.Len > 0)
        {
            ifcBuf = GC.AllocateArray<byte>(ifc.Len, pinned: true);
            nested.Ptr = (ulong)Marshal.UnsafeAddrOfPinnedArrayElement(ifcBuf, 0);
        }
        int r = Posix.Ioctl(fd, cmd, Marshaller.AsBytes(ref nested));
        GC.KeepAlive(ifcBuf);
        if (r < 0)
        {
            return Hostinet.TranslateIOSyscallError(HostErrno.FromResult(r));
        }
        // Copy out the buffer if it was non-null.
        if (ifc.Ptr != 0)
        {
            err = io.CopyOut(ctx, new Addr(ifc.Ptr), ifcBuf ?? [], default, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        ifc.Len = nested.Len;
        return io.CopyOut(ctx, addr, Marshaller.AsBytes(ref ifc), default, out _);
    }

    // The SIOCETHTOOL case of ioctl: only ETHTOOL_GFEATURES, answered from
    // the features the stack queried.
    private static Errno EthtoolIoctl(IContext ctx, IIO io, Addr addr)
    {
        var ifr = default(IFReq);
        Errno err = io.CopyIn(ctx, addr, Marshaller.AsBytes(ref ifr), default, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // The first 32 bits at ifr_data name the subcommand.
        var ifrData = new Addr(BinaryPrimitives.ReadUInt64LittleEndian(ifr.Data));
        Span<byte> cmdBuf = stackalloc byte[4];
        err = io.CopyIn(ctx, ifrData, cmdBuf, default, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (BinaryPrimitives.ReadUInt32LittleEndian(cmdBuf) != Linux.ETHTOOL_GFEATURES)
        {
            return Errno.EOPNOTSUPP;
        }
        var gfeatures = default(EthtoolGFeatures);
        err = io.CopyIn(ctx, ifrData, Marshaller.AsBytes(ref gfeatures), default, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (InetPkg.StackFromContext(ctx) is not { } stk)
        {
            return Errno.ENODEV;
        }
        string name = Hostinet.IfName(ifr);
        Inet.Interface iface = default;
        bool found = false;
        foreach (var (_, i) in stk.Interfaces())
        {
            if (i.Name == name)
            {
                iface = i;
                found = true;
                break;
            }
        }
        if (!found)
        {
            return Errno.ENODEV;
        }
        EthtoolGetFeaturesBlock[] features = iface.Features ?? [];
        int blksToCopy = (int)Math.Min(gfeatures.Size, (uint)features.Length);
        gfeatures.Size = (uint)blksToCopy;
        err = io.CopyOut(ctx, ifrData, Marshaller.AsBytes(ref gfeatures), default, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Addr next = ifrData.AddLength((ulong)Unsafe.SizeOf<EthtoolGFeatures>(), out bool ok);
        for (int i = 0; i < blksToCopy; i++)
        {
            if (!ok)
            {
                return Errno.EFAULT;
            }
            EthtoolGetFeaturesBlock blk = features[i];
            err = io.CopyOut(ctx, next, Marshaller.AsBytes(ref blk), default, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            next = next.AddLength((ulong)Unsafe.SizeOf<EthtoolGetFeaturesBlock>(), out ok);
        }
        return Errno.NOERRNO;
    }

    // Reads and writes a host socket as a file (Go: hostfd.ReadWriterAt at
    // offset -1). Instances are cached per thread so I/O does not allocate.
    private sealed class FdIO : IReader, IWriter
    {
        [ThreadStatic]
        private static FdIO? t_cache;

        private int _fd;

        public static FdIO Get(int fd)
        {
            FdIO io = t_cache ?? new FdIO();
            t_cache = null;
            io._fd = fd;
            return io;
        }

        public static void Put(FdIO io) => t_cache = io;

        public Errno ReadToBlocks(BlockSeq dsts, out ulong n)
        {
            if (dsts.IsEmpty)
            {
                n = 0;
                return Errno.NOERRNO;
            }
            return HostfdPkg.Preadv2(_fd, dsts, -1, 0, out n);
        }

        public Errno WriteFromBlocks(BlockSeq srcs, out ulong n)
        {
            if (srcs.IsEmpty)
            {
                n = 0;
                return Errno.NOERRNO;
            }
            return HostfdPkg.Pwritev2(_fd, srcs, -1, 0, out n);
        }
    }

    // Builds iovecs with absolute addresses over a block sequence, pinning
    // array-backed blocks (Go: safemem.IovecsFromBlockSeq).
    private ref struct Iovecs
    {
        private const int StackIovecs = 8;

        public Span<Iovec> Span;
        private Iovec[]? _rented;
        private HostfdPkg.Pins _pins;

        public Iovecs(BlockSeq bs, Span<Iovec> stack)
        {
            int nb = bs.NumBlocks();
            Span = nb <= stack.Length ? stack[..nb] : (_rented = ArrayPool<Iovec>.Shared.Rent(nb)).AsSpan(0, nb);
            int i = 0;
            foreach (Block b in bs)
            {
                nint addr = b.Array is { } array ? _pins.AddressOf(array, b.Start) : b.Start;
                Span[i++] = new Iovec { Base = addr, Len = (ulong)b.Len };
            }
        }

        public void Dispose()
        {
            _pins.Release();
            if (_rented is not null)
            {
                ArrayPool<Iovec>.Shared.Return(_rented);
            }
        }

        public static int StackSize => StackIovecs;
    }

    // The reader that recvmsg copies through (Go: recvmsgToBlocks and
    // recvMsgFromHost). Instances are cached per thread.
    private sealed class RecvMsgReader : IReader
    {
        [ThreadStatic]
        private static RecvMsgReader? t_cache;

        private int _fd;
        private int _flags;
        private bool _senderRequested;
        private int _controlLen;
        private long _dstBytes;

        public readonly byte[] Name = new byte[SizeofSockaddr];
        public int NameLen;
        public byte[] Control = [];
        public int ControlLen;
        public int MsgFlags;

        public static RecvMsgReader Get(int fd, int flags, bool senderRequested, ulong controlLen, long dstBytes)
        {
            RecvMsgReader r = t_cache ?? new RecvMsgReader();
            t_cache = null;
            r._fd = fd;
            r._flags = flags;
            r._senderRequested = senderRequested;
            r._controlLen = (int)Math.Min(controlLen, MaxControlLen);
            if (r._controlLen > r.Control.Length)
            {
                r.Control = new byte[MaxControlLen];
            }
            r._dstBytes = dstBytes;
            r.NameLen = 0;
            r.ControlLen = 0;
            r.MsgFlags = 0;
            return r;
        }

        public static void Put(RecvMsgReader r) => t_cache = r;

        // Go: copyToDst. An empty dst still makes the host call, to fetch
        // control messages, the sender address, or errors.
        public Errno CopyToDst(KTask t, IOSequence dst, out long n)
        {
            if (dst.NumBytes == 0)
            {
                Errno err = FromHost(default, out ulong hn);
                n = (long)hn;
                return err;
            }
            return dst.CopyOutFrom(t, this, out n);
        }

        public Errno ReadToBlocks(BlockSeq dsts, out ulong n)
        {
            n = 0;
            // Refuse to do anything if any part of dst was unusable.
            if ((ulong)_dstBytes != dsts.NumBytes || dsts.IsEmpty)
            {
                return Errno.NOERRNO;
            }
            Span<Iovec> stack = stackalloc Iovec[Iovecs.StackSize];
            var iovs = new Iovecs(dsts, stack);
            try
            {
                return FromHost(iovs.Span, out n);
            }
            finally
            {
                iovs.Dispose();
            }
        }

        // Go: recvMsgFromHost.
        private Errno FromHost(ReadOnlySpan<Iovec> iovs, out ulong n)
        {
            n = 0;
            Span<byte> name = _senderRequested ? Name : default;
            Span<byte> control = _controlLen > 0 ? Control.AsSpan(0, _controlLen) : default;
            long r = Posix.RecvmsgIov(_fd, iovs, name, control, _flags | Linux.MSG_DONTWAIT, out int nameLen, out int controlLen, out int msgFlags);
            if (r < 0)
            {
                return Hostinet.TranslateIOSyscallError(HostErrno.FromResult(r));
            }
            n = (ulong)r;
            NameLen = _senderRequested ? nameLen : 0;
            ControlLen = _controlLen > 0 ? controlLen : 0;
            MsgFlags = msgFlags;
            return Errno.NOERRNO;
        }
    }

    // The writer that sendmsg copies through (Go: sendmsgFromBlocks).
    // Instances are cached per thread.
    private sealed class SendMsgWriter : IWriter
    {
        [ThreadStatic]
        private static SendMsgWriter? t_cache;

        private int _fd;
        private int _sysflags;
        private long _srcBytes;
        private byte[] _to = new byte[SizeofSockaddr];
        private int _toLen;
        private byte[] _control = [];
        public int ControlLen;

        public static SendMsgWriter Get(int fd, int sysflags, long srcBytes, ReadOnlySpan<byte> to)
        {
            SendMsgWriter w = t_cache ?? new SendMsgWriter();
            t_cache = null;
            w._fd = fd;
            w._sysflags = sysflags;
            w._srcBytes = srcBytes;
            if (to.Length > w._to.Length)
            {
                w._to = new byte[to.Length];
            }
            to.CopyTo(w._to);
            w._toLen = to.Length;
            w.ControlLen = 0;
            return w;
        }

        public static void Put(SendMsgWriter w) => t_cache = w;

        public Span<byte> ControlBuffer(int space)
        {
            if (_control.Length < space)
            {
                _control = new byte[MaxControlLen];
            }
            return _control.AsSpan(0, space);
        }

        public Errno WriteFromBlocks(BlockSeq srcs, out ulong n)
        {
            n = 0;
            // Refuse to do anything if any part of src was unusable.
            if ((ulong)_srcBytes != srcs.NumBytes)
            {
                return Errno.NOERRNO;
            }
            if (srcs.IsEmpty && ControlLen == 0)
            {
                return Errno.NOERRNO;
            }
            ReadOnlySpan<byte> to = _to.AsSpan(0, _toLen);
            if (srcs.NumBlocks() == 1 && ControlLen == 0)
            {
                // sendto skips building iovecs.
                long r = Posix.Sendto(_fd, srcs.Head().ToSpan(), _sysflags, to);
                if (r < 0)
                {
                    return Hostinet.TranslateIOSyscallError(HostErrno.FromResult(r));
                }
                n = (ulong)r;
                return Errno.NOERRNO;
            }
            Span<Iovec> stack = stackalloc Iovec[Iovecs.StackSize];
            var iovs = new Iovecs(srcs, stack);
            try
            {
                long r = Posix.SendmsgIov(_fd, iovs.Span, to, _control.AsSpan(0, ControlLen), _sysflags);
                if (r < 0)
                {
                    return Hostinet.TranslateIOSyscallError(HostErrno.FromResult(r));
                }
                n = (ulong)r;
                return Errno.NOERRNO;
            }
            finally
            {
                iovs.Dispose();
            }
        }
    }
}
