// Port of pkg/sentry/socket/unix/unix.go and socket_refs.go: the AF_UNIX
// socket over a transport endpoint, and its provider. Go registers the
// provider in init; call Unix.Register at startup.

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Refs;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Socket.Control;
using Gvx.Sentry.Socket.Netstack;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using SyserrNetstack = Gvx.Tcpip.SyserrNetstack;
using Gvx.Usermem;
using Gvx.Waiter;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using ControlPkg = Gvx.Sentry.Socket.Control.Control;
using Credentials = Gvx.Sentry.Kernel.Auth.Credentials;
using FspathPath = Gvx.Fspath.Path;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using KTime = Gvx.Sentry.Ktime.Time;
using NetstackPkg = Gvx.Sentry.Socket.Netstack.Netstack;
using ReadOptions = Gvx.Sentry.Vfs.ReadOptions;
using SockfsPkg = Gvx.Sentry.Fsimpl.Sockfs.Sockfs;
using SocketControlMessages = Gvx.Sentry.Socket.ControlMessages;
using SocketPkg = Gvx.Sentry.Socket.Socket;
using SysErr = Gvx.Syserr.Error;
using TransportPkg = Gvx.Sentry.Socket.Unix.Transport.Transport;
using UnixControlMessages = Gvx.Sentry.Socket.Unix.Transport.ControlMessages;
using WriteOptions = Gvx.Sentry.Vfs.WriteOptions;

namespace Gvx.Sentry.Socket.Unix;

/// <summary>A Unix domain socket over a transport endpoint (Go: unix.Socket).</summary>
public sealed partial class Socket : FileDescriptionImpl, ISocket, ICredentialer, ITryRefCounter, ICheckedObject
{
    /// <summary>The file description.</summary>
    public readonly FileDescription Vfsfd = new();

    private readonly SendReceiveTimeout _timeouts = new();
    private AtomicRefCount _refs;

    private readonly InetNamespace? _namespace;
    private readonly IEndpoint _ep;
    private readonly SockType _stype;

    // The name in the abstract socket namespace, once bound there. Neither
    // changes after the bind.
    private ByteString _abstractName;
    private bool _abstractBound;

    [ThreadStatic]
    private static EndpointReader? t_reader;

    [ThreadStatic]
    private static EndpointWriter? t_writer;

    private Socket(IEndpoint ep, SockType stype, InetNamespace? ns)
    {
        _ep = ep;
        _stype = stype;
        _namespace = ns;
        _refs.InitRefs(this);
    }

    /// <summary>
    /// Creates a socket file in the global sockfs mount (Go: NewSockfsFile).
    /// </summary>
    public static SysErr? NewSockfsFile(KTask t, IEndpoint ep, SockType stype, out FileDescription? fd)
    {
        fd = null;
        Mount mnt = t.Kernel().SocketMount()!;
        Dentry d = SockfsPkg.NewDentry(t, mnt);
        try
        {
            InetNamespace? ns = t.GetNetworkNamespace();
            Errno err = NewFileDescription(ep, stype, Linux.O_RDWR, ns, mnt, d, new FileLocks(), t.Credentials(), out fd);
            if (err != Errno.NOERRNO)
            {
                ns?.DecRef(t);
                return Syserr.FromError(err);
            }
            return null;
        }
        finally
        {
            d.DecRef(t);
        }
    }

    /// <summary>Creates a socket file description on mnt and d (Go: NewFileDescription).</summary>
    public static Errno NewFileDescription(IEndpoint ep, SockType stype, uint flags, InetNamespace? ns, Mount mnt, Dentry d, FileLocks locks, Credentials creds, out FileDescription? fd)
    {
        fd = null;
        // AF_UNIX SOCK_RAW sockets are SOCK_DGRAM and need no CAP_NET_RAW.
        if (stype == Linux.SOCK_RAW)
        {
            stype = Linux.SOCK_DGRAM;
        }
        var sock = new Socket(ep, stype, ns);
        sock.InitLocks(locks);
        Errno err = sock.Vfsfd.Init(sock, flags, creds, mnt, d, new FileDescriptionOptions
        {
            DenyPRead = true,
            DenyPWrite = true,
            UseDentryMetadata = true,
            SpecialFile = true,
        });
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = sock.Vfsfd;
        return Errno.NOERRNO;
    }

    // ---- references (socket_refs.go) ----

    public string RefType() => "unix.Socket";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    public bool LogRefs() => false;

    public long ReadRefs() => _refs.ReadRefs();

    public void IncRef() => _refs.IncRef(this);

    public bool TryIncRef() => _refs.TryIncRef(this);

    public void DecRef(IContext ctx)
    {
        if (!_refs.DecRef(this))
        {
            return;
        }
        KernelT.KernelFromContext(ctx)?.DeleteSocket(Vfsfd);
        _ep.Close(ctx);
        if (_abstractBound)
        {
            _namespace!.AbstractSockets().Remove(_abstractName, this);
        }
        _namespace?.DecRef(ctx);
    }

    /// <summary>
    /// Drops the file's reference only, since the abstract socket namespace
    /// may hold another.
    /// </summary>
    public override void Release(IContext ctx) => DecRef(ctx);

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    /// <summary>The transport endpoint (Go: Endpoint).</summary>
    public IEndpoint Endpoint() => _ep;

    public SysErr? GetSockOpt(KTask t, long level, long name, Addr outPtr, long outLen, out IMarshallable? value)
    {
        value = null;
        if (level != Linux.SOL_SOCKET)
        {
            return Syserr.ErrEndpointOperation;
        }
        return SockOpts.GetSockOptSocket(t, this, new UnixCommonEndpoint(_ep), Linux.AF_UNIX, _ep.Type(), name, outLen, out value);
    }

    // accept(2) that blocks until a connection is ready.
    private SysErr? BlockingAccept(KTask t, StrongBox<Address>? peerAddr, out IEndpoint? ep)
    {
        Entry e = Entry.NewChannelEntry(EventMask.ReadableEvents, out Sync.Notification ch);
        EventRegister(e);
        try
        {
            while (true)
            {
                SysErr? err = _ep.Accept(t, peerAddr, out ep);
                if (err != Syserr.ErrWouldBlock)
                {
                    return err;
                }
                Errno berr = t.Block(ch);
                if (berr != Errno.NOERRNO)
                {
                    return Syserr.FromError(berr);
                }
            }
        }
        finally
        {
            EventUnregister(e);
        }
    }

    public SysErr? Accept(KTask t, bool peerRequested, long flags, bool blocking, out int fd, out ISockAddr? peerAddr, out uint peerAddrLen)
    {
        fd = 0;
        peerAddr = null;
        peerAddrLen = 0;
        StrongBox<Address>? peer = peerRequested ? new StrongBox<Address>() : null;
        SysErr? err = _ep.Accept(t, peer, out IEndpoint? ep);
        if (err is not null)
        {
            if (err != Syserr.ErrWouldBlock || !blocking)
            {
                return err;
            }
            err = BlockingAccept(t, peer, out ep);
            if (err is not null)
            {
                return err;
            }
        }
        err = NewSockfsFile(t, ep!, _stype, out FileDescription? ns);
        if (err is not null)
        {
            return err;
        }
        try
        {
            if ((flags & Linux.SOCK_NONBLOCK) != 0)
            {
                ns!.SetStatusFlags(t, t.Credentials(), Linux.SOCK_NONBLOCK);
            }
            if (peer is not null)
            {
                peerAddr = ConvertAddress(peer.Value, out peerAddrLen);
            }
            Errno e = t.NewFDFrom(0, ns!, new FDFlags { CloseOnExec = (flags & Linux.SOCK_CLOEXEC) != 0 }, out fd);
            if (e != Errno.NOERRNO)
            {
                fd = 0;
                peerAddr = null;
                peerAddrLen = 0;
                return Syserr.FromError(e);
            }
            t.Kernel().RecordSocket(ns!);
            return null;
        }
        finally
        {
            ns!.DecRef(t);
        }
    }

    private static bool IsAbstract(ReadOnlySpan<byte> path) => path.Length == 0 || path[0] == 0;

    public SysErr? Bind(KTask t, ReadOnlySpan<byte> sockaddr)
    {
        SysErr? e = ExtractPath(sockaddr, out ByteString p);
        if (e is not null)
        {
            return e;
        }
        if (_ep is not IBoundEndpoint bep)
        {
            // This socket cannot be bound.
            return Syserr.ErrInvalidArgument;
        }
        // An empty path autobinds to an abstract address.
        if (IsAbstract(p.Span))
        {
            // See net/unix/af_unix.c:unix_bind_abstract().
            var asn = _namespace!.AbstractSockets();
            SysErr? berr = asn.Bind(t, p, bep, this, out ByteString bound);
            if (berr is not null)
            {
                return berr;
            }
            var name = new ByteString(bound.Span[1..]);
            if (_ep.Bind(new Address(bound)) is { } err)
            {
                asn.Remove(name, this);
                return err;
            }
            _abstractName = name;
            _abstractBound = true;
            return null;
        }

        // See net/unix/af_unix.c:unix_bind_bsd().
        FspathPath path = FspathPath.Parse(p.Span);
        VirtualDentry root = t.FSContext().RootDirectory();
        VirtualDentry start = root;
        bool relPath = !path.Absolute;
        if (relPath)
        {
            start = t.FSContext().WorkingDirectory();
        }
        try
        {
            var pop = new PathOperation { Root = root, Start = start, Path = path };
            Errno err = Vfsfd.Stat(t, new StatOptions { Mask = Linux.STATX_MODE }, out Statx stat);
            if (err != Errno.NOERRNO)
            {
                return Syserr.FromError(err);
            }
            err = t.Kernel().VFS().MknodAt(t, t.Credentials(), ref pop, new MknodOptions
            {
                Mode = new Abi.FileMode((ushort)(Linux.S_IFSOCK | (stat.Mode & ~t.FSContext().Umask()))),
                Endpoint = bep,
            });
            if (err == Errno.EEXIST)
            {
                return Syserr.ErrAddressInUse;
            }
            if (err != Errno.NOERRNO)
            {
                return Syserr.FromError(err);
            }
            if (_ep.Bind(new Address(p)) is { } berr)
            {
                Errno unlinkErr = t.Kernel().VFS().UnlinkAt(t, t.Credentials(), ref pop);
                if (unlinkErr != Errno.NOERRNO)
                {
                    Log.Warningf($"failed to unlink socket file created for bind({GoText.Quote(p.Span)}): {unlinkErr}");
                }
                return berr;
            }
            return null;
        }
        finally
        {
            if (relPath)
            {
                start.DecRef(t);
            }
            root.DecRef(t);
        }
    }

    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result) =>
        NetstackPkg.Ioctl(ctx, new UnixCommonEndpoint(_ep), uio, sysno, args, out result);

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
        if (dst.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }
        EndpointReader r = t_reader ??= new EndpointReader();
        r.Reset(ctx, _ep, false, 0, false);
        Errno err = dst.CopyOutFrom(ctx, r, out n);
        r.Notify?.Invoke();
        // Drop any unused rights messages and the control messages.
        if (r.UnusedRights is { } unused)
        {
            foreach (IRightsControlMessage rm in unused)
            {
                rm.Release(ctx);
            }
        }
        r.Control.Release(ctx);
        r.Reset(null!, null!, false, 0, false);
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
        if (opts.Flags != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        KTask? t = KernelT.TaskFromContext(ctx);
        UnixControlMessages ctrl = ControlPkg.New(t, _ep);
        if (src.NumBytes == 0)
        {
            SysErr? err = _ep.SendMsg(ctx, [], ctrl, null, out long sn, out Action? notify);
            notify?.Invoke();
            n = sn;
            return err.ToError();
        }
        EndpointWriter w = t_writer ??= new EndpointWriter();
        w.Ctx = ctx;
        w.Endpoint = _ep;
        w.Control = ctrl;
        w.To = null;
        w.Notify = null;
        Errno e = src.CopyInTo(ctx, w, out n);
        w.Notify?.Invoke();
        w.Ctx = null!;
        w.Endpoint = null!;
        w.Control = default;
        w.Notify = null;
        return e;
    }

    public override bool Epollable() => true;

    public SysErr? SetSockOpt(KTask t, long level, long name, ReadOnlySpan<byte> optVal)
    {
        if (level != Linux.SOL_SOCKET)
        {
            return Syserr.ErrEndpointOperation;
        }
        return SockOpts.SetSockOptSocket(t, this, new UnixCommonEndpoint(_ep), name, optVal);
    }

    private bool IsPacket()
    {
        if (_stype == Linux.SOCK_DGRAM || _stype == Linux.SOCK_SEQPACKET)
        {
            return true;
        }
        if (_stype == Linux.SOCK_STREAM)
        {
            return false;
        }
        // Creation allows no other types.
        throw new InvalidOperationException($"Invalid socket type {_stype.Value}");
    }

    // Extracts and validates a path address.
    private static SysErr? ExtractPath(ReadOnlySpan<byte> sockaddr, out ByteString p)
    {
        p = default;
        SysErr? err = Unix.AddressAndFamily(sockaddr, out Address addr, out ushort family);
        if (err is not null)
        {
            return err == Syserr.ErrAddressFamilyNotSupported ? Syserr.ErrInvalidArgument : err;
        }
        if (family != Linux.AF_UNIX)
        {
            return Syserr.ErrInvalidArgument;
        }
        // GetAddress trims the address.
        ReadOnlySpan<byte> path = addr.Addr.Span;
        if (!IsAbstract(path) && path[^1] == '/')
        {
            // Binding a path with a trailing slash names a directory.
            return Syserr.ErrIsDir;
        }
        p = addr.Addr;
        return null;
    }

    public SysErr? GetPeerName(KTask t, out ISockAddr? addr, out uint addrLen)
    {
        addr = null;
        addrLen = 0;
        if (_ep.GetRemoteAddress(out Address a) is { } err)
        {
            return SyserrNetstack.TranslateNetstackError(err);
        }
        addr = ConvertAddress(a, out addrLen);
        return null;
    }

    public SysErr? GetPeerCreds(KTask t, out IMarshallable? creds)
    {
        creds = null;
        ICredentialsControlMessage? pCreds = _ep.PeerCreds();
        if (pCreds is null)
        {
            // As Linux's sock_getsockopt SO_PEERCRED with no peer.
            creds = OptBytes.Of(new ControlMessageCredentials { PID = 0, UID = AuthPkg.NoID, GID = AuthPkg.NoID });
            return null;
        }
        if (pCreds is not ISCMCredentials scmCreds)
        {
            return SyserrNetstack.ErrInvalidEndpointState;
        }
        var (pid, uid, gid) = scmCreds.Credentials(t);
        creds = OptBytes.Of(new ControlMessageCredentials { PID = pid.Value, UID = uid.Value, GID = gid.Value });
        return null;
    }

    public SysErr? GetSockName(KTask t, out ISockAddr? addr, out uint addrLen)
    {
        addr = null;
        addrLen = 0;
        if (_ep.GetLocalAddress(out Address a) is { } err)
        {
            return SyserrNetstack.TranslateNetstackError(err);
        }
        addr = ConvertAddress(a, out addrLen);
        return null;
    }

    public SysErr? Listen(KTask t, long backlog)
    {
        if (_ep.Listen(t, backlog) is { } err)
        {
            return err;
        }
        _ep.SetPeerCreds(ControlPkg.MakeCreds(t));
        return null;
    }

    // Returns the bound endpoint of a path address; the caller releases it.
    private SysErr? ExtractEndpoint(KTask t, ReadOnlySpan<byte> sockaddr, out IBoundEndpoint? ep)
    {
        ep = null;
        SysErr? err = ExtractPath(sockaddr, out ByteString path);
        if (err is not null)
        {
            return err;
        }
        if (path.Length == 0)
        {
            // Not allowed.
            return Syserr.ErrInvalidArgument;
        }
        if (IsAbstract(path.Span))
        {
            ep = _namespace!.AbstractSockets().BoundEndpointOf(new ByteString(path.Span[1..]));
            // No socket found.
            return ep is null ? Syserr.ErrConnectionRefused : null;
        }
        FspathPath p = FspathPath.Parse(path.Span);
        VirtualDentry root = t.FSContext().RootDirectory();
        VirtualDentry start = root;
        bool relPath = !p.Absolute;
        if (relPath)
        {
            start = t.FSContext().WorkingDirectory();
        }
        var pop = new PathOperation { Root = root, Start = start, Path = p, FollowFinalSymlink = true };
        Errno e = t.Kernel().VFS().BoundEndpointAt(t, t.Credentials(), ref pop, new BoundEndpointOptions { Addr = path }, out ep);
        root.DecRef(t);
        if (relPath)
        {
            start.DecRef(t);
        }
        return e != Errno.NOERRNO ? Syserr.FromError(e) : null;
    }

    public SysErr? Connect(KTask t, ReadOnlySpan<byte> sockaddr, bool blocking)
    {
        SysErr? err = ExtractEndpoint(t, sockaddr, out IBoundEndpoint? ep);
        if (err is not null)
        {
            return err;
        }
        try
        {
            // Initialize the peer credentials of the client endpoint.
            _ep.SetPeerCreds(ControlPkg.MakeCreds(t));
            err = _ep.Connect(t, ep!);
            if (err == Syserr.ErrWrongProtocolForSocket)
            {
                // Linux returns ECONNREFUSED for abstract sockets instead.
                ExtractPath(sockaddr, out ByteString path);
                if (IsAbstract(path.Span))
                {
                    err = Syserr.ErrConnectionRefused;
                }
            }
            return err;
        }
        finally
        {
            ep!.Release(t);
        }
    }

    public SysErr? SendMsg(KTask t, IOSequence src, ReadOnlySpan<byte> to, long flags, bool haveDeadline, KTime deadline, SocketControlMessages controlMessages, out long n)
    {
        n = 0;
        EndpointWriter w = t_writer ??= new EndpointWriter();
        w.Ctx = t;
        w.Endpoint = _ep;
        w.Control = controlMessages.Unix;
        w.To = null;
        w.Notify = null;
        IBoundEndpoint? toEp = null;
        try
        {
            if (to.Length > 0)
            {
                if (_stype == Linux.SOCK_SEQPACKET)
                {
                    // to is ignored.
                }
                else if (_stype == Linux.SOCK_STREAM)
                {
                    return State() == Linux.SS_CONNECTED ? Syserr.ErrAlreadyConnected : SyserrNetstack.ErrNotSupported;
                }
                else
                {
                    SysErr? eerr = ExtractEndpoint(t, to, out toEp);
                    if (eerr is not null)
                    {
                        return eerr;
                    }
                    w.To = toEp;
                    if (toEp!.Passcred() && w.Control.Credentials is null)
                    {
                        w.Control.Credentials = ControlPkg.MakeCreds(t);
                    }
                }
            }
            // CopyInTo does not call w for an empty src, so send empty
            // packets directly.
            if (src.NumBytes == 0 && _stype != Linux.SOCK_STREAM)
            {
                SysErr? serr = _ep.SendMsg(t, [], w.Control, w.To, out long sn, out Action? notify);
                notify?.Invoke();
                n = sn;
                return serr;
            }
            Errno err = src.CopyInTo(t, w, out long wn);
            w.Notify?.Invoke();
            w.Notify = null;
            if (err != Errno.EWOULDBLOCK || (flags & Linux.MSG_DONTWAIT) != 0)
            {
                n = wn;
                return Syserr.FromError(err);
            }
            // Send SCM rights only once (net/unix/af_unix.c:unix_stream_sendmsg).
            w.Control.Rights = null;
            // Block until all of the data is sent.
            Entry e = Entry.NewChannelEntry(EventMask.WritableEvents, out Sync.Notification ch);
            EventRegister(e);
            try
            {
                long total = wn;
                while (true)
                {
                    // Drop the bytes already written.
                    src = src.DropFirst(wn);
                    err = src.CopyInTo(t, w, out wn);
                    w.Notify?.Invoke();
                    w.Notify = null;
                    total += wn;
                    if (err != Errno.EWOULDBLOCK)
                    {
                        break;
                    }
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
                n = total;
                return Syserr.FromError(err);
            }
            finally
            {
                EventUnregister(e);
            }
        }
        finally
        {
            toEp?.Release(t);
            w.Ctx = null!;
            w.Endpoint = null!;
            w.Control = default;
            w.To = null;
            w.Notify = null;
        }
    }

    public bool Passcred() => _ep.Passcred();

    public bool ConnectedPasscred() => _ep.ConnectedPasscred();

    public override EventMask Readiness(EventMask mask) => _ep.Readiness(mask);

    public override Errno EventRegister(Entry e) => _ep.EventRegister(e);

    public override void EventUnregister(Entry e) => _ep.EventUnregister(e);

    public SysErr? Shutdown(KTask t, long how)
    {
        SysErr? err = SockOpts.ConvertShutdown(how, out Tcpip.ShutdownFlags f);
        if (err is not null)
        {
            return err;
        }
        return _ep.Shutdown(f);
    }

    public SysErr? RecvMsg(KTask t, IOSequence dst, long flags, bool haveDeadline, KTime deadline, bool senderRequested, ulong controlDataLen,
        out long n, out long msgFlags, out ISockAddr? senderAddr, out uint senderAddrLen, out SocketControlMessages controlMessages)
    {
        n = 0;
        msgFlags = 0;
        senderAddr = null;
        senderAddrLen = 0;
        controlMessages = default;
        bool trunc = (flags & Linux.MSG_TRUNC) != 0;
        bool peek = (flags & Linux.MSG_PEEK) != 0;
        bool dontWait = (flags & Linux.MSG_DONTWAIT) != 0;
        bool waitAll = (flags & Linux.MSG_WAITALL) != 0;
        bool isPacket = IsPacket();

        // The number of FDs that fit, and whether credentials are requested.
        const int sizeofCmsghdr = 16;
        const int cmsgSpaceUcred = 32;
        bool wantCreds = false;
        long rightsLen = (long)controlDataLen - sizeofCmsghdr;
        if (Passcred())
        {
            // Credentials take priority if they are enabled and fit.
            wantCreds = rightsLen > 0;
            if (!wantCreds)
            {
                msgFlags |= Linux.MSG_CTRUNC;
            }
            rightsLen -= cmsgSpaceUcred;
        }
        // FDs are 32-bit ints.
        long numRights = Math.Max(rightsLen / 4, 0);

        EndpointReader r = t_reader ??= new EndpointReader();
        r.Reset(t, _ep, wantCreds, numRights, peek);
        bool zeroDst = dst.Addrs.NumBytes == 0;
        try
        {
            Errno DoRead(IOSequence d, out long rn)
            {
                if (zeroDst)
                {
                    // A zero-length destination still dequeues (or peeks)
                    // the next message and its control messages; the bytes
                    // read are zero.
                    rn = 0;
                    return r.Truncate();
                }
                Errno e = d.CopyOutFrom(t, r, out rn);
                r.Notify?.Invoke();
                r.Notify = null;
                return e;
            }

            long total = 0;
            Errno err = DoRead(dst, out long n0);
            if (err != Errno.EWOULDBLOCK || dontWait)
            {
                ISockAddr? from = null;
                uint fromLen = 0;
                if (senderRequested && r.From.Addr.Length != 0)
                {
                    from = ConvertAddress(r.From, out fromLen);
                }
                if (r.ControlTrunc)
                {
                    msgFlags |= Linux.MSG_CTRUNC;
                }
                if (err != Errno.NOERRNO || dontWait || !waitAll || isPacket || n0 >= dst.NumBytes)
                {
                    if (isPacket && n0 < r.MsgSize)
                    {
                        msgFlags |= Linux.MSG_TRUNC;
                    }
                    if (trunc)
                    {
                        n0 = r.MsgSize;
                    }
                    n = n0;
                    senderAddr = from;
                    senderAddrLen = fromLen;
                    controlMessages = new SocketControlMessages { Unix = r.Control };
                    return Syserr.FromError(err);
                }
                // Do not overwrite the data received.
                dst = dst.DropFirst(n0);
                total += n0;
            }

            // Block until enough data arrives.
            Entry en = Entry.NewChannelEntry(EventMask.ReadableEvents, out Sync.Notification ch);
            EventRegister(en);
            try
            {
                while (true)
                {
                    err = DoRead(dst, out long rn);
                    if (err != Errno.EWOULDBLOCK)
                    {
                        ISockAddr? from = null;
                        uint fromLen = 0;
                        if (senderRequested)
                        {
                            from = ConvertAddress(r.From, out fromLen);
                        }
                        if (r.ControlTrunc)
                        {
                            msgFlags |= Linux.MSG_CTRUNC;
                        }
                        // For streams, n and r.MsgSize are the same.
                        total += trunc ? r.MsgSize : rn;
                        bool streamPeerClosed = _stype == Linux.SOCK_STREAM && rn == 0 && err == Errno.NOERRNO;
                        if (err != Errno.NOERRNO || !waitAll || isPacket || rn >= dst.NumBytes || streamPeerClosed)
                        {
                            if (total > 0)
                            {
                                err = Errno.NOERRNO;
                            }
                            if (isPacket && rn < r.MsgSize)
                            {
                                msgFlags |= Linux.MSG_TRUNC;
                            }
                            n = total;
                            senderAddr = from;
                            senderAddrLen = fromLen;
                            controlMessages = new SocketControlMessages { Unix = r.Control };
                            return Syserr.FromError(err);
                        }
                        // Do not overwrite the data received.
                        dst = dst.DropFirst(rn);
                    }
                    Errno berr = t.BlockWithDeadline(ch, haveDeadline, deadline);
                    if (berr != Errno.NOERRNO)
                    {
                        if (total > 0)
                        {
                            berr = Errno.NOERRNO;
                        }
                        n = total;
                        if (berr == Errno.ETIMEDOUT)
                        {
                            return Syserr.ErrTryAgain;
                        }
                        return Syserr.FromError(berr);
                    }
                }
            }
            finally
            {
                EventUnregister(en);
            }
        }
        finally
        {
            // Drop any unused rights messages after reading.
            if (r.UnusedRights is { } unused)
            {
                foreach (IRightsControlMessage rm in unused)
                {
                    rm.Release(t);
                }
            }
            r.Reset(null!, null!, false, 0, false);
        }
    }

    public uint State() => _ep.State();

    public (long Family, SockType Type, long Protocol) Type() =>
        // Unix domain sockets always have protocol 0.
        (Linux.AF_UNIX, _stype, 0);

    /// <summary>Converts a transport address to a sockaddr_un and its length (Go: convertAddress).</summary>
    internal static ISockAddr ConvertAddress(Address addr, out uint len)
    {
        var o = new SockAddrUnix { Family = Linux.AF_UNIX };
        ReadOnlySpan<byte> a = addr.Addr.Span;
        int l = a.Length;
        Span<sbyte> path = o.Path;
        for (int i = 0; i < l; i++)
        {
            path[i] = (sbyte)a[i];
        }
        // Linux returns the used length (with the NUL) for filesystem paths;
        // the family is 2 bytes. Abstract, empty, and full-length paths
        // return the exact length.
        len = (l == 0 || path[0] == 0 || l == path.Length) ? (uint)(2 + l) : (uint)(3 + l);
        return o;
    }

    public void SetRecvTimeout(long nanoseconds) => _timeouts.SetRecvTimeout(nanoseconds);

    public long RecvTimeout() => _timeouts.RecvTimeout();

    public void SetSendTimeout(long nanoseconds) => _timeouts.SetSendTimeout(nanoseconds);

    public long SendTimeout() => _timeouts.SendTimeout();
}

/// <summary>Adapts a transport endpoint to ICommonEndpoint.</summary>
internal readonly struct UnixCommonEndpoint(IEndpoint ep) : ICommonEndpoint
{
    public EventMask Readiness(EventMask mask) => ep.Readiness(mask);

    public Tcpip.Error? SetSockOpt(Tcpip.ISettableSocketOption opt) => ep.SetSockOpt(opt);

    public Tcpip.Error? SetSockOptInt(Tcpip.SockOptInt opt, long v) => ep.SetSockOptInt(opt, v);

    public Tcpip.Error? GetSockOpt(Tcpip.IGettableSocketOption opt) => ep.GetSockOpt(opt);

    public Tcpip.Error? GetSockOptInt(Tcpip.SockOptInt opt, out long v) => ep.GetSockOptInt(opt, out v);

    public uint State() => ep.State();

    public Tcpip.Error? LastError() => ep.LastError();

    public Tcpip.SocketOptions SocketOptions() => ep.SocketOptions();
}

/// <summary>The AF_UNIX socket provider (Go: unix.provider).</summary>
internal sealed class UnixProvider : IProvider
{
    public SysErr? Socket(KTask t, SockType stype, long protocol, out FileDescription? fd)
    {
        fd = null;
        if (protocol != 0 && protocol != Linux.AF_UNIX /* PF_UNIX */)
        {
            return Syserr.ErrProtocolNotSupported;
        }
        IEndpoint ep;
        if (stype == Linux.SOCK_DGRAM || stype == Linux.SOCK_RAW)
        {
            ep = TransportPkg.NewConnectionless(t);
        }
        else if (stype == Linux.SOCK_SEQPACKET || stype == Linux.SOCK_STREAM)
        {
            ep = TransportPkg.NewConnectioned(t, stype, t.Kernel());
        }
        else
        {
            return Syserr.ErrInvalidArgument;
        }
        SysErr? err = global::Gvx.Sentry.Socket.Unix.Socket.NewSockfsFile(t, ep, stype, out fd);
        if (err is not null)
        {
            ep.Close(t);
            return err;
        }
        return null;
    }

    public SysErr? Pair(KTask t, SockType stype, long protocol, out FileDescription? fd1, out FileDescription? fd2)
    {
        fd1 = null;
        fd2 = null;
        if (protocol != 0 && protocol != Linux.AF_UNIX /* PF_UNIX */)
        {
            return Syserr.ErrProtocolNotSupported;
        }
        if (stype != Linux.SOCK_STREAM && stype != Linux.SOCK_DGRAM && stype != Linux.SOCK_SEQPACKET && stype != Linux.SOCK_RAW)
        {
            return Syserr.ErrInvalidArgument;
        }
        var (ep1, ep2) = TransportPkg.NewPair(t, stype, t.Kernel());
        SysErr? err = global::Gvx.Sentry.Socket.Unix.Socket.NewSockfsFile(t, ep1, stype, out FileDescription? s1);
        if (err is not null)
        {
            ep1.Close(t);
            ep2.Close(t);
            return err;
        }
        err = global::Gvx.Sentry.Socket.Unix.Socket.NewSockfsFile(t, ep2, stype, out FileDescription? s2);
        if (err is not null)
        {
            s1!.DecRef(t);
            ep2.Close(t);
            return err;
        }
        // Initialize the peer credentials.
        ISCMCredentials? creds = ControlPkg.MakeCreds(t);
        ep1.SetPeerCreds(creds);
        ep2.SetPeerCreds(creds);
        fd1 = s1;
        fd2 = s2;
        return null;
    }
}

/// <summary>Package-level functions of pkg/sentry/socket/unix.</summary>
public static class Unix
{
    private static int s_registered;

    /// <summary>Registers the AF_UNIX provider (Go: init). Later calls do nothing.</summary>
    public static void Register()
    {
        if (Interlocked.Exchange(ref s_registered, 1) == 0)
        {
            SocketPkg.RegisterProvider(Linux.AF_UNIX, new UnixProvider());
        }
    }

    /// <summary>
    /// Converts a sockaddr to a transport address and family; only AF_UNIX
    /// is supported (Go: AddressAndFamily).
    /// </summary>
    public static SysErr? AddressAndFamily(ReadOnlySpan<byte> addr, out Address result, out ushort family)
    {
        result = default;
        family = 0;
        // At least 2 bytes for the family.
        if (addr.Length < 2)
        {
            return Syserr.ErrInvalidArgument;
        }
        ushort f = BinaryPrimitives.ReadUInt16LittleEndian(addr);
        if (f != Linux.AF_UNIX)
        {
            return Syserr.ErrAddressFamilyNotSupported;
        }
        family = f;
        ReadOnlySpan<byte> path = addr[2..];
        if (path.Length > Linux.UnixPathMax)
        {
            return Syserr.ErrInvalidArgument;
        }
        // Drop the terminating NUL and everything after it for filesystem
        // (non-abstract) addresses.
        if (path.Length > 0 && path[0] != 0)
        {
            int n = path[1..].IndexOf((byte)0);
            if (n >= 0)
            {
                path = path[..(n + 1)];
            }
        }
        result = new Address(new ByteString(path));
        return null;
    }
}
