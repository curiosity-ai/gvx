// Port of pkg/sentry/socket/unix/transport/host.go, host_iovec.go,
// host_unsafe.go, and host_sender_refs.go: Unix socket endpoints backed by
// host socket descriptors.

using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Refs;
using Gvx.Tcpip;
using Gvx.Waiter;
using FdNotifier = Gvx.Fdnotifier.Fdnotifier;
using HostFsutil = Gvx.Fsutil.Fsutil;
using HostfdPkg = Gvx.Sentry.Hostfd.Hostfd;
using RWMutex = Gvx.Sync.RWMutex;
using SysErr = Gvx.Syserr.Error;
using TcpipError = Gvx.Tcpip.Error;

namespace Gvx.Sentry.Socket.Unix.Transport;

/// <summary>A rights control message that holds host fds (Go SCMRights).</summary>
public sealed class SCMRights(int[]? fds) : IRightsControlMessage
{
    /// <summary>The host fds.</summary>
    public int[]? FDs = fds;

    /// <summary>Host rights never need to be cloned; returns null as Go does.</summary>
    public IRightsControlMessage Clone() => null!;

    public IRightsControlMessage TransferRights()
    {
        var nc = new SCMRights(FDs);
        FDs = null;
        return nc;
    }

    public void Release(IContext ctx)
    {
        if (FDs is not null)
        {
            foreach (int fd in FDs)
            {
                Posix.Close(fd);
            }
        }
        FDs = null;
    }
}

/// <summary>
/// A sender and receiver backed by a host socket fd imported at sentry
/// startup (Go HostSender). A hostfs inode owns the fd.
/// </summary>
public class HostSender : IReceiver, ISender, IHostReadiness, ICheckedObject
{
    private const int SoDomain = 39;
    private const int SoType = 3;
    private const int SoSndbuf = 7;
    private const int SoPasscred = 16;
    private const int SolSocket = 1;
    private const int ScmCredentials = 2;
    private const int AfUnix = 1;
    private const int ShutRd = 0;
    private const int ShutWr = 1;

    private static readonly ILogger s_usingRootCredsLogger = Log.BasicRateLimitedLogger(60_000_000_000L);

    private AtomicRefCount _refs;

    // Protects Fd. Never readonly: RWMutex is a mutable struct.
    private protected RWMutex Mu;

    private protected int Fd;
    private readonly ByteString _addr;
    private long _sndbuf;
    private SockType _stype;
    private volatile bool _recvShutdown;
    private volatile bool _sendShutdown;
    private bool _passcred;

    private protected HostSender(int fd, ByteString addr)
    {
        Fd = fd;
        _addr = addr;
        NotifyWriteSpaceAction = NotifyWriteSpace;
        NotifyDataReadyAction = NotifyDataReady;
    }

    public Action NotifyWriteSpaceAction { get; }

    public Action NotifyDataReadyAction { get; }

    /// <summary>
    /// Creates a HostSender over hostFD (Go NewHostSender). Release must be
    /// called twice, since it is both a receiver and a sender.
    /// </summary>
    public static SysErr? NewHostSender(int hostFD, ByteString addr, out HostSender? e)
    {
        var s = new HostSender(hostFD, addr);
        SysErr? err = s.InitSender();
        if (err is not null)
        {
            e = null;
            return err;
        }
        s.IncRef();
        e = s;
        return null;
    }

    private protected SysErr? InitSender()
    {
        _refs.InitRefs(this);
        return InitFromOptions();
    }

    private SysErr? InitFromOptions()
    {
        if (Fd < 0)
        {
            return null;
        }
        if (GetInt(SoDomain, out int family) is { } e1)
        {
            return e1;
        }
        if (family != AfUnix)
        {
            return SyserrNetstack.ErrInvalidEndpointState;
        }
        if (GetInt(SoType, out int stype) is { } e2)
        {
            return e2;
        }
        int r = UnixSocket.SetNonblock(Fd);
        if (r != 0)
        {
            return Syserr.FromError((Errno)r);
        }
        if (GetInt(SoSndbuf, out int sndbuf) is { } e3)
        {
            return e3;
        }
        if (GetInt(SoPasscred, out int passcred) is { } e4)
        {
            return e4;
        }
        _stype = new SockType(stype);
        Volatile.Write(ref _sndbuf, sndbuf);
        _passcred = passcred != 0;
        return null;
    }

    private SysErr? GetInt(int name, out int v)
    {
        Span<byte> b = stackalloc byte[4];
        int r = UnixSocket.GetSockOpt(Fd, SolSocket, name, b, out _);
        v = BinaryPrimitives.ReadInt32LittleEndian(b);
        return r != 0 ? Syserr.FromError((Errno)r) : null;
    }

    public string RefType() => "transport.HostSender";

    public bool LogRefs() => false;

    public string LeakMessage() => $"[{RefType()}] reference count of {_refs.ReadRefs()} instead of 0";

    public void IncRef() => _refs.IncRef(this);

    /// <summary>The number of references held.</summary>
    public long ReadRefs() => _refs.ReadRefs();

    /// <summary>The socket type of the host fd.</summary>
    public SockType SockType() => _stype;

    public SysErr? Send(IContext ctx, ReadOnlySpan<ReadOnlyMemory<byte>> data, ControlMessages c, Address from, out long n, out bool notify)
    {
        notify = false;
        Mu.RLock();
        try
        {
            if (c.Rights is not null)
            {
                n = 0;
                return SyserrNetstack.ErrInvalidEndpointState;
            }
            if (IsSendClosed())
            {
                n = 0;
                return SyserrNetstack.ErrClosedForSend;
            }
            bool truncate = _stype.Value == Linux.SOCK_STREAM;
            Errno err = FdWriteVec(Fd, data, SendMaxQueueSize(), truncate, c.Credentials is not null, out n, out long totalLen);
            if (n < totalLen && err == Errno.NOERRNO)
            {
                err = Errno.EAGAIN;
            }
            if (n > 0 && err != Errno.EAGAIN)
            {
                err = Errno.NOERRNO;
            }
            return Syserr.FromError(err);
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    public void NotifyDataReady()
    {
    }

    public void CloseSend()
    {
        Mu.Lock();
        try
        {
            CloseSendLocked();
        }
        finally
        {
            Mu.Unlock();
        }
    }

    private protected void CloseSendLocked()
    {
        if (IsSendClosed())
        {
            return;
        }
        int r = UnixSocket.Shutdown(Fd, ShutWr);
        if (r != 0)
        {
            ShutdownPanic("write", r);
        }
        _sendShutdown = true;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ShutdownPanic(string what, int errno) =>
        throw new InvalidOperationException($"failed {what} shutdown on host socket fd {Fd}: errno {errno}");

    public void NotifyStateChange()
    {
    }

    public bool IsSendClosed() => _sendShutdown;

    public bool Writable()
    {
        Mu.RLock();
        try
        {
            return (FdNotifier.NonBlockingPoll(Fd, EventMask.WritableEvents) & EventMask.WritableEvents) != 0;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    public bool Passcred() => _passcred;

    public TcpipError? GetLocalAddress(out Address addr)
    {
        addr = new Address(_addr);
        return null;
    }

    public Errno EventUpdate()
    {
        Mu.RLock();
        try
        {
            return Fd != -1 ? FdNotifier.UpdateFD(Fd) : Errno.NOERRNO;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    public SysErr? Recv(IContext ctx, Span<Memory<byte>> data, RecvArgs args, out RecvOutput output, out bool notify)
    {
        notify = false;
        output = default;
        Mu.RLock();
        try
        {
            if (Fd < 0)
            {
                return SyserrNetstack.ErrClosedForReceive;
            }
            byte[] cm = args.NumRights > 0 ? new byte[UnixSocket.CmsgSpace(args.NumRights * 4)] : [];
            var o = new RecvOutput { Source = new Address(_addr) };
            Errno err = FdReadVec(Fd, data, cm, args.Peek, RecvMaxQueueSize(), out o.RecvLen, out o.MsgLen, out long controlLen, out o.ControlTrunc);
            if (o.RecvLen > 0 && err != Errno.NOERRNO)
            {
                err = Errno.NOERRNO;
            }
            if (err != Errno.NOERRNO)
            {
                return Syserr.FromError(err);
            }
            int cmLen = cm.Length;
            if (controlLen < cmLen)
            {
                cmLen = (int)controlLen;
            }
            if (cmLen == 0)
            {
                output = o;
                return null;
            }
            var fds = new List<int>();
            int e = UnixSocket.ParseUnixRights(cm.AsSpan(0, cmLen), fds);
            if (e != 0)
            {
                return Syserr.FromError((Errno)e);
            }
            fds.RemoveAll(fd => fd < 0);
            if (fds.Count == 0)
            {
                output = o;
                return null;
            }
            o.Control = new ControlMessages { Rights = new SCMRights([.. fds]) };
            output = o;
            return null;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    public void NotifyWriteSpace()
    {
    }

    public void CloseRecv()
    {
        Mu.Lock();
        try
        {
            CloseRecvLocked();
        }
        finally
        {
            Mu.Unlock();
        }
    }

    private protected void CloseRecvLocked()
    {
        if (IsRecvClosed())
        {
            return;
        }
        int r = UnixSocket.Shutdown(Fd, ShutRd);
        if (r != 0)
        {
            ShutdownPanic("read", r);
        }
        _recvShutdown = true;
    }

    public bool IsRecvClosed() => _recvShutdown;

    public EventMask HostReadiness(EventMask mask)
    {
        Mu.RLock();
        try
        {
            if (Fd < 0)
            {
                return (EventMask.ReadableEvents | EventMask.WritableEvents | EventMask.EventHUp | EventMask.EventRdHUp) & mask;
            }
            return FdNotifier.NonBlockingPoll(Fd, mask);
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    public bool Readable()
    {
        Mu.RLock();
        try
        {
            return (FdNotifier.NonBlockingPoll(Fd, EventMask.ReadableEvents) & EventMask.ReadableEvents) != 0;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <summary>Not supported for host sockets; Go returns -1.</summary>
    public long SendQueuedSize() => -1;

    /// <summary>Not supported for host sockets; Go returns -1.</summary>
    public long RecvQueuedSize() => -1;

    public long SendMaxQueueSize() => Volatile.Read(ref _sndbuf);

    /// <summary>Unix sockets use the send buffer for both directions.</summary>
    public long RecvMaxQueueSize() => Volatile.Read(ref _sndbuf);

    private protected void DestroyLocked() => Fd = -1;

    /// <summary>Drops a reference; the last one forgets the fd (Go Release).</summary>
    public virtual void Release(IContext ctx)
    {
        if (_refs.DecRef(this))
        {
            Mu.Lock();
            DestroyLocked();
            Mu.Unlock();
        }
    }

    private protected bool DecRefLast() => _refs.DecRef(this);

    public void CloseUnread()
    {
    }

    /// <summary>gVisor does not permit setting SO_SNDBUF on host sockets.</summary>
    public long SetSendBufferSize(long v) => Volatile.Read(ref _sndbuf);

    /// <summary>gVisor does not permit setting SO_RCVBUF on host sockets.</summary>
    public long SetReceiveBufferSize(long v) => Volatile.Read(ref _sndbuf);

    // buildIovec (host_iovec.go). Fills iovs with the slices to pass and
    // returns the bytes covered. count is Go's len(iovecs); intermediate is
    // set when more than MaxSendRecvMsgIov buffers would be needed.
    private static Errno BuildIovec<T>(ReadOnlySpan<T> bufs, Func<T, int> lenOf, long maxlen, bool truncate, out long length, out int count, out bool intermediate, out long stopLen)
    {
        length = 0;
        int iovsRequired = 0;
        foreach (T b in bufs)
        {
            int l = lenOf(b);
            length += l;
            if (l > 0)
            {
                iovsRequired++;
            }
        }
        Errno err = Errno.NOERRNO;
        stopLen = length;
        if (length > maxlen)
        {
            if (truncate)
            {
                stopLen = maxlen;
                err = Errno.EAGAIN;
            }
            else
            {
                length = 0;
                count = 0;
                intermediate = false;
                return Errno.EMSGSIZE;
            }
        }
        if (iovsRequired > HostfdPkg.MaxSendRecvMsgIov)
        {
            length = stopLen;
            count = 1;
            intermediate = true;
            return err;
        }
        intermediate = false;
        long total = 0;
        count = 0;
        foreach (T b in bufs)
        {
            int l = lenOf(b);
            if (l == 0)
            {
                continue;
            }
            long stop = l;
            if (total + stop > stopLen)
            {
                stop = stopLen - total;
            }
            count++;
            total += stop;
            if (total >= stopLen)
            {
                break;
            }
        }
        length = total;
        return err;
    }

    private static readonly Func<Memory<byte>, int> s_lenMem = static m => m.Length;
    private static readonly Func<ReadOnlyMemory<byte>, int> s_lenRoMem = static m => m.Length;

    // fdReadVec (host_unsafe.go).
    private static Errno FdReadVec(int fd, Span<Memory<byte>> bufs, byte[] control, bool peek, long maxlen, out long readLen, out long msgLen, out long controlLen, out bool controlTrunc)
    {
        readLen = msgLen = controlLen = 0;
        controlTrunc = false;
        Errno err = BuildIovec<Memory<byte>>(bufs, s_lenMem, maxlen, true, out long length, out int count, out bool intermediate, out long stopLen);
        if (err != Errno.NOERRNO && count == 0)
        {
            return err;
        }
        if (!intermediate && count == 1)
        {
            return FdReadOne(fd, bufs, control, peek, length, out readLen, out msgLen, out controlLen, out controlTrunc);
        }
        Memory<byte>[] iov = ArrayPool<Memory<byte>>.Shared.Rent(Math.Max(1, count));
        byte[]? mid = null;
        try
        {
            if (intermediate)
            {
                mid = new byte[stopLen];
                iov[0] = mid;
            }
            else
            {
                FillSlices(bufs, iov, count, length);
            }
            long n = UnixSocket.RecvMsgFlags(fd, iov.AsSpan(0, count), control, peek ? UnixSocket.MsgPeek : 0, out int cl, out int msgFlags);
            if (n < 0)
            {
                return (Errno)(-n);
            }
            if (mid is not null)
            {
                CopyToMulti(bufs, mid);
            }
            controlTrunc = (msgFlags & UnixSocket.MsgCtrunc) == UnixSocket.MsgCtrunc;
            controlLen = control.Length == 0 ? 0 : cl;
            if (n > length)
            {
                readLen = length;
                msgLen = n;
                return Errno.NOERRNO;
            }
            readLen = msgLen = n;
            return Errno.NOERRNO;
        }
        finally
        {
            ArrayPool<Memory<byte>>.Shared.Return(iov, clearArray: true);
        }
    }

    // The common single-buffer case of FdReadVec, without pinning handles.
    private static Errno FdReadOne(int fd, Span<Memory<byte>> bufs, byte[] control, bool peek, long length, out long readLen, out long msgLen, out long controlLen, out bool controlTrunc)
    {
        readLen = msgLen = controlLen = 0;
        Span<byte> one = default;
        foreach (Memory<byte> b in bufs)
        {
            if (b.Length != 0)
            {
                one = b.Span[..(int)Math.Min(b.Length, length)];
                break;
            }
        }
        long n = UnixSocket.RecvMsgFlags(fd, one, control, peek ? UnixSocket.MsgPeek : 0, out int cl, out int msgFlags);
        if (n < 0)
        {
            controlTrunc = false;
            return (Errno)(-n);
        }
        controlTrunc = (msgFlags & UnixSocket.MsgCtrunc) == UnixSocket.MsgCtrunc;
        controlLen = control.Length == 0 ? 0 : cl;
        readLen = Math.Min(n, length);
        msgLen = n;
        return Errno.NOERRNO;
    }

    private static void FillSlices(Span<Memory<byte>> bufs, Memory<byte>[] iov, int count, long stopLen)
    {
        long total = 0;
        int k = 0;
        foreach (Memory<byte> b in bufs)
        {
            if (k == count)
            {
                break;
            }
            if (b.Length == 0)
            {
                continue;
            }
            long stop = Math.Min(b.Length, stopLen - total);
            iov[k++] = b[..(int)stop];
            total += stop;
        }
    }

    private static void CopyToMulti(Span<Memory<byte>> dst, ReadOnlySpan<byte> src)
    {
        foreach (Memory<byte> d in dst)
        {
            int done = Math.Min(d.Length, src.Length);
            src[..done].CopyTo(d.Span);
            src = src[done..];
            if (src.IsEmpty)
            {
                break;
            }
        }
    }

    // fdWriteVec (host_unsafe.go). length is the byte count buildIovec covered.
    private static Errno FdWriteVec(int fd, ReadOnlySpan<ReadOnlyMemory<byte>> bufs, long maxlen, bool truncate, bool creds, out long n, out long length)
    {
        n = 0;
        Errno err = BuildIovec(bufs, s_lenRoMem, maxlen, truncate, out length, out int count, out bool intermediate, out long stopLen);
        if (err != Errno.NOERRNO && count == 0)
        {
            return err;
        }
        if (!intermediate && count == 1 && !creds)
        {
            ReadOnlySpan<byte> one = default;
            foreach (ReadOnlyMemory<byte> b in bufs)
            {
                if (b.Length != 0)
                {
                    one = b.Span[..(int)Math.Min(b.Length, length)];
                    break;
                }
            }
            int r1 = UnixSocket.SendMsg(fd, one, default, out long sent1);
            if (r1 != 0)
            {
                return (Errno)r1;
            }
            n = sent1;
            return err;
        }
        ReadOnlyMemory<byte>[] iov = ArrayPool<ReadOnlyMemory<byte>>.Shared.Rent(Math.Max(1, count));
        try
        {
            if (intermediate)
            {
                byte[] mid = new byte[stopLen];
                Span<byte> dst = mid;
                foreach (ReadOnlyMemory<byte> s in bufs)
                {
                    int done = Math.Min(dst.Length, s.Length);
                    s.Span[..done].CopyTo(dst);
                    dst = dst[done..];
                    if (dst.IsEmpty)
                    {
                        break;
                    }
                }
                iov[0] = mid;
            }
            else
            {
                long total = 0;
                int k = 0;
                foreach (ReadOnlyMemory<byte> b in bufs)
                {
                    if (k == count)
                    {
                        break;
                    }
                    if (b.Length == 0)
                    {
                        continue;
                    }
                    long stop = Math.Min(b.Length, length - total);
                    iov[k++] = b[..(int)stop];
                    total += stop;
                }
            }
            byte[] cmsg = [];
            if (creds)
            {
                Errno ce = BuildCreds(fd, out cmsg);
                if (ce != Errno.NOERRNO)
                {
                    return ce;
                }
            }
            int r = UnixSocket.SendMsgVec(fd, iov.AsSpan(0, count), cmsg, out long sent);
            if (r != 0)
            {
                return (Errno)r;
            }
            n = sent;
            return err;
        }
        finally
        {
            ArrayPool<ReadOnlyMemory<byte>>.Shared.Return(iov, clearArray: true);
        }
    }

    // The sentry's own credentials, since application credentials cannot
    // pass to the host. Linux layout: a 16-byte header and a 12-byte ucred.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static Errno BuildCreds(int fd, out byte[] cmsg)
    {
        const int sizeofUcred = 12;
        cmsg = new byte[UnixSocket.CmsgSpace(sizeofUcred)];
        Errno e = HostFsutil.Fstat(fd, out Gvx.Fsutil.Stat s);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        if (s.Uid == 0 || s.Gid == 0)
        {
            s_usingRootCredsLogger.Warningf($"gVisor does not support setting UID or GID to root in SCM credentials sent from the sentry");
            return Errno.EINVAL;
        }
        BinaryPrimitives.WriteUInt64LittleEndian(cmsg, (ulong)UnixSocket.CmsgLen(sizeofUcred));
        BinaryPrimitives.WriteInt32LittleEndian(cmsg.AsSpan(8), SolSocket);
        BinaryPrimitives.WriteInt32LittleEndian(cmsg.AsSpan(12), ScmCredentials);
        BinaryPrimitives.WriteInt32LittleEndian(cmsg.AsSpan(16), Environment.ProcessId);
        BinaryPrimitives.WriteUInt32LittleEndian(cmsg.AsSpan(20), s.Uid);
        BinaryPrimitives.WriteUInt32LittleEndian(cmsg.AsSpan(24), s.Gid);
        cmsg = cmsg.AsSpan(0, (int)UnixSocket.CmsgLen(sizeofUcred)).ToArray();
        return Errno.NOERRNO;
    }
}

/// <summary>
/// An endpoint backed by a host fd passed through a gofer Unix socket (Go
/// SCMSender). It owns its fd and notification queue.
/// </summary>
public sealed class SCMSender : HostSender
{
    private readonly Queue _queue;

    private SCMSender(int fd, Queue queue, ByteString addr)
        : base(fd, addr) => _queue = queue;

    /// <summary>
    /// Creates an SCMSender over hostFD (Go NewSCMSender). The caller calls
    /// Init; Release must be called twice.
    /// </summary>
    public static SysErr? NewSCMSender(int hostFD, Queue queue, ByteString addr, out SCMSender? e)
    {
        var s = new SCMSender(hostFD, queue, addr);
        SysErr? err = s.InitSender();
        if (err is not null)
        {
            e = null;
            return err;
        }
        s.IncRef();
        e = s;
        return null;
    }

    /// <summary>Registers the fd with the notifier (Go Init).</summary>
    public Errno Init() => FdNotifier.AddFD(Fd, _queue);

    /// <summary>Shuts down and closes the fd before a save (Go beforeSave).</summary>
    public void BeforeSave()
    {
        Mu.Lock();
        try
        {
            if (Fd < 0)
            {
                return;
            }
            FdNotifier.RemoveFD(Fd);
            CloseRecvLocked();
            CloseSendLocked();
            CloseFd();
            DestroyLocked();
        }
        finally
        {
            Mu.Unlock();
        }
    }

    public override void Release(IContext ctx)
    {
        if (!DecRefLast())
        {
            return;
        }
        Mu.Lock();
        try
        {
            if (Fd < 0)
            {
                return;
            }
            FdNotifier.RemoveFD(Fd);
            CloseFd();
            DestroyLocked();
        }
        finally
        {
            Mu.Unlock();
        }
    }

    private void CloseFd()
    {
        int r = Posix.Close(Fd);
        if (r < 0)
        {
            Log.Warningf($"Failed to close host fd {Fd}: errno {-r}");
        }
    }
}
