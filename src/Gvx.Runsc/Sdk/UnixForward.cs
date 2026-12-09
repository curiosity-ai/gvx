// Port of pkg/gvx/unix_forward.go: Config.UnixForwards (guest Unix sockets
// whose connections relay to host sockets), the guest Unix dialer of the
// port forwarder (PortForward.GuestSocket), and the connection adapter over a
// Sentry Unix stream endpoint. Also guestRoot and withGuestVFS of
// control_server.go.
//
// The control protocol paths of the file (handleUnixForward,
// handleUnixAccept, and the pending connections that a control client
// claims) are in ControlUnix.cs.

using System.Net;
using System.Net.Sockets;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Netbackend;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using Gvx.Waiter;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using Linux = Gvx.Abi.Linux;
using SysErr = Gvx.Syserr.Error;
using TransportPkg = Gvx.Sentry.Socket.Unix.Transport.Transport;
using VfsPkg = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sdk;

/// <summary>
/// A connected Sentry Unix stream endpoint as a net.Conn with half-close
/// (Go: unixEndpointConn). The lock serializes Close against the
/// non-blocking endpoint calls.
/// </summary>
internal sealed class UnixEndpointConn : INetConn
{
    private readonly GoContext _ctx;
    private readonly IContext _sctx;
    private readonly ReaderWriterLockSlim _epMu = new(LockRecursionPolicy.SupportsRecursion);
    private readonly IEndpoint _ep;
    private readonly Gvx.Sync.Notification _done = new();
    private bool _isClosed;
    private int _closeOnce;

    public UnixEndpointConn(GoContext ctx, IContext sctx, IEndpoint ep)
    {
        _ctx = ctx;
        _sctx = sctx;
        _ep = ep;
    }

    public string RemotePath { get; init; } = "";

    public Action? OnClose { get; set; }

    public CountdownEvent? IoWG { get; set; }

    public EndPoint? RemoteEndPoint => new UnixDomainSocketEndPoint(RemotePath.Length == 0 ? "@" : RemotePath);

    // Waits for an event of the entry, the close, or the context. Returns
    // null to retry, or the error that ends the call.
    private GoError? Wait(Gvx.Sync.Notification ch)
    {
        while (true)
        {
            int which = Gvx.Sync.Notification.ReceiveAny(ch, _done, 50_000_000);
            if (which == 0)
            {
                return null;
            }
            if (which == 1)
            {
                _done.Notify();
                return NetConns.ErrClosed;
            }
            if (_ctx.Err() is { } err)
            {
                return err;
            }
        }
    }

    private bool EnterIO()
    {
        _epMu.EnterReadLock();
        try
        {
            if (_isClosed)
            {
                return false;
            }
            IoWG?.AddCount();
            return true;
        }
        finally
        {
            _epMu.ExitReadLock();
        }
    }

    public GoError? Read(Span<byte> b, out int n)
    {
        n = 0;
        if (b.IsEmpty)
        {
            return null;
        }
        if (!EnterIO())
        {
            return NetConns.ErrClosed;
        }
        byte[] buf = System.Buffers.ArrayPool<byte>.Shared.Rent(b.Length);
        Entry? we = null;
        try
        {
            Gvx.Sync.Notification? ch = null;
            while (true)
            {
                SysErr? serr;
                RecvOutput output;
                Action? notify;
                _epMu.EnterReadLock();
                try
                {
                    if (_isClosed)
                    {
                        return NetConns.ErrClosed;
                    }
                    Memory<byte>[] vec = [buf.AsMemory(0, b.Length)];
                    serr = _ep.RecvMsg(_sctx, vec, default, out output, out notify);
                }
                finally
                {
                    _epMu.ExitReadLock();
                }
                notify?.Invoke();
                output.Control.Rights?.Release(_sctx);
                foreach (IRightsControlMessage unused in output.UnusedRights ?? [])
                {
                    unused.Release(_sctx);
                }
                if (serr is null)
                {
                    if (output.RecvLen == 0)
                    {
                        return GoError.EOF;
                    }
                    n = (int)output.RecvLen;
                    buf.AsSpan(0, n).CopyTo(b);
                    return null;
                }
                if (!ReferenceEquals(serr, Gvx.Syserr.ErrWouldBlock))
                {
                    if (ReferenceEquals(serr, Gvx.Tcpip.SyserrNetstack.ErrClosedForReceive) || ReferenceEquals(serr, Gvx.Syserr.ErrConnectionReset))
                    {
                        return GoError.EOF;
                    }
                    return new GoError(serr.ToError().Message());
                }
                if (we is null)
                {
                    we = Entry.NewChannelEntry(EventMask.ReadableEvents | EventMask.EventHUp | EventMask.EventRdHUp | EventMask.EventErr, out Gvx.Sync.Notification c);
                    ch = c;
                    _epMu.EnterReadLock();
                    try
                    {
                        if (_isClosed)
                        {
                            return NetConns.ErrClosed;
                        }
                        _ep.EventRegister(we);
                    }
                    finally
                    {
                        _epMu.ExitReadLock();
                    }
                    continue;
                }
                if (Wait(ch!) is { } werr)
                {
                    return werr;
                }
            }
        }
        finally
        {
            if (we is not null)
            {
                // Unregister even after Close, so no notifier stays on the
                // endpoint queue.
                _ep.EventUnregister(we);
            }
            System.Buffers.ArrayPool<byte>.Shared.Return(buf);
            IoWG?.Signal();
        }
    }

    public GoError? Write(ReadOnlySpan<byte> b, out int n)
    {
        n = 0;
        if (b.IsEmpty)
        {
            return null;
        }
        if (!EnterIO())
        {
            return NetConns.ErrClosed;
        }
        byte[] buf = b.ToArray();
        Entry? we = null;
        int total = 0;
        try
        {
            Gvx.Sync.Notification? ch = null;
            while (total < buf.Length)
            {
                SysErr? serr;
                long sent;
                Action? notify;
                _epMu.EnterReadLock();
                try
                {
                    if (_isClosed)
                    {
                        n = total;
                        return NetConns.ErrClosed;
                    }
                    ReadOnlyMemory<byte>[] vec = [buf.AsMemory(total)];
                    serr = _ep.SendMsg(_sctx, vec, default, null, out sent, out notify);
                }
                finally
                {
                    _epMu.ExitReadLock();
                }
                notify?.Invoke();
                if (sent > 0)
                {
                    total += (int)sent;
                }
                if (serr is null)
                {
                    continue;
                }
                if (!ReferenceEquals(serr, Gvx.Syserr.ErrWouldBlock))
                {
                    n = total;
                    return new GoError(serr.ToError().Message());
                }
                if (we is null)
                {
                    we = Entry.NewChannelEntry(EventMask.WritableEvents | EventMask.EventHUp | EventMask.EventErr, out Gvx.Sync.Notification c);
                    ch = c;
                    _epMu.EnterReadLock();
                    try
                    {
                        if (_isClosed)
                        {
                            n = total;
                            return NetConns.ErrClosed;
                        }
                        _ep.EventRegister(we);
                    }
                    finally
                    {
                        _epMu.ExitReadLock();
                    }
                    continue;
                }
                if (Wait(ch!) is { } werr)
                {
                    n = total;
                    return werr;
                }
            }
            n = total;
            return null;
        }
        finally
        {
            if (we is not null)
            {
                _ep.EventUnregister(we);
            }
            IoWG?.Signal();
        }
    }

    public GoError? CloseWrite()
    {
        _epMu.EnterReadLock();
        try
        {
            if (_isClosed)
            {
                return null;
            }
            SysErr? serr = _ep.Shutdown(Gvx.Tcpip.ShutdownFlags.ShutdownWrite);
            return serr is null ? null : new GoError(serr.ToError().Message());
        }
        finally
        {
            _epMu.ExitReadLock();
        }
    }

    public GoError? SetReadDeadline(DateTime t) => null;

    public GoError? SetWriteDeadline(DateTime t) => null;

    public GoError? Close()
    {
        if (Interlocked.Exchange(ref _closeOnce, 1) != 0)
        {
            return null;
        }
        _done.Notify();
        _epMu.EnterWriteLock();
        try
        {
            _isClosed = true;
            _ep.Close(_sctx);
        }
        finally
        {
            _epMu.ExitWriteLock();
        }
        OnClose?.Invoke();
        return null;
    }
}

/// <summary>A bound guest Unix forward and its accept loop (Go: activeUnixForward).</summary>
internal sealed class ActiveUnixForward(string guestPath, IEndpoint ep, Action cancel)
{
    public readonly string GuestPath = guestPath;
    public IEndpoint Ep = ep;
    public readonly Action Cancel = cancel;
    public readonly ManualResetEventSlim Done = new();
}

public sealed partial class Sandbox
{
    private const uint DefaultUnixForwardMode = 0x1B6; // 0o666
    private const int UnixEndpointRelayBufSize = 32 * 1024;

    private static readonly GvxSentinel ErrNotUnixSocket = new("guest path is not a Unix socket");

    private readonly Lock _unixFwdMu = new();
    private bool _unixClosed;
    private readonly Dictionary<string, ActiveUnixForward> _unixForwards = new(StringComparer.Ordinal);
    private readonly HashSet<UnixEndpointConn> _dialedUnixConns = [];
    // Counts dialed connections that are open (Go: unixRelayWG) and the
    // Read and Write calls in flight on them (Go: dialedUnixIO).
    private readonly CountdownEvent _unixRelayWG = new(1);
    private readonly CountdownEvent _dialedUnixIO = new(1);

    // Go: guestRoot. Takes references on the root and the mount namespace of PID 1.
    private (VirtualDentry Root, MountNamespace Mntns) GuestRoot(IContext sctx, KernelT k)
    {
        ThreadGroup tg = k.GlobalInit() ?? throw new GvxException("sandbox init process has exited");
        Gvx.Sentry.Kernel.Task leader = tg.Leader() ?? throw new GvxException("sandbox init leader is unavailable");
        MountNamespace mntns = leader.MountNamespace() ?? throw new GvxException("sandbox mount namespace is unavailable");
        mntns.IncRef();
        VirtualDentry root = mntns.Root(sctx);
        return (root, mntns);
    }

    // Go: withGuestVFS.
    private static IContext WithGuestVFS(IContext sctx, VirtualDentry root, MountNamespace mntns) =>
        VfsPkg.WithMountNamespace(VfsPkg.WithRoot(sctx, root), mntns);

    private KernelT? ActiveKernelNow()
    {
        lock (_mu)
        {
            return _activeKernel;
        }
    }

    /// <summary>
    /// Connects to a listening Unix stream socket at guestPath in the guest
    /// VFS (Go: dialGuestUnix). The port forwarder calls it for a
    /// PortForward with GuestSocket.
    /// </summary>
    internal GoError? DialGuestUnix(GoContext ctx, string guestPath, out INetConn? conn)
    {
        conn = null;
        while (!_kernelReady.Task.IsCompleted)
        {
            if (_runDone.Task.IsCompleted)
            {
                return new GoError($"{PortForwarder.ErrGuestUnixUnavailable.Message}: sandbox has exited", PortForwarder.ErrGuestUnixUnavailable);
            }
            if (ctx.Err() is { } cerr)
            {
                return cerr;
            }
            System.Threading.Tasks.Task.WaitAny([_kernelReady.Task, _runDone.Task], 50);
        }
        _opMu.RLock();
        try
        {
            lock (_unixFwdMu)
            {
                if (_unixClosed)
                {
                    return PortForwarder.ErrGuestUnixUnavailable;
                }
            }
            KernelT? k = ActiveKernelNow();
            if (k is null)
            {
                return new GoError($"{PortForwarder.ErrGuestUnixUnavailable.Message}: sandbox is not running", PortForwarder.ErrGuestUnixUnavailable);
            }
            IContext sctx = k.SupervisorContext();
            VirtualDentry root;
            MountNamespace mntns;
            try
            {
                (root, mntns) = GuestRoot(sctx, k);
            }
            catch (GvxException e)
            {
                return new GoError($"{PortForwarder.ErrGuestUnixUnavailable.Message}: {e.Message}", PortForwarder.ErrGuestUnixUnavailable);
            }
            try
            {
                IContext sctxWithRoot = WithGuestVFS(sctx, root, mntns);
                Credentials creds = Credentials.NewRootCredentials(k.RootUserNamespace()!);
                PathOperation pop = GvxSdk.Pop(root, guestPath, follow: true);
                Errno err = k.VFS().BoundEndpointAt(sctxWithRoot, creds, ref pop, new BoundEndpointOptions { Addr = ByteString.FromString(guestPath) }, out IBoundEndpoint? bep);
                if (err != Errno.NOERRNO)
                {
                    return new GoError(err.Message());
                }
                try
                {
                    IEndpoint ep = TransportPkg.NewConnectioned(sctx, new SockType(Linux.SOCK_STREAM), k);
                    SysErr? serr = ep.Connect(sctx, bep!);
                    if (serr is not null)
                    {
                        ep.Close(sctx);
                        return new GoError(serr.ToError().Message());
                    }
                    var c = new UnixEndpointConn(GoContext.Background, sctx, ep) { RemotePath = guestPath, IoWG = _dialedUnixIO };
                    c.OnClose = () =>
                    {
                        lock (_unixFwdMu)
                        {
                            _dialedUnixConns.Remove(c);
                        }
                        _unixRelayWG.Signal();
                    };
                    lock (_unixFwdMu)
                    {
                        if (_unixClosed)
                        {
                            ep.Close(sctx);
                            return PortForwarder.ErrGuestUnixUnavailable;
                        }
                        _dialedUnixConns.Add(c);
                        _unixRelayWG.AddCount();
                    }
                    conn = c;
                    return null;
                }
                finally
                {
                    bep!.Release(sctx);
                }
            }
            finally
            {
                root.DecRef(sctx);
                mntns.DecRef(sctx);
            }
        }
        finally
        {
            _opMu.RUnlock();
        }
    }

    /// <summary>
    /// Binds a listening Unix stream socket at guestPath in the guest VFS
    /// (Go: bindGuestUnixListener).
    /// </summary>
    private static IEndpoint BindGuestUnixListener(IContext sctx, KernelT k, Credentials creds, VirtualDentry root, MountNamespace mntns, string guestPath, uint uid, uint gid, uint mode, bool replace)
    {
        if (mode == 0)
        {
            mode = DefaultUnixForwardMode;
        }
        mode &= 0x1FF;
        IContext sctxWithRoot = WithGuestVFS(sctx, root, mntns);
        VirtualFilesystem vfsObj = k.VFS();
        string parent = GoPath.Dir(guestPath);
        if (parent != "/" && parent != ".")
        {
            try
            {
                GvxSdk.VfsEnsureDirAll(sctxWithRoot, vfsObj, creds, root, parent, 0x1ED);
            }
            catch (GvxException e)
            {
                throw GvxErrors.Errorf($"create parent directory {GoText.Quote(parent)}: {e.Message}", e);
            }
        }
        PathOperation pop = GvxSdk.Pop(root, guestPath);
        if (replace)
        {
            Errno err = vfsObj.StatAt(sctxWithRoot, creds, ref pop, new StatOptions { Mask = Linux.STATX_TYPE }, out Statx st);
            if (err == Errno.NOERRNO)
            {
                if ((st.Mode & Linux.S_IFMT) != Linux.S_IFSOCK)
                {
                    throw GvxErrors.Errorf($"{ErrNotUnixSocket.Message}: {GoText.Quote(guestPath)}", ErrNotUnixSocket);
                }
                pop = GvxSdk.Pop(root, guestPath);
                Errno uerr = vfsObj.UnlinkAt(sctxWithRoot, creds, ref pop);
                if (uerr != Errno.NOERRNO && uerr != Errno.ENOENT)
                {
                    throw new GuestVfsException($"remove existing socket {GoText.Quote(guestPath)}: {uerr.Message()}", uerr);
                }
            }
            else if (err != Errno.ENOENT)
            {
                throw new GuestVfsException($"stat existing path {GoText.Quote(guestPath)}: {err.Message()}", err);
            }
        }

        IEndpoint ep = TransportPkg.NewConnectioned(sctx, new SockType(Linux.SOCK_STREAM), k);
        if (ep is not IBoundEndpoint bep)
        {
            ep.Close(sctx);
            throw new GvxException("unix transport endpoint does not implement BoundEndpoint");
        }
        if (ep.Bind(new Address(ByteString.FromString(guestPath))) is { } berr)
        {
            ep.Close(sctx);
            throw new GuestVfsException($"bind unix endpoint {GoText.Quote(guestPath)}: {berr.ToError().Message()}", berr.ToError());
        }
        if (ep.Listen(sctx, 128) is { } lerr)
        {
            ep.Close(sctx);
            throw new GuestVfsException($"listen unix endpoint {GoText.Quote(guestPath)}: {lerr.ToError().Message()}", lerr.ToError());
        }
        pop = GvxSdk.Pop(root, guestPath);
        Errno merr = vfsObj.MknodAt(sctxWithRoot, creds, ref pop, new MknodOptions { Mode = new Gvx.Abi.FileMode((ushort)(Linux.S_IFSOCK | mode)), Endpoint = bep });
        if (merr != Errno.NOERRNO)
        {
            ep.Close(sctx);
            throw new GuestVfsException(merr.Message(), merr);
        }
        pop = GvxSdk.Pop(root, guestPath);
        Errno serr = vfsObj.SetStatAt(sctxWithRoot, creds, ref pop, new SetStatOptions
        {
            Stat = new Statx
            {
                Mask = Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_MODE,
                UID = uid,
                GID = gid,
                Mode = (ushort)mode,
            },
        });
        if (serr != Errno.NOERRNO)
        {
            pop = GvxSdk.Pop(root, guestPath);
            _ = vfsObj.UnlinkAt(sctxWithRoot, creds, ref pop);
            ep.Close(sctx);
            throw new GuestVfsException($"set unix socket ownership/mode on {GoText.Quote(guestPath)}: {serr.Message()}", serr);
        }
        return ep;
    }

    // Go: acceptGuestUnixLoop.
    private static void AcceptGuestUnixLoop(CancellationToken ct, IContext sctx, IEndpoint ep, Action<IEndpoint> onAccept)
    {
        Entry we = Entry.NewChannelEntry(EventMask.ReadableEvents | EventMask.EventHUp | EventMask.EventErr, out Gvx.Sync.Notification ch);
        ep.EventRegister(we);
        try
        {
            while (true)
            {
                SysErr? serr = ep.Accept(sctx, null, out IEndpoint? connEP);
                if (serr is null)
                {
                    onAccept(connEP!);
                    continue;
                }
                if (!ReferenceEquals(serr, Gvx.Syserr.ErrWouldBlock))
                {
                    return;
                }
                while (!ch.Receive(50))
                {
                    if (ct.IsCancellationRequested)
                    {
                        return;
                    }
                }
            }
        }
        finally
        {
            ep.EventUnregister(we);
        }
    }

    // Go: relayUnixConnPair. Copies both ways and half-closes each side
    // when its source ends.
    private static void RelayUnixConnPair(CancellationToken ct, UnixEndpointConn guestConn, Stream hostConn)
    {
        void CloseBoth()
        {
            _ = guestConn.Close();
            try
            {
                hostConn.Dispose();
            }
            catch (IOException)
            {
            }
        }
        using CancellationTokenRegistration reg = ct.Register(CloseBoth);
        try
        {
            var toHost = new Thread(() =>
            {
                byte[] buf = new byte[UnixEndpointRelayBufSize];
                try
                {
                    while (guestConn.Read(buf, out int n) is null)
                    {
                        hostConn.Write(buf, 0, n);
                    }
                    if (hostConn is NetworkStream ns)
                    {
                        ns.Socket.Shutdown(SocketShutdown.Send);
                    }
                }
                catch (Exception e) when (e is IOException or ObjectDisposedException or SocketException)
                {
                }
            })
            { IsBackground = true, Name = "gvx-unixfwd-out" };
            toHost.Start();
            byte[] buf = new byte[UnixEndpointRelayBufSize];
            try
            {
                while (true)
                {
                    int n = hostConn.Read(buf, 0, buf.Length);
                    if (n <= 0 || guestConn.Write(buf.AsSpan(0, n), out _) is not null)
                    {
                        break;
                    }
                }
            }
            catch (Exception e) when (e is IOException or ObjectDisposedException or SocketException)
            {
            }
            _ = guestConn.CloseWrite();
            toHost.Join();
        }
        finally
        {
            CloseBoth();
        }
    }

    /// <summary>
    /// Binds every Config.UnixForwards socket in the guest VFS before PID 1
    /// starts and starts their accept loops (Go: startBootUnixForwards).
    /// </summary>
    private void StartBootUnixForwards(CancellationToken ct, KernelT k, Credentials creds, VirtualDentry root, MountNamespace mntns)
    {
        if (_cfg.UnixForwards is not { Count: > 0 })
        {
            return;
        }
        IContext sctx = k.SupervisorContext();
        foreach (UnixForward uf in _cfg.UnixForwards)
        {
            Func<CancellationToken, Stream> dialFn = uf.Dial ?? DialHostUnix(uf.HostSocket);
            IEndpoint ep;
            try
            {
                ep = BindGuestUnixListener(sctx, k, creds, root, mntns, uf.GuestPath, uf.UID, uf.GID, uf.Mode, true);
            }
            catch (GvxException e)
            {
                CloseUnixForwards();
                throw GvxErrors.Errorf($"gvx: bind unix forward {GoText.Quote(uf.GuestPath)}: {e.Message}", e);
            }
            var fwdCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var fwd = new ActiveUnixForward(uf.GuestPath, ep, fwdCts.Cancel);
            lock (_unixFwdMu)
            {
                if (_unixClosed)
                {
                    fwdCts.Cancel();
                    ep.Close(sctx);
                    fwd.Done.Set();
                    throw new GvxException("sandbox is shutting down");
                }
                _unixForwards[uf.GuestPath] = fwd;
            }
            var t = new Thread(() => RunUnixForward(fwd, fwdCts, sctx, dialFn)) { IsBackground = true, Name = "gvx-unixfwd" };
            t.Start();
        }
    }

    private void RunUnixForward(ActiveUnixForward f, CancellationTokenSource fwdCts, IContext sctx, Func<CancellationToken, Stream> dial)
    {
        var conns = new CountdownEvent(1);
        try
        {
            AcceptGuestUnixLoop(fwdCts.Token, sctx, f.Ep, connEP =>
            {
                conns.AddCount();
                var t = new Thread(() =>
                {
                    try
                    {
                        var guestConn = new UnixEndpointConn(GoContext.Background, sctx, connEP);
                        Stream hostConn;
                        try
                        {
                            using var dialCts = CancellationTokenSource.CreateLinkedTokenSource(fwdCts.Token);
                            dialCts.CancelAfter(TimeSpan.FromSeconds(10));
                            hostConn = dial(dialCts.Token);
                        }
                        catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or UnauthorizedAccessException)
                        {
                            _ = guestConn.Close();
                            return;
                        }
                        RelayUnixConnPair(fwdCts.Token, guestConn, hostConn);
                    }
                    finally
                    {
                        conns.Signal();
                    }
                })
                { IsBackground = true, Name = "gvx-unixfwd-conn" };
                t.Start();
            });
            conns.Signal();
            conns.Wait();
        }
        finally
        {
            f.Ep.Close(sctx);
            lock (_unixFwdMu)
            {
                if (_unixForwards.TryGetValue(f.GuestPath, out ActiveUnixForward? cur) && cur == f)
                {
                    _unixForwards.Remove(f.GuestPath);
                }
            }
            f.Done.Set();
            fwdCts.Dispose();
        }
    }

    // The default dialer of a UnixForward: a stream connection to the host socket.
    private static Func<CancellationToken, Stream> DialHostUnix(string hostSock) => ct =>
    {
        var s = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            s.ConnectAsync(new UnixDomainSocketEndPoint(hostSock), ct).AsTask().GetAwaiter().GetResult();
        }
        catch
        {
            s.Dispose();
            throw;
        }
        return new NetworkStream(s, ownsSocket: true);
    };

    /// <summary>
    /// Closes the Unix forwards and the dialed guest connections and waits
    /// for their relays (Go: closeUnixForwards).
    /// </summary>
    private void CloseUnixForwards()
    {
        List<ActiveUnixForward> fwds;
        List<UnixEndpointConn> dialed;
        List<PendingUnixConn> pending;
        lock (_unixFwdMu)
        {
            _unixClosed = true;
            pending = TakePendingUnixConnsLocked();
            fwds = [.. _unixForwards.Values];
            dialed = [.. _dialedUnixConns];
        }
        foreach (UnixEndpointConn c in dialed)
        {
            _ = c.Close();
        }
        ClosePendingUnixConns(pending);
        foreach (ActiveUnixForward f in fwds)
        {
            f.Cancel();
            f.Done.Wait();
        }
        WaitIdle(_unixRelayWG);
        WaitIdle(_dialedUnixIO);
    }

    // sync.WaitGroup.Wait over a CountdownEvent that starts at one.
    private static void WaitIdle(CountdownEvent wg)
    {
        while (wg.CurrentCount > 1)
        {
            Thread.Sleep(1);
        }
    }
}
