// Port of the control protocol paths of pkg/gvx/unix_forward.go:
// net.unix_forward (a guest Unix listener whose connections the control
// client claims), net.unix_accept (the relay of one claimed connection), the
// pending connections, and unlinkGuestUnixPath.

using Gvx.Errors;
using Gvx.GvxControl;
using Gvx.Netbackend;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using GvxStream = Gvx.GvxControl.Stream;
using KernelT = Gvx.Sentry.Kernel.Kernel;

namespace Gvx.Sdk;

/// <summary>An accepted guest connection that waits for a client claim (Go: pendingUnixConn).</summary>
internal sealed class PendingUnixConn(ActiveUnixForward fwd, Conn ownerConn, IEndpoint ep, KernelT k)
{
    public readonly ActiveUnixForward Fwd = fwd;
    public readonly Conn OwnerConn = ownerConn;
    public readonly IEndpoint Ep = ep;
    public readonly KernelT K = k;
    public Timer? Timer;
}

public sealed partial class Sandbox
{
    private const int MaxPendingUnixConns = 64;
    private static readonly TimeSpan PendingUnixClaimTimeout = TimeSpan.FromSeconds(15);

    private readonly Dictionary<ulong, PendingUnixConn> _pendingUnixConns = [];
    private ulong _nextUnixConnID;
    private readonly CancellationTokenSource _unixCloseCts = new();

    // Go: unlinkGuestUnixPath.
    private void UnlinkGuestUnixPath(KernelT? k, string guestPath)
    {
        if (k is null)
        {
            return;
        }
        IContext sctx = k.SupervisorContext();
        VirtualDentry root;
        MountNamespace mntns;
        try
        {
            (root, mntns) = GuestRoot(sctx, k);
        }
        catch (GvxException)
        {
            return;
        }
        try
        {
            IContext sctxWithRoot = WithGuestVFS(sctx, root, mntns);
            Credentials creds = Credentials.NewRootCredentials(k.RootUserNamespace()!);
            PathOperation pop = GvxSdk.Pop(root, guestPath);
            _ = k.VFS().UnlinkAt(sctxWithRoot, creds, ref pop);
        }
        finally
        {
            root.DecRef(sctx);
            mntns.DecRef(sctx);
        }
    }

    // Go: the pending connections and the close signal of closeUnixForwards.
    // _unixFwdMu must be held; returns the pending connections it removed.
    private List<PendingUnixConn> TakePendingUnixConnsLocked()
    {
        if (!_unixCloseCts.IsCancellationRequested)
        {
            _unixCloseCts.Cancel();
        }
        List<PendingUnixConn> pending = [.. _pendingUnixConns.Values];
        _pendingUnixConns.Clear();
        return pending;
    }

    private static void ClosePendingUnixConns(List<PendingUnixConn> pending)
    {
        foreach (PendingUnixConn p in pending)
        {
            p.Timer?.Dispose();
            p.Ep.Close(p.K.SupervisorContext());
        }
    }

    // Go: handleUnixForward.
    private void HandleUnixForward(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        UnixForwardRequest req = DecodeParams<UnixForwardRequest>(raw);
        string guestPath = GoText.TrimSpace(req.GuestPath);
        try
        {
            GvxSdk.ValidateUnixForwardGuestPath(guestPath);
        }
        catch (GvxException e)
        {
            throw ControlErrors.New(ErrorCode.InvalidArgument, $"invalid guest_path {GoText.Quote(req.GuestPath)}: {e.Message}");
        }
        if (req.Mode > 0x1FF)
        {
            throw ControlErrors.New(ErrorCode.InvalidArgument, $"mode 0{Convert.ToString(req.Mode, 8)} out of range [0, 0777]");
        }

        _ = ActiveKernelChecked(ctx);

        _opMu.RLock();
        bool opLocked = true;
        void UnlockOp()
        {
            if (opLocked)
            {
                opLocked = false;
                _opMu.RUnlock();
            }
        }
        try
        {
            (KernelT k, _) = ActiveKernelNowChecked();
            var fwdCts = CancellationTokenSource.CreateLinkedTokenSource(ctx);
            ActiveUnixForward fwd;
            lock (_unixFwdMu)
            {
                if (_unixClosed)
                {
                    throw ControlErrors.New(ErrorCode.SandboxExiting, "sandbox is shutting down");
                }
                if (_unixForwards.ContainsKey(guestPath))
                {
                    throw ControlErrors.New(ErrorCode.AlreadyExists, $"unix forward already active at {GoText.Quote(guestPath)}");
                }
                // Reserve guestPath under the lock before binding.
                fwd = new ActiveUnixForward(guestPath, null!, fwdCts.Cancel);
                _unixForwards[guestPath] = fwd;
            }

            void CleanupReservation()
            {
                fwdCts.Cancel();
                lock (_unixFwdMu)
                {
                    if (_unixForwards.TryGetValue(guestPath, out ActiveUnixForward? cur) && cur == fwd)
                    {
                        _unixForwards.Remove(guestPath);
                    }
                }
                fwd.Done.Set();
            }

            IContext sctx = k.SupervisorContext();
            IEndpoint ep;
            try
            {
                (VirtualDentry root, MountNamespace mntns) = GuestRootChecked(sctx, k);
                try
                {
                    Credentials creds = Credentials.NewRootCredentials(k.RootUserNamespace()!);
                    ep = BindGuestUnixListener(sctx, k, creds, root, mntns, guestPath, req.UID, req.GID, req.Mode, req.Replace);
                }
                finally
                {
                    root.DecRef(sctx);
                    mntns.DecRef(sctx);
                }
            }
            catch (ProtoException)
            {
                CleanupReservation();
                throw;
            }
            catch (GvxException e)
            {
                CleanupReservation();
                if (GvxErrors.Is(e, ErrNotUnixSocket))
                {
                    throw ControlErrors.New(ErrorCode.AlreadyExists, $"guest path {GoText.Quote(guestPath)} exists and is not a Unix socket (refusing to replace)");
                }
                if (e is GuestVfsException ge && ge.Errno == Errno.EEXIST)
                {
                    throw ControlErrors.New(ErrorCode.AlreadyExists, $"guest path {GoText.Quote(guestPath)} already exists (pass replace=true to overwrite)");
                }
                throw ControlErrors.New(ErrorCode.Internal, $"bind guest unix socket {GoText.Quote(guestPath)}: {e.Message}");
            }
            fwd.Ep = ep;
            lock (_unixFwdMu)
            {
                _unixForwards[guestPath] = fwd;
            }

            try
            {
                stream.SendResponse(new UnixForwardResponse { GuestPath = guestPath });
            }
            catch
            {
                ep.Close(sctx);
                UnlinkGuestUnixPath(k, guestPath);
                CleanupReservation();
                throw;
            }

            // Release _opMu before the long-lived accept loop, so lifecycle
            // RPCs never block on an active forward.
            UnlockOp();
            EmitEvent("unix_forward", "add", new Dictionary<string, string> { ["guest_path"] = guestPath });
            try
            {
                ServeUnixForward(stream, fwd, fwdCts, sctx, k, ep);
            }
            finally
            {
                fwdCts.Cancel();
                List<PendingUnixConn> stale = [];
                lock (_unixFwdMu)
                {
                    foreach ((ulong id, PendingUnixConn p) in _pendingUnixConns.ToList())
                    {
                        if (p.Fwd == fwd)
                        {
                            stale.Add(p);
                            _pendingUnixConns.Remove(id);
                        }
                    }
                }
                ClosePendingUnixConns(stale);
                ep.Close(sctx);

                // Unlink only while the bound kernel is still active, and
                // hold the reservation until the unlink completes.
                _opMu.RLock();
                try
                {
                    bool sameKernel;
                    lock (_mu)
                    {
                        sameKernel = ReferenceEquals(_activeKernel, k);
                    }
                    if (sameKernel)
                    {
                        UnlinkGuestUnixPath(k, guestPath);
                    }
                }
                finally
                {
                    _opMu.RUnlock();
                }
                lock (_unixFwdMu)
                {
                    if (_unixForwards.TryGetValue(guestPath, out ActiveUnixForward? cur) && cur == fwd)
                    {
                        _unixForwards.Remove(guestPath);
                    }
                }
                fwd.Done.Set();
                fwdCts.Dispose();
                EmitEvent("unix_forward", "remove", new Dictionary<string, string> { ["guest_path"] = guestPath });
            }
        }
        finally
        {
            UnlockOp();
        }
    }

    // The accept loop of handleUnixForward and its event reader.
    private void ServeUnixForward(GvxStream stream, ActiveUnixForward fwd, CancellationTokenSource fwdCts, IContext sctx, KernelT k, IEndpoint ep)
    {
        CancellationToken fwdCtx = fwdCts.Token;
        // Read client events (unix.reject, or the stream end) in the background.
        var reader = new Thread(() =>
        {
            try
            {
                while (true)
                {
                    EventEnvelope? ev;
                    try
                    {
                        ev = stream.RecvEvent(fwdCtx);
                    }
                    catch (Exception e) when (e is Gvx.Runsc.RunscException or IOException or OperationCanceledException)
                    {
                        return;
                    }
                    if (ev is null)
                    {
                        return;
                    }
                    if (ev.Type != "unix.reject")
                    {
                        continue;
                    }
                    var rej = new UnixRejectEvent();
                    if (ControlJson.Unmarshal(ev.Data ?? [], rej) is not null || rej.ConnID == 0)
                    {
                        continue;
                    }
                    ClaimPendingUnixConnForForward(rej.ConnID, fwd)?.Ep.Close(sctx);
                }
            }
            finally
            {
                CancelQuietly(fwdCts);
            }
        })
        { IsBackground = true, Name = "gvx-unixfwd-events" };
        reader.Start();

        // Stop when the sandbox exits as well.
        _ = _runDone.Task.ContinueWith(_ => CancelQuietly(fwdCts), fwdCtx, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

        Conn ownerConn = stream.Conn;
        AcceptGuestUnixLoop(fwdCtx, sctx, ep, connEP =>
        {
            ulong connID = Interlocked.Increment(ref _nextUnixConnID);
            var p = new PendingUnixConn(fwd, ownerConn, connEP, k);
            lock (_unixFwdMu)
            {
                if (_unixClosed || _pendingUnixConns.Count >= MaxPendingUnixConns)
                {
                    connEP.Close(sctx);
                    return;
                }
                p.Timer = new Timer(_ => ClaimPendingUnixConnForForward(connID, fwd)?.Ep.Close(sctx), null, PendingUnixClaimTimeout, Timeout.InfiniteTimeSpan);
                _pendingUnixConns[connID] = p;
            }
            try
            {
                stream.SendEvent(fwdCtx, "unix.accept", new UnixAcceptEvent { ConnID = connID });
            }
            catch (Exception e) when (e is Gvx.Runsc.RunscException or IOException or OperationCanceledException)
            {
                ClaimPendingUnixConnForForward(connID, fwd)?.Ep.Close(sctx);
                CancelQuietly(fwdCts);
            }
        });
        TryCloseEvents(stream);
    }

    private static void CancelQuietly(CancellationTokenSource cts)
    {
        try
        {
            cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    // Go: claimPendingUnixConnForForward.
    private PendingUnixConn? ClaimPendingUnixConnForForward(ulong connID, ActiveUnixForward fwd)
    {
        PendingUnixConn? p;
        lock (_unixFwdMu)
        {
            if (!_pendingUnixConns.TryGetValue(connID, out p) || p.Fwd != fwd)
            {
                return null;
            }
            _pendingUnixConns.Remove(connID);
        }
        p.Timer?.Dispose();
        return p;
    }

    // Go: claimPendingUnixConnForAccept. Adds one to the relay count.
    private PendingUnixConn? ClaimPendingUnixConnForAccept(ulong connID, Conn conn)
    {
        PendingUnixConn? p;
        lock (_unixFwdMu)
        {
            if (_unixClosed)
            {
                return null;
            }
            if (!_pendingUnixConns.TryGetValue(connID, out p) || !ReferenceEquals(p.OwnerConn, conn))
            {
                return null;
            }
            _pendingUnixConns.Remove(connID);
            _unixRelayWG.AddCount();
        }
        p.Timer?.Dispose();
        return p;
    }

    // Go: handleUnixAccept.
    private void HandleUnixAccept(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        UnixAcceptRequest req = DecodeParams<UnixAcceptRequest>(raw);
        if (req.ConnID == 0)
        {
            throw ControlErrors.New(ErrorCode.InvalidArgument, "conn_id must be non-zero");
        }
        PendingUnixConn p = ClaimPendingUnixConnForAccept(req.ConnID, stream.Conn)
            ?? throw ControlErrors.New(ErrorCode.NotFound, $"pending unix connection {req.ConnID} not found or expired");
        try
        {
            using var relayCts = CancellationTokenSource.CreateLinkedTokenSource(ctx, _unixCloseCts.Token);
            IContext sctx = p.K.SupervisorContext();
            GoContext relayCtx = GoContext.WithCancel(GoContext.Background, out Action cancelRelay);
            using CancellationTokenRegistration relayReg = relayCts.Token.Register(cancelRelay);
            var guestConn = new UnixEndpointConn(relayCtx, sctx, p.Ep);
            try
            {
                stream.SendResponse(new Dictionary<string, object?>());
                using CancellationTokenRegistration closeReg = relayCts.Token.Register(() => _ = guestConn.Close());
                // Client (host socket) to the guest Unix socket.
                var toGuest = new Thread(() =>
                {
                    byte[] buf = new byte[UnixEndpointRelayBufSize];
                    try
                    {
                        using System.IO.Stream r = stream.ChannelReader(relayCts.Token, Channel.Generic);
                        while (true)
                        {
                            int n = r.Read(buf, 0, buf.Length);
                            if (n <= 0 || guestConn.Write(buf.AsSpan(0, n), out _) is not null)
                            {
                                break;
                            }
                        }
                    }
                    catch (Exception e) when (e is Gvx.Runsc.RunscException or IOException or OperationCanceledException or ObjectDisposedException)
                    {
                    }
                    _ = guestConn.CloseWrite();
                })
                { IsBackground = true, Name = "gvx-unixacc-in" };
                toGuest.Start();
                // The guest Unix socket to the client.
                System.IO.Stream w = stream.ChannelWriter(relayCts.Token, Channel.Generic, false);
                byte[] obuf = new byte[UnixEndpointRelayBufSize];
                try
                {
                    while (guestConn.Read(obuf, out int n) is null)
                    {
                        w.Write(obuf, 0, n);
                    }
                }
                catch (Exception e) when (e is Gvx.Runsc.RunscException or IOException or OperationCanceledException or ObjectDisposedException)
                {
                }
                try
                {
                    w.Close();
                }
                catch (Exception e) when (e is Gvx.Runsc.RunscException or IOException or OperationCanceledException)
                {
                }
                toGuest.Join();
            }
            finally
            {
                _ = guestConn.Close();
                cancelRelay();
            }
        }
        finally
        {
            _unixRelayWG.Signal();
        }
    }
}
