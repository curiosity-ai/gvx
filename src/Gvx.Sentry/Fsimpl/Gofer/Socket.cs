// Port of pkg/sentry/fsimpl/gofer/socket.go and host_named_pipe.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Lisafs;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Waiter;
using SysErr = Gvx.Syserr.Error;
using SyserrNetstack = Gvx.Tcpip.SyserrNetstack;

namespace Gvx.Sentry.Fsimpl.Gofer;

/// <summary>
/// A gofer-backed bound endpoint (Go gofer.endpoint). It lives from
/// BoundEndpointAt until a connect.
/// </summary>
internal sealed partial class GoferEndpoint(Dentry dentry, ByteString path) : IBoundEndpoint
{
    // The non-synthetic dentry that produced this endpoint.
    private readonly Dentry _dentry = dentry;

    // The sentry path where this endpoint is bound.
    private readonly ByteString _path = path;

    /// <summary>Go isSocketTypeSupported.</summary>
    public static bool IsSocketTypeSupported(uint sockType) =>
        sockType is (uint)Linux.SOCK_STREAM or (uint)Linux.SOCK_DGRAM or (uint)Linux.SOCK_SEQPACKET;

    /// <inheritdoc/>
    public SysErr? BidirectionalConnect(IContext ctx, IConnectingEndpoint ce, Action<IReceiver, ISender> returnConnect)
    {
        // No lock ordering is required, as only the ConnectingEndpoint has a mutex.
        ce.Lock();

        // Check the connecting state.
        if (ce.Connected())
        {
            ce.Unlock();
            return Syserr.ErrAlreadyConnected;
        }
        if (ce.ListeningLocked())
        {
            ce.Unlock();
            return SyserrNetstack.ErrInvalidEndpointState;
        }

        SysErr? err = NewSender(ctx, (uint)ce.Type(), ce.WaiterQueue(), out SCMSender? c);
        if (err is not null)
        {
            ce.Unlock();
            return err;
        }

        returnConnect(c!, c!);
        ce.Unlock();
        Errno ierr = c!.Init();
        if (ierr != Errno.NOERRNO)
        {
            return Syserr.FromError(ierr);
        }
        return null;
    }

    /// <inheritdoc/>
    public SysErr? UnidirectionalConnect(IContext ctx, out ISender? sender)
    {
        sender = null;
        SysErr? err = NewSender(ctx, (uint)Linux.SOCK_DGRAM, new Queue(), out SCMSender? c);
        if (err is not null)
        {
            return err;
        }
        Errno ierr = c!.Init();
        if (ierr != Errno.NOERRNO)
        {
            return Syserr.FromError(ierr);
        }
        // We don't need the receiver.
        c.CloseRecv();
        c.Release(ctx);
        sender = c;
        return null;
    }

    private SysErr? NewSender(IContext ctx, uint sockType, Queue queue, out SCMSender? c)
    {
        c = null;
        _dentry.Fs.RenameMu.RLock();
        Errno err;
        int hostSockFD;
        try
        {
            err = _dentry.Connect(ctx, sockType, out hostSockFD);
        }
        finally
        {
            _dentry.Fs.RenameMu.RUnlock();
        }
        if (err != Errno.NOERRNO)
        {
            return Syserr.ErrConnectionRefused;
        }

        SysErr? serr = SCMSender.NewSCMSender(hostSockFD, queue, _path, out c);
        if (serr is not null)
        {
            Gvx.Interop.Posix.Close(hostSockFD);
            Log.Warningf($"NewSCMSender failed: path={GoText.Quote(_path.Span)}, err={serr}");
            return serr;
        }
        return null;
    }

    /// <inheritdoc/>
    public void Release(IContext ctx) => _dentry.DecRef(ctx);

    /// <inheritdoc/>
    public bool Passcred() => false;
}

/// <summary>Adapts a lisafs ClientBoundSocketFD to transport.BoundSocketFD.</summary>
internal sealed class LisafsBoundSocketFD(ClientBoundSocketFD fd) : IBoundSocketFD
{
    public void Close(IContext ctx) => fd.Close();

    public int NotificationFD() => fd.NotificationFD;

    public Errno Listen(IContext ctx, int backlog) => fd.Listen(backlog);

    public Errno Accept(IContext ctx, out int hostFD) => fd.Accept(out hostFD);
}

/// <summary>Opens of host named pipes (Go host_named_pipe.go).</summary>
internal static class HostNamedPipe
{
    // A pipe used by BlockUntilNonblockingPipeHasWriter, created at startup
    // because syscall filters forbid creating pipes later.
    private static readonly System.Threading.Lock s_tempPipeMu = new();
    private static readonly int s_tempPipeReadFD;
    private static readonly int s_tempPipeWriteFD;

    static HostNamedPipe()
    {
        if (!OperatingSystem.IsLinux())
        {
            s_tempPipeReadFD = -1;
            s_tempPipeWriteFD = -1;
            return;
        }
        int r = Gvx.Interop.Posix.Pipe2(0, out s_tempPipeReadFD, out s_tempPipeWriteFD);
        if (r < 0)
        {
            throw new InvalidOperationException($"failed to create pipe for gofer.blockUntilNonblockingPipeHasWriter: {HostErrno.FromResult(r).Message()}");
        }
    }

    public static Errno BlockUntilNonblockingPipeHasWriter(IContext ctx, int fd)
    {
        while (true)
        {
            Errno err = NonblockingPipeHasWriter(fd, out bool ok);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (ok)
            {
                return Errno.NOERRNO;
            }
            // Delay before trying again.
            Errno sleepErr = SleepBetweenNamedPipeOpenChecks(ctx);
            if (sleepErr != Errno.NOERRNO)
            {
                // A writer may have opened the pipe before an interruption
                // for checkpointing; the open must then succeed, so check
                // one last time.
                err = NonblockingPipeHasWriter(fd, out ok);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (ok)
                {
                    return Errno.NOERRNO;
                }
                return sleepErr;
            }
        }
    }

    private static Errno NonblockingPipeHasWriter(int fd, out bool hasWriter)
    {
        lock (s_tempPipeMu)
        {
            hasWriter = false;
            // Copy one byte from fd into the temporary pipe.
            Errno err = GoferHost.Tee(fd, s_tempPipeWriteFD, 1, 2 /* SPLICE_F_NONBLOCK */, out long n);
            if (err == Errno.EAGAIN)
            {
                // The pipe is empty but has a writer.
                hasWriter = true;
                return Errno.NOERRNO;
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (n == 0)
            {
                // The pipe is empty and has no writer.
                return Errno.NOERRNO;
            }
            // The pipe is non-empty, so it has or had a writer. Drain the
            // byte copied to the temporary pipe.
            Span<byte> buf = stackalloc byte[1];
            long rn = Gvx.Interop.Posix.Read(s_tempPipeReadFD, buf);
            if (rn != 1)
            {
                throw new InvalidOperationException($"failed to drain pipe for gofer.blockUntilNonblockingPipeHasWriter: got ({rn}), wanted (1, nil)");
            }
            hasWriter = true;
            return Errno.NOERRNO;
        }
    }

    public static Errno SleepBetweenNamedPipeOpenChecks(IContext ctx)
    {
        var q = new NeverReady();
        bool ok = ctx.BlockWithTimeoutOn(q, EventMask.EventIn, 100_000_000, out long left);
        if (!ok && left != 0)
        {
            return Errno.EINTR;
        }
        return Errno.NOERRNO;
    }
}
