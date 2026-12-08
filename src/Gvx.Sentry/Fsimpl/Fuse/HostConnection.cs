// Port of pkg/sentry/fsimpl/fuse/host_connection.go and the lost host
// connection of save_restore.go.
//
// The reader goroutine is a dedicated background thread. Go's sync.Pool of
// response buffers becomes a per-thread buffer: only the reader thread reads.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Marshalling;
using Gvx.Sentry.Kernel.Auth;
using SyncLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Fuse;

/// <summary>
/// The transport to a FUSE server on the host through a host FD (Go
/// hostConnection). Requests are written to the FD and responses read back.
/// Several requests may be in flight: WriteMu serializes writes, and a
/// reader thread hands responses to callers through the completions map.
/// </summary>
internal sealed class HostConnection : IFuseConn
{
    private const int SHUT_RDWR = 2;
    private const int F_GETFL = 3;
    private const int F_SETFL = 4;
    private const int O_NONBLOCK = 0x800;

    private readonly Connection _conn;
    private readonly int _hostFD;

    // WriteMu serializes writes to the host FD and protects _closed.
    private readonly SyncLock _writeMu = new();
    private bool _closed;

    internal HostConnection(Connection conn, int hostFD)
    {
        _conn = conn;
        _hostFD = hostFD;
    }

    /// <summary>Clears O_NONBLOCK (Go unix.SetNonblock(fd, false)). Returns a negated errno on failure.</summary>
    internal static int SetBlocking(int fd)
    {
        int flags = Posix.Fcntl(fd, F_GETFL, 0);
        if (flags < 0)
        {
            return flags;
        }
        int r = Posix.Fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
        return r < 0 ? r : 0;
    }

    // startReader starts the thread that reads responses. FUSE_INIT must be done.
    private void StartReader()
    {
        var t = new Thread(ReadLoop) { IsBackground = true, Name = "fuse-host-reader" };
        t.Start();
    }

    // readLoop reads responses from the host FD and hands them to callers.
    private void ReadLoop()
    {
        byte[] respBuf = new byte[Linux.FUSE_MIN_READ_BUFFER];
        while (true)
        {
            long n = ReadRetry(respBuf);
            if (n <= 0)
            {
                AbortPending();
                return;
            }
            if (n < Linux.SizeOfFUSEHeaderOut)
            {
                Log.Warningf($"fuse host connection: short read {n} bytes, need at least {Linux.SizeOfFUSEHeaderOut}");
                continue;
            }

            Marshaller.UnmarshalBytes(out FUSEHeaderOut hdr, respBuf);
            if (hdr.Len > (ulong)n)
            {
                Log.Warningf($"fuse host connection: response says {hdr.Len} bytes but only read {n}");
                continue;
            }

            FutureResponse? resend = null;
            Errno ierr = Errno.NOERRNO;
            bool isInterrupt = (hdr.Unique & Linux.FUSE_INT_REQ_BIT) != 0;
            lock (_conn.Mu)
            {
                if (isInterrupt)
                {
                    ierr = _conn.HandleInterruptReplyLocked(hdr, hdr.Len, out resend);
                }
                else if (_conn.Completions.Remove(hdr.Unique, out FutureResponse? fut))
                {
                    fut.Hdr = hdr;
                    fut.HasHdr = true;
                    fut.Data = respBuf.AsSpan(0, (int)hdr.Len).ToArray();
                    _conn.FullQueueCh.TrySend();
                    _conn.NumActiveRequests--;
                    fut.Ch.Close();
                }
            }
            if (isInterrupt)
            {
                if (ierr != Errno.NOERRNO)
                {
                    // ENOENT is expected if the request was answered or abandoned meanwhile.
                    if (ierr != Errno.ENOENT)
                    {
                        Log.Warningf($"fuse host connection: invalid FUSE_INTERRUPT reply for request {hdr.Unique & ~Linux.FUSE_INT_REQ_BIT}: {ierr}");
                    }
                }
                else if (resend is not null)
                {
                    ulong unique = resend.Unique;
                    ThreadPool.UnsafeQueueUserWorkItem(_ => SendInterrupt(unique), null);
                }
            }
        }
    }

    private long ReadRetry(Span<byte> buf)
    {
        while (true)
        {
            long n = Posix.Read(_hostFD, buf);
            if (n != -(long)Errno.EINTR)
            {
                return n;
            }
        }
    }

    // abortPending wakes every caller waiting for a response with
    // ECONNABORTED. The reader calls it when it exits.
    private void AbortPending()
    {
        lock (_conn.Mu)
        {
            foreach ((ulong id, FutureResponse fut) in _conn.Completions)
            {
                _conn.NumActiveRequests--;
                fut.Hdr = new FUSEHeaderOut
                {
                    Len = Linux.SizeOfFUSEHeaderOut,
                    Error = -(int)Errno.ECONNABORTED,
                    Unique = id,
                };
                fut.HasHdr = true;
                fut.Ch.Close();
            }
            _conn.Completions.Clear();
        }
    }

    /// <summary>Registers a future, writes the request, and waits for the reader (Go call).</summary>
    public Errno Call(IContext ctx, Request r, out Response? res)
    {
        res = null;
        FutureResponse fut;
        lock (_conn.Mu)
        {
            if (!_conn.Connected)
            {
                return Errno.ECONNABORTED;
            }
            _conn.NumActiveRequests++;
            fut = new FutureResponse(r)
            {
                // The request is written before the wait, so it counts as
                // sent for interrupts.
                Sent = true,
            };
            _conn.Completions[r.Id] = fut;
        }

        Errno err = WriteRequest(r);
        if (err != Errno.NOERRNO)
        {
            lock (_conn.Mu)
            {
                _conn.Completions.Remove(r.Id);
                _conn.NumActiveRequests--;
            }
            return Connection.LinuxError(err);
        }

        if (fut.Async)
        {
            return Errno.NOERRNO;
        }
        return _conn.WaitForResponse(ctx, r, fut, out res);
    }

    /// <summary>Sends FUSE_INTERRUPT for fut unless interrupts are off (Go interrupt).</summary>
    public void Interrupt(FutureResponse fut)
    {
        bool ok;
        lock (_conn.Mu)
        {
            ok = _conn.MarkInterruptedLocked(fut);
        }
        if (ok)
        {
            ulong unique = fut.Unique;
            ThreadPool.UnsafeQueueUserWorkItem(_ => SendInterrupt(unique), null);
        }
    }

    // sendInterrupt sends FUSE_INTERRUPT for the request with ID unique.
    private void SendInterrupt(ulong unique)
    {
        Errno err = WriteRequest(Request.NewInterruptRequest(unique));
        if (err != Errno.NOERRNO)
        {
            Log.Warningf($"fuse host connection: failed to send FUSE_INTERRUPT for request {unique}: {err}");
        }
    }

    /// <summary>Drops the connection's reference and closes the host FD (Go release).</summary>
    public void Release(IContext ctx)
    {
        _conn.DecRef(ctx);
        Posix.Shutdown(_hostFD, SHUT_RDWR);
        lock (_writeMu)
        {
            if (!_closed)
            {
                _closed = true;
                Posix.Close(_hostFD);
            }
        }
    }

    // writeRequest writes a request to the host FD under WriteMu.
    private Errno WriteRequest(Request r)
    {
        lock (_writeMu)
        {
            if (_closed)
            {
                return Errno.EBADF;
            }
            ReadOnlySpan<byte> data = r.Data;
            while (data.Length > 0)
            {
                long n = Posix.Write(_hostFD, data);
                if (n == -(long)Errno.EINTR)
                {
                    continue;
                }
                if (n < 0)
                {
                    return (Errno)(-n);
                }
                data = data[(int)n..];
            }
            return Errno.NOERRNO;
        }
    }

    /// <summary>
    /// Performs the FUSE_INIT handshake synchronously, then starts the reader
    /// (Go InitSend).
    /// </summary>
    internal Errno InitSend(Credentials creds, uint pid, bool hasSysAdminCap)
    {
        var @in = new FUSEInitIn
        {
            Major = Linux.FUSE_KERNEL_VERSION,
            Minor = Linux.FUSE_KERNEL_MINOR_VERSION,
            MaxReadahead = Connection.FuseDefaultMaxReadahead,
            // Each request is one SOCK_SEQPACKET datagram, which writeRequest
            // cannot fragment.
            Flags = Connection.FuseDefaultInitFlags & ~Connection.FuseDatagramUnsafeInitFlags,
        };
        Request req = _conn.NewRequest(creds, pid, 0, Linux.FUSE_INIT, in @in);
        Errno err = WriteRequest(req);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        byte[] respBuf = new byte[Linux.FUSE_MIN_READ_BUFFER];
        long n = ReadRetry(respBuf);
        if (n < 0)
        {
            return (Errno)(-n);
        }
        if (n < Linux.SizeOfFUSEHeaderOut)
        {
            return Errno.EIO;
        }
        Marshaller.UnmarshalBytes(out FUSEHeaderOut hdr, respBuf);
        // Go slices respBuf[:hdr.Len], which panics past the buffer.
        var res = new Response(Linux.FUSE_INIT, hdr, respBuf.AsSpan(0, (int)hdr.Len).ToArray());

        lock (_conn.Mu)
        {
            err = _conn.InitRecv(res, hasSysAdminCap);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // Big writes stay off even if the server echoes the flag; the
            // transport cannot carry them.
            _conn.BigWrites = false;
            StartReader();
        }
        return Errno.NOERRNO;
    }
}

/// <summary>
/// The transport of a restored host connection, whose host FD was not saved
/// (Go lostHostConn).
/// </summary>
internal sealed class LostHostConn(Connection conn) : IFuseConn
{
    public Errno Call(IContext ctx, Request r, out Response? res)
    {
        res = null;
        return Errno.ENOTCONN;
    }

    /// <summary>Mirrors HostConnection.Release; the host FD is already gone.</summary>
    public void Release(IContext ctx) => conn.DecRef(ctx);

    public void Interrupt(FutureResponse fut)
    {
    }
}
