// Port of pkg/sentry/fsimpl/fuse/connection.go and connection_refs.go.
//
// Go channels become FuseChan (a channel that is only closed) and
// FullQueueChan (a buffered channel with non-blocking sends).

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sync;
using Gvx.Usermem;
using Gvx.Waiter;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using SyncLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Fuse;

/// <summary>
/// A Go chan struct{} that is only closed and received from. Once closed,
/// every receive succeeds at once.
/// </summary>
internal sealed class FuseChan
{
    private readonly Notification _n = new();
    private int _closed;

    /// <summary>Reports whether the channel is closed.</summary>
    public bool Closed => Volatile.Read(ref _closed) != 0;

    /// <summary>Closes the channel. Throws (Go panics) if it is already closed.</summary>
    public void Close()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0)
        {
            ThrowClosed();
        }
        _n.Notify();
    }

    /// <summary>Blocks ctx until the channel is closed (Go ctx.Block(ch)).</summary>
    public Errno Block(IContext ctx)
    {
        if (Closed)
        {
            return Errno.NOERRNO;
        }
        Errno err = ctx.Block(_n);
        Rearm(err);
        return err;
    }

    /// <summary>Blocks the task goroutine of t until the channel is closed (Go t.Block(ch)).</summary>
    public Errno Block(KTask t)
    {
        if (Closed)
        {
            return Errno.NOERRNO;
        }
        Errno err = t.Block(_n);
        Rearm(err);
        return err;
    }

    /// <summary>Like Block, but only fatal signals and stops end the wait (Go t.BlockKillable(ch)).</summary>
    public Errno BlockKillable(KTask t)
    {
        if (Closed)
        {
            return Errno.NOERRNO;
        }
        Errno err = t.BlockKillable(_n);
        Rearm(err);
        return err;
    }

    // A closed channel stays ready: pass the signal on to the next receiver.
    private void Rearm(Errno err)
    {
        if (err == Errno.NOERRNO)
        {
            _n.Notify();
        }
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static void ThrowClosed() => throw new InvalidOperationException("close of closed channel");
}

/// <summary>
/// The buffered chan struct{} that synchronizes readers with writers (Go
/// connection.fullQueueCh). Sends never block; a full buffer drops them.
/// </summary>
internal sealed class FullQueueChan(ulong capacity)
{
    private readonly Notification _n = new();
    private readonly SyncLock _mu = new();
    private ulong _count;
    private bool _closed;

    /// <summary>The capacity (Go cap(ch)).</summary>
    public ulong Capacity => capacity;

    /// <summary>Sends unless the buffer is full (Go select with default). Throws if closed, as Go panics.</summary>
    public void TrySend()
    {
        lock (_mu)
        {
            if (_closed)
            {
                throw new InvalidOperationException("send on closed channel");
            }
            if (_count >= capacity)
            {
                return;
            }
            _count++;
        }
        _n.Notify();
    }

    /// <summary>Closes the channel; receivers then succeed at once.</summary>
    public void Close()
    {
        lock (_mu)
        {
            if (_closed)
            {
                throw new InvalidOperationException("close of closed channel");
            }
            _closed = true;
        }
        _n.Notify();
    }

    // Takes a buffered value or observes the close, without blocking.
    private bool TryTake()
    {
        lock (_mu)
        {
            if (_closed)
            {
                return true;
            }
            if (_count == 0)
            {
                return false;
            }
            _count--;
            if (_count > 0)
            {
                _n.Notify();
            }
            return true;
        }
    }

    /// <summary>Receives one value (Go blockKillable(ctx, ch)).</summary>
    public Errno BlockKillable(IContext ctx)
    {
        while (!TryTake())
        {
            Errno err = Connection.BlockingTask(ctx) is { } t ? t.BlockKillable(_n) : ctx.Block(_n);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        return Errno.NOERRNO;
    }
}

/// <summary>
/// The FUSE request and response transport (Go fuseConn). The connection
/// delegates call dispatch to it.
/// </summary>
internal interface IFuseConn
{
    Errno Call(IContext ctx, Request r, out Response? res);

    void Release(IContext ctx);

    /// <summary>
    /// Notifies the FUSE server that the task waiting on fut was interrupted
    /// by a signal by sending it a FUSE_INTERRUPT request. conn.Mu must be unlocked.
    /// </summary>
    void Interrupt(FutureResponse fut);
}

/// <summary>The in-sandbox /dev/fuse transport (Go deviceConn).</summary>
internal sealed class DeviceConn(Connection conn) : IFuseConn
{
    public Errno Call(IContext ctx, Request r, out Response? res)
    {
        res = null;
        Errno err = conn.CallFuture(ctx, r, out FutureResponse? fut);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (fut!.Async)
        {
            return Errno.NOERRNO;
        }
        return conn.WaitForResponse(ctx, r, fut, out res);
    }

    public void Release(IContext ctx)
    {
    }

    public void Interrupt(FutureResponse fut)
    {
        lock (conn.Mu)
        {
            if (conn.MarkInterruptedLocked(fut) && fut.Sent)
            {
                conn.QueueInterruptLocked(fut);
            }
        }
    }
}

/// <summary>
/// The connection by which the sentry talks to the FUSE server daemon (Go
/// connection). Lock order: DeviceFD.Mu, then Mu, then AsyncMu.
/// </summary>
internal sealed partial class Connection : ICheckedObject
{
    // fuseDefaultMaxBackground is the default value for MaxBackground.
    internal const ushort FuseDefaultMaxBackground = 12;

    // fuseDefaultCongestionThreshold is 75% of the default MaxBackground.
    internal const ushort FuseDefaultCongestionThreshold = FuseDefaultMaxBackground * 3 / 4;

    // fuseDefaultMaxPagesPerReq is the default value for MaxPagesPerReq.
    internal const ushort FuseDefaultMaxPagesPerReq = 32;

    private AtomicRefCount _refs;

    /// <summary>The transport. DeviceConn for /dev/fuse, HostConnection for a host FD.</summary>
    internal IFuseConn FuseConn = null!;

    /// <summary>Whether FuseConn is a HostConnection. Immutable after mount.</summary>
    internal bool HostTransport;

    // initialized is set after the FUSE_INIT reply. Until then requests wait.
    private int _initialized;

    // InitializedChan blocks requests before initialization.
    internal FuseChan InitializedChan = new();

    /// <summary>Notifies readers that there is something to read.</summary>
    internal readonly Queue WaitQueue = new();

    // FullQueueCh blocks writers while too many requests are unprocessed.
    internal FullQueueChan FullQueueCh;

    /// <summary>Protects the fields below it.</summary>
    internal readonly SyncLock Mu = new();

    internal ulong NumActiveRequests;

    internal readonly Dictionary<ulong, FutureResponse> Completions = [];

    // Queue holds the requests the FUSE server has not read yet.
    internal RequestList RequestQueue;

    // Interrupts holds FUSE_INTERRUPT requests; they take precedence over RequestQueue.
    internal RequestList Interrupts;

    // NoInterrupt is set once the server answers FUSE_INTERRUPT with ENOSYS.
    internal bool NoInterrupt;

    internal ulong NextOpID;

    // WriteBuf receives the FUSE out header from userspace.
    internal readonly byte[] WriteBuf = new byte[Dev.FuseHeaderOutSize];

    /// <summary>The version of the connection's attributes.</summary>
    internal AtomicBitops.Uint64 AttributeVersion;

    internal bool Connected;
    internal bool ConnInitError;
    internal bool ConnInitSuccess;
    internal bool Aborted;
    internal uint NumWaiting;

    /// <summary>Protects the async request fields below.</summary>
    internal readonly SyncLock AsyncMu = new();
    internal ushort AsyncNum;
    internal ushort AsyncCongestionThreshold;
    internal ushort AsyncNumMax;

    internal uint MaxRead;
    internal uint MaxWrite;
    internal ushort MaxPages;
    internal ulong MaxActiveRequests;
    internal uint Minor;
    internal bool AtomicOTrunc;
    internal bool AsyncRead;
    internal bool WritebackCache;
    internal bool BigWrites;
    internal bool DontMask;

    // NoAccess records an ENOSYS reply to FUSE_ACCESS.
    internal AtomicBitops.Bool NoAccess;

    // NoFlush records an ENOSYS reply to FUSE_FLUSH.
    internal AtomicBitops.Bool NoFlush;

    internal bool NoOpen;
    internal bool NoCreate;

    private Connection(FilesystemOptions opts)
    {
        FullQueueCh = new FullQueueChan(opts.MaxActiveRequests);
        AsyncNumMax = FuseDefaultMaxBackground;
        AsyncCongestionThreshold = FuseDefaultCongestionThreshold;
        MaxRead = opts.MaxRead;
        MaxPages = FuseDefaultMaxPagesPerReq;
        MaxActiveRequests = opts.MaxActiveRequests;
        Connected = true;
    }

    /// <summary>
    /// Converts a transport error (Go linuxError). Interruptions become
    /// ERESTARTSYS: FUSE requests are only abandoned with ErrInterrupted when
    /// the task must stop, and the syscall restarts once the stop ends.
    /// </summary>
    internal static Errno LinuxError(Errno err) => err == Errno.EINTR ? Errno.ERESTARTSYS : err;

    /// <summary>
    /// Returns the task of ctx if it runs on its task goroutine (Go
    /// blockingTask). Contexts such as Task.AsyncContext run elsewhere and
    /// must not block as the task.
    /// </summary>
    internal static KTask? BlockingTask(IContext ctx)
    {
        KTask? t = KernelT.TaskFromContext(ctx);
        if (t is not null && t.GoroutineID() == Environment.CurrentManagedThreadId)
        {
            return t;
        }
        return null;
    }

    /// <summary>Blocks until ch is closed; on a task only fatal signals and stops interrupt (Go blockKillable).</summary>
    internal static Errno BlockKillable(IContext ctx, FuseChan ch) =>
        BlockingTask(ctx) is { } t ? ch.BlockKillable(t) : ch.Block(ctx);

    /// <summary>Marks the connection initialized. Mu must be held.</summary>
    internal void SetInitializedLocked()
    {
        if (Volatile.Read(ref _initialized) != 0)
        {
            return;
        }
        // Unblock the requests sent before INIT. Closing first prevents a
        // window where initialized is set while tasks still block.
        InitializedChan.Close();
        Volatile.Write(ref _initialized, 1);
    }

    /// <summary>Marks the connection initialized.</summary>
    internal void SetInitialized()
    {
        if (IsInitialized())
        {
            return;
        }
        lock (Mu)
        {
            SetInitializedLocked();
        }
    }

    /// <summary>Reports whether the connection is initialized.</summary>
    internal bool IsInitialized() => Volatile.Read(ref _initialized) != 0;

    /// <summary>Creates a connection for a /dev/fuse FD (Go newFUSEConnection). fuseFD.Mu must be held.</summary>
    internal static Connection NewFUSEConnection(IContext ctx, DeviceFD fuseFD, FilesystemOptions opts) => NewFUSEConnectionOpts(opts);

    /// <summary>Creates a connection (Go newFUSEConnectionOpts).</summary>
    internal static Connection NewFUSEConnectionOpts(FilesystemOptions opts)
    {
        var conn = new Connection(opts);
        conn.FuseConn = new DeviceConn(conn);
        conn._refs.InitRefs(conn);
        return conn;
    }

    /// <summary>Takes a reference.</summary>
    internal void IncRef() => _refs.IncRef(this);

    /// <summary>The reference count.</summary>
    internal long ReadRefs() => _refs.ReadRefs();

    /// <summary>Drops a reference. The last one aborts the connection and wakes readers.</summary>
    internal void DecRef(IContext ctx)
    {
        if (_refs.DecRef(this))
        {
            Abort(ctx);
            WaitQueue.Notify(EventMask.ReadableEvents);
        }
    }

    /// <inheritdoc/>
    public string RefType() => "fuse.connection";

    /// <inheritdoc/>
    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    /// <inheritdoc/>
    public bool LogRefs() => false;

    /// <summary>Makes an async (background) request (Go CallAsync).</summary>
    internal Errno CallAsync(IContext ctx, Request r)
    {
        r.Async = true;
        return Call(ctx, r, out _);
    }

    /// <summary>
    /// Makes a request to the server (Go Call). Requests other than
    /// FUSE_INIT wait until the connection is initialized. A sync request
    /// blocks until the server responds; an async one returns at once.
    /// </summary>
    internal Errno Call(IContext ctx, Request r, out Response? res)
    {
        res = null;
        if (!IsInitialized() && r.Hdr.Opcode != Linux.FUSE_INIT)
        {
            Errno berr = BlockKillable(ctx, InitializedChan);
            if (berr != Errno.NOERRNO)
            {
                return LinuxError(berr);
            }
        }

        bool connected, connInitError;
        lock (Mu)
        {
            connected = Connected;
            connInitError = ConnInitError;
        }
        if (!connected)
        {
            return Errno.ENOTCONN;
        }
        if (connInitError)
        {
            return Errno.ECONNREFUSED;
        }
        Errno err = FuseConn.Call(ctx, r, out res);
        return LinuxError(err);
    }

    /// <summary>Queues a request and returns its future response (Go callFuture).</summary>
    internal Errno CallFuture(IContext ctx, Request r, out FutureResponse? fut)
    {
        fut = null;
        Mu.Enter();
        try
        {
            // Busy wait until the request can be queued: a barging task can
            // take the room between the signal and reacquiring Mu. Forced
            // requests are not subject to the limit.
            while (!r.Force && NumActiveRequests >= MaxActiveRequests)
            {
                LogBlocking(r.Id, NumActiveRequests);
                Mu.Exit();
                Errno err;
                try
                {
                    err = FullQueueCh.BlockKillable(ctx);
                }
                finally
                {
                    Mu.Enter();
                }
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            return CallFutureLocked(r, out fut);
        }
        finally
        {
            Mu.Exit();
        }
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static void LogBlocking(ulong id, ulong n) =>
        Log.Infof($"Blocking request {id} from being queued. Too many active requests: {n}");

    /// <summary>Queues a request. Mu must be held (Go callFutureLocked).</summary>
    internal Errno CallFutureLocked(Request r, out FutureResponse? fut)
    {
        fut = null;
        // A disconnect since the caller checked must be an abort.
        if (!Connected)
        {
            return Errno.ECONNABORTED;
        }
        RequestQueue.PushBack(r);
        NumActiveRequests++;
        fut = new FutureResponse(r);
        Completions[r.Id] = fut;
        WaitQueue.Notify(EventMask.ReadableEvents);
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Waits for the reply to the sync request r (Go waitForResponse,
    /// Linux request_wait_answer). A signal sends FUSE_INTERRUPT once r was
    /// read. Unlike Linux, a kill after r was read or a stop also ends the wait.
    /// </summary>
    internal Errno WaitForResponse(IContext ctx, Request r, FutureResponse fut, out Response? res)
    {
        KTask? t = BlockingTask(ctx);
        Errno err;
        if (t is null)
        {
            // No signals off the task goroutine; treat an interruption like a stop.
            err = fut.Ch.Block(ctx);
            if (err != Errno.NOERRNO)
            {
                FuseConn.Interrupt(fut);
                return AbandonRequest(r, fut, false, err, out res);
            }
            res = fut.GetResponse();
            return Errno.NOERRNO;
        }

        err = fut.Ch.Block(t);
        if (err == Errno.NOERRNO)
        {
            res = fut.GetResponse();
            return Errno.NOERRNO;
        }

        FuseConn.Interrupt(fut);

        bool killed = t.FatalSignalPending();
        if (!killed && !t.StopRequested())
        {
            // Interrupted by a non-fatal signal. Only fatal signals or stops
            // may interrupt the wait from now on.
            err = fut.Ch.BlockKillable(t);
            if (err == Errno.NOERRNO)
            {
                res = fut.GetResponse();
                return Errno.NOERRNO;
            }
            killed = t.FatalSignalPending();
        }
        if (killed)
        {
            err = Errno.EINTR;
        }
        return AbandonRequest(r, fut, killed, err, out res);
    }

    /// <summary>
    /// Called when the waiter stops waiting for r before its reply (Go
    /// abandonRequest). Returns the reply if it arrived meanwhile; otherwise
    /// returns err and disposes of r.
    /// </summary>
    internal Errno AbandonRequest(Request r, FutureResponse fut, bool killed, Errno err, out Response? res)
    {
        lock (Mu)
        {
            if (!ReferenceEquals(Completions.GetValueOrDefault(fut.Unique), fut))
            {
                res = fut.GetResponse();
                return Errno.NOERRNO;
            }
            if (!fut.Sent && !r.Force)
            {
                RequestQueue.Remove(r);
                ReleaseLocked(fut);
            }
            else if (killed || r.Force)
            {
                // Leave the request outstanding; its reply is discarded.
            }
            else
            {
                // A stop with the request in the server's hands. The restarted
                // syscall sends a new request.
                ReleaseLocked(fut);
            }
            res = null;
            return err;
        }
    }

    /// <summary>
    /// Forgets the outstanding request of fut and frees its slot (Go
    /// releaseLocked). A later reply gets ENOENT; a queued FUSE_INTERRUPT is
    /// still sent. Mu must be held.
    /// </summary>
    internal void ReleaseLocked(FutureResponse fut)
    {
        Completions.Remove(fut.Unique);
        fut.IntrReq = null;
        NumActiveRequests--;
        FullQueueCh.TrySend();
    }

    /// <summary>
    /// Marks the request of fut interrupted and reports whether the server
    /// should get FUSE_INTERRUPT (Go markInterruptedLocked). Mu must be held.
    /// </summary>
    internal bool MarkInterruptedLocked(FutureResponse fut)
    {
        if (NoInterrupt || !ReferenceEquals(Completions.GetValueOrDefault(fut.Unique), fut))
        {
            return false;
        }
        fut.Interrupted = true;
        return true;
    }

    /// <summary>Queues FUSE_INTERRUPT for fut unless one is queued (Go queueInterruptLocked). Mu must be held.</summary>
    internal void QueueInterruptLocked(FutureResponse fut)
    {
        if (NoInterrupt || fut.IntrReq is not null)
        {
            return;
        }
        fut.IntrReq = Request.NewInterruptRequest(fut.Unique);
        Interrupts.PushBack(fut.IntrReq);
        WaitQueue.Notify(EventMask.ReadableEvents);
    }

    /// <summary>
    /// Processes the server's reply to FUSE_INTERRUPT (Go
    /// handleInterruptReplyLocked, Linux fuse_dev_do_write). size is the
    /// reply size. On EAGAIN it returns the future to send FUSE_INTERRUPT
    /// for again. Mu must be held.
    /// </summary>
    internal Errno HandleInterruptReplyLocked(in FUSEHeaderOut hdr, long size, out FutureResponse? again)
    {
        again = null;
        if (!Completions.TryGetValue(hdr.Unique & ~Linux.FUSE_INT_REQ_BIT, out FutureResponse? fut) || !fut.Sent)
        {
            return Errno.ENOENT;
        }
        if (size != Linux.SizeOfFUSEHeaderOut)
        {
            return Errno.EINVAL;
        }
        if (hdr.Error == -(int)Errno.ENOSYS)
        {
            NoInterrupt = true;
        }
        else if (hdr.Error == -(int)Errno.EAGAIN)
        {
            if (!fut.Interrupted)
            {
                return Errno.EINVAL;
            }
            again = fut;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Delivers a response to the waiting task, if any (Go sendResponse). Mu must be held.</summary>
    internal Errno SendResponse(IContext ctx, FutureResponse fut)
    {
        try
        {
            // A pending FUSE_INTERRUPT is moot once the request is answered.
            if (fut.IntrReq is not null)
            {
                Interrupts.Remove(fut.IntrReq);
                fut.IntrReq = null;
            }
            FullQueueCh.TrySend();
            NumActiveRequests--;
            // Only FUSE_INIT has a callback; other async replies need no Response.
            if (fut.Async && fut.Opcode == Linux.FUSE_INIT)
            {
                return AsyncCallBack(ctx, fut.GetResponse());
            }
            return Errno.NOERRNO;
        }
        finally
        {
            fut.Ch.Close();
        }
    }

    /// <summary>Runs the callback of async requests; FUSE_INIT only (Go asyncCallBack). Mu must be held.</summary>
    internal Errno AsyncCallBack(IContext ctx, Response r)
    {
        if (r.Opcode == Linux.FUSE_INIT)
        {
            Credentials creds = AuthPkg.CredentialsFromContext(ctx);
            UserNamespace rootUserNs = KernelT.KernelFromContext(ctx)!.RootUserNamespace()!;
            return InitRecv(r, creds.HasCapabilityIn(Linux.CAP_SYS_ADMIN, rootUserNs));
        }
        return Errno.NOERRNO;
    }

    /// <summary>Returns the readiness of the connection (Go readiness).</summary>
    internal EventMask Readiness(EventMask ready)
    {
        lock (Mu)
        {
            // The FD is always writable.
            ready |= EventMask.WritableEvents;
            if (!RequestQueue.Empty() || !Interrupts.Empty())
            {
                ready |= EventMask.ReadableEvents;
            }
            return ready;
        }
    }

    /// <summary>Copies the next request to the FUSE server (Go read).</summary>
    internal Errno Read(IContext ctx, IOSequence dst, out long n)
    {
        n = 0;
        lock (Mu)
        {
            // Any read must fit the fixed parts of any request header (Linux
            // uses the request header and FUSEWriteIn) plus MaxWrite bytes.
            uint minBuffSize = Linux.FUSE_MIN_READ_BUFFER;
            uint negotiatedMinBuffSize = Linux.SizeOfFUSEHeaderIn + Linux.SizeOfFUSEWriteIn + MaxWrite;
            if (minBuffSize < negotiatedMinBuffSize)
            {
                minBuffSize = negotiatedMinBuffSize;
            }
            if (dst.NumBytes < minBuffSize)
            {
                return Errno.EINVAL;
            }

            // Interrupts take precedence over other requests.
            if (Interrupts.Front() is { } intr)
            {
                Errno cerr = dst.CopyOut(ctx, intr.Data, out int cn);
                if (cerr != Errno.NOERRNO)
                {
                    return cerr;
                }
                if (cn != intr.Data.Length)
                {
                    return Errno.EIO;
                }
                Interrupts.Remove(intr);
                if (Completions.TryGetValue(intr.Hdr.Unique & ~Linux.FUSE_INT_REQ_BIT, out FutureResponse? ifut) && ifut is not null)
                {
                    ifut.IntrReq = null;
                }
                n = cn;
                return Errno.NOERRNO;
            }

            // Find the first valid request; usually the first one.
            Request? req;
            for (req = RequestQueue.Front(); !RequestQueue.Empty(); req = RequestQueue.Front())
            {
                if (req!.Hdr.Len <= dst.NumBytes)
                {
                    break;
                }
                // Requests must be smaller than the MaxWrite negotiated in FUSE_INIT.
                int errno = -(int)Errno.EIO;
                if (req.Hdr.Opcode == Linux.FUSE_SETXATTR)
                {
                    errno = -(int)Errno.E2BIG;
                }
                Errno serr = SendError(ctx, errno, req.Hdr.Unique);
                if (serr != Errno.NOERRNO)
                {
                    return serr;
                }
                RequestQueue.Remove(req);
                req = null;
            }
            if (req is null)
            {
                return Errno.EWOULDBLOCK;
            }

            // dst fits the whole request.
            Errno err = dst.CopyOut(ctx, req.Data, out int written);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (written != req.Data.Length)
            {
                return Errno.EIO;
            }
            RequestQueue.Remove(req);
            // Remove noReply requests from the map of requests expecting a reply.
            if (req.NoReply)
            {
                NumActiveRequests--;
                Completions.Remove(req.Hdr.Unique);
            }
            else if (Completions.TryGetValue(req.Hdr.Unique, out FutureResponse? fut))
            {
                fut.Sent = true;
                if (fut.Interrupted)
                {
                    QueueInterruptLocked(fut);
                }
            }
            n = written;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Accepts a reply from the FUSE server (Go write).</summary>
    internal Errno Write(IContext ctx, IOSequence src, out long n)
    {
        n = 0;
        lock (Mu)
        {
            if (src.NumBytes < Linux.SizeOfFUSEHeaderOut)
            {
                return Errno.EINVAL;
            }
            Errno err = src.CopyIn(ctx, WriteBuf, out int cn);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Marshalling.Marshaller.UnmarshalBytes(out FUSEHeaderOut hdr, WriteBuf);
            if (src.NumBytes != hdr.Len)
            {
                return Errno.EINVAL;
            }

            if ((hdr.Unique & Linux.FUSE_INT_REQ_BIT) != 0)
            {
                err = HandleInterruptReplyLocked(hdr, src.NumBytes, out FutureResponse? again);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (again is not null)
                {
                    QueueInterruptLocked(again);
                }
                n = cn;
                return Errno.NOERRNO;
            }

            if (!Completions.Remove(hdr.Unique, out FutureResponse? fut))
            {
                // A reply for a request never sent, already answered, or
                // abandoned. As in Linux, ENOENT, which servers expect.
                return Errno.ENOENT;
            }

            // Copy the header, then the rest of the payload.
            fut.Hdr = hdr;
            fut.HasHdr = true;
            fut.Data = new byte[hdr.Len];
            WriteBuf.CopyTo(fut.Data, 0);
            if (hdr.Len > (uint)WriteBuf.Length)
            {
                src = src.DropFirst(WriteBuf.Length);
                err = src.CopyIn(ctx, fut.Data.AsSpan(WriteBuf.Length), out int n2);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                cn += n2;
            }
            err = SendResponse(ctx, fut);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            n = cn;
            return Errno.NOERRNO;
        }
    }
}
