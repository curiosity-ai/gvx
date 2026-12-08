// Port of pkg/lisafs/server.go and the server half of connection.go and
// channel.go.

using System.Text;
using Gvx.Errors;
using Gvx.Flipcall;
using Gvx.Interop;
using Gvx.Sync;
using Gvx.Unet;
using FC = Gvx.Flipcall.Flipcall;

namespace Gvx.Lisafs;

/// <summary>
/// Handles one message (Go: lisafs.RPCHandler). It decodes the request
/// from comm's payload, writes the response there, sets respLen, and
/// donates FDs to comm.
/// </summary>
public delegate Errno RPCHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen);

/// <summary>Connection-specific behavior (Go: lisafs.ConnectionOpts).</summary>
public struct ConnectionOpts
{
    /// <summary>Every write operation fails with EROFS.</summary>
    public bool Readonly;

    /// <summary>ControlFDImpl.WalkStat may walk without node locks on descendants.</summary>
    public bool WalkStatSupported;

    /// <summary>SetStat may run on deleted files.</summary>
    public bool SetAttrOnDeleted;

    /// <summary>Allocate may run on deleted files.</summary>
    public bool AllocateOnDeleted;

    /// <summary>Open may run on deleted files.</summary>
    public bool OpenOnDeleted;
}

/// <summary>The mount behavior and protocol configuration of a connection (Go: lisafs.ConnectionImpl).</summary>
public interface IConnectionImpl
{
    /// <summary>
    /// Mounts the connection on mountNode and transfers a reference on the
    /// returned ControlFD. hostFD is a donated FD or -1. Read guarantee on
    /// mountNode.
    /// </summary>
    Errno Mount(Connection c, Node mountNode, out ControlFD? fd, out Statx stat, out int hostFD);

    /// <summary>The messages this connection supports.</summary>
    MID[] SupportedMessages();

    /// <summary>The largest payload the connection accepts.</summary>
    uint MaxMessageSize();
}

/// <summary>
/// Serves a filesystem tree over any number of connections (Go:
/// lisafs.Server). It synchronizes tree changes across its connections and
/// manages their lifecycles.
/// </summary>
public sealed class Server
{
    private readonly object _connWgMu = new();
    private int _connWg;

    /// <summary>Synchronizes rename operations within the tree (Go: renameMu).</summary>
    internal RWMutex RenameMu;

    internal RPCHandler?[] Handlers;

    /// <summary>The immutable root. The server holds a reference on it.</summary>
    internal readonly Node Root;

    /// <summary>Creates a server (Go: NewServer).</summary>
    public Server()
    {
        Handlers = Lisafs.DefaultHandlers;
        Root = new Node();
        // The server owns the ref on the root.
        Root.InitLocked(default, null);
    }

    /// <summary>Overrides the RPC handlers, for tests.</summary>
    public void SetHandlers(RPCHandler?[] handlers) => Handlers = handlers;

    /// <summary>Runs the connection on its own thread and tracks it (Go: StartConnection).</summary>
    public void StartConnection(Connection c)
    {
        lock (_connWgMu)
        {
            _connWg++;
        }
        var t = new Thread(() =>
        {
            try
            {
                c.Run();
            }
            finally
            {
                lock (_connWgMu)
                {
                    if (--_connWg == 0)
                    {
                        Monitor.PulseAll(_connWgMu);
                    }
                }
            }
        })
        { IsBackground = true, Name = "lisafs-conn" };
        t.Start();
    }

    /// <summary>Waits for every connection StartConnection started to end (Go: Wait).</summary>
    public void Wait()
    {
        lock (_connWgMu)
        {
            while (_connWg != 0)
            {
                Monitor.Wait(_connWgMu);
            }
        }
    }

    /// <summary>Releases the server's resources (Go: Destroy).</summary>
    public void Destroy() => Root.DecRef();

    /// <summary>
    /// Creates a connection mounted at mountPath; start it separately
    /// (Go: CreateConnection).
    /// </summary>
    public Errno CreateConnection(Socket sock, string mountPath, ConnectionOpts opts, IConnectionImpl? impl, out Connection? conn)
    {
        conn = null;
        mountPath = GoPath.Clean(mountPath);
        if (!GoPath.IsAbs(mountPath))
        {
            Log.Warningf($"mountPath {GoText.Quote(mountPath)} is not absolute");
            return Errno.EINVAL;
        }
        if (impl is null)
        {
            Log.Warningf($"ConnectionImpl must not be nil");
            return Errno.EINVAL;
        }
        uint maxMessageSize = impl.MaxMessageSize();
        if (maxMessageSize == 0)
        {
            Log.Warningf($"ConnectionImpl.MaxMessageSize() must not return 0");
            return Errno.EINVAL;
        }
        var c = new Connection(this, sock, impl, Encoding.UTF8.GetBytes(mountPath), opts, maxMessageSize);
        if (PacketWindowAllocator.New(out var alloc) is { } err)
        {
            Log.Warningf($"flipcall.NewPacketWindowAllocator: {err.Message}");
            return Errno.EIO;
        }
        c.ChannelAlloc = alloc;
        conn = c;
        return Errno.NOERRNO;
    }
}

/// <summary>
/// A connection between a client mount and a server mount (Go:
/// lisafs.Connection). It starts on a Unix socket and may add flipcall
/// channels. Publishing an FD moves the creator's reference into the
/// connection's table; the client's Close RPC drops it.
/// </summary>
public sealed class Connection
{
    internal readonly Server Srv;
    private readonly IConnectionImpl _impl;

    /// <summary>The trusted, immutable path this connection is mounted at.</summary>
    internal readonly byte[] MountPath;

    // 1 during a Mount RPC and after a successful one.
    private int _mounted;

    internal readonly uint MaxMessageSize;
    private readonly bool[] _supported;
    internal readonly ConnectionOpts Opts;
    private readonly SockCommunicator _sockComm;

    private readonly Lock _channelsMu = new();
    private List<Channel>? _channels;

    // Counts channels being serviced (Go: activeWg).
    private readonly object _activeMu = new();
    private int _active;

    // Counts requests still being handled.
    private Gate _reqGate;

    internal PacketWindowAllocator? ChannelAlloc;

    private RWMutex _fdsMu;
    private readonly Dictionary<ulong, IGenericFD> _fds = [];
    private ulong _nextFDID = Lisafs.InvalidFDID + 1;

    internal Connection(Server s, Socket sock, IConnectionImpl impl, byte[] mountPath, ConnectionOpts opts, uint maxMessageSize)
    {
        _sockComm = new SockCommunicator(sock);
        Srv = s;
        _impl = impl;
        MaxMessageSize = maxMessageSize;
        Opts = opts;
        MountPath = mountPath;
        _channels = new List<Channel>(MaxChannels());
        var supportedMs = impl.SupportedMessages();
        int max = 0;
        foreach (var m in supportedMs)
        {
            max = Math.Max(max, (int)m);
        }
        _supported = new bool[max + 1];
        foreach (var m in supportedMs)
        {
            _supported[(int)m] = true;
        }
    }

    /// <summary>The connection implementation.</summary>
    public IConnectionImpl Impl() => _impl;

    internal bool TryMount() => Interlocked.CompareExchange(ref _mounted, 1, 0) == 0;

    internal void ClearMounted() => Volatile.Write(ref _mounted, 0);

    /// <summary>The number of channels a client can create (Go: maxChannels).</summary>
    internal static int MaxChannels() => (int)Math.Clamp(Gvx.Gomaxprocs.Gomaxprocs.Base(), 2, 4);

    /// <summary>Serves requests on the socket until it fails, then cleans up (Go: Run).</summary>
    public void Run()
    {
        try
        {
            while (true)
            {
                var e = _sockComm.RcvMsg(0, out MID m, out uint payloadLen);
                if (e != Errno.NOERRNO)
                {
                    Log.Debugf($"sock read failed, closing connection: {e.Message()}");
                    return;
                }
                var respM = HandleMsg(_sockComm, m, payloadLen, out uint respPayloadLen, out int[] respFDs);
                e = _sockComm.SndPrepopulatedMsg(respM, respPayloadLen, respFDs);
                FdTracker.CloseFDs(respFDs);
                if (e != Errno.NOERRNO)
                {
                    Log.Debugf($"sock write failed, closing connection: {e.Message()}");
                    return;
                }
            }
        }
        finally
        {
            Close();
        }
    }

    /// <summary>Services ch until it shuts down (Go: service).</summary>
    private GoError? Service(Channel ch)
    {
        if (ch.Data.RecvFirst(out uint rcvDataLen) is { } err)
        {
            return err;
        }
        while (rcvDataLen > 0)
        {
            var e = ch.RcvMsg(rcvDataLen, out MID m, out uint payloadLen);
            if (e != Errno.NOERRNO)
            {
                return new GoError(e.Message());
            }
            var respM = HandleMsg(ch, m, payloadLen, out uint respPayloadLen, out int[] respFDs);
            byte numFDs = ch.SendFDs(respFDs);
            FdTracker.CloseFDs(respFDs);
            ch.MarshalHdr(respM, numFDs);
            if (ch.Data.SendRecv(respPayloadLen + Channel.HeaderLen, out rcvDataLen) is { } err2)
            {
                return err2;
            }
        }
        return null;
    }

    private static MID RespondError(ICommunicator comm, Errno err, out uint respLen)
    {
        var resp = new ErrorResp { Errno = (uint)err };
        respLen = ErrorResp.EncodedSize;
        resp.MarshalUnsafe(comm.PayloadBuf(respLen));
        return MID.Error;
    }

    /// <summary>Runs the handler for m and returns the response message (Go: handleMsg).</summary>
    internal MID HandleMsg(ICommunicator comm, MID m, uint payloadLen, out uint respLen, out int[] respFDs)
    {
        respFDs = [];
        if (payloadLen > MaxMessageSize)
        {
            Log.Warningf($"received payload is too large: {payloadLen} bytes");
            return RespondError(comm, Errno.EIO, out respLen);
        }
        if (!_reqGate.Enter())
        {
            // Close has been called; the connection is shutting down.
            return RespondError(comm, Errno.ECONNRESET, out respLen);
        }
        try
        {
            var handlers = Srv.Handlers;
            // Check if the message is supported for forward compatibility.
            if ((int)m >= handlers.Length || handlers[(int)m] is not { } handler)
            {
                Log.Warningf($"received request which is not supported by the server, MID = {(ushort)m}");
                return RespondError(comm, Errno.EOPNOTSUPP, out respLen);
            }
            // Check if the message is supported by the connection.
            if ((int)m >= _supported.Length || !_supported[(int)m])
            {
                Log.Warningf($"received request which is not supported on this connection, MID = {(ushort)m}");
                return RespondError(comm, Errno.EOPNOTSUPP, out respLen);
            }
            var err = handler(this, comm, payloadLen, out uint respPayloadLen);
            int[] fds = comm.ReleaseFDs();
            if (err != Errno.NOERRNO)
            {
                FdTracker.CloseFDs(fds);
                return RespondError(comm, Lisafs.ExtractErrno(err), out respLen);
            }
            if (respPayloadLen > MaxMessageSize)
            {
                Log.Warningf($"handler for message {(ushort)m} responded with payload which is too large: {respPayloadLen} bytes");
                FdTracker.CloseFDs(fds);
                return RespondError(comm, Errno.EIO, out respLen);
            }
            respLen = respPayloadLen;
            respFDs = fds;
            return m;
        }
        catch (Exception ex)
        {
            // Don't let a handler failure propagate. EREMOTEIO describes a
            // generic failed RPC. As in Go, FDs the handler donated before
            // failing stay tracked and go out with the next response.
            Log.Warningf($"panic in handler: {ex}");
            return RespondError(comm, Errno.EREMOTEIO, out respLen);
        }
        finally
        {
            _reqGate.Leave();
        }
    }

    /// <summary>Waits for requests in flight, then releases channels and FDs (Go: close).</summary>
    private void Close()
    {
        // Wait for all inflight requests, so a stuck request can be found.
        _reqGate.Close();

        // Shut down and clean up channels.
        lock (_channelsMu)
        {
            foreach (var ch in _channels!)
            {
                ch.Shutdown();
            }
            lock (_activeMu)
            {
                while (_active != 0)
                {
                    Monitor.Wait(_activeMu);
                }
            }
            foreach (var ch in _channels)
            {
                ch.Destroy();
            }
            // This prevents additional channels from being created.
            _channels = null;
        }

        // Free the channel memory.
        ChannelAlloc?.Destroy();

        // Ensure the connection is closed.
        _sockComm.Destroy();

        // Clean up all FDs.
        _fdsMu.Lock();
        try
        {
            foreach (ulong fdid in _fds.Keys.ToArray())
            {
                var fd = StopTrackingFD(fdid);
                fd!.DecRef(); // Drop the ref held by c.
            }
        }
        finally
        {
            _fdsMu.Unlock();
        }
    }

    /// <summary>
    /// Creates a server-side channel: its packet window and the client end
    /// of its FD socket (Go: createChannel).
    /// </summary>
    internal Errno CreateChannel(uint maxMessageSize, out Channel? ch, out PacketWindowDescriptor desc, out int clientFDSock)
    {
        ch = null;
        desc = default;
        clientFDSock = -1;
        lock (_channelsMu)
        {
            // A null list means the connection has closed.
            if (_channels is null)
            {
                return Errno.ENOSYS;
            }
            // ENOMEM reports that the server hit its channel limit.
            if (_channels.Count >= MaxChannels())
            {
                return Errno.ENOMEM;
            }
            var c = new Channel();
            if (ChannelAlloc!.Allocate(FC.PacketHeaderBytes + (long)(Channel.HeaderLen + maxMessageSize), out desc) is { } err)
            {
                return Lisafs.ExtractErrno(err);
            }
            if (c.Data.Init(EndpointSide.ServerSide, desc) is { } err2)
            {
                return Lisafs.ExtractErrno(err2);
            }
            var e = Gvx.Fdchannel.Fdchannel.NewConnectedSockets(out int fd0, out int fd1);
            if (e != Errno.NOERRNO)
            {
                c.Data.Destroy();
                return e;
            }
            c.FdChan.Init(fd0);
            clientFDSock = fd1;
            _channels.Add(c);
            ch = c;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Services ch on a new thread, counted until it ends (Go: the ChannelHandler goroutine).</summary>
    internal void StartService(Channel ch)
    {
        lock (_activeMu)
        {
            _active++;
        }
        var t = new Thread(() =>
        {
            try
            {
                if (Service(ch) is { } err && err is not ShutdownError)
                {
                    // Shutdown errors are expected during server shutdown.
                    Log.Warningf($"lisafs.Connection.service(channel = @{ch}): {err.Message}");
                }
            }
            finally
            {
                lock (_activeMu)
                {
                    if (--_active == 0)
                    {
                        Monitor.PulseAll(_activeMu);
                    }
                }
            }
        })
        { IsBackground = true, Name = "lisafs-channel" };
        t.Start();
    }

    /// <summary>Looks up id and takes a reference on it (Go: lookupFD).</summary>
    internal Errno LookupFD(ulong id, out IGenericFD? fd)
    {
        _fdsMu.RLock();
        try
        {
            if (!_fds.TryGetValue(id, out fd))
            {
                return Errno.EBADF;
            }
            fd.IncRef();
            return Errno.NOERRNO;
        }
        finally
        {
            _fdsMu.RUnlock();
        }
    }

    /// <summary>Looks up a control FD and takes a reference on it (Go: lookupControlFD).</summary>
    internal Errno LookupControlFD(ulong id, out ControlFD? cfd)
    {
        cfd = null;
        var e = LookupFD(id, out var fd);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        if (fd is not ControlFD c)
        {
            fd!.DecRef();
            return Errno.EINVAL;
        }
        cfd = c;
        return Errno.NOERRNO;
    }

    /// <summary>Looks up an open FD and takes a reference on it (Go: lookupOpenFD).</summary>
    internal Errno LookupOpenFD(ulong id, out OpenFD? ofd)
    {
        ofd = null;
        var e = LookupFD(id, out var fd);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        if (fd is not OpenFD o)
        {
            fd!.DecRef();
            return Errno.EINVAL;
        }
        ofd = o;
        return Errno.NOERRNO;
    }

    /// <summary>Looks up a bound socket FD and takes a reference on it (Go: lookupBoundSocketFD).</summary>
    internal Errno LookupBoundSocketFD(ulong id, out BoundSocketFD? bsfd)
    {
        bsfd = null;
        var e = LookupFD(id, out var fd);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        if (fd is not BoundSocketFD b)
        {
            fd!.DecRef();
            return Errno.EINVAL;
        }
        bsfd = b;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Moves the caller's reference into the FD table and returns the new
    /// ID (Go: publishFD). The client may close it at once.
    /// </summary>
    internal ulong PublishFD(IGenericFD fd)
    {
        _fdsMu.Lock();
        try
        {
            ulong res = _nextFDID;
            _nextFDID++;
            if (_nextFDID < res)
            {
                throw new InvalidOperationException("ran out of FDIDs");
            }
            _fds[res] = fd;
            return res;
        }
        finally
        {
            _fdsMu.Unlock();
        }
    }

    /// <summary>Stops tracking id and drops the table's reference (Go: removeFD).</summary>
    internal void RemoveFD(ulong id)
    {
        IGenericFD? fd;
        _fdsMu.Lock();
        try
        {
            fd = StopTrackingFD(id);
        }
        finally
        {
            _fdsMu.Unlock();
        }
        // Dropping the ref can take arbitrarily long, so do it unlocked.
        fd?.DecRef();
    }

    private IGenericFD? StopTrackingFD(ulong id)
    {
        if (!_fds.Remove(id, out var fd))
        {
            Log.Warningf($"removeFDLocked called on non-existent FDID {id}");
            return null;
        }
        return fd;
    }
}
