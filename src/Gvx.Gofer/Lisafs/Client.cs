// Port of the client side of pkg/lisafs: client.go, client_file.go,
// communicator.go, sock.go, and channel.go (the client half).
//
// Errors are Errno values (NOERRNO is success), as Go returns unix.Errno.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Flipcall;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Unet;
using FdchannelEndpoint = Gvx.Fdchannel.Endpoint;
using FlipcallEndpoint = Gvx.Flipcall.Endpoint;

namespace Gvx.Lisafs;

/// <summary>Sends a message and receives the reply (Go: lisafs.Communicator).</summary>
public interface ICommunicator
{
    /// <summary>The payload area for a message of size bytes.</summary>
    Span<byte> PayloadBuf(uint size);

    /// <summary>Sends payloadLen bytes as message m and receives the response.</summary>
    Errno SndRcvMessage(MID m, uint payloadLen, byte wantFDs, out MID respM, out uint respPayloadLen);

    /// <summary>
    /// Makes fd non-blocking, best effort, and tracks it; the server side
    /// donates FDs this way. The communicator owns fd.
    /// </summary>
    void DonateFD(int fd);

    /// <summary>Tracks fd; the client side collects received FDs this way.</summary>
    void TrackFD(int fd);

    /// <summary>Returns and forgets the FDs tracked so far.</summary>
    int[] ReleaseFDs();
}

/// <summary>Collects received FDs (Go: fdTracker).</summary>
public abstract class FdTracker
{
    private readonly List<int> _fds = [];

    /// <summary>Records fd as received.</summary>
    public void TrackFD(int fd) => _fds.Add(fd);

    /// <summary>Marks fd non-blocking, then tracks it (Go: DonateFD).</summary>
    public void DonateFD(int fd)
    {
        int fl = Posix.Fcntl(fd, 3 /* F_GETFL */, 0);
        if (fl >= 0)
        {
            Posix.Fcntl(fd, 4 /* F_SETFL */, fl | 0x800 /* O_NONBLOCK */);
        }
        TrackFD(fd);
    }

    public int[] ReleaseFDs()
    {
        if (_fds.Count == 0)
        {
            return [];
        }
        var r = _fds.ToArray();
        _fds.Clear();
        return r;
    }

    internal static void CloseFDs(ReadOnlySpan<int> fds)
    {
        foreach (int fd in fds)
        {
            if (fd >= 0)
            {
                Posix.Close(fd);
            }
        }
    }
}

/// <summary>Messages over a Unix socket: an 8-byte header, then the payload (Go: sockCommunicator).</summary>
public sealed class SockCommunicator : FdTracker, ICommunicator
{
    private const int HeaderLen = SockHeader.EncodedSize;

    private readonly Socket _sock;
    private byte[] _buf = new byte[HeaderLen];

    public SockCommunicator(Socket sock) => _sock = sock;

    public int FD => _sock.FD();

    internal void Destroy() => _sock.Close();

    internal void Shutdown()
    {
        var e = _sock.Shutdown();
        if (e != Errno.NOERRNO)
        {
            Log.Warningf($"Socket.Shutdown() failed (FD: {_sock.FD()}): {e.Message()}");
        }
    }

    /// <summary>Grows the buffer keeping its contents, as Go's append does.</summary>
    private void ResizeBuf(uint size)
    {
        if (_buf.Length < size)
        {
            Array.Resize(ref _buf, (int)size);
        }
    }

    public Span<byte> PayloadBuf(uint size)
    {
        ResizeBuf(HeaderLen + size);
        return _buf.AsSpan(HeaderLen, (int)size);
    }

    public Errno SndRcvMessage(MID m, uint payloadLen, byte wantFDs, out MID respM, out uint respPayloadLen)
    {
        respM = 0;
        respPayloadLen = 0;
        var e = SndPrepopulatedMsg(m, payloadLen, []);
        if (e != Errno.NOERRNO)
        {
            Log.Warningf($"socketCommunicator.SndRcvMessage: sndPrepopulatedMsg failed: {e.Message()}");
            return Errno.EIO;
        }
        e = RcvMsg(wantFDs, out respM, out respPayloadLen);
        if (e != Errno.NOERRNO)
        {
            Log.Warningf($"socketCommunicator.SndRcvMessage: rcvMsg failed: {e.Message()}");
            respM = 0;
            respPayloadLen = 0;
            return Errno.EIO;
        }
        return Errno.NOERRNO;
    }

    internal Errno SndPrepopulatedMsg(MID m, uint payloadLen, ReadOnlySpan<int> fds)
    {
        new SockHeader { PayloadLen = payloadLen, Message = (ushort)m }.MarshalUnsafe(_buf);
        return WriteTo(_sock, _buf.AsMemory(0, (int)(HeaderLen + payloadLen)), fds);
    }

    /// <summary>Go: writeTo. FDs ride on the first chunk only.</summary>
    internal static Errno WriteTo(Socket sock, ReadOnlyMemory<byte> data, ReadOnlySpan<int> fds)
    {
        var w = sock.Writer(true);
        if (fds.Length > 0)
        {
            w.PackFDs(fds);
        }
        bool unpacked = false;
        for (int n = 0; n < data.Length;)
        {
            var e = w.Write(data.Span[n..], out long cur);
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            n += (int)cur;
            if (n > 0 && !unpacked)
            {
                unpacked = true;
                w.UnpackFDs();
            }
        }
        return Errno.NOERRNO;
    }

    internal Errno RcvMsg(byte wantFDs, out MID m, out uint payloadLen)
    {
        m = 0;
        payloadLen = 0;
        var e = ReadFrom(_sock, _buf.AsSpan(0, HeaderLen), wantFDs, out int[] fds);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        foreach (int fd in fds)
        {
            TrackFD(fd);
        }
        var header = default(SockHeader);
        header.UnmarshalUnsafe(_buf);
        if (header.PayloadLen == 0)
        {
            m = (MID)header.Message;
            return Errno.NOERRNO;
        }
        e = ReadFrom(_sock, PayloadBuf(header.PayloadLen), 0, out _);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        m = (MID)header.Message;
        payloadLen = header.PayloadLen;
        return Errno.NOERRNO;
    }

    /// <summary>Go: readFrom. FDs are taken from the first chunk read.</summary>
    internal static Errno ReadFrom(Socket sock, Span<byte> buf, int wantFDs, out int[] fds)
    {
        fds = [];
        var r = sock.Reader(true);
        r.EnableFDs(wantFDs);
        bool fdInit = false;
        for (int got = 0; got < buf.Length;)
        {
            var e = r.Read(buf[got..], out long cur);
            if (e != Errno.NOERRNO && (e != GoErr.EOF || cur == 0))
            {
                r.CloseFDs();
                return e;
            }
            if (!fdInit && cur > 0)
            {
                var fe = r.ExtractFDs(out fds);
                if (fe != Errno.NOERRNO)
                {
                    return fe;
                }
                fdInit = true;
                r.EnableFDs(0);
            }
            got += (int)cur;
        }
        return Errno.NOERRNO;
    }

    public override string ToString() => $"sockComm {_sock.FD()}";
}

/// <summary>Messages over a flipcall packet window, FDs over an fdchannel (Go: channel).</summary>
public sealed class Channel : FdTracker, ICommunicator
{
    internal const int HeaderLen = ChannelHeader.EncodedSize;

    internal bool Dead;
    internal readonly FlipcallEndpoint Data = new();
    internal readonly FdchannelEndpoint FdChan = new(-1);

    public Span<byte> PayloadBuf(uint size) => Data.Data.Slice(HeaderLen, (int)size);

    public Errno SndRcvMessage(MID m, uint payloadLen, byte wantFDs, out MID respM, out uint respPayloadLen)
    {
        respM = 0;
        respPayloadLen = 0;
        MarshalHdr(m, 0);
        var err = Data.SendRecvFast(HeaderLen + payloadLen, out uint rcvDataLen);
        if (err is not null)
        {
            Dead = true;
            Log.Warningf($"channel.SndRcvMessage: flipcall.Endpoint.SendRecv failed: {err.Message}");
            return Errno.EIO;
        }
        return RcvMsg(rcvDataLen, out respM, out respPayloadLen);
    }

    internal void MarshalHdr(MID m, byte numFDs) =>
        new ChannelHeader { Message = (ushort)m, NumFDs = numFDs }.MarshalUnsafe(Data.Data);

    internal Errno RcvMsg(uint dataLen, out MID m, out uint payloadLen)
    {
        m = 0;
        payloadLen = 0;
        if (dataLen < HeaderLen)
        {
            Log.Warningf($"received data has size smaller than header length: {dataLen}");
            return Errno.EIO;
        }
        var header = default(ChannelHeader);
        header.UnmarshalUnsafe(Data.Data);
        for (int i = 0; i < header.NumFDs; i++)
        {
            var e = FdChan.RecvFDNonblock(out int fd);
            if (e != Errno.NOERRNO)
            {
                Log.Warningf($"expected {header.NumFDs} FDs, received {i} successfully, got err after that: {e.Message()}");
                break;
            }
            TrackFD(fd);
        }
        m = (MID)header.Message;
        payloadLen = dataLen - HeaderLen;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Sends as many FDs as it can and returns the count sent (Go: sendFDs).
    /// FDs are supplementary, so a failure drops the rest without failing
    /// the RPC.
    /// </summary>
    internal byte SendFDs(ReadOnlySpan<int> fds)
    {
        int numFDs = fds.Length;
        if (numFDs == 0)
        {
            return 0;
        }
        if (numFDs > byte.MaxValue)
        {
            Log.Warningf($"dropping all FDs because too many FDs to donate: {numFDs}");
            return 0;
        }
        for (int i = 0; i < numFDs; i++)
        {
            var e = FdChan.SendFD(fds[i]);
            if (e != Errno.NOERRNO)
            {
                Log.Warningf($"error occurred while sending ({i + 1}/{numFDs})th FD on channel({this}): {e.Message()}");
                return (byte)i;
            }
        }
        return (byte)numFDs;
    }

    internal void Shutdown() => Data.Shutdown();

    internal void Destroy()
    {
        Dead = true;
        FdChan.Destroy();
        Data.Destroy();
    }

    public override string ToString() => $"channel {RuntimeHelpers.GetHashCode(this):x}";
}

/// <summary>A lisafs client connection (Go: lisafs.Client).</summary>
public sealed class Client
{
    internal const int FdsToCloseBatchSize = 100;

    private readonly Lock _sockMu = new();
    private readonly SockCommunicator _sockComm;
    private readonly Lock _channelsMu = new();
    private List<Channel> _channels = [];
    private List<Channel>? _availableChannels;
    private int _active;
    private readonly Thread _watchdog;
    private bool[] _supported;
    private uint _maxMessageSize = 1 << 20;
    private readonly Lock _fdsMu = new();
    private readonly List<ulong> _fdsToClose = new(FdsToCloseBatchSize);

    private Client(Socket sock)
    {
        _sockComm = new SockCommunicator(sock);
        _supported = new bool[(int)MID.Mount + 1];
        _supported[(int)MID.Mount] = true;
        _watchdog = new Thread(Watchdog) { IsBackground = true, Name = "lisafs-watchdog" };
        _watchdog.Start();
    }

    /// <summary>The negotiated maximum message size.</summary>
    public uint MaxMessageSize => _maxMessageSize;

    /// <summary>
    /// Mounts the server over sock (Go: NewClient). Returns the root inode
    /// and the host FD the server donated for the mount point, or -1.
    /// </summary>
    public static Errno NewClient(Socket sock, out Client? client, out Inode root, out int hostFD)
    {
        var c = new Client(sock);
        var req = new EmptyMessage();
        var resp = new MountResp();
        Span<int> fds = [-1];
        var e = c.SndRcvMessage(MID.Mount, ref req, ref resp, fds);
        if (e != Errno.NOERRNO)
        {
            c.Close();
            client = null;
            root = default;
            hostFD = -1;
            return e;
        }
        c._maxMessageSize = resp.MaxMessageSize;
        int max = 0;
        foreach (var m in resp.SupportedMs)
        {
            max = Math.Max(max, (int)m);
        }
        var supported = new bool[max + 1];
        foreach (var m in resp.SupportedMs)
        {
            supported[(int)m] = true;
        }
        c._supported = supported;
        client = c;
        root = resp.Root;
        hostFD = fds[0];
        return Errno.NOERRNO;
    }

    /// <summary>Creates up to Gomaxprocs (clamped to [2, 4]) channels (Go: StartChannels).</summary>
    public Errno StartChannels()
    {
        int maxChans = Math.Clamp((int)Gvx.Gomaxprocs.Gomaxprocs.Base(), 2, 4);
        lock (_channelsMu)
        {
            _channels = new List<Channel>(maxChans);
            _availableChannels = new List<Channel>(maxChans);
        }
        var threads = new Thread[maxChans];
        for (int i = 0; i < maxChans; i++)
        {
            threads[i] = new Thread(() =>
            {
                var e = CreateChannel(out var ch, out string? err);
                if (ch is null)
                {
                    if (e == Errno.ENOMEM)
                    {
                        Log.Debugf($"channel creation failed because server hit max channels limit");
                    }
                    else
                    {
                        Log.Warningf($"PERF: channel creation failed: {err ?? e.Message()}");
                    }
                    return;
                }
                lock (_channelsMu)
                {
                    _channels.Add(ch);
                    _availableChannels!.Add(ch);
                }
            });
            threads[i].Start();
        }
        foreach (var t in threads)
        {
            t.Join();
        }
        int n;
        lock (_channelsMu)
        {
            n = _channels.Count;
        }
        if (n == 0)
        {
            Log.Warningf($"all channel RPCs failed");
            return Errno.ENOMEM;
        }
        return Errno.NOERRNO;
    }

    private Errno CreateChannel(out Channel? ch, out string? err)
    {
        ch = null;
        err = null;
        var req = new EmptyMessage();
        var resp = new ChannelResp();
        Span<int> fds = [-1, -1];
        var e = SndRcvMessage(MID.Channel, ref req, ref resp, fds);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        if (fds[0] < 0 || fds[1] < 0)
        {
            FdTracker.CloseFDs(fds);
            err = $"insufficient FDs provided in Channel response: [{fds[0]} {fds[1]}]";
            return Errno.EINVAL;
        }
        var c = new Channel();
        var ge = c.Data.Init(EndpointSide.ClientSide, new PacketWindowDescriptor(fds[0], resp.DataOffset, (long)resp.DataLength));
        Posix.Close(fds[0]);
        if (ge is not null)
        {
            Posix.Close(fds[1]);
            err = ge.Message;
            return Errno.EINVAL;
        }
        c.FdChan.Init(fds[1]);
        ge = c.Data.Connect();
        if (ge is not null)
        {
            c.Destroy();
            err = ge.Message;
            return Errno.EINVAL;
        }
        ch = c;
        return Errno.NOERRNO;
    }

    /// <summary>Waits for the socket to hang up, then tears the connection down (Go: watchdog).</summary>
    private void Watchdog()
    {
        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
        {
            Span<PollEvent> events = [new PollEvent { FD = _sockComm.FD, Events = (short)(0x10 | (OperatingSystem.IsLinux() ? 0x2000 : 0)) }];
            while (true)
            {
                int n = Posix.Poll(events, -1);
                var e = HostErrno.FromResult(n);
                if (e == Errno.EINTR || e == Errno.EAGAIN)
                {
                    continue;
                }
                if (e != Errno.NOERRNO)
                {
                    Log.Warningf($"lisafs.Client.watch(): {e.Message()}");
                }
                else if (n != 1)
                {
                    Log.Warningf($"lisafs.Client.watch(): got {n} events, wanted 1");
                }
                break;
            }
        }
        ShutdownActiveChans();
        SpinWait.SpinUntil(() => Volatile.Read(ref _active) == 0);
        lock (_channelsMu)
        {
            foreach (var ch in _channels)
            {
                ch.Destroy();
            }
        }
        _sockComm.Destroy();
    }

    private void ShutdownActiveChans()
    {
        lock (_channelsMu)
        {
            var available = new HashSet<Channel>(_availableChannels ?? [], ReferenceEqualityComparer.Instance);
            foreach (var ch in _channels)
            {
                if (!available.Contains(ch))
                {
                    ch.Shutdown();
                }
            }
            _availableChannels = null;
        }
    }

    /// <summary>Shuts the socket down and waits for cleanup (Go: Client.Close).</summary>
    public void Close()
    {
        _sockComm.Shutdown();
        _watchdog.Join();
    }

    /// <summary>Go: Client.IsSupported.</summary>
    public bool IsSupported(MID m) => (int)m < _supported.Length && _supported[(int)m];

    /// <summary>Queues fd for a batched Close RPC; flush sends the batch now (Go: CloseFD).</summary>
    public void CloseFD(ulong fd, bool flush)
    {
        _fdsMu.Enter();
        _fdsToClose.Add(fd);
        if (!flush && _fdsToClose.Count < FdsToCloseBatchSize)
        {
            _fdsMu.Exit();
            return;
        }
        var e = FlushClosesLocked();
        if (e != Errno.NOERRNO)
        {
            Log.Warningf($"lisafs: batch closing FDs returned error: {e.Message()}");
        }
    }

    /// <summary>Sends any queued closes (Go: FlushCloses).</summary>
    public Errno FlushCloses()
    {
        _fdsMu.Enter();
        return FlushClosesLocked();
    }

    private Errno FlushClosesLocked()
    {
        if (_fdsToClose.Count == 0)
        {
            _fdsMu.Exit();
            return Errno.NOERRNO;
        }
        var toClose = _fdsToClose.ToArray();
        _fdsToClose.Clear();
        _fdsMu.Exit();
        var req = new CloseReq { FDs = new FdArray(toClose) };
        var resp = new EmptyMessage();
        return SndRcvMessage(MID.Close, ref req, ref resp, []);
    }

    /// <summary>Go: SyncFDs.</summary>
    public Errno SyncFDs(ulong[] fds)
    {
        if (fds.Length == 0)
        {
            return Errno.NOERRNO;
        }
        var req = new FsyncReq { FDs = new FdArray(fds) };
        var resp = new EmptyMessage();
        return SndRcvMessage(MID.FSync, ref req, ref resp, []);
    }

    /// <summary>Sends req with MarshalBytes and decodes resp (Go: SndRcvMessage).</summary>
    public Errno SndRcvMessage<TReq, TResp>(MID m, ref TReq req, ref TResp resp, Span<int> respFDs)
        where TReq : IMessage
        where TResp : IMessage
    {
        uint payloadLen = (uint)req.SizeBytes();
        var e = Begin(m, payloadLen, respFDs.Length, out var comm);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        try
        {
            req.MarshalBytes(comm!.PayloadBuf(payloadLen));
            return Finish(comm, m, payloadLen, ref resp, respFDs);
        }
        finally
        {
            ReleaseCommunicator(comm!);
        }
    }

    /// <summary>Like SndRcvMessage, but encodes req with MarshalUnsafe as the Go call sites do.</summary>
    public Errno SndRcvFixed<TReq, TResp>(MID m, ref TReq req, ref TResp resp, Span<int> respFDs)
        where TReq : IFixedMessage
        where TResp : IMessage
    {
        uint payloadLen = (uint)req.SizeBytes();
        var e = Begin(m, payloadLen, respFDs.Length, out var comm);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        try
        {
            req.MarshalUnsafe(comm!.PayloadBuf(payloadLen));
            return Finish(comm, m, payloadLen, ref resp, respFDs);
        }
        finally
        {
            ReleaseCommunicator(comm!);
        }
    }

    private Errno Begin(MID m, uint payloadLen, int wantFDs, out ICommunicator? comm)
    {
        comm = null;
        if (!IsSupported(m))
        {
            return Errno.EOPNOTSUPP;
        }
        if (payloadLen > _maxMessageSize)
        {
            Log.Warningf($"message {(ushort)m} has payload which is too large: {payloadLen} bytes");
            return Errno.EIO;
        }
        if (wantFDs > byte.MaxValue)
        {
            Log.Warningf($"want too many FDs: {wantFDs}");
            return Errno.EINVAL;
        }
        comm = AcquireCommunicator();
        return Errno.NOERRNO;
    }

    private Errno Finish<TResp>(ICommunicator comm, MID m, uint payloadLen, ref TResp resp, Span<int> respFDs)
        where TResp : IMessage
    {
        int wantFDs = respFDs.Length;
        var err = comm.SndRcvMessage(m, payloadLen, (byte)wantFDs, out MID respM, out uint respLen);
        int[] rcvFDs = comm.ReleaseFDs();
        if (rcvFDs.Length + wantFDs > 0)
        {
            int copied = Math.Min(rcvFDs.Length, wantFDs);
            rcvFDs.AsSpan(0, copied).CopyTo(respFDs);
            if (copied < rcvFDs.Length)
            {
                Log.Warningf($"{rcvFDs.Length - copied} unexpected FDs were donated by the server, wanted {wantFDs}");
                FdTracker.CloseFDs(rcvFDs.AsSpan(copied));
            }
            respFDs[copied..].Fill(-1);
        }
        if (err != Errno.NOERRNO)
        {
            FdTracker.CloseFDs(respFDs);
            return err;
        }
        if (respLen > _maxMessageSize)
        {
            Log.Warningf($"server response for message {(ushort)respM} is too large: {respLen} bytes");
            FdTracker.CloseFDs(respFDs);
            return Errno.EIO;
        }
        if (respM == MID.Error)
        {
            FdTracker.CloseFDs(respFDs);
            var er = default(ErrorResp);
            er.UnmarshalUnsafe(comm.PayloadBuf(respLen));
            return (Errno)er.Errno;
        }
        if (respM != m)
        {
            FdTracker.CloseFDs(respFDs);
            Log.Warningf($"sent {(ushort)m} message but got {(ushort)respM} in response");
            return Errno.EINVAL;
        }
        if (!resp.CheckedUnmarshal(comm.PayloadBuf(respLen), out _))
        {
            Log.Warningf($"server response unmarshalling for {(ushort)respM} message failed");
            return Errno.EIO;
        }
        return Errno.NOERRNO;
    }

    private ICommunicator AcquireCommunicator()
    {
        lock (_channelsMu)
        {
            if (_availableChannels is { Count: > 0 } av)
            {
                var ch = av[^1];
                av.RemoveAt(av.Count - 1);
                Interlocked.Increment(ref _active);
                return ch;
            }
        }
        _sockMu.Enter();
        return _sockComm;
    }

    private void ReleaseCommunicator(ICommunicator comm)
    {
        if (comm is Channel ch)
        {
            lock (_channelsMu)
            {
                if (!ch.Dead && _availableChannels is not null)
                {
                    _availableChannels.Add(ch);
                }
            }
            Interlocked.Decrement(ref _active);
        }
        else
        {
            _sockMu.Exit();
        }
    }

    /// <summary>Wraps a server FD ID (Go: Client.NewFD).</summary>
    public ClientFD NewFD(ulong fd) => new(this, fd);
}

/// <summary>A server-side file referenced by the client (Go: lisafs.ClientFD).</summary>
public struct ClientFD
{
    private readonly Client _client;
    private ulong _fd;

    internal ClientFD(Client client, ulong fd)
    {
        _client = client;
        _fd = fd;
    }

    public readonly ulong ID => _fd;

    public readonly Client Client => _client;

    public readonly bool Ok() => _fd != Lisafs.InvalidFDID;

    /// <summary>Queues a close of this FD (Go: ClientFD.Close).</summary>
    public void Close(bool flush)
    {
        _client.CloseFD(_fd, flush);
        _fd = Lisafs.InvalidFDID;
    }

    /// <summary>Go: ClientFD.OpenAt.</summary>
    public readonly Errno OpenAt(uint flags, out ulong openFD, out int hostFD)
    {
        var req = new OpenAtReq { FD = _fd, Flags = flags };
        var resp = new OpenAtResp();
        Span<int> fds = [0];
        var e = _client.SndRcvFixed(MID.OpenAt, ref req, ref resp, fds);
        openFD = resp.OpenFD;
        hostFD = fds[0];
        return e;
    }

    /// <summary>Go: ClientFD.OpenCreateAt.</summary>
    public readonly Errno OpenCreateAt(SizedString name, uint flags, uint mode, uint uid, uint gid, out Inode child, out ulong newFD, out int hostFD)
    {
        var req = new OpenCreateAtReq
        {
            Common = new CreateCommon { DirFD = _fd, UID = uid, GID = gid, Mode = (ushort)mode },
            Flags = flags,
            Name = name,
        };
        var resp = new OpenCreateAtResp();
        Span<int> fds = [0];
        var e = _client.SndRcvMessage(MID.OpenCreateAt, ref req, ref resp, fds);
        child = resp.Child;
        newFD = resp.NewFD;
        hostFD = fds[0];
        return e;
    }

    /// <summary>Go: ClientFD.StatTo.</summary>
    public readonly Errno StatTo(ref Statx stat)
    {
        var req = new StatReq { FD = _fd };
        return _client.SndRcvFixed(MID.FStat, ref req, ref stat, []);
    }

    /// <summary>Go: ClientFD.Sync.</summary>
    public readonly Errno Sync()
    {
        var req = new FsyncReq { FDs = new FdArray([_fd]) };
        var resp = new EmptyMessage();
        return _client.SndRcvMessage(MID.FSync, ref req, ref resp, []);
    }

    /// <summary>
    /// Go: chunkify. Calls fn on chunks of up to chunkSize bytes until it
    /// returns fewer bytes than asked or fails.
    /// </summary>
    internal delegate Errno ChunkFn(Memory<byte> buf, ulong off, out ulong n);

    internal static Errno Chunkify(ulong chunkSize, Memory<byte> buf, ChunkFn fn, out ulong total)
    {
        ulong toProcess = (ulong)buf.Length;
        total = 0;
        ulong off = 0;
        while (true)
        {
            if (total == toProcess)
            {
                return Errno.NOERRNO;
            }
            Errno e;
            ulong cur;
            if (total + chunkSize > toProcess)
            {
                e = fn(buf[(int)total..], off, out cur);
            }
            else
            {
                e = fn(buf.Slice((int)total, (int)chunkSize), off, out cur);
            }
            total += cur;
            off += cur;
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            if (cur < chunkSize)
            {
                return Errno.NOERRNO;
            }
            if (total > toProcess)
            {
                throw new InvalidOperationException($"bytes completed ({total})) > requested ({toProcess})");
            }
        }
    }

    /// <summary>Go: ClientFD.Read. Returns GoErr.EOF when the server reads nothing.</summary>
    public readonly Errno Read(Memory<byte> dst, ulong offset, out ulong n)
    {
        ulong maxRead = _client.MaxMessageSize - 8;
        if ((ulong)dst.Length <= maxRead)
        {
            // One chunk: what Chunkify does, without its closure.
            n = 0;
            return dst.Length == 0 ? Errno.NOERRNO : ReadChunk(_client, _fd, offset, dst, 0, out n);
        }
        return ReadChunked(maxRead, dst, offset, out n);
    }

    private readonly Errno ReadChunked(ulong maxRead, Memory<byte> dst, ulong offset, out ulong n)
    {
        var client = _client;
        ulong fd = _fd;
        return Chunkify(maxRead, dst, (Memory<byte> buf, ulong curOff, out ulong got) => ReadChunk(client, fd, offset, buf, curOff, out got), out n);
    }

    private static Errno ReadChunk(Client client, ulong fd, ulong offset, Memory<byte> buf, ulong curOff, out ulong got)
    {
        got = 0;
        var req = new PReadReq { Offset = offset + curOff, FD = fd, Count = (uint)buf.Length };
        var resp = new PReadResp { Buf = buf };
        var e = client.SndRcvFixed(MID.PRead, ref req, ref resp, []);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        if (resp.NumBytes == 0 && buf.Length > 0)
        {
            return GoErr.EOF;
        }
        got = resp.NumBytes;
        return Errno.NOERRNO;
    }

    /// <summary>Go: ClientFD.Write.</summary>
    public readonly Errno Write(ReadOnlyMemory<byte> src, ulong offset, out ulong n)
    {
        ulong maxWrite = _client.MaxMessageSize - 20;
        var client = _client;
        ulong fd = _fd;
        var srcCopy = MemoryMarshal.AsMemory(src);
        return Chunkify(maxWrite, srcCopy, (Memory<byte> buf, ulong curOff, out ulong got) =>
        {
            var req = new PWriteReq { Offset = offset + curOff, FD = fd, NumBytes = (uint)buf.Length, Buf = buf };
            var resp = new PWriteResp();
            var e = client.SndRcvMessage(MID.PWrite, ref req, ref resp, []);
            got = resp.Count;
            return e;
        }, out n);
    }

    /// <summary>Go: ClientFD.MkdirAt.</summary>
    public readonly Errno MkdirAt(SizedString name, uint mode, uint uid, uint gid, out Inode child)
    {
        var req = new MkdirAtReq { Common = new CreateCommon { DirFD = _fd, UID = uid, GID = gid, Mode = (ushort)mode }, Name = name };
        var resp = new MkdirAtResp();
        var e = _client.SndRcvMessage(MID.MkdirAt, ref req, ref resp, []);
        child = resp.ChildDir;
        return e;
    }

    /// <summary>Go: ClientFD.SymlinkAt.</summary>
    public readonly Errno SymlinkAt(SizedString name, SizedString target, uint uid, uint gid, out Inode child)
    {
        var req = new SymlinkAtReq { DirFD = _fd, Name = name, Target = target, UID = uid, GID = gid };
        var resp = new SymlinkAtResp();
        var e = _client.SndRcvMessage(MID.SymlinkAt, ref req, ref resp, []);
        child = resp.Symlink;
        return e;
    }

    /// <summary>Go: ClientFD.LinkAt.</summary>
    public readonly Errno LinkAt(ulong targetFD, SizedString name, out Inode child)
    {
        var req = new LinkAtReq { DirFD = _fd, Target = targetFD, Name = name };
        var resp = new LinkAtResp();
        var e = _client.SndRcvMessage(MID.LinkAt, ref req, ref resp, []);
        child = resp.Link;
        return e;
    }

    /// <summary>Go: ClientFD.MknodAt.</summary>
    public readonly Errno MknodAt(SizedString name, uint mode, uint uid, uint gid, uint minor, uint major, out Inode child)
    {
        var req = new MknodAtReq
        {
            Common = new CreateCommon { DirFD = _fd, UID = uid, GID = gid, Mode = (ushort)mode },
            Name = name,
            Minor = minor,
            Major = major,
        };
        var resp = new MknodAtResp();
        var e = _client.SndRcvMessage(MID.MknodAt, ref req, ref resp, []);
        child = resp.Child;
        return e;
    }

    /// <summary>
    /// Go: ClientFD.SetStat. Returns the RPC error; failureMask and
    /// failureErr report attributes the server could not set.
    /// </summary>
    public readonly Errno SetStat(uint mask, uint mode, uint uid, uint gid, ulong size, Timespec atime, Timespec mtime, out uint failureMask, out Errno failureErr)
    {
        var req = new SetStatReq { FD = _fd, Mask = mask, Mode = mode, UID = uid, GID = gid, Size = size, Atime = atime, Mtime = mtime };
        var resp = new SetStatResp();
        var e = _client.SndRcvFixed(MID.SetStat, ref req, ref resp, []);
        failureMask = 0;
        failureErr = Errno.NOERRNO;
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        failureMask = resp.FailureMask;
        failureErr = resp.FailureMask == 0 ? Errno.NOERRNO : (Errno)resp.FailureErrNo;
        return Errno.NOERRNO;
    }

    private static bool ValidWalkResp(in WalkResp resp, int numNames) => resp.Status switch
    {
        Lisafs.WalkSuccess => resp.Inodes.Length == numNames,
        Lisafs.WalkComponentDoesNotExist or Lisafs.WalkComponentSymlink => resp.Inodes.Length < numNames,
        _ => false,
    };

    /// <summary>Go: ClientFD.WalkMultiple.</summary>
    public readonly Errno WalkMultiple(byte[][] names, out byte status, out Inode[] inodes)
    {
        var req = new WalkReq { DirFD = _fd, Path = new StringArray(names) };
        var resp = new WalkResp();
        var e = _client.SndRcvMessage(MID.Walk, ref req, ref resp, []);
        status = resp.Status;
        inodes = resp.Inodes ?? [];
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        if (!ValidWalkResp(resp, names.Length))
        {
            Log.Warningf($"invalid Walk response for {names.Length} path components: status = {WalkStatusString(resp.Status)}, got {inodes.Length} inodes");
            foreach (var i in inodes)
            {
                _client.CloseFD(i.ControlFD, false);
            }
            inodes = [];
            return Errno.EIO;
        }
        return Errno.NOERRNO;
    }

    internal static string WalkStatusString(byte ws) => ws switch
    {
        0 => "Success",
        1 => "ComponentDoesNotExist",
        2 => "ComponentSymlink",
        _ => $"Unknown({ws})",
    };

    /// <summary>Go: ClientFD.Walk.</summary>
    public readonly Errno Walk(SizedString name, out Inode inode)
    {
        inode = default;
        var req = new WalkReq { DirFD = _fd, Path = new StringArray([name.Bytes ?? []]) };
        var resp = new WalkResp();
        var e = _client.SndRcvMessage(MID.Walk, ref req, ref resp, []);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        switch (resp.Status)
        {
            case Lisafs.WalkComponentDoesNotExist:
                return Errno.ENOENT;
            case Lisafs.WalkComponentSymlink:
                return Errno.ENOTDIR;
        }
        int n = resp.Inodes.Length;
        if (n > 1)
        {
            foreach (var i in resp.Inodes)
            {
                _client.CloseFD(i.ControlFD, false);
            }
            Log.Warningf($"requested to walk one component, but got {n} results");
            return Errno.EIO;
        }
        if (n == 0)
        {
            Log.Warningf($"walk has success status but no results returned");
            return Errno.ENOENT;
        }
        inode = resp.Inodes[0];
        return Errno.NOERRNO;
    }

    /// <summary>Go: ClientFD.WalkStat.</summary>
    public readonly Errno WalkStat(byte[][] names, out Statx[] stats)
    {
        var req = new WalkReq { DirFD = _fd, Path = new StringArray(names) };
        var resp = new WalkStatResp();
        var e = _client.SndRcvMessage(MID.WalkStat, ref req, ref resp, []);
        stats = resp.Stats ?? [];
        return e;
    }

    /// <summary>Go: ClientFD.StatFSTo.</summary>
    public readonly Errno StatFSTo(ref StatFS statFS)
    {
        var req = new FStatFSReq { FD = _fd };
        return _client.SndRcvFixed(MID.FStatFS, ref req, ref statFS, []);
    }

    /// <summary>Go: ClientFD.Allocate.</summary>
    public readonly Errno Allocate(ulong mode, ulong offset, ulong length)
    {
        var req = new FAllocateReq { FD = _fd, Mode = mode, Offset = offset, Length = length };
        var resp = new EmptyMessage();
        return _client.SndRcvFixed(MID.FAllocate, ref req, ref resp, []);
    }

    /// <summary>Go: ClientFD.ReadLinkAt.</summary>
    public readonly Errno ReadLinkAt(out byte[] target)
    {
        var req = new ReadLinkAtReq { FD = _fd };
        var resp = new StringResp();
        var e = _client.SndRcvFixed(MID.ReadLinkAt, ref req, ref resp, []);
        target = resp.Value.Bytes ?? [];
        return e;
    }

    /// <summary>Go: ClientFD.Flush. A no-op when the server does not support Flush.</summary>
    public readonly Errno Flush()
    {
        if (!_client.IsSupported(MID.Flush))
        {
            return Errno.NOERRNO;
        }
        var req = new FlushReq { FD = _fd };
        var resp = new EmptyMessage();
        return _client.SndRcvFixed(MID.Flush, ref req, ref resp, []);
    }

    /// <summary>Go: ClientFD.BindAt.</summary>
    public readonly Errno BindAt(uint sockType, SizedString name, uint mode, uint uid, uint gid, out Inode child, out ClientBoundSocketFD? bound)
    {
        var req = new BindAtReq
        {
            Common = new CreateCommon { DirFD = _fd, UID = uid, GID = gid, Mode = (ushort)mode },
            SockType = sockType,
            Name = name,
        };
        var resp = new BindAtResp();
        Span<int> fds = [0];
        var e = _client.SndRcvMessage(MID.BindAt, ref req, ref resp, fds);
        child = default;
        bound = null;
        if (e == Errno.NOERRNO && fds[0] < 0)
        {
            if (resp.Child.ControlFD != Lisafs.InvalidFDID)
            {
                _client.CloseFD(resp.Child.ControlFD, false);
            }
            if (resp.BoundSocketFD != Lisafs.InvalidFDID)
            {
                _client.CloseFD(resp.BoundSocketFD, false);
            }
            e = Errno.EBADF;
        }
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        child = resp.Child;
        bound = new ClientBoundSocketFD(_client, resp.BoundSocketFD, fds[0]);
        return Errno.NOERRNO;
    }

    /// <summary>Go: ClientFD.Connect, preferring the variants that carry credentials.</summary>
    public readonly Errno Connect(uint sockType, uint euid, uint egid, uint[] groups, out int sockFD)
    {
        bool creds = euid != Lisafs.NoUID && egid != Lisafs.NoGID;
        var req = new ConnectReq { FD = _fd, SockType = sockType };
        var resp = new EmptyMessage();
        Span<int> fds = [0];
        Errno e;
        if (creds && _client.IsSupported(MID.ConnectWithGroups))
        {
            var r = new ConnectWithGroupsReq { Creds = new ConnectWithCredsReq { ConnectReq = req, UID = euid, GID = egid }, Groups = new GIDArray(groups) };
            e = _client.SndRcvMessage(MID.ConnectWithGroups, ref r, ref resp, fds);
        }
        else if (creds && _client.IsSupported(MID.ConnectWithCreds))
        {
            var r = new ConnectWithCredsReq { ConnectReq = req, UID = euid, GID = egid };
            e = _client.SndRcvFixed(MID.ConnectWithCreds, ref r, ref resp, fds);
        }
        else
        {
            e = _client.SndRcvFixed(MID.Connect, ref req, ref resp, fds);
        }
        if (e == Errno.NOERRNO && fds[0] < 0)
        {
            e = Errno.EBADF;
        }
        sockFD = fds[0];
        return e;
    }

    /// <summary>Go: ClientFD.UnlinkAt.</summary>
    public readonly Errno UnlinkAt(SizedString name, uint flags)
    {
        var req = new UnlinkAtReq { DirFD = _fd, Name = name, Flags = flags };
        var resp = new EmptyMessage();
        return _client.SndRcvMessage(MID.UnlinkAt, ref req, ref resp, []);
    }

    /// <summary>Go: ClientFD.RenameAt. Non-zero flags need RenameAt2.</summary>
    public readonly Errno RenameAt(SizedString oldName, ulong newDirFD, SizedString newName, uint flags)
    {
        var rename = new RenameAtReq { OldDir = _fd, OldName = oldName, NewDir = newDirFD, NewName = newName };
        var resp = new EmptyMessage();
        if (flags != 0)
        {
            if (!_client.IsSupported(MID.RenameAt2))
            {
                return Errno.EINVAL;
            }
            var req2 = new RenameAt2Req { Rename = rename, Flags = flags };
            return _client.SndRcvMessage(MID.RenameAt2, ref req2, ref resp, []);
        }
        return _client.SndRcvMessage(MID.RenameAt, ref rename, ref resp, []);
    }

    /// <summary>Go: ClientFD.Getdents64.</summary>
    public readonly Errno Getdents64(int count, out Dirent64[] dirents)
    {
        var req = new Getdents64Req { DirFD = _fd, Count = count };
        var resp = new Getdents64Resp();
        var e = _client.SndRcvFixed(MID.Getdents64, ref req, ref resp, []);
        dirents = resp.Dirents ?? [];
        return e;
    }

    /// <summary>Go: ClientFD.ListXattr.</summary>
    public readonly Errno ListXattr(ulong size, out byte[][] names)
    {
        var req = new FListXattrReq { FD = _fd, Size = size };
        var resp = new FListXattrResp();
        var e = _client.SndRcvFixed(MID.FListXattr, ref req, ref resp, []);
        names = resp.Xattrs.Strings ?? [];
        return e;
    }

    /// <summary>Go: ClientFD.GetXattr.</summary>
    public readonly Errno GetXattr(SizedString name, ulong size, out byte[] value)
    {
        var req = new FGetXattrReq { FD = _fd, Name = name, BufSize = (uint)size };
        var resp = new StringResp();
        var e = _client.SndRcvMessage(MID.FGetXattr, ref req, ref resp, []);
        value = resp.Value.Bytes ?? [];
        return e;
    }

    /// <summary>Go: ClientFD.SetXattr.</summary>
    public readonly Errno SetXattr(SizedString name, SizedString value, uint flags)
    {
        var req = new FSetXattrReq { FD = _fd, Name = name, Value = value, Flags = flags };
        var resp = new EmptyMessage();
        return _client.SndRcvMessage(MID.FSetXattr, ref req, ref resp, []);
    }

    /// <summary>Go: ClientFD.RemoveXattr.</summary>
    public readonly Errno RemoveXattr(SizedString name)
    {
        var req = new FRemoveXattrReq { FD = _fd, Name = name };
        var resp = new EmptyMessage();
        return _client.SndRcvMessage(MID.FRemoveXattr, ref req, ref resp, []);
    }
}

/// <summary>A bound socket on the server (Go: lisafs.ClientBoundSocketFD).</summary>
public sealed class ClientBoundSocketFD(Client client, ulong fd, int notificationFD)
{
    public int NotificationFD => notificationFD;

    /// <summary>Closes the notification FD and the server FD.</summary>
    public void Close()
    {
        Posix.Close(notificationFD);
        client.CloseFD(fd, true);
    }

    /// <summary>Go: ClientBoundSocketFD.Listen.</summary>
    public Errno Listen(int backlog)
    {
        var req = new ListenReq { FD = fd, Backlog = backlog };
        var resp = new EmptyMessage();
        return client.SndRcvMessage(MID.Listen, ref req, ref resp, []);
    }

    /// <summary>Go: ClientBoundSocketFD.Accept.</summary>
    public Errno Accept(out int hostFD)
    {
        var req = new AcceptReq { FD = fd };
        var resp = new StringResp();
        Span<int> fds = [0];
        var e = client.SndRcvMessage(MID.Accept, ref req, ref resp, fds);
        if (e == Errno.NOERRNO && fds[0] < 0)
        {
            e = Errno.EBADF;
        }
        hostFD = fds[0];
        return e;
    }
}
