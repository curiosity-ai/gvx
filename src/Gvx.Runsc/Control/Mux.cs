// Ports pkg/gvx/control/mux.go: the multiplexed gvx-ctrl/2 connection and
// its streams, with per-stream flow control on four data channels, events,
// pings, cancellation, and GOAWAY.
//
// Goroutines become threads: one reader and one control-frame writer per
// connection. Go's broadcast channels (close and replace) become monitor
// pulses; a CancellationToken stands for each Go context.

using System.Buffers.Binary;
using System.Threading.Channels;
using Gvx.Runsc;
using IoStream = System.IO.Stream;

namespace Gvx.GvxControl;

/// <summary>A request that arrived on a server connection.</summary>
internal readonly record struct IncomingRequest(Stream Stream, RequestEnvelope Env, int[]? Fds);

/// <summary>
/// Drains a buffered preface before reading the connection directly, so
/// SCM_RIGHTS reads stay aligned (Go: prefixReader).
/// </summary>
internal sealed class PrefixReader(byte[]? prefix, NetConn conn) : IoStream
{
    private byte[]? _prefix = prefix;
    private int _off;

    public bool HasPrefix => _prefix is not null && _off < _prefix.Length;

    public byte[]? Remaining => HasPrefix ? _prefix.AsSpan(_off).ToArray() : null;

    public override int Read(Span<byte> dst)
    {
        if (HasPrefix)
        {
            int n = Math.Min(dst.Length, _prefix!.Length - _off);
            _prefix.AsSpan(_off, n).CopyTo(dst);
            _off += n;
            return n;
        }
        return conn.Read(dst);
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

/// <summary>A multiplexed gvx-ctrl/2 binary connection (Go: Conn).</summary>
public sealed class Conn
{
    internal const int MaxChannelsPerStream = 4;
    internal const int MaxBufferedEvents = 4096;
    internal const int MaxStreamRXBuffer = ControlProtocol.InitialStreamWindow * 2;
    internal const int MaxConcurrentStreams = 128;

    internal readonly NetConn Raw;
    private readonly PrefixReader _reader;
    internal readonly int MaxFrameBytes;
    private readonly bool _isServer;
    private readonly bool _allowFDs;

    internal readonly Lock WriteMu = new();
    private readonly Channel<Frame> _ctrlOut = System.Threading.Channels.Channel.CreateBounded<Frame>(new BoundedChannelOptions(32) { FullMode = BoundedChannelFullMode.Wait });

    private readonly Lock _mu = new();
    private Dictionary<uint, Stream> _streams = [];
    private readonly Dictionary<ulong, PingWaiter> _pings = [];
    private bool _closed;
    private Exception? _closeErr;
    private bool _goingAway;
    private readonly Action<IncomingRequest>? _onRequest;
    private uint _nextID;
    private ulong _pingSeq;
    private readonly CancellationTokenSource _done = new();
    private int _closeOnce;
    internal readonly WaitGroup InFlight = new();

    private sealed class PingWaiter
    {
        public bool Fired;
    }

    internal Conn(NetConn raw, byte[]? prefix, int maxFrameBytes, bool isServer, bool allowFDs, Action<IncomingRequest>? onRequest)
    {
        if (maxFrameBytes <= 0 || maxFrameBytes > ControlProtocol.AbsoluteMaxFrameBytes)
        {
            maxFrameBytes = ControlProtocol.DefaultMaxFrameBytes;
        }
        Raw = raw;
        _reader = new PrefixReader(prefix, raw);
        MaxFrameBytes = maxFrameBytes;
        _isServer = isServer;
        _allowFDs = allowFDs;
        _onRequest = onRequest;
        _nextID = isServer ? 0u : 1u;
    }

    internal void StartReadLoop()
    {
        new Thread(CtrlWriteLoop) { IsBackground = true, Name = "gvx-ctrl-w" }.Start();
        new Thread(ReadLoop) { IsBackground = true, Name = "gvx-ctrl-r" }.Start();
    }

    private void CtrlWriteLoop()
    {
        CancellationToken done = _done.Token;
        try
        {
            while (true)
            {
                if (!_ctrlOut.Reader.TryRead(out Frame f))
                {
                    ValueTask<bool> wait = _ctrlOut.Reader.WaitToReadAsync(done);
                    if (!(wait.IsCompletedSuccessfully ? wait.Result : wait.AsTask().GetAwaiter().GetResult()))
                    {
                        return;
                    }
                    continue;
                }
                try
                {
                    WriteFrame(f);
                }
                catch (Exception e) when (e is RunscException or IOException)
                {
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private void EnqueueCtrlFrame(Frame f)
    {
        if (_done.IsCancellationRequested)
        {
            return;
        }
        // Go drops the frame when the queue is full.
        _ctrlOut.Writer.TryWrite(f);
    }

    /// <summary>Done: canceled when the connection terminates.</summary>
    public CancellationToken Done => _done.Token;

    /// <summary>Close closes the connection and cancels every active stream.</summary>
    public void Close() => CloseWithError(ControlErrors.ConnClosed);

    internal void CloseWithError(Exception? err)
    {
        if (Interlocked.Exchange(ref _closeOnce, 1) != 0)
        {
            return;
        }
        err ??= ControlErrors.ConnClosed;
        List<Stream> streams;
        lock (_mu)
        {
            _closed = true;
            _closeErr = err;
            streams = [.. _streams.Values];
            _streams = [];
            foreach (PingWaiter w in _pings.Values)
            {
                lock (w)
                {
                    w.Fired = true;
                    Monitor.PulseAll(w);
                }
            }
            _pings.Clear();
        }
        foreach (Stream s in streams)
        {
            s.Abort(err);
        }
        Raw.Close();
        _done.Cancel();
    }

    /// <summary>SendGoAway tells the peer that no new streams will be accepted.</summary>
    public void SendGoAway(string reason)
    {
        lock (_mu)
        {
            _goingAway = true;
        }
        byte[]? payload = null;
        if (reason.Length != 0)
        {
            payload = ControlJson.Marshal(ProtoError.New(ErrorCode.SandboxExiting, reason));
        }
        WriteFrame(new Frame { Type = FrameType.GoAway, Payload = payload });
    }

    /// <summary>Ping sends a wire-level ping frame and waits for the matching pong.</summary>
    public void Ping(CancellationToken ctx)
    {
        ulong seq = Interlocked.Increment(ref _pingSeq);
        var w = new PingWaiter();
        lock (_mu)
        {
            if (_closed)
            {
                throw ControlErrors.Wrap(_closeErr!);
            }
            _pings[seq] = w;
        }
        byte[] payload = new byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(payload, seq);
        try
        {
            WriteFrame(new Frame { Type = FrameType.Ping, Payload = payload });
        }
        catch
        {
            lock (_mu)
            {
                _pings.Remove(seq);
            }
            throw;
        }
        CancellationToken done = _done.Token;
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ctx, done);
        lock (w)
        {
            while (!w.Fired)
            {
                if (!Cond.Wait(w, linked.Token))
                {
                    break;
                }
            }
            if (w.Fired)
            {
                lock (_mu)
                {
                    if (_closed)
                    {
                        throw ControlErrors.Wrap(_closeErr!);
                    }
                }
                return;
            }
        }
        if (ctx.IsCancellationRequested)
        {
            lock (_mu)
            {
                _pings.Remove(seq);
            }
            throw ControlErrors.Wrap(ControlErrors.Canceled);
        }
        throw ControlErrors.Wrap(Err());
    }

    internal Exception Err()
    {
        lock (_mu)
        {
            return _closeErr ?? ControlErrors.ConnClosed;
        }
    }

    internal int ActiveStreams()
    {
        lock (_mu)
        {
            return _streams.Count;
        }
    }

    internal void WriteFrame(in Frame f)
    {
        lock (WriteMu)
        {
            WriteFrameLocked(f);
        }
    }

    // Requires WriteMu through both the frame and any descriptors.
    internal void WriteFrameLocked(Frame f)
    {
        if (f.FDs is { Length: > 0 })
        {
            f.Flags |= FrameFlags.HasFDs;
        }
        ControlProtocol.WriteFrame(Raw, f, MaxFrameBytes);
        if (f.FDs is { Length: > 0 })
        {
            Scm.SendFDs(Raw, f.FDs);
        }
    }

    internal Stream AllocStream(CancellationToken ctx)
    {
        lock (_mu)
        {
            if (_closed)
            {
                throw ControlErrors.Wrap(_closeErr!);
            }
            if (_goingAway)
            {
                throw ProtoException.New(ErrorCode.SandboxExiting, "control connection is shutting down");
            }
            if (_streams.Count >= MaxConcurrentStreams)
            {
                throw ProtoException.New(ErrorCode.LimitExceeded, "too many concurrent control streams");
            }
            uint id = Interlocked.Add(ref _nextID, 2) - 2;
            if (id == 0)
            {
                id = Interlocked.Add(ref _nextID, 2) - 2;
            }
            var s = new Stream(ctx, this, id);
            _streams[id] = s;
            return s;
        }
    }

    internal void RemoveStream(uint id)
    {
        bool shouldClose;
        lock (_mu)
        {
            _streams.Remove(id);
            shouldClose = _goingAway && _streams.Count == 0;
        }
        if (shouldClose)
        {
            ThreadPool.UnsafeQueueUserWorkItem(static c => c.Close(), this, preferLocal: false);
        }
    }

    private Stream? LookupStream(uint id)
    {
        lock (_mu)
        {
            return _streams.GetValueOrDefault(id);
        }
    }

    private void ReadLoop()
    {
        while (true)
        {
            Frame f;
            try
            {
                f = ControlProtocol.ReadFrame(_reader, MaxFrameBytes);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                CloseWithError(e);
                return;
            }
            if ((f.Flags & FrameFlags.HasFDs) != 0)
            {
                if (!_allowFDs || f.Type != FrameType.Request || _reader.HasPrefix)
                {
                    CloseWithError(new RunscException("control: unexpected SCM_RIGHTS file descriptors"));
                    return;
                }
                try
                {
                    f.FDs = Scm.RecvFDs(Raw, 4);
                }
                catch (RunscException e)
                {
                    CloseWithError(e);
                    return;
                }
            }
            Exception? err;
            try
            {
                err = DispatchFrame(f);
            }
            catch (RunscException e)
            {
                err = e;
            }
            if (err is not null)
            {
                Scm.CloseFDs(f.FDs);
                CloseWithError(err);
                return;
            }
        }
    }

    private void EnqueueError(uint streamID, string code, string message)
    {
        byte[] payload = ControlJson.Marshal(new ResponseEnvelope { OK = false, Error = ProtoError.New(code, message) });
        EnqueueCtrlFrame(new Frame { Type = FrameType.Response, Flags = FrameFlags.EndStream, StreamID = streamID, Payload = payload });
    }

    private Exception? DispatchFrame(Frame f)
    {
        switch (f.Type)
        {
            case FrameType.Ping:
                Scm.CloseFDs(f.FDs);
                EnqueueCtrlFrame(new Frame { Type = FrameType.Pong, Payload = f.Payload });
                return null;

            case FrameType.Pong:
                Scm.CloseFDs(f.FDs);
                if (f.Payload.Length == 8)
                {
                    ulong seq = BinaryPrimitives.ReadUInt64BigEndian(f.Payload.Span);
                    lock (_mu)
                    {
                        if (_pings.Remove(seq, out PingWaiter? w))
                        {
                            lock (w)
                            {
                                w.Fired = true;
                                Monitor.PulseAll(w);
                            }
                        }
                    }
                }
                return null;

            case FrameType.GoAway:
                Scm.CloseFDs(f.FDs);
                lock (_mu)
                {
                    _goingAway = true;
                }
                return null;

            case FrameType.Request:
            {
                if (!_isServer || f.StreamID == 0)
                {
                    Scm.CloseFDs(f.FDs);
                    return new RunscException("control: unexpected request frame");
                }
                var env = new RequestEnvelope();
                string? jerr = ControlJson.Unmarshal(f.Payload.Span, env);
                if (jerr is not null)
                {
                    Scm.CloseFDs(f.FDs);
                    return new RunscException("control: decode request envelope: " + jerr);
                }
                Stream s;
                Action<IncomingRequest>? onReq;
                lock (_mu)
                {
                    if (_goingAway || _closed)
                    {
                        Scm.CloseFDs(f.FDs);
                        EnqueueError(f.StreamID, ErrorCode.SandboxExiting, "control server is shutting down");
                        return null;
                    }
                    if (_streams.ContainsKey(f.StreamID))
                    {
                        Scm.CloseFDs(f.FDs);
                        return new RunscException($"control: duplicate stream id {f.StreamID}");
                    }
                    if (_streams.Count >= MaxConcurrentStreams)
                    {
                        Scm.CloseFDs(f.FDs);
                        EnqueueError(f.StreamID, ErrorCode.LimitExceeded, "too many concurrent control streams");
                        return null;
                    }
                    s = new Stream(CancellationToken.None, this, f.StreamID);
                    if ((f.Flags & FrameFlags.EndStream) != 0)
                    {
                        s.MarkChannelEOF(Channel.Generic);
                    }
                    _streams[f.StreamID] = s;
                    onReq = _onRequest;
                }
                if (onReq is not null)
                {
                    onReq(new IncomingRequest(s, env, f.FDs));
                }
                else
                {
                    Scm.CloseFDs(f.FDs);
                }
                return null;
            }

            case FrameType.Response:
            {
                Scm.CloseFDs(f.FDs);
                Stream? s = LookupStream(f.StreamID);
                if (s is null)
                {
                    return null;
                }
                var env = new ResponseEnvelope();
                string? jerr = ControlJson.Unmarshal(f.Payload.Span, env);
                if (jerr is not null)
                {
                    s.Abort(new RunscException("control: decode response envelope: " + jerr));
                    return null;
                }
                s.DeliverResponse(env, (f.Flags & FrameFlags.EndStream) != 0);
                return null;
            }

            case FrameType.Data:
            {
                Scm.CloseFDs(f.FDs);
                Stream? s = LookupStream(f.StreamID);
                if (s is null)
                {
                    return null;
                }
                if ((int)f.Channel >= MaxChannelsPerStream)
                {
                    return new RunscException($"control: invalid data channel {(int)f.Channel}");
                }
                return s.DeliverData(f.Channel, f.Payload, (f.Flags & FrameFlags.EndStream) != 0);
            }

            case FrameType.Event:
            {
                Scm.CloseFDs(f.FDs);
                Stream? s = LookupStream(f.StreamID);
                if (s is null)
                {
                    return null;
                }
                if (f.Payload.Length == 0 && (f.Flags & FrameFlags.EndStream) != 0)
                {
                    s.MarkEventsEOF();
                    return null;
                }
                var env = new EventEnvelope();
                string? jerr = ControlJson.Unmarshal(f.Payload.Span, env);
                if (jerr is not null)
                {
                    s.Abort(new RunscException("control: decode event envelope: " + jerr));
                    return null;
                }
                return s.DeliverEvent(env, (f.Flags & FrameFlags.EndStream) != 0);
            }

            case FrameType.WindowUpdate:
            {
                Scm.CloseFDs(f.FDs);
                if (f.Payload.Length != 4)
                {
                    return new RunscException("control: invalid WINDOW_UPDATE payload length");
                }
                long delta = BinaryPrimitives.ReadUInt32BigEndian(f.Payload.Span);
                if (delta <= 0)
                {
                    return new RunscException("control: non-positive WINDOW_UPDATE increment");
                }
                LookupStream(f.StreamID)?.AddSendWindow(delta);
                return null;
            }

            case FrameType.Cancel:
            {
                Scm.CloseFDs(f.FDs);
                Exception cancelErr = ControlErrors.Canceled;
                if (f.Payload.Length > 0)
                {
                    var pe = new ProtoError();
                    if (ControlJson.Unmarshal(f.Payload.Span, pe) is null && pe.Code.Length != 0)
                    {
                        cancelErr = pe.ToException();
                    }
                }
                LookupStream(f.StreamID)?.Abort(cancelErr);
                return null;
            }

            default:
                Scm.CloseFDs(f.FDs);
                return new RunscException($"control: unknown frame type 0x{(byte)f.Type:x2}");
        }
    }

    internal void WriteResponseEnvelope(uint streamID, ResponseEnvelope env, FrameFlags flags)
    {
        byte[] payload = ControlJson.Marshal(env);
        WriteFrame(new Frame { Type = FrameType.Response, Flags = flags, StreamID = streamID, Payload = payload });
    }
}

/// <summary>One logical RPC and its multiplexed data and event channels (Go: Stream).</summary>
public sealed class Stream
{
    private struct DataQueue
    {
        public Queue<ReadOnlyMemory<byte>>? Chunks;
        public ReadOnlyMemory<byte> Head;
        public long Buffered;
        public bool Eof;

        public readonly bool HasData => !Head.IsEmpty;
    }

    private readonly Conn _conn;
    private readonly CancellationTokenSource _cts;

    private readonly object _respMu = new();
    private ResponseEnvelope? _resp;
    private bool _respDelivered;
    private int _respSent;

    private readonly object _sendMu = new();
    private long _sendWindow = ControlProtocol.InitialStreamWindow;
    private readonly bool[] _closedSend = new bool[Conn.MaxChannelsPerStream];

    private readonly object _rxMu = new();
    private readonly DataQueue[] _queues = new DataQueue[Conn.MaxChannelsPerStream];
    private long _rxTotal;
    private long _rxConsumed;
    private readonly Queue<EventEnvelope> _events = new();
    private bool _eventsEOF;
    private Exception? _err;
    private volatile bool _done;
    private int _closeOnce;

    internal Stream(CancellationToken parent, Conn conn, uint id)
    {
        ID = id;
        _conn = conn;
        _cts = CancellationTokenSource.CreateLinkedTokenSource(parent);
    }

    /// <summary>The stream identifier.</summary>
    public uint ID { get; }

    /// <summary>The control connection that owns this stream.</summary>
    public Conn Conn => _conn;

    /// <summary>The negotiated maximum payload length per wire frame.</summary>
    public int MaxFrameBytes => _conn.MaxFrameBytes;

    /// <summary>Canceled when the stream or connection ends (Go: Context).</summary>
    public CancellationToken Context => _cts.Token;

    /// <summary>The transport's remote address, not one the RPC peer supplied.</summary>
    public string PeerAddr => _conn.Raw.RemoteAddr;

    /// <summary>The transport's network: "unix", "tcp", or "pipe" (Go: the PeerAddr type).</summary>
    public string PeerNetwork => _conn.Raw.Network;

    internal bool RespSent => Volatile.Read(ref _respSent) != 0;

    internal bool IsDone => _done;

    /// <summary>Close ends the local stream state and detaches it from its connection.</summary>
    public void Close()
    {
        if (Interlocked.Exchange(ref _closeOnce, 1) != 0)
        {
            return;
        }
        lock (_rxMu)
        {
            _err ??= ControlErrors.StreamClosed;
            _done = true;
            Monitor.PulseAll(_rxMu);
        }
        lock (_sendMu)
        {
            Monitor.PulseAll(_sendMu);
        }
        lock (_respMu)
        {
            Monitor.PulseAll(_respMu);
        }
        _cts.Cancel();
        _conn.RemoveStream(ID);
    }

    /// <summary>Cancel sends CANCEL to the peer with an optional error and closes the stream.</summary>
    public void Cancel(Exception? err)
    {
        byte[]? payload = null;
        if (err is not null)
        {
            ProtoError pe = ControlErrors.As(err) ?? ProtoError.New(ErrorCode.Internal, err.Message);
            payload = ControlJson.Marshal(pe);
        }
        try
        {
            _conn.WriteFrame(new Frame { Type = FrameType.Cancel, StreamID = ID, Payload = payload });
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
        }
        Abort(err);
    }

    internal void Abort(Exception? err)
    {
        err ??= ControlErrors.StreamClosed;
        lock (_rxMu)
        {
            _err ??= err;
        }
        Close();
    }

    private Exception StreamErr()
    {
        lock (_rxMu)
        {
            return _err ?? ControlErrors.StreamClosed;
        }
    }

    internal void DeliverResponse(ResponseEnvelope env, bool endStream)
    {
        lock (_respMu)
        {
            if (!_respDelivered)
            {
                _respDelivered = true;
                _resp = env;
                Monitor.PulseAll(_respMu);
            }
        }
        if (endStream)
        {
            lock (_rxMu)
            {
                for (int i = 0; i < _queues.Length; i++)
                {
                    _queues[i].Eof = true;
                }
                _eventsEOF = true;
                Monitor.PulseAll(_rxMu);
            }
        }
    }

    internal void MarkChannelEOF(Channel ch)
    {
        if ((int)ch >= Conn.MaxChannelsPerStream)
        {
            return;
        }
        lock (_rxMu)
        {
            _queues[(int)ch].Eof = true;
            Monitor.PulseAll(_rxMu);
        }
    }

    internal Exception? DeliverData(Channel ch, ReadOnlyMemory<byte> payload, bool endStream)
    {
        lock (_rxMu)
        {
            if (_err is not null)
            {
                return null;
            }
            ref DataQueue q = ref _queues[(int)ch];
            if (payload.Length > 0)
            {
                if (_rxTotal + payload.Length > Conn.MaxStreamRXBuffer)
                {
                    return new RunscException("control: peer exceeded stream flow-control window");
                }
                if (q.Head.IsEmpty)
                {
                    q.Head = payload;
                }
                else
                {
                    (q.Chunks ??= new Queue<ReadOnlyMemory<byte>>()).Enqueue(payload);
                }
                q.Buffered += payload.Length;
                _rxTotal += payload.Length;
            }
            if (endStream)
            {
                q.Eof = true;
            }
            Monitor.PulseAll(_rxMu);
            return null;
        }
    }

    internal Exception? DeliverEvent(EventEnvelope env, bool endStream)
    {
        lock (_rxMu)
        {
            if (_err is not null)
            {
                return null;
            }
            if (_events.Count >= Conn.MaxBufferedEvents)
            {
                return new RunscException("control: stream event queue overflow");
            }
            _events.Enqueue(env);
            if (endStream)
            {
                _eventsEOF = true;
            }
            Monitor.PulseAll(_rxMu);
            return null;
        }
    }

    internal void MarkEventsEOF()
    {
        lock (_rxMu)
        {
            _eventsEOF = true;
            Monitor.PulseAll(_rxMu);
        }
    }

    internal void AddSendWindow(long delta)
    {
        lock (_sendMu)
        {
            _sendWindow += delta;
            Monitor.PulseAll(_sendMu);
        }
    }

    /// <summary>SendResponse sends a successful non-terminal response header for streaming RPCs.</summary>
    public void SendResponse(object? result) => SendResponseCore(result, FrameFlags.None);

    /// <summary>Reply sends a successful terminal response for unary RPCs.</summary>
    public void Reply(object? result) => SendResponseCore(result, FrameFlags.EndStream);

    private void SendResponseCore(object? result, FrameFlags flags)
    {
        byte[]? raw = null;
        if (result is not null)
        {
            try
            {
                raw = ControlJson.MarshalAny(result);
            }
            catch (RunscException e)
            {
                throw new RunscException("control: marshal response: " + e.Message, e);
            }
        }
        byte[] payload = ControlJson.Marshal(new ResponseEnvelope { OK = true, Result = raw });
        if (payload.Length > _conn.MaxFrameBytes)
        {
            throw ProtoException.New(ErrorCode.LimitExceeded, "response exceeds the negotiated frame size");
        }
        if (Interlocked.CompareExchange(ref _respSent, 1, 0) != 0)
        {
            return;
        }
        _conn.WriteFrame(new Frame { Type = FrameType.Response, Flags = flags, StreamID = ID, Payload = payload });
    }

    /// <summary>SendError sends a terminal error response if no response went out yet.</summary>
    public void SendError(Exception err)
    {
        if (Interlocked.CompareExchange(ref _respSent, 1, 0) != 0)
        {
            return;
        }
        ProtoError pe = ControlErrors.As(err) ?? ProtoError.New(ErrorCode.Internal, err.Message);
        _conn.WriteResponseEnvelope(ID, new ResponseEnvelope { OK = false, Error = pe }, FrameFlags.EndStream);
    }

    /// <summary>
    /// WaitResponse waits for the server's RESPONSE and decodes Result into
    /// out when out is non-null.
    /// </summary>
    public void WaitResponse(CancellationToken ctx, Specs.GoStruct? @out)
    {
        byte[]? result = WaitResponse(ctx);
        if (@out is not null && result is { Length: > 0 })
        {
            string? jerr = ControlJson.Unmarshal(result, @out);
            if (jerr is not null)
            {
                throw new RunscException("control: decode response result: " + jerr);
            }
        }
    }

    /// <summary>WaitResponse without decoding: returns the raw Result, or null.</summary>
    public byte[]? WaitResponse(CancellationToken ctx)
    {
        ResponseEnvelope? env;
        lock (_respMu)
        {
            while (true)
            {
                if (_resp is not null)
                {
                    env = _resp;
                    _resp = null;
                    break;
                }
                if (ctx.IsCancellationRequested || _done)
                {
                    env = null;
                    break;
                }
                Cond.Wait(_respMu, ctx);
            }
        }
        if (env is null)
        {
            if (!_done && ctx.IsCancellationRequested)
            {
                Cancel(ControlErrors.Canceled);
                throw ControlErrors.Wrap(ControlErrors.Canceled);
            }
            throw ControlErrors.Wrap(StreamErr());
        }
        if (!env.OK)
        {
            if (env.Error is not null)
            {
                throw env.Error.ToException();
            }
            throw ProtoException.New(ErrorCode.Internal, _done ? "request failed" : "request failed without error details");
        }
        return env.Result;
    }

    /// <summary>
    /// WriteData writes p to channel ch within flow-control credit, in chunks
    /// of at most the negotiated frame size. Cancellation stops later frames
    /// without splitting a committed one.
    /// </summary>
    public void WriteData(CancellationToken ctx, Channel ch, ReadOnlyMemory<byte> p, bool compress) => WriteDataCore(ctx, ch, p, compress);

    internal int WriteDataCore(CancellationToken ctx, Channel ch, ReadOnlyMemory<byte> p, bool compress)
    {
        if ((int)ch >= Conn.MaxChannelsPerStream)
        {
            throw new RunscException($"control: invalid data channel {(int)ch}");
        }
        int maxChunk = _conn.MaxFrameBytes;
        if (maxChunk <= 0)
        {
            maxChunk = ControlProtocol.DefaultMaxFrameBytes;
        }
        int written = 0;
        while (p.Length > 0)
        {
            int n = ConsumeSendWindow(ctx, p.Length, maxChunk);
            ReadOnlyMemory<byte> chunk = p[..n];
            p = p[n..];
            WriteDataFrame(ctx, new Frame
            {
                Type = FrameType.Data,
                Flags = compress ? FrameFlags.CompressedZstd : FrameFlags.None,
                Channel = ch,
                StreamID = ID,
                Payload = chunk,
            });
            written += n;
        }
        return written;
    }

    private void WriteDataFrame(CancellationToken ctx, Frame f)
    {
        lock (_conn.WriteMu)
        {
            // This check commits the frame. Cancellation after it must not split the frame.
            if (ctx.IsCancellationRequested)
            {
                AddSendWindow(f.Payload.Length);
                throw ControlErrors.Wrap(ControlErrors.Canceled);
            }
            _conn.WriteFrameLocked(f);
        }
    }

    private int ConsumeSendWindow(CancellationToken ctx, int want, int maxChunk)
    {
        lock (_sendMu)
        {
            while (true)
            {
                if (_sendWindow > 0)
                {
                    int n = Math.Min(want, maxChunk);
                    if (n > _sendWindow)
                    {
                        n = (int)_sendWindow;
                    }
                    _sendWindow -= n;
                    return n;
                }
                if (ctx.IsCancellationRequested)
                {
                    throw ControlErrors.Wrap(ControlErrors.Canceled);
                }
                if (_done)
                {
                    throw ControlErrors.Wrap(StreamErr());
                }
                Cond.Wait(_sendMu, ctx);
            }
        }
    }

    /// <summary>CloseChannel sends an empty DATA frame with END_STREAM on ch.</summary>
    public void CloseChannel(Channel ch)
    {
        if ((int)ch >= Conn.MaxChannelsPerStream)
        {
            throw new RunscException($"control: invalid data channel {(int)ch}");
        }
        lock (_sendMu)
        {
            if (_closedSend[(int)ch])
            {
                return;
            }
            _closedSend[(int)ch] = true;
        }
        _conn.WriteFrame(new Frame { Type = FrameType.Data, Flags = FrameFlags.EndStream, Channel = ch, StreamID = ID });
    }

    /// <summary>
    /// ReadData reads up to dst.Length bytes from channel ch. It returns 0
    /// (Go: io.EOF) once the peer half-closed ch and every queued byte was read.
    /// </summary>
    public int ReadData(CancellationToken ctx, Channel ch, Span<byte> dst)
    {
        if ((int)ch >= Conn.MaxChannelsPerStream)
        {
            throw new RunscException($"control: invalid data channel {(int)ch}");
        }
        if (dst.IsEmpty)
        {
            return 0;
        }
        uint refill = 0;
        int n;
        lock (_rxMu)
        {
            while (true)
            {
                ref DataQueue q = ref _queues[(int)ch];
                if (q.HasData)
                {
                    n = Math.Min(dst.Length, q.Head.Length);
                    q.Head.Span[..n].CopyTo(dst);
                    q.Head = n == q.Head.Length ? (q.Chunks is { Count: > 0 } c ? c.Dequeue() : default) : q.Head[n..];
                    q.Buffered -= n;
                    _rxTotal -= n;
                    _rxConsumed += n;
                    if (_rxConsumed >= ControlProtocol.WindowRefillThreshold)
                    {
                        refill = (uint)_rxConsumed;
                        _rxConsumed = 0;
                    }
                    break;
                }
                if (q.Eof)
                {
                    if (_err is not null && !RunscException.Is(_err, ControlErrors.StreamClosed))
                    {
                        throw ControlErrors.Wrap(_err);
                    }
                    return 0;
                }
                if (_err is not null)
                {
                    throw ControlErrors.Wrap(_err);
                }
                if (ctx.IsCancellationRequested)
                {
                    throw ControlErrors.Wrap(ControlErrors.Canceled);
                }
                Cond.Wait(_rxMu, ctx);
            }
        }
        if (refill > 0)
        {
            SendWindowUpdate(refill);
        }
        return n;
    }

    private void SendWindowUpdate(uint delta)
    {
        byte[] payload = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(payload, delta);
        try
        {
            _conn.WriteFrame(new Frame { Type = FrameType.WindowUpdate, StreamID = ID, Payload = payload });
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
        }
    }

    /// <summary>SendEvent sends one typed JSON event frame.</summary>
    public void SendEvent(CancellationToken ctx, string eventType, object? data) => SendEventCore(ctx, eventType, data, FrameFlags.None);

    /// <summary>SendFinalEvent sends one typed JSON event frame with END_STREAM.</summary>
    public void SendFinalEvent(CancellationToken ctx, string eventType, object? data) => SendEventCore(ctx, eventType, data, FrameFlags.EndStream);

    private void SendEventCore(CancellationToken ctx, string eventType, object? data, FrameFlags flags)
    {
        if (ctx.IsCancellationRequested)
        {
            throw ControlErrors.Wrap(ControlErrors.Canceled);
        }
        if (_done)
        {
            throw ControlErrors.Wrap(StreamErr());
        }
        byte[]? raw = null;
        if (data is not null)
        {
            try
            {
                raw = ControlJson.MarshalAny(data);
            }
            catch (RunscException e)
            {
                throw new RunscException($"control: marshal event {GoText.Quote(eventType)}: {e.Message}", e);
            }
        }
        byte[] payload = ControlJson.Marshal(new EventEnvelope { Type = eventType, Data = raw });
        _conn.WriteFrame(new Frame { Type = FrameType.Event, Flags = flags, StreamID = ID, Payload = payload });
    }

    /// <summary>CloseEvents sends an empty EVENT frame with END_STREAM, so RecvEvent ends.</summary>
    public void CloseEvents() =>
        _conn.WriteFrame(new Frame { Type = FrameType.Event, Flags = FrameFlags.EndStream, StreamID = ID });

    /// <summary>RecvEvent waits for the next event; null (Go: io.EOF) once events end.</summary>
    public EventEnvelope? RecvEvent(CancellationToken ctx)
    {
        lock (_rxMu)
        {
            while (true)
            {
                if (_events.Count > 0)
                {
                    return _events.Dequeue();
                }
                if (_eventsEOF)
                {
                    if (_err is not null && !RunscException.Is(_err, ControlErrors.StreamClosed))
                    {
                        throw ControlErrors.Wrap(_err);
                    }
                    return null;
                }
                if (_err is not null)
                {
                    throw ControlErrors.Wrap(_err);
                }
                if (ctx.IsCancellationRequested)
                {
                    throw ControlErrors.Wrap(ControlErrors.Canceled);
                }
                Cond.Wait(_rxMu, ctx);
            }
        }
    }

    /// <summary>ChannelReader adapts ReadData on one channel to a stream.</summary>
    public IoStream ChannelReader(CancellationToken ctx, Channel ch) => new ChannelStream(this, ctx, ch, false, reading: true);

    /// <summary>ChannelWriter adapts WriteData and CloseChannel on one channel to a stream.</summary>
    public IoStream ChannelWriter(CancellationToken ctx, Channel ch, bool compress) => new ChannelStream(this, ctx, ch, compress, reading: false);

    private sealed class ChannelStream(Stream s, CancellationToken ctx, Channel ch, bool compress, bool reading) : IoStream
    {
        public override bool CanRead => reading;

        public override bool CanWrite => !reading;

        public override bool CanSeek => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(Span<byte> buffer) => s.ReadData(ctx, ch, buffer);

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer) => s.WriteDataCore(ctx, ch, buffer.ToArray(), compress);

        public override void Write(byte[] buffer, int offset, int count) => s.WriteDataCore(ctx, ch, buffer.AsMemory(offset, count), compress);

        protected override void Dispose(bool disposing)
        {
            if (disposing && !reading)
            {
                s.CloseChannel(ch);
            }
            base.Dispose(disposing);
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
