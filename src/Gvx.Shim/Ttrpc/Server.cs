// Port of the unary subset of github.com/containerd/ttrpc v1.2.7 (channel.go,
// server.go, services.go, request.proto) that pkg/shim/v1/taskserver uses.
//
// Framing: a 10-byte big-endian header (length, stream id, type, flags) and
// a protobuf payload. Requests carry ttrpc.Request; replies carry
// ttrpc.Response with a google.rpc.Status. Streaming methods are not ported.

using System.Buffers;
using System.Buffers.Binary;
using System.Net.Sockets;
using Google.Protobuf;
using Grpc.Core;
using Gvx.Errors;

namespace Gvx.Shim.Ttrpc;

/// <summary>Per-call context for a unary method.</summary>
/// <param name="FullMethod">"/service/method".</param>
/// <param name="Metadata">Request metadata as key and value pairs, in wire order.</param>
/// <param name="CancellationToken">Canceled when the request timeout expires or the server shuts down.</param>
public sealed record CallContext(string FullMethod, IReadOnlyList<KeyValuePair<string, string>> Metadata, CancellationToken CancellationToken);

/// <summary>
/// A unary method (Go: ttrpc.Method). It decodes payload, runs, and returns
/// the reply. Returning null fails the call, as in Go. Throw
/// <see cref="RpcException"/> to choose a status code.
/// </summary>
public delegate IMessage? Method(ReadOnlyMemory<byte> payload, CallContext ctx);

/// <summary>Thrown by a method to return a Go sentinel error (io.EOF and friends).</summary>
public sealed class GoErrorException(GoError error) : Exception(error.Message)
{
    public GoError Error { get; } = error;
}

/// <summary>A ttrpc server for unary methods (Go: ttrpc.Server).</summary>
public sealed class Server : IDisposable
{
    internal const int MessageHeaderLength = 10;
    internal const int MessageLengthMax = 4 << 20;
    internal const byte MessageTypeRequest = 0x1;
    internal const byte MessageTypeResponse = 0x2;
    internal const byte MessageTypeData = 0x3;

    private readonly Lock _mu = new();
    private readonly Dictionary<string, IReadOnlyDictionary<string, Method>> _services = [];
    private readonly HashSet<Socket> _listeners = [];
    private readonly HashSet<Socket> _conns = [];
    private readonly CancellationTokenSource _done = new();

    /// <summary>Registers a service (Go: RegisterService). Throws on duplicates, as Go panics.</summary>
    public void RegisterService(string name, IReadOnlyDictionary<string, Method> methods)
    {
        lock (_mu)
        {
            if (!_services.TryAdd(name, methods))
            {
                throw new InvalidOperationException($"duplicate service {name} registered");
            }
        }
    }

    /// <summary>
    /// Accepts connections on listener until Shutdown (Go: Serve). The server
    /// owns the listener and closes it. Throws ObjectDisposedException with
    /// "ttrpc: server closed" after Shutdown.
    /// </summary>
    public void Serve(Socket listener)
    {
        lock (_mu)
        {
            if (_done.IsCancellationRequested)
            {
                listener.Dispose();
                throw new ObjectDisposedException(null, "ttrpc: server closed");
            }
            _listeners.Add(listener);
        }
        try
        {
            while (true)
            {
                Socket conn;
                try
                {
                    conn = listener.Accept();
                }
                catch (Exception) when (_done.IsCancellationRequested)
                {
                    throw new ObjectDisposedException(null, "ttrpc: server closed");
                }
                lock (_mu)
                {
                    if (_done.IsCancellationRequested)
                    {
                        conn.Dispose();
                        continue;
                    }
                    _conns.Add(conn);
                }
                var t = new Thread(() => RunConn(conn)) { IsBackground = true, Name = "ttrpc-conn" };
                t.Start();
            }
        }
        finally
        {
            lock (_mu)
            {
                _listeners.Remove(listener);
            }
            listener.Dispose();
        }
    }

    /// <summary>Stops accepting, closes listeners and connections (Go: Shutdown, without the idle wait).</summary>
    public void Shutdown()
    {
        Socket[] ls, cs;
        lock (_mu)
        {
            _done.Cancel();
            ls = [.. _listeners];
            cs = [.. _conns];
        }
        foreach (var l in ls)
        {
            l.Dispose();
        }
        foreach (var c in cs)
        {
            try
            {
                c.Shutdown(SocketShutdown.Both);
            }
            catch (SocketException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    public void Dispose() => Shutdown();

    private sealed class Conn(Socket socket)
    {
        public readonly Socket Socket = socket;
        public readonly Lock WriteMu = new();
        public readonly byte[] Header = new byte[MessageHeaderLength];

        public void Send(uint streamID, byte type, byte flags, ReadOnlySpan<byte> p)
        {
            lock (WriteMu)
            {
                Span<byte> h = stackalloc byte[MessageHeaderLength];
                BinaryPrimitives.WriteUInt32BigEndian(h, (uint)p.Length);
                BinaryPrimitives.WriteUInt32BigEndian(h[4..], streamID);
                h[8] = type;
                h[9] = flags;
                SendAll(h);
                SendAll(p);
            }
        }

        private void SendAll(ReadOnlySpan<byte> p)
        {
            while (!p.IsEmpty)
            {
                p = p[Socket.Send(p)..];
            }
        }
    }

    private static bool ReadFull(Socket s, Span<byte> p)
    {
        while (!p.IsEmpty)
        {
            int n = s.Receive(p);
            if (n == 0)
            {
                return false;
            }
            p = p[n..];
        }
        return true;
    }

    private void RunConn(Socket socket)
    {
        var c = new Conn(socket);
        uint lastStreamID = 0;
        try
        {
            while (true)
            {
                if (!ReadFull(socket, c.Header))
                {
                    return;
                }
                uint length = BinaryPrimitives.ReadUInt32BigEndian(c.Header);
                uint streamID = BinaryPrimitives.ReadUInt32BigEndian(c.Header.AsSpan(4));
                byte type = c.Header[8];
                byte flags = c.Header[9];
                if (length > MessageLengthMax)
                {
                    if (!Discard(socket, length))
                    {
                        return;
                    }
                    SendStatus(c, streamID, StatusCode.ResourceExhausted, $"message length {length} exceed maximum message size of {MessageLengthMax}");
                    continue;
                }
                byte[] p = length > 0 ? new byte[length] : [];
                if (!ReadFull(socket, p))
                {
                    return;
                }
                if (streamID % 2 != 1)
                {
                    SendStatus(c, streamID, StatusCode.InvalidArgument, "StreamID must be odd for client initiated streams");
                    continue;
                }
                if (type == MessageTypeData)
                {
                    // Go dereferences a missing stream handler here and panics.
                    // No streams exist in this port, so every data message is stale.
                    SendStatus(c, streamID, StatusCode.InvalidArgument, "StreamID is no longer active");
                    continue;
                }
                if (type != MessageTypeRequest)
                {
                    continue;
                }
                _ = flags;
                if (streamID <= lastStreamID)
                {
                    SendStatus(c, streamID, StatusCode.InvalidArgument, "StreamID cannot be re-used and must increment");
                    continue;
                }
                lastStreamID = streamID;
                Request req;
                try
                {
                    req = Request.Parse(p);
                }
                catch (InvalidProtocolBufferException e)
                {
                    SendStatus(c, streamID, StatusCode.InvalidArgument, $"unmarshal request error: {e.Message}");
                    continue;
                }
                Handle(c, streamID, req);
            }
        }
        catch (SocketException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        finally
        {
            lock (_mu)
            {
                _conns.Remove(socket);
            }
            socket.Dispose();
        }
    }

    private static bool Discard(Socket s, uint n)
    {
        byte[] buf = ArrayPool<byte>.Shared.Rent(64 << 10);
        try
        {
            while (n > 0)
            {
                int got = s.Receive(buf, 0, (int)Math.Min(n, (uint)buf.Length), SocketFlags.None);
                if (got == 0)
                {
                    return false;
                }
                n -= (uint)got;
            }
            return true;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    private void Handle(Conn c, uint streamID, Request req)
    {
        IReadOnlyDictionary<string, Method>? srv;
        lock (_mu)
        {
            _services.TryGetValue(req.Service, out srv);
        }
        if (srv is null)
        {
            SendStatus(c, streamID, StatusCode.Unimplemented, $"service {req.Service}");
            return;
        }
        if (!srv.TryGetValue(req.Method, out Method? method))
        {
            SendStatus(c, streamID, StatusCode.Unimplemented, $"method {req.Method}");
            return;
        }
        ThreadPool.UnsafeQueueUserWorkItem(_ =>
        {
            byte[]? payload = null;
            StatusCode code = StatusCode.OK;
            string message = "";
            CancellationTokenSource? timeout = null;
            try
            {
                CancellationToken ct = _done.Token;
                if (req.TimeoutNano != 0)
                {
                    timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    timeout.CancelAfter(TimeSpan.FromTicks(Math.Max(0, req.TimeoutNano / 100)));
                    ct = timeout.Token;
                }
                var ctx = new CallContext("/" + JoinPath(req.Service, req.Method), req.Metadata, ct);
                IMessage? resp = method(req.Payload, ctx);
                if (resp is null)
                {
                    code = StatusCode.Unknown;
                    message = "ttrpc: marshal called with nil";
                }
                else
                {
                    payload = resp.ToByteArray();
                }
            }
            catch (Exception e)
            {
                (code, message) = StatusOf(e);
            }
            finally
            {
                timeout?.Dispose();
            }
            try
            {
                c.Send(streamID, MessageTypeResponse, 0, EncodeResponse((int)code, message, payload));
            }
            catch (SocketException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }, null);
    }

    // path.Join(service, method) for the names ttrpc sees in practice.
    private static string JoinPath(string a, string b) =>
        a.Length == 0 ? b : b.Length == 0 ? a : a + "/" + b;

    private static void SendStatus(Conn c, uint streamID, StatusCode code, string message) =>
        c.Send(streamID, MessageTypeResponse, 0, EncodeResponse((int)code, message, null));

    /// <summary>Encodes ttrpc.Response{Status: {code, message}, Payload}, as protobuf-go does. Code 0 with no message means a nil status.</summary>
    internal static byte[] EncodeResponse(int code, string message, byte[]? payload)
    {
        int statusSize = (code != 0 ? 1 + CodedOutputStream.ComputeInt32Size(code) : 0) +
            (message.Length != 0 ? 1 + CodedOutputStream.ComputeStringSize(message) : 0);
        // A successful call has a nil status, which protobuf-go omits.
        bool hasStatus = code != 0 || message.Length != 0;
        int size = hasStatus ? 1 + CodedOutputStream.ComputeLengthSize(statusSize) + statusSize : 0;
        if (payload is { Length: > 0 })
        {
            size += 1 + CodedOutputStream.ComputeLengthSize(payload.Length) + payload.Length;
        }
        byte[] b = new byte[size];
        var o = new CodedOutputStream(b);
        if (hasStatus)
        {
            o.WriteTag(1, WireFormat.WireType.LengthDelimited);
            o.WriteLength(statusSize);
        }
        if (code != 0)
        {
            o.WriteTag(1, WireFormat.WireType.Varint);
            o.WriteInt32(code);
        }
        if (message.Length != 0)
        {
            o.WriteTag(2, WireFormat.WireType.LengthDelimited);
            o.WriteString(message);
        }
        if (payload is { Length: > 0 })
        {
            o.WriteTag(2, WireFormat.WireType.LengthDelimited);
            o.WriteBytes(Google.Protobuf.ByteString.CopyFrom(payload));
        }
        o.Flush();
        return b;
    }

    /// <summary>
    /// Maps an exception to a status (Go: status.FromError, then convertCode
    /// for plain errors).
    /// </summary>
    public static (StatusCode Code, string Message) StatusOf(Exception e) => e switch
    {
        RpcException r => (r.Status.StatusCode, r.Status.Detail),
        GoErrorException g when ReferenceEquals(g.Error, GoError.EOF) => (StatusCode.OutOfRange, e.Message),
        GoErrorException g when ReferenceEquals(g.Error, GoError.ErrUnexpectedEOF) || ReferenceEquals(g.Error, GoError.ErrShortWrite) =>
            (StatusCode.FailedPrecondition, e.Message),
        EndOfStreamException => (StatusCode.OutOfRange, e.Message),
        OperationCanceledException => (StatusCode.Cancelled, e.Message),
        TimeoutException => (StatusCode.DeadlineExceeded, e.Message),
        FileNotFoundException or DirectoryNotFoundException => (StatusCode.NotFound, e.Message),
        UnauthorizedAccessException => (StatusCode.PermissionDenied, e.Message),
        LinuxErrorException le => (CodeOfErrno(le.Errno), e.Message),
        IOException io when io.HResult is > 0 and < 0x10000 => (CodeOfErrno((Errno)(uint)io.HResult), e.Message),
        _ => (StatusCode.Unknown, e.Message),
    };

    // os.IsExist, os.IsNotExist, and os.IsPermission over a raw errno.
    private static StatusCode CodeOfErrno(Errno e) => e switch
    {
        Errno.EEXIST or Errno.ENOTEMPTY => StatusCode.AlreadyExists,
        Errno.ENOENT => StatusCode.NotFound,
        Errno.EACCES or Errno.EPERM => StatusCode.PermissionDenied,
        _ => StatusCode.Unknown,
    };
}

/// <summary>ttrpc.Request.</summary>
internal sealed class Request
{
    public string Service = "";
    public string Method = "";
    public ReadOnlyMemory<byte> Payload;
    public long TimeoutNano;
    public List<KeyValuePair<string, string>> Metadata = [];

    public static Request Parse(byte[] p)
    {
        var r = new Request();
        var input = new CodedInputStream(p);
        uint tag;
        while ((tag = input.ReadTag()) != 0)
        {
            switch (tag)
            {
                case 10: r.Service = input.ReadString(); break;
                case 18: r.Method = input.ReadString(); break;
                case 26: r.Payload = input.ReadBytes().Memory; break;
                case 32: r.TimeoutNano = input.ReadInt64(); break;
                case 42:
                {
                    var kv = input.ReadBytes();
                    var kin = new CodedInputStream(kv.ToByteArray());
                    string k = "", v = "";
                    uint t;
                    while ((t = kin.ReadTag()) != 0)
                    {
                        switch (t)
                        {
                            case 10: k = kin.ReadString(); break;
                            case 18: v = kin.ReadString(); break;
                            default: kin.SkipLastField(); break;
                        }
                    }
                    r.Metadata.Add(new(k, v));
                    break;
                }
                default: input.SkipLastField(); break;
            }
        }
        return r;
    }
}
