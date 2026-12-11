// Port of the unary client of github.com/containerd/ttrpc v1.2.7 (client.go,
// channel.go): one request at a time over a connection. Streaming calls and
// interceptors are not ported.

using System.Buffers.Binary;
using Google.Protobuf;
using Grpc.Core;

namespace Gvx.Shim.Ttrpc;

/// <summary>A ttrpc client (Go: ttrpc.Client). Calls are serialized.</summary>
public sealed class Client(IConnection conn) : IDisposable
{
    private readonly Lock _mu = new();
    private readonly byte[] _header = new byte[Server.MessageHeaderLength];
    private uint _nextStreamID = 1;
    private bool _closed;

    /// <summary>
    /// Calls service/method with req and returns the reply payload. Throws
    /// RpcException for a non-OK status, as Go returns a status error.
    /// timeoutNano is the remaining time of the caller's deadline, or 0.
    /// </summary>
    public byte[] Call(string service, string method, IMessage req, IReadOnlyList<KeyValuePair<string, string>> metadata, long timeoutNano = 0)
    {
        byte[] payload = EncodeRequest(service, method, req.ToByteArray(), timeoutNano, metadata);
        lock (_mu)
        {
            if (_closed)
            {
                throw new RpcException(new Status(StatusCode.Unavailable, "ttrpc: closed"));
            }
            uint id = _nextStreamID;
            _nextStreamID += 2;
            Span<byte> h = stackalloc byte[Server.MessageHeaderLength];
            BinaryPrimitives.WriteUInt32BigEndian(h, (uint)payload.Length);
            BinaryPrimitives.WriteUInt32BigEndian(h[4..], id);
            h[8] = Server.MessageTypeRequest;
            h[9] = 0;
            byte[] frame = new byte[h.Length + payload.Length];
            h.CopyTo(frame);
            payload.CopyTo(frame, h.Length);
            conn.Write(frame);
            while (true)
            {
                ReadFull(_header);
                uint length = BinaryPrimitives.ReadUInt32BigEndian(_header);
                uint streamID = BinaryPrimitives.ReadUInt32BigEndian(_header.AsSpan(4));
                if (length > Server.MessageLengthMax)
                {
                    throw new RpcException(new Status(StatusCode.ResourceExhausted, $"message length {length} exceed maximum message size of {Server.MessageLengthMax}"));
                }
                byte[] body = new byte[length];
                ReadFull(body);
                if (streamID != id || _header[8] != Server.MessageTypeResponse)
                {
                    continue;
                }
                return DecodeResponse(body);
            }
        }
    }

    /// <summary>Calls and parses the reply with parser.</summary>
    public T Call<T>(string service, string method, IMessage req, MessageParser<T> parser, IReadOnlyList<KeyValuePair<string, string>> metadata, long timeoutNano = 0)
        where T : IMessage<T> => parser.ParseFrom(Call(service, method, req, metadata, timeoutNano));

    private void ReadFull(Span<byte> p)
    {
        while (!p.IsEmpty)
        {
            int n = conn.Read(p);
            if (n <= 0)
            {
                // Go: the receive loop ends and pending calls fail with ErrClosed.
                throw new RpcException(new Status(StatusCode.Unavailable, "ttrpc: closed"));
            }
            p = p[n..];
        }
    }

    private static byte[] DecodeResponse(byte[] body)
    {
        var input = new CodedInputStream(body);
        int code = 0;
        string message = "";
        byte[] payload = [];
        uint tag;
        while ((tag = input.ReadTag()) != 0)
        {
            switch (tag)
            {
                case 10:
                {
                    var st = new CodedInputStream(input.ReadBytes().ToByteArray());
                    uint t;
                    while ((t = st.ReadTag()) != 0)
                    {
                        switch (t)
                        {
                            case 8: code = st.ReadInt32(); break;
                            case 18: message = st.ReadString(); break;
                            default: st.SkipLastField(); break;
                        }
                    }
                    break;
                }
                case 18: payload = input.ReadBytes().ToByteArray(); break;
                default: input.SkipLastField(); break;
            }
        }
        if (code != 0)
        {
            throw new RpcException(new Status((StatusCode)code, message));
        }
        return payload;
    }

    /// <summary>Encodes ttrpc.Request as protobuf-go does (fields in number order).</summary>
    internal static byte[] EncodeRequest(string service, string method, byte[] payload, long timeoutNano, IReadOnlyList<KeyValuePair<string, string>> metadata)
    {
        var ms = new MemoryStream();
        var o = new CodedOutputStream(ms);
        if (service.Length != 0)
        {
            o.WriteTag(1, WireFormat.WireType.LengthDelimited);
            o.WriteString(service);
        }
        if (method.Length != 0)
        {
            o.WriteTag(2, WireFormat.WireType.LengthDelimited);
            o.WriteString(method);
        }
        if (payload.Length != 0)
        {
            o.WriteTag(3, WireFormat.WireType.LengthDelimited);
            o.WriteBytes(Google.Protobuf.ByteString.CopyFrom(payload));
        }
        if (timeoutNano != 0)
        {
            o.WriteTag(4, WireFormat.WireType.Varint);
            o.WriteInt64(timeoutNano);
        }
        foreach ((string k, string v) in metadata)
        {
            int size = (k.Length != 0 ? 1 + CodedOutputStream.ComputeStringSize(k) : 0) + (v.Length != 0 ? 1 + CodedOutputStream.ComputeStringSize(v) : 0);
            o.WriteTag(5, WireFormat.WireType.LengthDelimited);
            o.WriteLength(size);
            if (k.Length != 0)
            {
                o.WriteTag(1, WireFormat.WireType.LengthDelimited);
                o.WriteString(k);
            }
            if (v.Length != 0)
            {
                o.WriteTag(2, WireFormat.WireType.LengthDelimited);
                o.WriteString(v);
            }
        }
        o.Flush();
        return ms.ToArray();
    }

    /// <summary>Closes the connection (Go: Close).</summary>
    public void Dispose()
    {
        _closed = true;
        conn.Close();
    }
}
