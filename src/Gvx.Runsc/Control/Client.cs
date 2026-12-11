// Ports pkg/gvx/control/client.go: dialing, the HELLO handshake, and RPC
// calls over the multiplexed connection.

using System.Net.Sockets;
using Gvx.Runsc;
using Gvx.Specs;

namespace Gvx.GvxControl;

/// <summary>Configures Dial.</summary>
public sealed class DialOptions
{
    public string Endpoint = "";
    public string Token = "";
    public string TokenFile = "";
    public string ClientName = "";

    /// <summary>Handshake timeout in nanoseconds; zero or less means 10 seconds.</summary>
    public long HandshakeTimeout;
}

/// <summary>
/// A connected control client (Go: control.Client). The name avoids the
/// Gvx.Control.Client namespace of pkg/control/client.
/// </summary>
public sealed class ControlClient
{
    private readonly Conn _conn;
    private readonly List<string>? _capabilities;
    private readonly List<string>? _features;

    private ControlClient(Conn conn, string sandboxID, List<string>? caps, List<string>? features, int maxFrame, string network)
    {
        _conn = conn;
        SandboxID = sandboxID;
        _capabilities = caps;
        _features = features;
        MaxFrameBytes = maxFrame;
        Network = network;
    }

    /// <summary>
    /// Dial connects to a control endpoint and completes the HELLO handshake.
    /// Without a token it reads the endpoint's token file.
    /// </summary>
    public static ControlClient Dial(CancellationToken ctx, DialOptions opts)
    {
        (string network, string address) = Endpoint.ParseEndpoint(opts.Endpoint);
        NetConn nc;
        try
        {
            nc = Endpoint.DialSocket(network, address, ctx);
        }
        catch (RunscException e)
        {
            throw new RunscException($"connect control socket {network}://{address}: {e.Message}", e);
        }
        string token = opts.Token;
        if (token.Length == 0)
        {
            try
            {
                token = Endpoint.ReadToken(network, address, opts.TokenFile);
                // Listen writes the per-run token file right after binding. A
                // client that dials a fresh TCP endpoint in that window retries
                // briefly before it sends an empty token.
                if (token.Length == 0 && opts.TokenFile.Length == 0 && Endpoint.TokenRequired(network))
                {
                    DateTime waitEnd = DateTime.UtcNow.AddMilliseconds(250);
                    while (token.Length == 0 && DateTime.UtcNow < waitEnd)
                    {
                        if (ctx.WaitHandle.WaitOne(15))
                        {
                            throw ControlErrors.Wrap(ControlErrors.Canceled);
                        }
                        token = Endpoint.ReadToken(network, address, "");
                    }
                }
            }
            catch
            {
                nc.Close();
                throw;
            }
        }
        var o = new DialOptions { Endpoint = opts.Endpoint, Token = token, TokenFile = opts.TokenFile, ClientName = opts.ClientName, HandshakeTimeout = opts.HandshakeTimeout };
        return DialEstablished(ctx, nc, network, address, o, null);
    }

    /// <summary>DialConn completes the handshake over an established connection.</summary>
    public static ControlClient DialConn(CancellationToken ctx, NetConn nc, DialOptions opts, DateTime? ctxDeadlineUtc = null) =>
        DialEstablished(ctx, nc, "pipe", "pipe", opts, ctxDeadlineUtc);

    private static ControlClient DialEstablished(CancellationToken ctx, NetConn nc, string network, string address, DialOptions opts, DateTime? ctxDeadlineUtc)
    {
        long timeout = opts.HandshakeTimeout;
        if (timeout <= 0)
        {
            timeout = 10_000_000_000;
        }
        DateTime deadline = DateTime.UtcNow.AddTicks(timeout / 100);
        if (ctxDeadlineUtc is { } dl && dl < deadline)
        {
            deadline = dl;
        }
        nc.SetDeadline(deadline);
        using CancellationTokenRegistration reg = ctx.UnsafeRegister(static c => ((NetConn)c!).SetDeadline(DateTime.UtcNow), nc);
        try
        {
            nc.Write("GVX2"u8);
        }
        catch (RunscException e)
        {
            nc.Close();
            throw new RunscException("write control preface: " + e.Message, e);
        }
        var helloReq = new HelloRequest
        {
            Version = ControlProtocol.ProtocolVersion,
            Token = opts.Token,
            Client = opts.ClientName,
            Features = ["zstd", "scm_rights", ControlProtocol.FeatureNetQoS],
        };
        try
        {
            ControlProtocol.WriteFrame(nc, new Frame { Type = FrameType.Hello, Payload = ControlJson.Marshal(helloReq) }, ControlProtocol.HandshakeMaxFrameBytes);
        }
        catch (RunscException e)
        {
            nc.Close();
            throw new RunscException("write control hello: " + e.Message, e);
        }
        Frame respFrame;
        try
        {
            respFrame = ControlProtocol.ReadFrame(nc, ControlProtocol.HandshakeMaxFrameBytes);
        }
        catch (RunscException e)
        {
            nc.Close();
            throw new RunscException("read control hello response: " + e.Message, e);
        }
        if (respFrame.Type != FrameType.Hello || respFrame.StreamID != 0)
        {
            nc.Close();
            throw new RunscException($"unexpected control hello frame type 0x{(byte)respFrame.Type:x2}");
        }
        var helloResp = new HelloResponse();
        string? jerr = ControlJson.Unmarshal(respFrame.Payload.Span, helloResp);
        if (jerr is not null)
        {
            nc.Close();
            throw new RunscException("decode control hello response: " + jerr);
        }
        if (!helloResp.OK)
        {
            nc.Close();
            if (helloResp.Error is not null)
            {
                throw helloResp.Error.ToException();
            }
            throw ProtoException.New(ErrorCode.Unauthorized, "control handshake rejected");
        }
        nc.SetDeadline(null);
        int maxFrame = (int)Math.Clamp(helloResp.MaxFrameBytes, int.MinValue, int.MaxValue);
        if (helloResp.MaxFrameBytes <= 0 || helloResp.MaxFrameBytes > ControlProtocol.AbsoluteMaxFrameBytes)
        {
            maxFrame = ControlProtocol.DefaultMaxFrameBytes;
        }
        var c = new Conn(nc, null, maxFrame, false, false, null);
        c.StartReadLoop();
        return new ControlClient(c, helloResp.SandboxID, helloResp.Capabilities, helloResp.Features, maxFrame, network);
    }

    /// <summary>The sandbox ID from HELLO.</summary>
    public string SandboxID { get; }

    /// <summary>A copy of the negotiated capabilities.</summary>
    public List<string>? Capabilities => _capabilities is null ? null : [.. _capabilities];

    /// <summary>The transport network ("unix", "tcp", or "pipe").</summary>
    public string Network { get; }

    /// <summary>The negotiated maximum frame payload.</summary>
    public int MaxFrameBytes { get; }

    /// <summary>The underlying connection.</summary>
    public Conn Conn => _conn;

    /// <summary>Canceled when the connection ends.</summary>
    public CancellationToken Done => _conn.Done;

    public bool HasCapability(string capName) => _capabilities?.Contains(capName) ?? false;

    public bool HasFeature(string feature) => _features?.Contains(feature) ?? false;

    /// <summary>Ping round-trips a wire-level PING.</summary>
    public void Ping(CancellationToken ctx) => _conn.Ping(ctx);

    public void Close() => _conn.Close();

    /// <summary>
    /// OpenStream sends a REQUEST and returns its stream. params is a struct,
    /// raw JSON bytes, or null.
    /// </summary>
    public Stream OpenStream(CancellationToken ctx, string method, object? @params, params int[] fds)
    {
        byte[]? rawParams = null;
        if (@params is not null)
        {
            try
            {
                rawParams = ControlJson.MarshalAny(@params);
            }
            catch (RunscException e)
            {
                throw new RunscException($"control: marshal params for {GoText.Quote(method)}: {e.Message}", e);
            }
        }
        if (method == Method.ResourceUpdate && rawParams is { Length: > 0 } && !HasFeature(ControlProtocol.FeatureNetQoS))
        {
            var update = new ResourceUpdateRequest();
            string? jerr = ControlJson.Unmarshal(rawParams, update);
            if (jerr is not null)
            {
                throw ProtoException.New(ErrorCode.InvalidArgument, "invalid resource.update params: " + jerr);
            }
            if (update.NetTXBPS is not null || update.NetRXBPS is not null)
            {
                throw ProtoException.New(ErrorCode.Unsupported, "control server does not support NAT bandwidth updates");
            }
        }
        byte[] payload = ControlJson.Marshal(new RequestEnvelope { Method = method, Params = rawParams });
        Stream stream = _conn.AllocStream(ctx);
        try
        {
            _conn.WriteFrame(new Frame { Type = FrameType.Request, StreamID = stream.ID, Payload = payload, FDs = fds.Length == 0 ? null : fds });
        }
        catch
        {
            stream.Close();
            throw;
        }
        return stream;
    }

    /// <summary>Call runs a unary RPC and decodes its result into @out.</summary>
    public void Call(CancellationToken ctx, string method, object? @params, GoStruct? @out, params int[] fds)
    {
        Stream stream = OpenStream(ctx, method, @params, fds);
        try
        {
            stream.WaitResponse(ctx, @out);
        }
        finally
        {
            stream.Close();
        }
    }

    internal static Socket NewSocket(string network) => network == "unix"
        ? new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified)
        : new Socket(SocketType.Stream, ProtocolType.Tcp);
}
