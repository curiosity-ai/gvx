// Ports pkg/gvx/control/server.go: the control socket server with
// authentication, capability filtering, connection limits, graceful
// shutdown, and the legacy v1 JSON checkpoint request.

using System.Text;
using Gvx.Runsc;
using Gvx.Specs;

namespace Gvx.GvxControl;

/// <summary>Serves RPC streams (Go: Handler).</summary>
public interface IHandler
{
    /// <summary>
    /// Serves one v2 RPC stream. Ownership of fds transfers to the handler,
    /// which must close every descriptor. Throw to fail the RPC.
    /// </summary>
    void HandleStream(CancellationToken ctx, Stream stream, RequestEnvelope req, int[]? fds);

    /// <summary>Serves a v1 single-JSON checkpoint request. Throw to fail it.</summary>
    void HandleLegacyCheckpoint(CancellationToken ctx, LegacyCheckpointRequest req);
}

/// <summary>Configures a control server.</summary>
public sealed class ServerConfig
{
    public string SandboxID = "";
    public string Token = "";
    public List<string>? Capabilities;
    public List<string>? Features;
    public bool AllowFDs;
    public int MaxConnections;
    public int MaxFrameBytes;

    /// <summary>Handshake timeout in nanoseconds; zero or less means 10 seconds.</summary>
    public long HandshakeTimeout;

    public IHandler? Handler;
}

/// <summary>Serves the gvx-ctrl/2 protocol on one listener (Go: Server).</summary>
public sealed class Server
{
    private readonly ServerConfig _cfg;
    private readonly NetListener? _listener;
    private readonly SemaphoreSlim _sem;
    private readonly Lock _mu = new();
    private readonly HashSet<Conn> _conns = [];
    private readonly HashSet<NetConn> _rawConn = [];
    private bool _closed;
    private readonly WaitGroup _wg = new();

    /// <summary>NewServer.</summary>
    public Server(NetListener ln, ServerConfig cfg)
        : this(cfg)
    {
        _listener = ln;
    }

    /// <summary>A server without a listener, for ServeConnection (Go: a listener that yields one connection).</summary>
    public Server(ServerConfig cfg)
    {
        if (cfg.MaxConnections <= 0)
        {
            cfg.MaxConnections = 64;
        }
        if (cfg.MaxFrameBytes <= 0 || cfg.MaxFrameBytes > ControlProtocol.AbsoluteMaxFrameBytes)
        {
            cfg.MaxFrameBytes = ControlProtocol.DefaultMaxFrameBytes;
        }
        if (cfg.HandshakeTimeout <= 0)
        {
            cfg.HandshakeTimeout = 10_000_000_000;
        }
        _cfg = cfg;
        _sem = new SemaphoreSlim(cfg.MaxConnections, cfg.MaxConnections);
    }

    /// <summary>Whether the host OS can pass descriptors on control sockets (Go: supportsControlFDs).</summary>
    internal static bool SupportsControlFDs(string goos) => goos is "linux" or "android" or "darwin";

    /// <summary>The running host as Go's runtime.GOOS.</summary>
    internal static string HostGoos =>
        OperatingSystem.IsWindows() ? "windows" : OperatingSystem.IsMacOS() ? "darwin" : OperatingSystem.IsAndroid() ? "android" : "linux";

    /// <summary>
    /// Serve accepts connections until ctx ends or Shutdown runs; both
    /// return normally. Other accept failures throw.
    /// </summary>
    public void Serve(CancellationToken ctx)
    {
        NetListener listener = _listener ?? throw new InvalidOperationException("control: server has no listener");
        using CancellationTokenRegistration reg = ctx.UnsafeRegister(static l => ((NetListener)l!).Close(), listener);
        while (true)
        {
            NetConn conn;
            try
            {
                conn = listener.Accept();
            }
            catch (RunscException)
            {
                bool closed;
                lock (_mu)
                {
                    closed = _closed;
                }
                if (closed || ctx.IsCancellationRequested || listener.Closed)
                {
                    return;
                }
                throw;
            }
            if (!_sem.Wait(0))
            {
                conn.Close();
                continue;
            }
            lock (_mu)
            {
                if (_closed)
                {
                    _sem.Release();
                    conn.Close();
                    return;
                }
                _rawConn.Add(conn);
                _wg.Add(1);
            }
            var t = new Thread(() =>
            {
                try
                {
                    ServeConn(ctx, conn);
                }
                finally
                {
                    lock (_mu)
                    {
                        _rawConn.Remove(conn);
                    }
                    _sem.Release();
                    _wg.Done();
                }
            })
            { IsBackground = true, Name = "gvx-ctrl-conn" };
            t.Start();
        }
    }

    /// <summary>Serves one established connection until it ends (rungvx's unix-forward helper).</summary>
    public void ServeConnection(CancellationToken ctx, NetConn conn) => ServeConn(ctx, conn);

    /// <summary>
    /// Shutdown stops accepting, sends GOAWAY to every connection, and waits
    /// for them to drain until ctx ends; then it closes them and throws the
    /// context error.
    /// </summary>
    public void Shutdown(CancellationToken ctx)
    {
        List<Conn> conns;
        List<NetConn> raws;
        lock (_mu)
        {
            _closed = true;
            conns = [.. _conns];
            raws = [.. _rawConn];
        }
        _listener?.Close();
        foreach (Conn c in conns)
        {
            try
            {
                c.SendGoAway("sandbox exiting");
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
            }
            if (c.ActiveStreams() == 0)
            {
                c.Close();
            }
        }
        // Close connections still stuck in the pre-auth handshake immediately.
        foreach (NetConn rc in raws)
        {
            rc.SetDeadline(DateTime.UtcNow);
        }
        if (_wg.Wait(ctx))
        {
            return;
        }
        foreach (Conn c in conns)
        {
            c.Close();
        }
        foreach (NetConn rc in raws)
        {
            rc.Close();
        }
        _wg.Wait();
        throw ControlErrors.Wrap(ControlErrors.Canceled);
    }

    /// <summary>Close shuts down with a two-second grace period.</summary>
    public void Close()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        try
        {
            Shutdown(cts.Token);
        }
        catch (RunscException e) when (ControlErrors.Is(e, ControlErrors.Canceled))
        {
            throw new RunscException("context deadline exceeded");
        }
    }

    private void ServeConn(CancellationToken ctx, NetConn nc)
    {
        try
        {
            Scm.VerifyPeerCredentials(nc);
        }
        catch (RunscException)
        {
            nc.Close();
            return;
        }
        nc.SetDeadline(DateTime.UtcNow.AddTicks(_cfg.HandshakeTimeout / 100));
        // bufio.NewReaderSize(nc, 4096): the first read fills up to 4096 bytes.
        byte[] buf = new byte[4096];
        int have;
        try
        {
            have = nc.Read(buf);
        }
        catch (RunscException)
        {
            nc.Close();
            return;
        }
        if (have <= 0)
        {
            nc.Close();
            return;
        }
        if (buf[0] == '{')
        {
            ServeLegacyV1(ctx, nc, buf, have);
            return;
        }
        if (buf[0] != ControlProtocol.Preface[0])
        {
            nc.Close();
            return;
        }
        // io.ReadFull of the magic through the buffered reader.
        try
        {
            while (have < 4)
            {
                int n = nc.Read(buf.AsSpan(have));
                if (n <= 0)
                {
                    nc.Close();
                    return;
                }
                have += n;
            }
        }
        catch (RunscException)
        {
            nc.Close();
            return;
        }
        if (Encoding.ASCII.GetString(buf, 0, 4) != ControlProtocol.Preface)
        {
            nc.Close();
            return;
        }
        // Keep extra buffered bytes, so later direct reads stay aligned for SCM_RIGHTS.
        byte[]? prefix = have > 4 ? buf.AsSpan(4, have - 4).ToArray() : null;
        var pr = new PrefixReader(prefix, nc);

        Frame helloFrame;
        try
        {
            helloFrame = ControlProtocol.ReadFrame(pr, ControlProtocol.HandshakeMaxFrameBytes);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            nc.Close();
            return;
        }
        if (helloFrame.Type != FrameType.Hello || helloFrame.StreamID != 0)
        {
            nc.Close();
            return;
        }
        var helloReq = new HelloRequest();
        if (ControlJson.Unmarshal(helloFrame.Payload.Span, helloReq) is not null)
        {
            WriteHelloFailure(nc, ProtoError.New(ErrorCode.InvalidArgument, "invalid hello payload"));
            nc.Close();
            return;
        }
        if (helloReq.Version != ControlProtocol.ProtocolVersion)
        {
            WriteHelloFailure(nc, ProtoError.New(ErrorCode.Unsupported, $"unsupported control protocol version {helloReq.Version} (want {ControlProtocol.ProtocolVersion})"));
            nc.Close();
            return;
        }
        if (!Endpoint.TokenMatches(_cfg.Token, helloReq.Token))
        {
            WriteHelloFailure(nc, ProtoError.New(ErrorCode.Unauthorized, "unauthorized control token"));
            nc.Close();
            return;
        }

        bool allowFDs = _cfg.AllowFDs && nc.IsUnix && SupportsControlFDs(HostGoos);
        var features = new List<string> { "zstd" };
        if (allowFDs)
        {
            features.Add("scm_rights");
        }
        features.AddRange(_cfg.Features ?? []);
        var helloResp = new HelloResponse
        {
            OK = true,
            Version = ControlProtocol.ProtocolVersion,
            SandboxID = _cfg.SandboxID,
            MaxFrameBytes = _cfg.MaxFrameBytes,
            Capabilities = _cfg.Capabilities,
            Features = features,
        };
        try
        {
            ControlProtocol.WriteFrame(nc, new Frame { Type = FrameType.Hello, Payload = ControlJson.Marshal(helloResp) }, _cfg.MaxFrameBytes);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            nc.Close();
            return;
        }

        // Clear the handshake deadline once authenticated.
        nc.SetDeadline(null);

        Conn? c = null;
        c = new Conn(nc, pr.Remaining, _cfg.MaxFrameBytes, true, allowFDs, req =>
        {
            c!.InFlight.Add(1);
            var t = new Thread(() =>
            {
                try
                {
                    DispatchStream(ctx, req);
                }
                finally
                {
                    c.InFlight.Done();
                }
            })
            { IsBackground = true, Name = "gvx-ctrl-rpc" };
            t.Start();
        });

        lock (_mu)
        {
            _rawConn.Remove(nc);
            if (_closed)
            {
                c.Close();
                return;
            }
            _conns.Add(c);
        }
        try
        {
            c.StartReadLoop();
            c.Done.WaitHandle.WaitOne();
            c.InFlight.Wait();
        }
        finally
        {
            lock (_mu)
            {
                _conns.Remove(c);
            }
        }
    }

    private static void WriteHelloFailure(NetConn nc, ProtoError pe)
    {
        byte[] payload = ControlJson.Marshal(new HelloResponse { OK = false, Version = ControlProtocol.ProtocolVersion, Error = pe });
        try
        {
            ControlProtocol.WriteFrame(nc, new Frame { Type = FrameType.Hello, Payload = payload }, ControlProtocol.HandshakeMaxFrameBytes);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
        }
    }

    private void DispatchStream(CancellationToken serverCtx, IncomingRequest req)
    {
        Stream stream = req.Stream;
        try
        {
            if (!ControlProtocol.MethodAllowed(req.Env.Method, _cfg.Capabilities))
            {
                Scm.CloseFDs(req.Fds);
                TrySendError(stream, ProtoException.New(ErrorCode.ForbiddenByPolicy, $"method {GoText.Quote(req.Env.Method)} is disabled by sandbox policy"));
                return;
            }
            if (_cfg.Handler is null)
            {
                Scm.CloseFDs(req.Fds);
                TrySendError(stream, ProtoException.New(ErrorCode.Internal, "control handler not configured"));
                return;
            }
            using var hctx = CancellationTokenSource.CreateLinkedTokenSource(serverCtx, stream.Context);
            try
            {
                _cfg.Handler.HandleStream(hctx.Token, stream, req.Env, req.Fds);
            }
            catch (Exception err) when (err is not OutOfMemoryException)
            {
                if (!stream.RespSent)
                {
                    TrySendError(stream, err);
                }
                else
                {
                    stream.Cancel(err);
                }
                return;
            }
            if (!stream.RespSent)
            {
                try
                {
                    stream.Reply(null);
                }
                catch (Exception e) when (e is RunscException or IOException)
                {
                }
            }
        }
        finally
        {
            stream.Close();
        }
    }

    private static void TrySendError(Stream s, Exception err)
    {
        try
        {
            s.SendError(err);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
        }
    }

    private void ServeLegacyV1(CancellationToken ctx, NetConn nc, byte[] buf, int have)
    {
        try
        {
            void WriteResp(bool ok, string msg)
            {
                byte[] b = ControlJson.Marshal(new LegacyCheckpointResponse { OK = ok, Error = msg });
                try
                {
                    nc.Write(b);
                    nc.Write("\n"u8);
                }
                catch (Exception e) when (e is RunscException or IOException)
                {
                }
            }
            var req = new LegacyCheckpointRequest();
            string? err = LegacyDecode(nc, buf, have, req);
            if (err is not null)
            {
                WriteResp(false, "decode request: " + err);
                return;
            }
            if (!Endpoint.TokenMatches(_cfg.Token, req.Token))
            {
                WriteResp(false, "unauthorized");
                return;
            }
            if (!ControlProtocol.MethodAllowed(Method.Checkpoint, _cfg.Capabilities))
            {
                WriteResp(false, "checkpoint is disabled by sandbox policy");
                return;
            }
            if (_cfg.Handler is null)
            {
                WriteResp(false, "control handler not configured");
                return;
            }
            // The handshake is complete; keep the response writable during graceful shutdown.
            lock (_mu)
            {
                _rawConn.Remove(nc);
            }
            nc.SetDeadline(null);
            try
            {
                _cfg.Handler.HandleLegacyCheckpoint(ctx, req);
            }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
                WriteResp(false, e.Message);
                return;
            }
            WriteResp(true, "");
        }
        finally
        {
            nc.Close();
        }
    }

    // json.NewDecoder(io.LimitReader(br, 64 KiB)).Decode(&req): reads until
    // one complete JSON value is buffered, then decodes it.
    private static string? LegacyDecode(NetConn nc, byte[] first, int have, LegacyCheckpointRequest req)
    {
        var data = new List<byte>(first.AsSpan(0, have).ToArray());
        int limit = ControlProtocol.HandshakeMaxFrameBytes;
        if (data.Count > limit)
        {
            data.RemoveRange(limit, data.Count - limit);
        }
        byte[] chunk = new byte[4096];
        while (true)
        {
            byte[] cur = [.. data];
            string? syn = GoJsonSyntax.Validate(cur, true, out _);
            if (syn != GoJsonSyntax.UnexpectedEnd || data.Count >= limit)
            {
                return SpecJson.DecodeStrictLoose(cur, req);
            }
            int n;
            try
            {
                n = nc.Read(chunk.AsSpan(0, Math.Min(chunk.Length, limit - data.Count)));
            }
            catch (RunscException e)
            {
                return e.Message;
            }
            if (n <= 0)
            {
                return SpecJson.DecodeStrictLoose(cur, req);
            }
            data.AddRange(chunk.AsSpan(0, n).ToArray());
        }
    }
}
