// HTTP egress proxy: the IEgressProxy that the NAT forwarder (rungvx and
// the SDK) and the netgofer (runsc) call. This is a C#-only feature with no
// Go source; see docs/port/http-proxy.md.
//
// Transparent interception is the default: guest TCP flows to http_ports
// carry HTTP, flows to https_ports carry TLS that the proxy terminates with
// a per-sandbox CA. The explicit proxy port on the DNS relay address
// accepts absolute-form requests and CONNECT. Upstream connections dial the
// host that the request names (Host or SNI), not the address the guest
// dialed, so a guest cannot pair an allowed name with another address.

using System.Net.Security;
using System.Security.Authentication;
using System.Text;
using Gvx.Errors;
using IpAddr = Gvx.GoNetip.Addr;

namespace Gvx.Netbackend.HttpProxy;

/// <summary>The options of an HTTP egress proxy.</summary>
public sealed class HttpProxyOptions
{
    /// <summary>The compiled policy.</summary>
    public required CompiledHttpPolicy Policy;

    /// <summary>The secrets read before the lockdown.</summary>
    public HttpSecretStore Secrets = HttpSecretStore.Empty;

    /// <summary>The CA that signs intercepted connections; null disables HTTPS interception (HTTPS ports are then refused).</summary>
    public ProxyCertificateAuthority? Authority;

    /// <summary>The roots that upstream servers must chain to.</summary>
    public UpstreamTrust? Trust;

    /// <summary>Receives audit records, or null.</summary>
    public IHttpAuditSink? Audit;

    /// <summary>Receives unexpected failures (not I/O errors), or null.</summary>
    public Action<string>? Diagnostics;

    /// <summary>The upstream TLS handshake timeout.</summary>
    public TimeSpan HandshakeTimeout = TimeSpan.FromSeconds(30);
}

/// <summary>The HTTP egress proxy of one sandbox.</summary>
public sealed class HttpProxyEngine : IEgressProxy
{
    private static readonly byte[] s_connectOK = "HTTP/1.1 200 Connection established\r\n\r\n"u8.ToArray();

    private readonly HttpProxyOptions _o;
    private readonly HttpPolicyBox _box;

    /// <summary>A proxy with the given options.</summary>
    public HttpProxyEngine(HttpProxyOptions options)
    {
        _o = options;
        _box = new HttpPolicyBox(options.Policy);
    }

    /// <summary>The current policy.</summary>
    public CompiledHttpPolicy Policy => _box.Current;

    /// <summary>The secrets read at start, which replacement policies may reference.</summary>
    public HttpSecretStore Secrets => _o.Secrets;

    /// <summary>The CA, or null.</summary>
    public ProxyCertificateAuthority? Authority => _o.Authority;

    /// <summary>Replaces the policy; open connections apply it from their next request.</summary>
    public void Replace(CompiledHttpPolicy policy) => _box.Current = policy;

    /// <inheritdoc/>
    public EgressTcpVerdict ClassifyTcp(IpAddr dst, int port, bool explicitAddress)
    {
        CompiledHttpPolicy p = _box.Current;
        if (explicitAddress && p.ExplicitPort != 0 && port == p.ExplicitPort)
        {
            return EgressTcpVerdict.Proxy;
        }
        if (p.IsHttpPort(port) || p.IsHttpsPort(port))
        {
            return EgressTcpVerdict.Proxy;
        }
        return p.OtherTcpAllowed ? EgressTcpVerdict.Relay : EgressTcpVerdict.Deny;
    }

    /// <inheritdoc/>
    public bool AllowsUdp(IpAddr dst, int port)
    {
        CompiledHttpPolicy p = _box.Current;
        // QUIC on an HTTPS port would bypass interception; clients fall back to TCP.
        return p.OtherUdpAllowed && !p.IsHttpsPort(port);
    }

    /// <inheritdoc/>
    public void Serve(GoContext ctx, EgressFlow flow)
    {
        Func<bool> stop = ctx.AfterFunc(() => flow.Guest.Close());
        try
        {
            var raw = new ConnStream(flow.Guest);
            Stream guest = flow.Shaper is { } sh && sh.Enabled(BandwidthDirection.RX) ? new ShapedStream(raw, sh, BandwidthDirection.RX, ctx) : raw;
            CompiledHttpPolicy p = _box.Current;
            if (flow.Explicit)
            {
                ServeExplicit(ctx, flow, guest);
            }
            else if (p.IsHttpsPort(flow.Port))
            {
                byte[]? host = null;
                if (p.NoSniAllowed)
                {
                    host = Encoding.ASCII.GetBytes(flow.Destination.Unmap().ToString());
                }
                ServeTls(ctx, flow, guest, new HttpReader(guest, TlsClientHello.MaxHelloBytes + 4096), host, flow.Port, false);
            }
            else
            {
                RunSession(ctx, flow, guest, null, HttpScheme.Http, null, flow.Port, false, null);
            }
        }
        catch (Exception e)
        {
            // A failure ends this connection only.
            HttpSession.Report(_o.Diagnostics, e);
        }
        finally
        {
            stop();
            flow.Guest.Close();
        }
    }

    private void RunSession(GoContext ctx, EgressFlow flow, Stream guest, HttpReader? reader, HttpScheme scheme, byte[]? fixedHost, int port, bool explicitMode, Action? closeGuestWrite)
    {
        var opts = new SessionOptions
        {
            Box = _box,
            Scheme = scheme,
            FixedHost = fixedHost,
            Port = port,
            Explicit = explicitMode,
            Connect = scheme == HttpScheme.Https ? (string h, int pt, out string reason) => ConnectTls(ctx, flow, h, pt, out reason) : (string h, int pt, out string reason) => ConnectPlain(ctx, flow, h, pt, out reason),
            Audit = _o.Audit,
            Diagnostics = _o.Diagnostics,
            SetReadDeadline = t => flow.Guest.SetReadDeadline(t),
            CloseGuestWrite = closeGuestWrite ?? (() => flow.Guest.CloseWrite()),
        };
        new HttpSession(guest, opts, reader).Run();
    }

    private void AuditError(HttpScheme scheme, string host, int port, string reason)
    {
        _o.Diagnostics?.Invoke($"http proxy: {host}:{port}: {reason}");
        if (_o.Audit is { } a && _box.Current.Audit != HttpAuditMode.None)
        {
            a.Record(new HttpAuditRecord("error", scheme == HttpScheme.Https ? "https" : "http", "", host, port, "", "", 0, reason));
        }
    }

    private void AuditDeny(string host, int port, string method, int status)
    {
        if (_o.Audit is { } a && _box.Current.Audit != HttpAuditMode.None)
        {
            a.Record(new HttpAuditRecord("deny", "http", method, host, port, "", "default", status, "no rule allows the endpoint"));
        }
    }

    // Serves the explicit proxy port: absolute-form requests, or one CONNECT.
    private void ServeExplicit(GoContext ctx, EgressFlow flow, Stream guest)
    {
        CompiledHttpPolicy p = _box.Current;
        var reader = new HttpReader(guest, p.Limits.MaxHeaderBytes + p.Limits.MaxRequestLine + 16);
        var head = new RequestHead(p.Limits.MaxHeaders);
        flow.Guest.SetReadDeadline(DateTime.UtcNow.AddSeconds(p.Limits.HeaderTimeoutSeconds));
        HeadError e = HeadParser.ParseRequest(reader, head, p.Limits);
        flow.Guest.SetReadDeadline(default);
        if (e.IsError || head.HeadLength == 0)
        {
            if (e.IsError)
            {
                AuditError(HttpScheme.Http, "", 0, e.Reason);
                guest.Write(HttpSession.ErrorResponse(e.Status, e.Reason));
            }
            reader.Dispose();
            return;
        }
        if (head.Form != TargetForm.Authority)
        {
            // Absolute-form requests: the session parses the head again.
            RunSession(ctx, flow, guest, reader, HttpScheme.Http, null, -1, true, null);
            return;
        }
        string host = Encoding.ASCII.GetString(head.HostSpan);
        int port = head.Port;
        byte[] hostBytes = head.HostSpan.ToArray();
        if (!p.MayAllow(HttpScheme.Https, hostBytes, port) && !p.MayAllow(HttpScheme.Http, hostBytes, port))
        {
            AuditDeny(host, port, "CONNECT", p.DenyStatus);
            guest.Write(p.DenyClose);
            reader.Dispose();
            return;
        }
        reader.Start = head.HeadLength;
        guest.Write(s_connectOK);
        guest.Flush();
        if (reader.Count == 0 && !reader.Fill())
        {
            reader.Dispose();
            return;
        }
        if (reader.Buffered[0] == 22)
        {
            ServeTls(ctx, flow, guest, reader, hostBytes, port, true);
            return;
        }
        RunSession(ctx, flow, guest, reader, HttpScheme.Http, hostBytes, port, false, null);
    }

    // Terminates the guest's TLS with a leaf for its server name, then runs an HTTPS session.
    private void ServeTls(GoContext ctx, EgressFlow flow, Stream guest, HttpReader reader, byte[]? fallbackHost, int port, bool connectTarget)
    {
        CompiledHttpPolicy p = _box.Current;
        ProxyCertificateAuthority? ca = _o.Authority;
        if (ca is null || _o.Trust is null)
        {
            AuditError(HttpScheme.Https, "", port, "HTTPS interception is not configured");
            reader.Dispose();
            return;
        }
        flow.Guest.SetReadDeadline(DateTime.UtcNow.AddSeconds(p.Limits.HeaderTimeoutSeconds));
        TlsClientHello? hello = TlsClientHello.Read(reader, out string reason);
        if (hello is null)
        {
            AuditError(HttpScheme.Https, "", port, reason);
            reader.Dispose();
            return;
        }
        byte[]? host = null;
        if (hello.ServerName is { } sni)
        {
            Span<byte> tmp = stackalloc byte[256];
            if (!HttpSyntax.TryParseAuthority(Encoding.ASCII.GetBytes(sni), tmp, out int n, out _))
            {
                AuditError(HttpScheme.Https, sni, port, "invalid server name");
                reader.Dispose();
                return;
            }
            host = tmp[..n].ToArray();
            if (connectTarget && !host.AsSpan().SequenceEqual(fallbackHost))
            {
                AuditError(HttpScheme.Https, sni, port, "the TLS server name differs from the CONNECT target");
                reader.Dispose();
                return;
            }
        }
        else
        {
            host = fallbackHost;
        }
        string hostStr = host is null ? "" : Encoding.ASCII.GetString(host);
        if (host is null)
        {
            AuditError(HttpScheme.Https, "", port, "the TLS client sent no server name");
            reader.Dispose();
            return;
        }
        byte[] saved = reader.Buffered.ToArray();
        reader.Dispose();
        var ssl = new SslStream(new ReplayStream(saved, guest), false);
        try
        {
            var opts = new SslServerAuthenticationOptions
            {
                ServerCertificateContext = ca.Leaf(hostStr),
                ApplicationProtocols = [SslApplicationProtocol.Http11],
                ClientCertificateRequired = false,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck,
            };
            try
            {
                ssl.AuthenticateAsServer(opts);
            }
            catch (Exception ex) when (ex is AuthenticationException or IOException)
            {
                AuditError(HttpScheme.Https, hostStr, port, "guest TLS handshake failed: " + ex.Message);
                return;
            }
            flow.Guest.SetReadDeadline(default);
            RunSession(ctx, flow, ssl, null, HttpScheme.Https, host, port, false, () => ssl.ShutdownAsync().GetAwaiter().GetResult());
        }
        finally
        {
            ssl.Dispose();
        }
    }

    private Upstream? ConnectPlain(GoContext ctx, EgressFlow flow, string host, int port, out string reason)
    {
        Stream? s = Dial(ctx, flow, host, port, out INetConn? conn, out reason);
        if (s is null)
        {
            return null;
        }
        CompiledHttpPolicy p = _box.Current;
        return new Upstream
        {
            Stream = s,
            Reader = new HttpReader(s, p.Limits.MaxHeaderBytes + 4096),
            Host = host,
            Port = port,
            CloseWrite = () => conn!.CloseWrite(),
        };
    }

    private Upstream? ConnectTls(GoContext ctx, EgressFlow flow, string host, int port, out string reason)
    {
        Stream? s = Dial(ctx, flow, host, port, out _, out reason);
        if (s is null)
        {
            return null;
        }
        var ssl = new SslStream(s, false);
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ctx.Done);
            cts.CancelAfter(_o.HandshakeTimeout);
            ssl.AuthenticateAsClientAsync(_o.Trust!.ClientOptions(host), cts.Token).GetAwaiter().GetResult();
        }
        catch (Exception e) when (e is AuthenticationException or IOException or OperationCanceledException)
        {
            ssl.Dispose();
            reason = $"upstream TLS to {host}:{port} failed: {e.Message}";
            return null;
        }
        CompiledHttpPolicy p = _box.Current;
        return new Upstream
        {
            Stream = ssl,
            Reader = new HttpReader(ssl, p.Limits.MaxHeaderBytes + 4096),
            Host = host,
            Port = port,
            CloseWrite = () => ssl.ShutdownAsync().GetAwaiter().GetResult(),
        };
    }

    private static Stream? Dial(GoContext ctx, EgressFlow flow, string host, int port, out INetConn? conn, out string reason)
    {
        GoError? err = flow.Dialer.Dial(ctx, host, port, out conn);
        if (err is not null)
        {
            reason = $"dial {host}:{port}: {err.Message}";
            return null;
        }
        reason = "";
        Stream s = new ConnStream(conn!);
        if (flow.Shaper is { } sh && sh.Enabled(BandwidthDirection.TX))
        {
            s = new ShapedStream(s, sh, BandwidthDirection.TX, ctx);
        }
        return s;
    }
}
