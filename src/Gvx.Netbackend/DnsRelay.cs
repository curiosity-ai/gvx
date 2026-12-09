// Port of the data path of pkg/netbackend/dns_relay.go: the virtual
// resolver at 10.0.2.3:53. It answers internal names itself, resolves A and
// AAAA queries through the LookupHost hook, and forwards other queries to
// the host DNS servers over UDP or TCP. The WireGuard endpoint's relay
// (serveUDPDNS and serveTCPDNSListener on WireGuardEndpoint, dialStackDNS)
// is not ported with wireguard-go.

using System.Buffers.Binary;
using System.Security.Cryptography;
using Gvx.Errors;
using IpAddr = Gvx.GoNetip.Addr;
using AddrPort = Gvx.GoNetip.AddrPort;

namespace Gvx.Netbackend;

/// <summary>Dials a host connection (Go's DialContext signature).</summary>
public delegate GoError? DialFunc(GoContext ctx, string network, string address, out INetConn? conn);

/// <summary>Resolves a host name to addresses (Go's LookupHost hook).</summary>
public delegate GoError? LookupHostFunc(GoContext ctx, string host, out IpAddr[] addrs);

/// <summary>A lookup failure; IsNotFound matches Go's *net.DNSError.IsNotFound.</summary>
public sealed class DnsLookupError(string message, bool isNotFound) : GoError(message)
{
    /// <summary>The name does not exist.</summary>
    public bool IsNotFound { get; } = isNotFound;
}

/// <summary>One answer of the relay (dnsReply).</summary>
internal struct DnsReply
{
    public byte[]? Wire;
    public bool Local;
    public GoContext? UpstreamCtx;
    public Action? Finish;

    public readonly void Release() => Finish?.Invoke();

    public readonly GoContext WriteContext(GoContext ctx) => UpstreamCtx ?? ctx;

    public readonly GoError? WriteGuest(GoContext ctx, INetConn conn, byte[] wire, long timeout, bool stream, out int n)
    {
        n = 0;
        GoError? err = ctx.Err();
        if (err is not null)
        {
            return err;
        }
        err = conn.SetWriteDeadline(DnsRelay.After(timeout));
        if (err is not null)
        {
            return err;
        }
        Func<bool>? stop = null;
        ManualResetEventSlim? done = null;
        try
        {
            if (UpstreamCtx is not null)
            {
                if (stream)
                {
                    // A partial DNS frame cannot share the stream with the next reply.
                    stop = UpstreamCtx.AfterFunc(() => conn.Close());
                }
                else
                {
                    // Wait for the callback before clearing the shared write deadline.
                    var d = new ManualResetEventSlim();
                    done = d;
                    stop = UpstreamCtx.AfterFunc(() =>
                    {
                        conn.SetWriteDeadline(DateTime.UtcNow);
                        d.Set();
                    });
                }
            }
            err = ctx.Err();
            if (err is not null)
            {
                return err;
            }
            err = conn.Write(wire, out n);
            if (err is null && n != wire.Length)
            {
                return GoError.ErrShortWrite;
            }
            return err;
        }
        finally
        {
            if (stop is not null && !stop() && done is not null)
            {
                done.Wait();
            }
            if (!stream)
            {
                conn.SetWriteDeadline(default);
            }
        }
    }
}

/// <summary>The settings of one relay pass (dnsRelay).</summary>
internal sealed class DnsRelay
{
    /// <summary>The standard UDP and TCP port of the virtual DNS relay (DefaultDNSPort).</summary>
    public const ushort DefaultDNSPort = 53;

    private const uint DefaultDNSTTL = 60;

    /// <summary>maxDNSMessage: the largest DNS message a UDP or TCP exchange carries.</summary>
    public const int MaxDNSMessage = 65535;

    /// <summary>maxConcurrentDNS: concurrent in-flight queries per endpoint.</summary>
    public const int MaxConcurrentDNS = 64;

    /// <summary>errNoDNSServers.</summary>
    public static readonly GoError ErrNoDNSServers = new("netbackend: no host DNS servers are configured");

    private static readonly GoError s_errInvalidResponse = new("invalid DNS response");

    public IpAddr[] GvxAddrs = [];
    public bool HasGateway;
    public bool Ipv6Enabled;
    public bool IsolateLAN;
    public LookupHostFunc? LookupHost;
    public string[] Servers = [];
    public DialFunc[] Dials = [];
    public long Timeout;
    public long UpstreamTimeout;
    public BandwidthShaper? Bandwidth;
    public NATPolicy? Policy;
    public AddrPort ControlTCPAddr;
    public NATPolicyFlow Virtual;

    /// <summary>time.Now().Add(d) as a UTC DateTime.</summary>
    public static DateTime After(long ns) => DateTime.UtcNow.AddTicks(ns / 100);

    public byte[]? AnswerQuery(GoContext ctx, byte[] req, bool viaTCP)
    {
        DnsReply reply = Reply(ctx, req, viaTCP);
        try
        {
            if (reply.UpstreamCtx is not null && reply.UpstreamCtx.Err() is not null)
            {
                return null;
            }
            return reply.Wire;
        }
        finally
        {
            reply.Release();
        }
    }

    private DnsReply Local(GoContext ctx, byte[] req, bool viaTCP, byte[]? wire, bool sent)
    {
        if (!sent && Bandwidth.Enabled(BandwidthDirection.TX))
        {
            int n = req.Length + (viaTCP ? 2 : 0);
            GoContext qctx = GoContext.WithTimeout(ctx, Timeout, out Action cancel);
            try
            {
                if (AdmitDNSPayload(qctx, Bandwidth, BandwidthDirection.TX, n, viaTCP) is not null)
                {
                    return default;
                }
            }
            finally
            {
                cancel();
            }
        }
        return new DnsReply { Wire = wire, Local = true };
    }

    public DnsReply Reply(GoContext ctx, byte[] req, bool viaTCP)
    {
        if (ctx.Err() is not null || !Policy.Allows(Virtual))
        {
            return default;
        }
        GoError? err = ParseDNSQuery(req, out DnsHeader reqHdr, out DnsQuestion q, out bool hdrOK);
        if (!hdrOK)
        {
            return default;
        }
        if (err is not null)
        {
            return Local(ctx, req, viaTCP, BuildDNSErrorResponse(reqHdr, null, DnsMessage.RCodeFormatError), false);
        }
        string name = q.NameString();
        if (q.Class == DnsMessage.ClassINET)
        {
            if (LookupOwnName(name, out IpAddr[]? addrs, out bool found))
            {
                if (!found)
                {
                    return Local(ctx, req, viaTCP, BuildDNSErrorResponse(reqHdr, q, DnsMessage.RCodeNameError), false);
                }
                if (q.Type is DnsMessage.TypeA or DnsMessage.TypeAAAA)
                {
                    return Local(ctx, req, viaTCP, BuildDNSAddressResponse(reqHdr, q, addrs!, true), false);
                }
                return Local(ctx, req, viaTCP, BuildDNSAddressResponse(reqHdr, q, [], true), false);
            }
            if (q.Type is DnsMessage.TypeA or DnsMessage.TypeAAAA)
            {
                if (!Ipv6Enabled && q.Type == DnsMessage.TypeAAAA)
                {
                    return Local(ctx, req, viaTCP, BuildDNSAddressResponse(reqHdr, q, [], false), false);
                }
                if (LookupHost is not null)
                {
                    LookupHookAddrs(ctx, name, out IpAddr[] hookAddrs, out bool hookFound, out bool handled);
                    if (handled)
                    {
                        if (!hookFound)
                        {
                            return Local(ctx, req, viaTCP, BuildDNSErrorResponse(reqHdr, q, DnsMessage.RCodeNameError), false);
                        }
                        return Local(ctx, req, viaTCP, BuildDNSAddressResponse(reqHdr, q, hookAddrs, true), false);
                    }
                }
            }
        }
        bool sentUp = false;
        err = ForwardRawUpstream(ctx, req, viaTCP, ref sentUp, out DnsReply resp);
        if (err is not null)
        {
            if (Policy is not null && ctx.Err() is not null)
            {
                return default;
            }
            return Local(ctx, req, viaTCP, BuildDNSErrorResponse(reqHdr, q, DnsMessage.RCodeServerFailure), sentUp);
        }
        return resp;
    }

    // lookupOwnName: true when the relay owns the name; found is false for a blocked owned name.
    private bool LookupOwnName(string qname, out IpAddr[]? addrs, out bool found)
    {
        string clean = TrimDot(GoLowerTrim(qname));
        addrs = null;
        found = false;
        switch (clean)
        {
            case "localhost":
            case "localhost.localdomain":
                addrs = [GoNetip.ParseAddr("127.0.0.1"), GoNetip.ParseAddr("::1")];
                found = true;
                return true;
            case "host.docker.internal":
            case "gateway.docker.internal":
                if (HasGateway)
                {
                    if (IsolateLAN)
                    {
                        return true;
                    }
                    addrs = [GoNetip.ParseAddr(Netbackend.HostGatewayIPv4)];
                    found = true;
                    return true;
                }
                break;
            case "gvx":
                addrs = GvxAddrs;
                found = true;
                return true;
        }
        return false;
    }

    // strings.ToLower over ASCII bytes and strings.TrimSpace are what Go applies; names hold one char per byte.
    private static string TrimDot(string s) => s.EndsWith('.') ? s[..^1] : s;

    private void LookupHookAddrs(GoContext ctx, string qname, out IpAddr[] addrs, out bool found, out bool handled)
    {
        string clean = TrimDot(GoLowerTrim(qname));
        GoContext rctx = GoContext.WithTimeout(ctx, Timeout, out Action cancel);
        try
        {
            GoError? err = LookupHost!(rctx, clean, out addrs);
            if (err is not null)
            {
                found = false;
                addrs = [];
                handled = err is DnsLookupError { IsNotFound: true } || HasNotFound(err);
                return;
            }
            if (IsolateLAN)
            {
                addrs = [.. addrs.Where(a => !IsBlockedHostAddr(a))];
            }
            found = true;
            handled = true;
        }
        finally
        {
            cancel();
        }
    }

    private static bool HasNotFound(GoError err)
    {
        for (GoError? e = err; e is not null; e = e.Wrapped)
        {
            if (e is DnsLookupError { IsNotFound: true })
            {
                return true;
            }
        }
        return false;
    }

    // strings.ToLower(strings.TrimSpace(s)) for byte strings: ASCII folding only.
    internal static string GoLowerTrim(string s)
    {
        // Names hold one char per byte, so only ASCII white space can trim.
        s = s.Trim(' ', '\t', '\n', '\v', '\f', '\r');
        Span<char> c = s.Length <= 256 ? stackalloc char[s.Length] : new char[s.Length];
        for (int i = 0; i < s.Length; i++)
        {
            char ch = s[i];
            c[i] = ch is >= 'A' and <= 'Z' ? (char)(ch + 32) : ch;
        }
        return new string(c);
    }

    /// <summary>
    /// isBlockedHostAddr: host loopback, unspecified, private, link-local,
    /// multicast, guest, and gateway addresses that IsolateLAN forbids.
    /// </summary>
    public static bool IsBlockedHostAddr(IpAddr addr)
    {
        if (!addr.IsValid)
        {
            return true;
        }
        IpAddr ip = addr.Unmap();
        return ip == NatForwarder.DnsGatewayAddr || ip == NatForwarder.DnsGuestAddr || ip.IsLoopback || ip.IsUnspecified ||
            ip.IsPrivate || ip.IsLinkLocalUnicast || ip.IsLinkLocalMulticast || ip.IsMulticast;
    }

    private static ushort RandomDNSTxID()
    {
        Span<byte> b = stackalloc byte[2];
        RandomNumberGenerator.Fill(b);
        return BinaryPrimitives.ReadUInt16BigEndian(b);
    }

    public GoError? ForwardRawUpstream(GoContext ctx, byte[] req, bool viaTCP, ref bool sent, out DnsReply reply)
    {
        reply = default;
        if (Servers.Length == 0)
        {
            return ErrNoDNSServers;
        }
        GoError? err = ParseDNSQuery(req, out DnsHeader reqHdr, out DnsQuestion wantQ, out _);
        if (err is not null)
        {
            return new GoError($"netbackend: invalid DNS query: {err.Message}", err);
        }
        var errs = new List<string>();
        foreach (string server in Servers)
        {
            foreach (DialFunc dial in Dials)
            {
                GoError? cerr = ctx.Err();
                if (cerr is not null)
                {
                    return cerr;
                }
                DnsReply resp;
                DnsHeader respHdr;
                if (viaTCP)
                {
                    err = QueryUpstream(ctx, dial, "tcp", server, req, reqHdr.ID, wantQ, ref sent, out resp, out respHdr);
                }
                else
                {
                    err = QueryUpstream(ctx, dial, "udp", server, req, reqHdr.ID, wantQ, ref sent, out resp, out respHdr);
                    if (err is null && respHdr.Truncated)
                    {
                        err = resp.WriteContext(ctx).Err();
                        resp.Release();
                        if (err is null)
                        {
                            err = QueryUpstream(ctx, dial, "tcp", server, req, reqHdr.ID, wantQ, ref sent, out resp, out respHdr);
                        }
                    }
                }
                if (err is not null)
                {
                    errs.Add($"server {server}: {err.Message}");
                    continue;
                }
                if (respHdr.RCode is DnsMessage.RCodeServerFailure or DnsMessage.RCodeRefused)
                {
                    resp.Release();
                    errs.Add($"server {server}: rcode {DnsMessage.RCodeText(respHdr.RCode)}");
                    continue;
                }
                reply = resp;
                return null;
            }
        }
        return new GoError("netbackend: all upstream DNS servers failed: " + string.Join("\n", errs));
    }

    private GoError? QueryUpstream(GoContext ctx, DialFunc dial, string network, string server, byte[] req, ushort guestTxID, DnsQuestion wantQ, ref bool sent, out DnsReply reply, out DnsHeader hdr)
    {
        reply = default;
        hdr = default;
        DnsReply r = default;
        byte proto = network == "tcp" ? (byte)6 : (byte)17;
        if (Policy is not null || (proto == 6 && ControlTCPAddr.Addr.IsValid))
        {
            AddrPort target;
            try
            {
                target = GoNetip.ParseAddrPort(server);
            }
            catch (GoNetipException)
            {
                return new GoError($"netbackend: invalid numeric DNS target {GoText.Quote(server)}");
            }
            if (target.Port == 0)
            {
                return new GoError($"netbackend: invalid numeric DNS target {GoText.Quote(server)}");
            }
            target = new AddrPort(target.Addr.Unmap(), target.Port);
            if (target.Addr.IsUnspecified)
            {
                return new GoError($"netbackend: unspecified DNS target {GoText.Quote(server)}");
            }
            if (!NatForwarder.AllowsNATHostDial(proto, target, Policy, ControlTCPAddr))
            {
                return NatForwarder.ErrNATOutboundDenied;
            }
            if (Policy is not null)
            {
                NATPolicyFlow upstream = Virtual with { Remote = target.Addr, Port = target.Port, Protocol = proto };
                if (!Policy.Track(ctx, [Virtual, upstream], out GoContext tracked, out Action? finish))
                {
                    return NatForwarder.ErrNATOutboundDenied;
                }
                ctx = tracked;
                r.Finish = finish;
                r.UpstreamCtx = tracked;
            }
            server = target.ToString();
        }
        GoError? err = ExchangeUpstream(ctx, dial, network, server, req, guestTxID, wantQ, ref sent, out byte[]? wire, out hdr);
        err ??= ctx.Err();
        if (err is not null)
        {
            r.Release();
            hdr = default;
            return err;
        }
        r.Wire = wire;
        reply = r;
        return null;
    }

    private GoError? ExchangeUpstream(GoContext ctx, DialFunc dial, string network, string server, byte[] req, ushort guestTxID, DnsQuestion wantQ, ref bool sent, out byte[]? resp, out DnsHeader respHdr)
    {
        resp = null;
        respHdr = default;
        ushort upstreamTxID = RandomDNSTxID();
        byte[] upstreamReq = (byte[])req.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(upstreamReq, upstreamTxID);

        ctx = GoContext.WithTimeout(ctx, UpstreamTimeout, out Action cancel);
        try
        {
            GoError? err = ctx.Err();
            if (err is not null)
            {
                return err;
            }
            err = dial(ctx, network, server, out INetConn? conn);
            if (err is not null)
            {
                return err;
            }
            try
            {
                // The deadline also bounds the read and write calls below.
                ctx.Deadline(out DateTime deadline);
                err = conn!.SetDeadline(deadline);
                if (err is not null)
                {
                    return err;
                }
                GoContext opCtx = ctx;
                INetConn c = conn!;
                Func<bool> stop = ctx.AfterFunc(() => c.Close());
                try
                {
                    bool stream = network == "tcp";
                    bool sentLocal = sent;
                    GoError? Write(byte[] p)
                    {
                        (int n, GoError? werr) = ShapeDNSPayload(opCtx, Bandwidth, BandwidthDirection.TX, p.Length, stream, () =>
                        {
                            GoError? e = opCtx.Err();
                            if (e is not null)
                            {
                                return (0, e);
                            }
                            GoError? we = c.Write(p, out int m);
                            return (m, we);
                        });
                        sentLocal = sentLocal || n > 0;
                        if (werr is null && n != p.Length)
                        {
                            return GoError.ErrShortWrite;
                        }
                        return werr;
                    }
                    try
                    {
                        if (stream)
                        {
                            byte[] framed = new byte[2 + upstreamReq.Length];
                            BinaryPrimitives.WriteUInt16BigEndian(framed, (ushort)upstreamReq.Length);
                            upstreamReq.CopyTo(framed, 2);
                            err = Write(framed);
                            if (err is not null)
                            {
                                return err;
                            }
                            byte[] lenBuf = new byte[2];
                            err = c.ReadFull(lenBuf, out int prefixRead);
                            if (err is not null)
                            {
                                if (prefixRead != 0)
                                {
                                    GoError? aerr = AdmitDNSPayload(opCtx, Bandwidth, BandwidthDirection.RX, prefixRead, true);
                                    if (aerr is not null)
                                    {
                                        err = new GoError(err.Message + "\n" + aerr.Message, err);
                                    }
                                }
                                return err;
                            }
                            byte[] body = new byte[BinaryPrimitives.ReadUInt16BigEndian(lenBuf)];
                            GoError? readErr = c.ReadFull(body, out int n);
                            GoError? admitErr = AdmitDNSPayload(opCtx, Bandwidth, BandwidthDirection.RX, n + 2, true);
                            if (readErr is not null || admitErr is not null)
                            {
                                return readErr ?? admitErr;
                            }
                            if (!ParseDNSResponse(body, upstreamTxID, wantQ, out respHdr))
                            {
                                return s_errInvalidResponse;
                            }
                            BinaryPrimitives.WriteUInt16BigEndian(body, guestTxID);
                            resp = body;
                            return null;
                        }

                        err = Write(upstreamReq);
                        if (err is not null)
                        {
                            return err;
                        }
                        byte[] buf = new byte[MaxDNSMessage];
                        while (true)
                        {
                            err = c.Read(buf, out int n);
                            if (err is not null)
                            {
                                return err;
                            }
                            err = AdmitDNSPayload(opCtx, Bandwidth, BandwidthDirection.RX, n, false);
                            if (err is not null)
                            {
                                return err;
                            }
                            // A connected UDP socket accepts datagrams from the server only. The
                            // ID and question checks drop late or mismatched answers on a reused port.
                            byte[] got = buf.AsSpan(0, n).ToArray();
                            if (ParseDNSResponse(got, upstreamTxID, wantQ, out respHdr))
                            {
                                BinaryPrimitives.WriteUInt16BigEndian(got, guestTxID);
                                resp = got;
                                return null;
                            }
                        }
                    }
                    finally
                    {
                        sent = sentLocal;
                    }
                }
                finally
                {
                    stop();
                }
            }
            finally
            {
                conn!.Close();
            }
        }
        finally
        {
            cancel();
        }
    }

    public static (int N, GoError? Err) ShapeDNSPayload(GoContext ctx, BandwidthShaper? shaper, BandwidthDirection dir, int n, bool stream, Func<(int, GoError?)> write)
    {
        if (!shaper.Enabled(dir))
        {
            return write();
        }
        return stream ? shaper.Shape(ctx, dir, n, write) : shaper.ShapeDatagram(ctx, dir, n, write);
    }

    public static GoError? AdmitDNSPayload(GoContext ctx, BandwidthShaper? shaper, BandwidthDirection dir, int n, bool stream) =>
        ShapeDNSPayload(ctx, shaper, dir, n, stream, () => (n, null)).Err;

    /// <summary>parseDNSQuery: the header, the first question, whether the header parsed, and the question error.</summary>
    public static GoError? ParseDNSQuery(byte[] msg, out DnsHeader hdr, out DnsQuestion q, out bool hdrOK)
    {
        var p = new DnsMessage.Parser();
        q = default;
        hdrOK = false;
        GoError? err = p.Start(msg, out hdr);
        if (err is not null)
        {
            hdr = default;
            return err;
        }
        hdrOK = true;
        err = p.Question(out q);
        if (err is not null)
        {
            q = default;
        }
        return err;
    }

    /// <summary>parseDNSResponse: whether msg answers wantQ with ID wantID.</summary>
    public static bool ParseDNSResponse(byte[] msg, ushort wantID, DnsQuestion wantQ, out DnsHeader hdr)
    {
        var p = new DnsMessage.Parser();
        if (p.Start(msg, out hdr) is not null || !hdr.Response || hdr.ID != wantID)
        {
            hdr = default;
            return false;
        }
        if (p.Question(out DnsQuestion gotQ) is not null)
        {
            hdr = default;
            return false;
        }
        GoError? err = p.Question(out _);
        if (err is null || !err.Is(DnsMessage.ErrSectionDone))
        {
            hdr = default;
            return false;
        }
        if (!EqualFoldBytes(gotQ.Name, wantQ.Name) || gotQ.Type != wantQ.Type || gotQ.Class != wantQ.Class)
        {
            hdr = default;
            return false;
        }
        return true;
    }

    // strings.EqualFold over byte strings: invalid UTF-8 decodes to U+FFFD one byte at a time.
    private static bool EqualFoldBytes(ReadOnlySpan<byte> s, ReadOnlySpan<byte> t)
    {
        while (!s.IsEmpty && !t.IsEmpty)
        {
            int sr = DecodeRune(s, out int sn);
            int tr = DecodeRune(t, out int tn);
            s = s[sn..];
            t = t[tn..];
            if (sr != tr && !GoText.EqualFoldRune(sr, tr))
            {
                return false;
            }
        }
        return s.IsEmpty && t.IsEmpty;
    }

    private static int DecodeRune(ReadOnlySpan<byte> b, out int n)
    {
        if (System.Text.Rune.DecodeFromUtf8(b, out System.Text.Rune r, out n) != System.Buffers.OperationStatus.Done)
        {
            n = 1;
            return 0xFFFD;
        }
        return r.Value;
    }

    /// <summary>buildDNSErrorResponse.</summary>
    public static byte[]? BuildDNSErrorResponse(DnsHeader reqHdr, DnsQuestion? q, ushort rcode)
    {
        var b = new DnsMessage.Builder(new DnsHeader { ID = reqHdr.ID, Response = true, RecursionDesired = reqHdr.RecursionDesired, RecursionAvailable = true, RCode = rcode });
        if (q is DnsQuestion qq)
        {
            b.Question(qq);
        }
        return b.Finish();
    }

    /// <summary>buildDNSAddressResponse.</summary>
    public static byte[]? BuildDNSAddressResponse(DnsHeader reqHdr, DnsQuestion q, IpAddr[] addrs, bool authoritative)
    {
        var b = new DnsMessage.Builder(new DnsHeader
        {
            ID = reqHdr.ID,
            Response = true,
            Authoritative = authoritative,
            RecursionDesired = reqHdr.RecursionDesired,
            RecursionAvailable = true,
            RCode = DnsMessage.RCodeSuccess,
        });
        b.Question(q);
        foreach (IpAddr a in addrs)
        {
            IpAddr u = a.Unmap();
            if (q.Type == DnsMessage.TypeA && u.Is4)
            {
                if (!b.AddressResource(q.Name, DnsMessage.TypeA, DefaultDNSTTL, u.As4()))
                {
                    return null;
                }
            }
            else if (q.Type == DnsMessage.TypeAAAA && u.Is6)
            {
                if (!b.AddressResource(q.Name, DnsMessage.TypeAAAA, DefaultDNSTTL, u.As16()))
                {
                    return null;
                }
            }
        }
        return b.Finish();
    }

    /// <summary>writeDNSReply: shapes a locally built answer on the guest leg.</summary>
    public static GoError? WriteDNSReply(GoContext ctx, BandwidthShaper? shaper, bool local, bool stream, int n, long timeout, Func<(int, GoError?)> write)
    {
        if (local && shaper.Enabled(BandwidthDirection.RX))
        {
            GoContext tctx = GoContext.WithTimeout(ctx, timeout, out Action cancel);
            try
            {
                return ShapeDNSPayload(tctx, shaper, BandwidthDirection.RX, n, stream, write).Err;
            }
            finally
            {
                cancel();
            }
        }
        return write().Item2;
    }

    /// <summary>serveTCPDNSConn: answers length-prefixed queries on one guest stream until it idles or closes.</summary>
    public static void ServeTCPDNSConn(GoContext ctx, INetConn conn, long timeout, BandwidthShaper? shaper, Func<GoContext, byte[], DnsReply> answer)
    {
        Func<bool> stop = ctx.AfterFunc(() => conn.Close());
        try
        {
            byte[] lenBuf = new byte[2];
            while (true)
            {
                conn.SetReadDeadline(After(timeout));
                if (conn.ReadFull(lenBuf, out _) is not null)
                {
                    return;
                }
                int msgLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
                if (msgLen == 0)
                {
                    return;
                }
                byte[] req = new byte[msgLen];
                if (conn.ReadFull(req, out _) is not null)
                {
                    return;
                }
                DnsReply reply = answer(ctx, req);
                if (reply.Wire is null || reply.Wire.Length == 0)
                {
                    reply.Release();
                    return;
                }
                byte[] outBuf = new byte[2 + reply.Wire.Length];
                BinaryPrimitives.WriteUInt16BigEndian(outBuf, (ushort)reply.Wire.Length);
                reply.Wire.CopyTo(outBuf, 2);
                GoContext replyCtx = reply.WriteContext(ctx);
                DnsReply rr = reply;
                GoError? err = WriteDNSReply(replyCtx, shaper, reply.Local, true, outBuf.Length, timeout, () =>
                {
                    GoError? e = rr.WriteGuest(replyCtx, conn, outBuf, timeout, true, out int n);
                    return (n, e);
                });
                reply.Release();
                if (err is not null)
                {
                    return;
                }
            }
        }
        finally
        {
            stop();
            conn.Close();
        }
    }
}
