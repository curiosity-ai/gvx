// Replays tests/golden/netbe_nat/nat.txt (oracle/golden_netbe_nat.go): the
// NAT data path of pkg/netbackend driven from the guest stack, with a dial
// hook that stands for the host network and a loopback "internet".

using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Gvx.Errors;
using Gvx.Netbackend;
using Gvx.Tcpip;
using Gvx.Tcpip.Adapters.Gonet;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Waiter;
using IpAddr = Gvx.GoNetip.Addr;
using NetStack = Gvx.Tcpip.Stack.Stack;
using TuningValues = Gvx.Tuning.Values;

namespace Gvx.Tests;

/// <summary>The loopback host network behind the NAT golden's dial hook.</summary>
internal sealed class NatTestInternet : IDisposable
{
    public readonly Socket Tcp = Listen();
    public readonly Socket DnsTcp = Listen();
    public readonly Socket Udp = Bind();
    public readonly Socket DnsUdp = Bind();
    private readonly Lock _mu = new();
    private List<string> _dials = [];

    // The dials of the upstream DNS servers.
    private int _dnsDials;

    private static Socket Listen()
    {
        var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        s.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        s.Listen(64);
        return s;
    }

    private static Socket Bind()
    {
        var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        s.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return s;
    }

    public GoError? Dial(GoContext ctx, string network, string addr, out INetConn? conn)
    {
        conn = null;
        lock (_mu)
        {
            _dials.Add("dial " + network + " " + addr);
        }
        GoNetip.AddrPort ap = GoNetip.ParseAddrPort(addr);
        SocketError? errno = ap.Port switch
        {
            81 => SocketError.ConnectionRefused,
            82 => SocketError.HostUnreachable,
            83 => SocketError.NetworkUnreachable,
            _ => null,
        };
        if (errno is { } e)
        {
            return new NetError("dial " + network + ": connect: scripted", false, new SocketException((int)e));
        }
        if (ap.Port == 84)
        {
            return new GoError("scripted dial failure");
        }
        string local;
        if (ap.Port == 53 && ap.Addr.ToString().StartsWith("192.0.2.", StringComparison.Ordinal))
        {
            lock (_mu)
            {
                _dnsDials++;
            }
            local = network == "tcp" ? DnsTcp.LocalEndPoint!.ToString()! : DnsUdp.LocalEndPoint!.ToString()!;
        }
        else
        {
            local = network == "tcp" ? Tcp.LocalEndPoint!.ToString()! : Udp.LocalEndPoint!.ToString()!;
        }
        return HostDialer.DialContext(ctx, network, local, out conn);
    }

    public GoError? Lookup(GoContext ctx, string host, out IpAddr[] addrs)
    {
        lock (_mu)
        {
            _dials.Add("lookup " + host);
        }
        addrs = [];
        switch (host)
        {
            case "example.com":
                addrs = [GoNetip.ParseAddr("93.184.216.34"), GoNetip.ParseAddr("10.0.0.5"), GoNetip.ParseAddr("2001:db8::1"), GoNetip.ParseAddr("::ffff:198.51.100.7")];
                return null;
            case "www.example.org":
                return new DnsLookupError("lookup " + host + ": no such host", true);
        }
        return new GoError("scripted lookup failure");
    }

    public int DnsDialCount()
    {
        lock (_mu)
        {
            return _dnsDials;
        }
    }

    public List<string> TakeDials()
    {
        lock (_mu)
        {
            List<string> d = _dials;
            _dials = [];
            return d;
        }
    }

    public void Dispose()
    {
        // Disposing a .NET Socket does not reliably wake a thread blocked in
        // Accept or ReceiveFrom, and Dispose then waits for that call forever.
        // shutdown(2) wakes both on Linux: accept fails and recvfrom returns 0.
        foreach (Socket s in (ReadOnlySpan<Socket>)[Tcp, DnsTcp, Udp, DnsUdp])
        {
            try
            {
                s.Shutdown(SocketShutdown.Both);
            }
            catch (SocketException)
            {
                // ENOTCONN on unconnected sockets; Linux still wakes the waiters.
            }
        }
        Tcp.Dispose();
        DnsTcp.Dispose();
        Udp.Dispose();
        DnsUdp.Dispose();
    }
}

public sealed class NetbackendNatGoldenTests
{
    private static string Err(GoError? e) => e is null ? "ok" : "err " + GoText.Quote(e.Message);

    private static string ExErr(Exception? e) => e is null ? "ok" : "err " + GoText.Quote(e.Message);

    private static byte[] Pattern(int n, byte seed)
    {
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++)
        {
            b[i] = (byte)((byte)(i * 13) ^ seed);
        }
        return b;
    }

    internal static byte[]? DnsAnswer(byte[] q, string action)
    {
        if (q.Length < 12)
        {
            return null;
        }
        int end = 12;
        while (end < q.Length && q[end] != 0)
        {
            end += q[end] + 1;
        }
        end += 5;
        if (end > q.Length)
        {
            end = q.Length;
        }
        var r = new List<byte>(q.AsSpan(0, end).ToArray());
        r[2] |= 0x80;
        r[3] = 0x80;
        switch (action)
        {
            case "servfail":
                r[3] |= 2;
                break;
            case "refused":
                r[3] |= 5;
                break;
            case "nxdomain":
                r[3] |= 3;
                break;
            case "truncate":
                r[2] |= 2;
                break;
            case "badid":
                r[0] ^= 0xff;
                break;
            case "answer":
            {
                r[6] = 0;
                r[7] = 1;
                ushort qtype = BinaryPrimitives.ReadUInt16BigEndian(q.AsSpan(end - 4));
                r.AddRange([0xc0, 12, (byte)(qtype >> 8), (byte)qtype, 0, 1, 0, 0, 0, 30]);
                if (qtype == 28)
                {
                    r.AddRange([0, 16, 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]);
                }
                else
                {
                    r.AddRange([0, 4, 1, 2, 3, 4]);
                }
                break;
            }
        }
        return [.. r];
    }

    private static string ZeroID(byte[] q)
    {
        byte[] c = (byte[])q.Clone();
        if (c.Length >= 2)
        {
            c[0] = 0;
            c[1] = 0;
        }
        return Convert.ToHexStringLower(c);
    }

    private sealed class Pair(TcpConn guest, Socket host)
    {
        public readonly TcpConn Guest = guest;
        public readonly Socket Host = host;
        public bool GuestShut;
        public bool HostShut;
        public NATPolicyFlow Flow;
        public bool Dead;
    }

    private sealed record UpstreamQuery(string Proto, byte[] Q, Action<byte[]?> Reply);

    private static readonly HashSet<string> s_heads = ["tcp", "data", "shut", "udp", "dns", "isolate", "policy", "quiesce", "resolve", "close"];

    private static bool IsHead(string line)
    {
        string[] f = line.Split(' ');
        if (f[0] == "ping")
        {
            return IPAddress.TryParse(f[1], out _);
        }
        return s_heads.Contains(f[0]) && !(f[0] == "tcp" && f.Length > 2);
    }

    [Fact]
    public void Nat()
    {
        string[] lines = Golden.Lines("netbe_nat", "nat.txt");
        int i = 0;
        while (lines[i].StartsWith("config ", StringComparison.Ordinal))
        {
            string name = lines[i].Split(' ')[1];
            var cfg = new NATConfig();
            var shaper = new BandwidthShaper(new BandwidthRates(1000, 0));
            switch (name)
            {
                case "bw+interceptor":
                    cfg.Bandwidth = shaper;
                    cfg.StreamInterceptor = (_, _, _, _) => null;
                    break;
                case "bw+lookup":
                    cfg.Bandwidth = shaper;
                    cfg.LookupHost = (GoContext _, string _, out IpAddr[] a) =>
                    {
                        a = [];
                        return null;
                    };
                    break;
                case "policy+lookup":
                    cfg.Policy = new NATPolicy(null, default);
                    cfg.LookupHost = (GoContext _, string _, out IpAddr[] a) =>
                    {
                        a = [];
                        return null;
                    };
                    break;
                case "policy+interceptor":
                    cfg.Policy = new NATPolicy(null, default);
                    cfg.StreamInterceptor = (_, _, _, _) => null;
                    break;
            }
            GoError? err = NatForwarder.NewNATStack(cfg, out _, out _);
            shaper.Close();
            Assert.Equal(lines[i], $"config {name} -> {Err(err)}");
            i++;
        }
        while (i < lines.Length)
        {
            i = Scenario(lines, i);
        }
    }

    private static int Scenario(string[] lines, int i)
    {
        string head = lines[i++];
        // scenario N isolate=B control="X" sessions="Y" policy=JSON
        string[] f = head.Split(' ', 6);
        bool isolate = f[2] == "isolate=true";
        string control = f[3]["control=".Length..].Trim('"');
        string sessions = f[4]["sessions=".Length..].Trim('"');
        string policyJson = f[5]["policy=".Length..];
        using var inet = new NatTestInternet();
        GoNetip.AddrPort controlAP = control.Length != 0 ? GoNetip.ParseAddrPort(control) : default;
        NATPolicy? policy = null;
        if (policyJson.Length != 0)
        {
            policy = new NATPolicy(Compile(policyJson), controlAP);
        }
        bool lookup = lines[i] == "lookup hook";
        if (lookup)
        {
            i++;
        }
        TuningValues t = default(TuningValues).Set("net.dns.upstream_timeout", "10s");
        if (sessions.Length != 0)
        {
            t = t.Set("net.nat.udp_sessions", sessions);
        }
        GoError? err = NatForwarder.NewNATStack(new NATConfig
        {
            IsolateLAN = isolate,
            DialContext = inet.Dial,
            DNSServers = ["192.0.2.53:53", "192.0.2.54:53"],
            Tuning = t,
            ControlTCPAddr = controlAP,
            Policy = policy,
            LookupHost = lookup ? inet.Lookup : null,
        }, out NetStack? s, out NatForwarder? nf);
        Assert.Null(err);
        Assert.Equal(lines[i++], $"resolv {GoText.Quote(nf!.GuestResolvConf())}");

        using var stop = new CancellationTokenSource();
        var upstream = new System.Collections.Concurrent.BlockingCollection<UpstreamQuery>();
        var udpServer = new Thread(() =>
        {
            byte[] buf = new byte[65535];
            while (true)
            {
                EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                int n;
                try
                {
                    n = inet.DnsUdp.ReceiveFrom(buf, ref from);
                }
                catch (Exception e) when (e is SocketException or ObjectDisposedException)
                {
                    return;
                }
                if (n == 0)
                {
                    // Dispose shut the socket down; DNS queries are never empty.
                    return;
                }
                byte[] q = buf.AsSpan(0, n).ToArray();
                EndPoint to = from;
                upstream.Add(new UpstreamQuery("udp", q, b =>
                {
                    if (b is not null)
                    {
                        inet.DnsUdp.SendTo(b, to);
                    }
                }));
            }
        })
        { IsBackground = true };
        udpServer.Start();
        var tcpServer = new Thread(() =>
        {
            while (true)
            {
                Socket c;
                try
                {
                    c = inet.DnsTcp.Accept();
                }
                catch (Exception e) when (e is SocketException or ObjectDisposedException)
                {
                    return;
                }
                new Thread(() =>
                {
                    using (c)
                    {
                        try
                        {
                            byte[] l = new byte[2];
                            ReadFull(c, l);
                            byte[] q = new byte[BinaryPrimitives.ReadUInt16BigEndian(l)];
                            ReadFull(c, q);
                            using var done = new ManualResetEventSlim();
                            upstream.Add(new UpstreamQuery("tcp", q, b =>
                            {
                                if (b is not null)
                                {
                                    byte[] framed = new byte[2 + b.Length];
                                    BinaryPrimitives.WriteUInt16BigEndian(framed, (ushort)b.Length);
                                    b.CopyTo(framed, 2);
                                    try
                                    {
                                        c.Send(framed);
                                    }
                                    catch (SocketException)
                                    {
                                    }
                                }
                                done.Set();
                            }));
                            done.Wait();
                        }
                        catch (Exception e) when (e is SocketException or EndOfStreamException or ObjectDisposedException)
                        {
                        }
                    }
                })
                { IsBackground = true }.Start();
            }
        })
        { IsBackground = true };
        tcpServer.Start();

        var pairs = new List<Pair>();
        UdpConn? lastUDP = null;

        while (true)
        {
            int start = i;
            string line = lines[i++];
            while (i < lines.Length && !IsHead(lines[i]) && !lines[i].StartsWith("end ", StringComparison.Ordinal))
            {
                i++;
            }
            string[] block = lines[start..i];
            var output = new List<string>();
            string[] g = line.Split(' ');
            if (g[0] == "close")
            {
                foreach (Pair p in pairs)
                {
                    p.Guest.Close();
                    p.Host.Dispose();
                }
                lastUDP?.Close();
                output.Add($"close {Err(nf.Close())}");
                s!.Close();
                Assert.Equal(string.Join('\n', block), string.Join('\n', output));
                Assert.StartsWith("end ", lines[i]);
                i++;
                return i;
            }
            switch (g[0])
            {
                case "tcp":
                {
                    output.Add(line);
                    GoNetip.AddrPort ap = GoNetip.ParseAddrPort(g[1]);
                    string dst = ap.Addr.ToString();
                    TcpConn? gc = null;
                    string? res = null;
                    // As the oracle: one second for a silent drop, thirty otherwise.
                    using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(SilentDrop(nf, policy, dst, ap.Port) ? 1 : 30)))
                    {
                        try
                        {
                            gc = Gonet.DialContextTCP(s!, new FullAddress { Addr = Address.AddrFrom4(ap.Addr.As4()), Port = ap.Port }, Ipv4.ProtocolNumber, cts.Token);
                        }
                        catch (OperationCanceledException)
                        {
                            res = "connect timeout";
                        }
                        catch (IOException e)
                        {
                            res = "connect " + ExErr(e);
                        }
                    }
                    output.AddRange(inet.TakeDials());
                    if (res is not null)
                    {
                        output.Add(res);
                    }
                    else if (dst == "10.0.2.3")
                    {
                        output.Add("connect dns");
                        gc!.Close();
                    }
                    else
                    {
                        Socket hc = AcceptWithTimeout(inet.Tcp, 30);
                        var flow = new NATPolicyFlow(NATPolicyDirection.Egress, 6, GoNetip.ParseAddr("10.0.2.15"), ap.Addr, dst == "10.0.2.2" ? GoNetip.ParseAddr("127.0.0.1") : default, ap.Port, true);
                        pairs.Add(new Pair(gc!, hc) { Flow = flow });
                        output.Add($"connect ok {pairs.Count - 1}");
                    }
                    break;
                }
                case "data":
                {
                    int idx = int.Parse(g[1], CultureInfo.InvariantCulture);
                    int n = int.Parse(g[2], CultureInfo.InvariantCulture);
                    byte seed = byte.Parse(g[3], CultureInfo.InvariantCulture);
                    bool toHost = g[4] == "tohost=true";
                    Pair p = pairs[idx];
                    string prefix = $"data {idx} {n} {seed} tohost={(toHost ? "true" : "false")} -> ";
                    if (p.Dead)
                    {
                        output.Add(prefix + "revoked");
                        break;
                    }
                    if ((toHost && p.GuestShut) || (!toHost && p.HostShut))
                    {
                        output.Add(prefix + "shut");
                        break;
                    }
                    byte[] data = Pattern(n, seed);
                    byte[] got = new byte[n];
                    Exception? werr = null;
                    var wt = new Thread(() =>
                    {
                        try
                        {
                            if (toHost)
                            {
                                p.Guest.Write(data);
                            }
                            else
                            {
                                p.Host.Send(data);
                            }
                        }
                        catch (Exception e) when (e is IOException or SocketException)
                        {
                            werr = e;
                        }
                    });
                    wt.Start();
                    string rtext;
                    if (toHost)
                    {
                        p.Host.ReceiveTimeout = 30_000;
                        rtext = GoReadFull(b => p.Host.Receive(b), got);
                    }
                    else
                    {
                        p.Guest.SetReadDeadline(DateTime.UtcNow.AddSeconds(30));
                        rtext = GoReadFull(b => p.Guest.Read(b), got);
                    }
                    wt.Join();
                    output.Add(prefix + $"write={ExErr(werr)} read={rtext} match={(got.AsSpan().SequenceEqual(data) ? "true" : "false")}");
                    break;
                }
                case "shut":
                {
                    int idx = int.Parse(g[1], CultureInfo.InvariantCulture);
                    Pair p = pairs[idx];
                    if (p.Dead)
                    {
                        output.Add($"shut {idx} -> revoked");
                        break;
                    }
                    byte[] one = new byte[1];
                    if (g[2] == "guest")
                    {
                        Exception? werr = null;
                        try
                        {
                            p.Guest.CloseWrite();
                        }
                        catch (IOException e)
                        {
                            werr = e;
                        }
                        p.GuestShut = true;
                        p.Host.ReceiveTimeout = 30_000;
                        bool eof = p.Host.Receive(one) == 0;
                        output.Add($"shut {idx} guest -> {ExErr(werr)} eof={(eof ? "true" : "false")}");
                    }
                    else
                    {
                        p.Host.Shutdown(SocketShutdown.Send);
                        p.HostShut = true;
                        p.Guest.SetReadDeadline(DateTime.UtcNow.AddSeconds(30));
                        bool eof = p.Guest.Read(one, 0, 1) == 0;
                        output.Add($"shut {idx} host -> ok eof={(eof ? "true" : "false")}");
                    }
                    break;
                }
                case "udp":
                {
                    output.Add(line);
                    GoNetip.AddrPort ap = GoNetip.ParseAddrPort(g[1]);
                    int n = int.Parse(g[2], CultureInfo.InvariantCulture);
                    byte seed = byte.Parse(g[3], CultureInfo.InvariantCulture);
                    bool reply = g[4] == "reply=true";
                    UdpConn uc = Gonet.DialUDP(s!, null, null, Ipv4.ProtocolNumber);
                    string werr = "ok";
                    try
                    {
                        uc.WriteTo(Pattern(n, seed), new IPEndPoint(new IPAddress(ap.Addr.AsSlice()), ap.Port));
                    }
                    catch (IOException e)
                    {
                        werr = ExErr(e);
                    }
                    List<string> d = inet.TakeDials();
                    output.AddRange(d);
                    output.Add("send " + werr);
                    if (d.Count == 0)
                    {
                        uc.Close();
                        break;
                    }
                    byte[] buf = new byte[65535];
                    inet.Udp.ReceiveTimeout = 30_000;
                    EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                    int m = inet.Udp.ReceiveFrom(buf, ref from);
                    output.Add("host got " + Convert.ToHexStringLower(buf.AsSpan(0, m)));
                    lastUDP?.Close();
                    lastUDP = uc;
                    if (reply)
                    {
                        inet.Udp.SendTo(Pattern((n / 2) + 1, (byte)(seed + 1)), from);
                        uc.SetReadDeadline(DateTime.UtcNow.AddSeconds(30));
                        int k = uc.ReadFrom(buf, out IPEndPoint? src);
                        output.Add($"guest got {Convert.ToHexStringLower(buf.AsSpan(0, k))} from {src}");
                    }
                    break;
                }
                case "ping":
                    output.Add(line);
                    output.Add(Ping(s!, g[1], ushort.Parse(g[2], CultureInfo.InvariantCulture)));
                    break;
                case "dns":
                {
                    output.Add(line);
                    bool viaTCP = g[1] == "tcp=true";
                    byte[] q = Convert.FromHexString(g[2]);
                    // As the oracle: 2 s for a query without a reply, 30 s otherwise.
                    var dnsFlow = new NATPolicyFlow(NATPolicyDirection.Egress, viaTCP ? (byte)6 : (byte)17, GoNetip.ParseAddr("10.0.2.15"), GoNetip.ParseAddr("10.0.2.3"), default, 53, true);
                    int replyWait = q.Length < 12 || !policy.Allows(dnsFlow) ? 2 : 30;
                    var actions = new Queue<string>(block.Where(l => l.StartsWith("upstream ", StringComparison.Ordinal)).Select(l => l[(l.LastIndexOf(' ') + 1)..]));
                    if (viaTCP)
                    {
                        TcpConn gc;
                        using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(SilentDrop(nf, policy, "10.0.2.3", 53) ? 1 : 30)))
                        {
                            try
                            {
                                gc = Gonet.DialContextTCP(s!, new FullAddress { Addr = Address.AddrFrom4(10, 0, 2, 3), Port = 53 }, Ipv4.ProtocolNumber, cts.Token);
                            }
                            catch (IOException e)
                            {
                                output.AddRange(inet.TakeDials());
                                output.Add("connect " + ExErr(e));
                                break;
                            }
                        }
                        DnsExchange(output, inet, upstream, actions, () =>
                        {
                            byte[] framed = new byte[2 + q.Length];
                            BinaryPrimitives.WriteUInt16BigEndian(framed, (ushort)q.Length);
                            q.CopyTo(framed, 2);
                            gc.Write(framed);
                        }, () =>
                        {
                            gc.SetReadDeadline(DateTime.UtcNow.AddSeconds(replyWait));
                            byte[] l = new byte[2];
                            gc.ReadExactly(l);
                            byte[] b = new byte[BinaryPrimitives.ReadUInt16BigEndian(l)];
                            gc.ReadExactly(b);
                            return b;
                        });
                        gc.Close();
                        break;
                    }
                    UdpConn uc = Gonet.DialUDP(s!, null, new FullAddress { Addr = Address.AddrFrom4(10, 0, 2, 3), Port = 53 }, Ipv4.ProtocolNumber);
                    DnsExchange(output, inet, upstream, actions, () => uc.Write(q), () =>
                    {
                        uc.SetReadDeadline(DateTime.UtcNow.AddSeconds(replyWait));
                        byte[] b = new byte[65535];
                        int k = uc.Read(b);
                        return b.AsSpan(0, k).ToArray();
                    });
                    uc.Close();
                    break;
                }
                case "isolate":
                {
                    bool v = g[1] == "true";
                    nf.SetIsolateLAN(v);
                    output.Add($"isolate {(v ? "true" : "false")} -> {(nf.IsolateLAN() ? "true" : "false")}");
                    break;
                }
                case "policy":
                {
                    string json = line["policy ".Length..line.LastIndexOf(" -> ", StringComparison.Ordinal)];
                    output.Add($"policy {json} -> {Err(policy.Replace(Compile(json)))}");
                    // Wait for the relays of denied flows to close, as the oracle does.
                    for (int k = 0; k < pairs.Count; k++)
                    {
                        Pair rp = pairs[k];
                        if (rp.Dead || policy.Allows(rp.Flow))
                        {
                            continue;
                        }
                        rp.Host.ReceiveTimeout = 30_000;
                        int got;
                        try
                        {
                            got = rp.Host.Receive(new byte[1]);
                        }
                        catch (SocketException)
                        {
                            got = 0;
                        }
                        rp.Dead = true;
                        output.Add($"revoked {k} n={got}");
                    }
                    break;
                }
                case "quiesce":
                    output.Add(line);
                    nf.QuiesceForSave();
                    output.Add(Ping(s!, g[1], 1));
                    output.Add($"resume {Err(nf.ResumeAfterSave())}");
                    output.Add(Ping(s!, g[1], 2));
                    break;
                case "resolve":
                {
                    ushort port = ushort.Parse(g[2], CultureInfo.InvariantCulture);
                    GoError? rerr = nf.ResolveOutboundTarget(GoNetip.ParseAddr(g[1]), port, out string res);
                    output.Add($"resolve {g[1]} {port} -> {GoText.Quote(res)} {Err(rerr)}");
                    break;
                }
                default:
                    throw new InvalidOperationException("unknown line " + line);
            }
            Assert.Equal(string.Join('\n', block), string.Join('\n', output));
        }
    }

    // natSilentDrop of the oracle.
    private static bool SilentDrop(NatForwarder nf, NATPolicy? policy, string dst, ushort port)
    {
        if (dst is "10.0.2.15" or "127.0.0.1")
        {
            return false;
        }
        var flow = new NATPolicyFlow(NATPolicyDirection.Egress, 6, GoNetip.ParseAddr("10.0.2.15"), GoNetip.ParseAddr(dst), default, port, true);
        if (dst == "10.0.2.3" && port == 53)
        {
            return !policy.Allows(flow);
        }
        GoError? err = nf.ResolveOutboundTarget(GoNetip.ParseAddr(dst), port, out _);
        if (err is not null)
        {
            return err.Message == "netbackend: NAT denies outbound target";
        }
        if (dst == "10.0.2.2")
        {
            flow.RemoteAlias = GoNetip.ParseAddr("127.0.0.1");
        }
        return !policy.Allows(flow);
    }

    private static CompiledNATPolicy Compile(string json)
    {
        Assert.Null(NatPolicy.ParseNATPolicy(Encoding.UTF8.GetBytes(json), out NATPolicyConfig cfg));
        Assert.Null(NatPolicy.CompileNATPolicy(cfg, out CompiledNATPolicy? compiled));
        return compiled!;
    }

    private static void DnsExchange(List<string> output, NatTestInternet inet, System.Collections.Concurrent.BlockingCollection<UpstreamQuery> upstream, Queue<string> actions, Action send, Func<byte[]> read)
    {
        // The upstream dials whose queries are printed.
        int recorded = inet.DnsDialCount();
        try
        {
            send();
        }
        catch (IOException e)
        {
            output.Add("send " + ExErr(e));
            return;
        }
        byte[]? reply = null;
        bool done = false;
        var lk = new object();
        var reader = new Thread(() =>
        {
            byte[]? b = null;
            try
            {
                b = read();
            }
            catch (Exception e) when (e is IOException or EndOfStreamException)
            {
            }
            lock (lk)
            {
                reply = b;
                done = true;
                Monitor.PulseAll(lk);
            }
        });
        reader.Start();
        void Answer(UpstreamQuery uq)
        {
            recorded++;
            string action = actions.Count > 0 ? actions.Dequeue() : "missing";
            output.AddRange(inet.TakeDials());
            output.Add($"upstream {uq.Proto} {ZeroID(uq.Q)} -> {action}");
            switch (action)
            {
                case "drop":
                    uq.Reply(null);
                    break;
                case "badid":
                    uq.Reply(DnsAnswer(uq.Q, "badid"));
                    if (uq.Proto == "udp")
                    {
                        uq.Reply(DnsAnswer(uq.Q, "answer"));
                    }
                    break;
                default:
                    uq.Reply(DnsAnswer(uq.Q, action));
                    break;
            }
        }
        while (true)
        {
            if (upstream.TryTake(out UpstreamQuery? uq, 20))
            {
                Answer(uq);
                continue;
            }
            lock (lk)
            {
                if (!done)
                {
                    continue;
                }
            }
            // As the oracle: each upstream dial carries one query. A server
            // helper can report its query after the reply, if the relay timed
            // out first; record the query before the reply all the same.
            while (recorded < inet.DnsDialCount())
            {
                Assert.True(upstream.TryTake(out UpstreamQuery? late, 30_000), "the relay dialed an upstream DNS server, but no query arrived");
                Answer(late!);
            }
            reader.Join();
            output.AddRange(inet.TakeDials());
            output.Add(reply is null ? "reply none" : "reply " + Convert.ToHexStringLower(reply));
            return;
        }
    }

    private static string Ping(NetStack s, string dst, ushort ident)
    {
        var wq = new Queue();
        Assert.Null(s.NewEndpoint(Gvx.Tcpip.Transport.Icmp.Icmp.ProtocolNumber4, Ipv4.ProtocolNumber, wq, out IEndpoint? ep));
        byte[] echo = new byte[Header.ICMPv4MinimumSize + 4];
        var ih = new ICMPv4(echo);
        ih.SetType(ICMPv4Type.ICMPv4Echo);
        ih.SetIdent(ident);
        ih.SetSequence(7);
        "ping"u8.CopyTo(echo.AsSpan(Header.ICMPv4MinimumSize));
        ih.SetChecksum(0);
        ih.SetChecksum((ushort)~Gvx.Tcpip.Checksum.Calculate(echo, 0));
        IpAddr a = GoNetip.ParseAddr(dst);
        Error? terr = ep!.Write(new BytesPayloader(echo), new WriteOptions { To = new FullAddress { Addr = Address.AddrFrom4(a.As4()) } }, out _);
        byte[] outBuf = new byte[256];
        Error? rerr = ep.Read(new SliceWriter(outBuf), new ReadOptions { NeedRemoteAddr = true }, out ReadResult res);
        ep.Close();
        if (terr is not null)
        {
            return $"ping send {terr}";
        }
        if (rerr is not null)
        {
            return $"ping none {rerr}";
        }
        return $"ping reply from {res.RemoteAddr.Addr} {Convert.ToHexStringLower(outBuf.AsSpan(Header.ICMPv4MinimumSize, (int)res.Count - Header.ICMPv4MinimumSize))}";
    }

    private delegate int SpanRead(Span<byte> b);

    // io.ReadFull with Go's error text: EOF before any byte, unexpected EOF after some.
    private static string GoReadFull(SpanRead read, byte[] b)
    {
        int n = 0;
        while (n < b.Length)
        {
            int m;
            try
            {
                m = read(b.AsSpan(n));
            }
            catch (Exception e) when (e is IOException or SocketException)
            {
                return ExErr(e);
            }
            if (m == 0)
            {
                return n == 0 ? "err \"EOF\"" : "err \"unexpected EOF\"";
            }
            n += m;
        }
        return "ok";
    }

    private static Socket AcceptWithTimeout(Socket l, int seconds)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
        return l.AcceptAsync(cts.Token).AsTask().GetAwaiter().GetResult();
    }

    private static void ReadFull(Socket s, byte[] b)
    {
        int n = 0;
        while (n < b.Length)
        {
            int m = s.Receive(b, n, b.Length - n, SocketFlags.None);
            if (m == 0)
            {
                throw new EndOfStreamException();
            }
            n += m;
        }
    }
}
