// Replays tests/golden/netbe_internal/internal.txt (oracle/netbeshadow/emit.go):
// pkg/netbackend's resolver configuration parsers, dial answers, the ICMP
// destination unreachable message, and the WireGuard configuration checks.
// HostDNSConfig replays oracle/hostgolden's "netbedns" step, the real
// discoverHostDNSConfig of the host that runs the tests.

using System.Globalization;
using System.Net.Sockets;
using System.Text;
using Gvx.Errors;
using Gvx.Netbackend;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using IpAddr = Gvx.GoNetip.Addr;

namespace Gvx.Tests;

public sealed class NetbackendInternalGoldenTests
{
    private static string Q(string s) => GoText.Quote(s);

    private static string E(GoError? e) => e is null ? "ok" : "err " + Q(e.Message);

    private static string L(IEnumerable<string> xs) => "[" + string.Join(",", xs.Select(Q)) + "]";

    private static string B(bool b) => b ? "true" : "false";

    private static string Hex(string s) => Convert.ToHexStringLower(Encoding.UTF8.GetBytes(s));

    private static string Unhex(string h) => Encoding.UTF8.GetString(Convert.FromHexString(h));

    private static string AP(GoNetip.AddrPort ap) => ap.ToString();

    private static string Prefixes(IEnumerable<GoNetip.Prefix> ps) => "[" + string.Join(" ", ps.Select(p => p.ToString())) + "]";

    // Parses a list printed by netbeList: ["a","b"].
    private static List<string> ParseList(string s)
    {
        var outList = new List<string>();
        int i = 1;
        while (i < s.Length - 1)
        {
            int j = i + 1;
            while (s[j] != '"' || s[j - 1] == '\\')
            {
                j++;
            }
            outList.Add(System.Text.RegularExpressions.Regex.Unescape(s[(i + 1)..j]));
            i = j + 2;
        }
        return outList;
    }

    private static Exception? DialError(string name) => name switch
    {
        "nil" => null,
        "plain" => new InvalidOperationException("x"),
        "errno" => new SocketException((int)SocketError.HostUnreachable),
        "wrapped" => new IOException("dial", new SocketException((int)SocketError.NetworkDown)),
        "timeout" => new TimeoutException(),
        "canceled" => new OperationCanceledException(new CancellationToken(true)),
        "deadline" => new TimeoutException("context deadline exceeded"),
        _ => throw new ArgumentException(name),
    };

    private static byte[] Key(byte seed)
    {
        byte[] k = new byte[32];
        for (int i = 0; i < 32; i++)
        {
            k[i] = (byte)(seed + (i * 13));
        }
        return k;
    }

    private static WireGuardConfig Mk() => new()
    {
        PrivateKey = Key(1),
        PeerPublicKey = Key(77),
        MTU = 1420,
        GuestIPv4 = GoNetip.ParsePrefix("10.0.2.15/24"),
        AllowedIPs = [GoNetip.ParsePrefix("10.1.2.3/8"), GoNetip.ParsePrefix("::/0")],
    };

    private static void Mod(string name, WireGuardConfig c)
    {
        const long sec = 1_000_000_000;
        switch (name)
        {
            case "ok":
                break;
            case "nopriv":
                c.PrivateKey = new byte[32];
                break;
            case "nopeer":
                c.PeerPublicKey = new byte[32];
                break;
            case "loworder":
                c.PeerPublicKey = new byte[32];
                c.PeerPublicKey[0] = 1;
                break;
            case "zero25519":
                c.PeerPublicKey = new byte[32];
                c.PeerPublicKey[31] = 0x80;
                break;
            case "guest6":
                c.GuestIPv4 = GoNetip.ParsePrefix("fd00::1/64");
                break;
            case "guestnone":
                c.GuestIPv4 = default;
                break;
            case "v6bad":
                c.GuestIPv6 = GoNetip.ParsePrefix("10.0.0.1/8");
                break;
            case "v6mapped":
                c.GuestIPv6 = GoNetip.ParsePrefix("::ffff:10.0.0.1/120");
                break;
            case "v6mtu":
                c.GuestIPv6 = GoNetip.ParsePrefix("fd00::2/64");
                c.MTU = 1279;
                break;
            case "v6mtuok":
                c.GuestIPv6 = GoNetip.ParsePrefix("fd00::2/64");
                c.MTU = 1280;
                break;
            case "mtu575":
                c.MTU = 575;
                break;
            case "mtumax":
                c.MTU = 65503;
                break;
            case "mtubig":
                c.MTU = 65504;
                break;
            case "allowedbad":
                c.AllowedIPs.Add(default);
                break;
            case "ka":
                c.PersistentKeepalive = 25 * sec;
                break;
            case "kafrac":
                c.PersistentKeepalive = 1500 * 1_000_000;
                break;
            case "kaneg":
                c.PersistentKeepalive = -sec;
                break;
            case "kabig":
                c.PersistentKeepalive = 65536 * sec;
                break;
            case "psk":
                c.PresharedKey = Key(200);
                break;
            default:
                throw new ArgumentException(name);
        }
    }

    private static (IReadOnlyList<IpAddr>, GoError?) Lookup(GoContext ctx, string network, string host) => host switch
    {
        "one.example" => ([GoNetip.ParseAddr("::ffff:192.0.2.1"), GoNetip.ParseAddr("192.0.2.2")], null),
        "none.example" => ([], null),
        "zero.example" => ([GoNetip.ParseAddr("0.0.0.0")], null),
        _ => ([], new GoError("no such host")),
    };

    [Fact]
    public void Internal()
    {
        var mismatches = new List<string>();
        foreach (string line in Golden.Lines("netbe_internal", "internal.txt"))
        {
            string[] f = line.Split(' ');
            string got;
            switch (f[0])
            {
                case "searchdomain":
                {
                    bool ok = DnsConfig.SanitizeSearchDomain(Unhex(f[1]), out string d);
                    got = $"searchdomain {f[1]} -> {B(ok)} {Q(d)}";
                    break;
                }
                case "option":
                {
                    bool ok = DnsConfig.SanitizeResolvOption(Unhex(f[1]), out string o);
                    got = $"option {f[1]} -> {B(ok)} {Q(o)}";
                    break;
                }
                case "cap":
                {
                    List<string> ds = ParseList(f[1]);
                    got = $"cap {L(ds)} -> {L(DnsConfig.CapSearchDomains(ds))}";
                    break;
                }
                case "dedupe":
                    got = $"dedupe {L(DnsConfig.DedupeStrings(["a", "b", "a", "", "c", "b", ""]))}";
                    break;
                case "format":
                    got = line.Contains("search", StringComparison.Ordinal)
                        ? $"format {Q(DnsConfig.FormatGuestResolvConf("10.0.2.3", ["a.b", "c"], ["ndots:2", "rotate"]))}"
                        : $"format {Q(DnsConfig.FormatGuestResolvConf("10.0.2.3", [], []))}";
                    break;
                case "resolv":
                {
                    HostDNSConfig c = DnsConfig.ParseResolvConfConfig(Unhex(f[1]));
                    got = $"resolv {f[1]} -> {L(c.Servers)} {L(c.Search)} {L(c.Options)}";
                    break;
                }
                case "merge":
                {
                    HostDNSConfig p = DnsConfig.ParseResolvConfConfig(Unhex(f[1]));
                    HostDNSConfig fb = DnsConfig.ParseResolvConfConfig(Unhex(f[2]));
                    HostDNSConfig m = DnsConfig.MergeSystemdFallback(p, fb);
                    got = $"merge {f[1]} {f[2]} -> {B(DnsConfig.IsOnlySystemdStub(p.Servers))} {L(m.Servers)} {L(m.Search)} {L(m.Options)}";
                    break;
                }
                case "dnsserver":
                {
                    GoError? err = WireGuard.ParseDNSServerAddrPort(Unhex(f[1]), out GoNetip.AddrPort ap);
                    got = $"dnsserver {f[1]} -> {E(err)} {AP(ap)}";
                    break;
                }
                case "dnsservers":
                {
                    string listText = line["dnsservers ".Length..line.IndexOf(" -> ", StringComparison.Ordinal)];
                    List<string> raw = ParseList(listText);
                    GoError? err = WireGuard.ParseDNSServers(raw, out GoNetip.AddrPort[] aps);
                    GoError? err2 = WireGuard.NormalizeDNSServers(raw, true, out string[] ss);
                    got = $"dnsservers {L(raw)} -> {E(err)} [{string.Join(" ", aps.Select(AP))}] {E(err2)} {L(ss)}";
                    break;
                }
                case "errno":
                {
                    long e = long.Parse(f[1], CultureInfo.InvariantCulture);
                    DialAnswer a = TcpDialAnswer.DialErrnoAnswer(e, DialErrnoHost.Linux);
                    bool ok = a.IcmpCode(out ICMPv4Code code);
                    got = $"errno {e} -> {(int)a} {a.Text()} {(int)code} {B(ok)}";
                    break;
                }
                case "classify":
                    got = $"classify {f[1]} -> {(int)TcpDialAnswer.ClassifyDialError(DialError(f[1]))}";
                    break;
                case "unreachable":
                {
                    var id = new TransportEndpointID(
                        ushort.Parse(f[1], CultureInfo.InvariantCulture),
                        AddrOf(f[2]),
                        ushort.Parse(f[3], CultureInfo.InvariantCulture),
                        AddrOf(f[4]));
                    var code = (ICMPv4Code)byte.Parse(f[5], CultureInfo.InvariantCulture);
                    byte[]? pkt = TcpDialAnswer.BuildDestinationUnreachable(id, code);
                    got = $"unreachable {f[1]} {f[2]} {f[3]} {f[4]} {f[5]} -> {B(pkt is not null)} {(pkt is null ? "none" : Convert.ToHexStringLower(pkt))}";
                    break;
                }
                case "ini":
                {
                    GoError? err = WireGuard.ParseWireGuardINI(Unhex(f[1]), out WireGuardConfig c);
                    var b = new StringBuilder($"ini {f[1]} -> {E(err)}");
                    if (err is null)
                    {
                        b.Append($" {Convert.ToHexStringLower(c.PrivateKey)} {Convert.ToHexStringLower(c.PeerPublicKey)} {Convert.ToHexStringLower(c.PresharedKey)} {Q(c.PeerEndpoint)} {c.GuestIPv4} {c.GuestIPv6} {Prefixes(c.AllowedIPs)} {c.PersistentKeepalive} {c.MTU} {Q(c.ListenUDPAddr)} {L(c.DNSServers)}");
                    }
                    got = b.ToString();
                    break;
                }
                case "validate" when f[1] == "equal":
                {
                    WireGuardConfig c = Mk();
                    c.PeerPublicKey = new byte[32];
                    Gvx.Wireguard.Crypto.X25519.ScalarBaseMult(c.PeerPublicKey, c.PrivateKey);
                    got = $"validate equal {Convert.ToHexStringLower(c.PeerPublicKey)} -> {E(WireGuard.ValidateWireGuardConfig(c))}";
                    break;
                }
                case "validate":
                {
                    WireGuardConfig c = Mk();
                    Mod(f[1], c);
                    GoError? err = WireGuard.ValidateWireGuardConfig(c);
                    got = $"validate {f[1]} -> {E(err)} {Prefixes(c.AllowedIPs)}";
                    break;
                }
                case "ipc":
                {
                    WireGuardConfig c = Mk();
                    Mod(f[1], c);
                    Assert.Null(WireGuard.ValidateWireGuardConfig(c));
                    bool withPeer = line.Contains("endpoint=", StringComparison.Ordinal);
                    got = $"ipc {f[1]} {Q(WireGuard.WireGuardIPCConfig(c, withPeer ? GoNetip.ParseAddrPort("[2001:db8::9]:51820") : default))}";
                    break;
                }
                case "endpoint":
                {
                    GoError? err = WireGuard.ResolveWireGuardPeerEndpoint(GoContext.Background, Unhex(f[1]), Lookup, out GoNetip.AddrPort ap);
                    got = $"endpoint {f[1]} -> {E(err)} {AP(ap)}";
                    break;
                }
                case "pkt":
                {
                    byte[] pkt = Convert.FromHexString(f[2]);
                    int[] cuts = f[3].Split(',').Select(x => int.Parse(x, CultureInfo.InvariantCulture)).ToArray();
                    var buf = default(Gvx.Buffer);
                    for (int k = 1; k < cuts.Length; k++)
                    {
                        buf.Append(View.NewWithData(pkt.AsSpan(cuts[k - 1], cuts[k] - cuts[k - 1])));
                    }
                    PacketBuffer p = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = buf });
                    p.NetworkProtocolNumber = (NetworkProtocolNumber)int.Parse(f[4], CultureInfo.InvariantCulture);
                    var dir = (NATPolicyDirection)byte.Parse(f[5], CultureInfo.InvariantCulture);
                    bool ok = NatPolicyPackets.PacketPolicyFlow(p, dir, out NATPolicyFlow flow);
                    p.DecRef();
                    string A(IpAddr a) => a.IsValid ? a.ToString() : "-";
                    got = $"pkt {f[1]} {f[2]} {f[3]} {f[4]} {f[5]} -> {B(ok)} {(int)flow.Direction} {flow.Protocol} {A(flow.Guest)} {A(flow.Remote)} {flow.Port} {B(flow.PortKnown)}";
                    break;
                }
                default:
                    throw new InvalidOperationException("unknown line " + line);
            }
            if (got != line)
            {
                mismatches.Add($"want {line}\ngot  {got}");
            }
        }
        Assert.True(mismatches.Count == 0, $"{mismatches.Count} mismatches\n{string.Join("\n", mismatches.Take(12))}");
    }

    private static Address AddrOf(string s)
    {
        IpAddr a = GoNetip.ParseAddr(s);
        return Address.AddrFromSlice(a.AsSlice());
    }

    [Fact]
    [Trait("Category", HostGolden.Category)]
    public void HostDNSConfig()
    {
        string[] lines = HostGolden.Lines("netbedns");
        HostDNSConfig c = DnsConfig.DiscoverHostDNSConfig();
        Assert.Equal<string>(lines, new[] { $"servers {L(c.Servers)}", $"search {L(c.Search)}", $"options {L(c.Options)}" });
    }
}
