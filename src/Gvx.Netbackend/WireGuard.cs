// Port of the configuration half of pkg/netbackend/wireguard_endpoint.go:
// WireGuardConfig, ParseWireGuardINI, validateWireGuardConfig (with an
// RFC 7748 X25519 for crypto/ecdh's checks), resolveWireGuardPeerEndpoint,
// wireGuardIPCConfig, and the DNS server list parsers of dns_relay.go.
//
// The data path (wireguard-go's device, the pre-bound bind, and the DNS
// relay on the wg stack) is not ported: wireguard-go has no C# port yet.

using System.Globalization;
using System.Numerics;
using System.Text;
using Gvx.Errors;
using Gvx.Tuning;
using Duration = Gvx.Time.Duration;
using IpAddr = Gvx.GoNetip.Addr;
using TuningValues = Gvx.Tuning.Values;

namespace Gvx.Netbackend;

/// <summary>Configures the L3 in-memory WireGuard endpoint (Go: WireGuardConfig).</summary>
public sealed class WireGuardConfig
{
    public byte[] PrivateKey = new byte[32];
    public byte[] PeerPublicKey = new byte[32];
    public byte[] PresharedKey = new byte[32];
    public string PeerEndpoint = "";
    public GoNetip.Prefix GuestIPv4;
    public GoNetip.Prefix GuestIPv6;
    public List<GoNetip.Prefix> AllowedIPs = [];

    /// <summary>The keepalive interval in nanoseconds.</summary>
    public long PersistentKeepalive;
    public uint MTU;
    public string ListenUDPAddr = "";
    public List<string> DNSServers = [];
    public List<string> HostDNSServers = [];
    public Func<GoContext, string, IReadOnlyList<IpAddr>>? LookupHost;
    public StackOptions Stack = new();
    public TuningValues Tuning;

    /// <summary>A copy with independent lists and keys.</summary>
    public WireGuardConfig Clone()
    {
        var c = (WireGuardConfig)MemberwiseClone();
        c.PrivateKey = (byte[])PrivateKey.Clone();
        c.PeerPublicKey = (byte[])PeerPublicKey.Clone();
        c.PresharedKey = (byte[])PresharedKey.Clone();
        c.AllowedIPs = [.. AllowedIPs];
        c.DNSServers = [.. DNSServers];
        c.HostDNSServers = [.. HostDNSServers];
        return c;
    }
}

/// <summary>WireGuard configuration functions of pkg/netbackend.</summary>
public static class WireGuard
{
    /// <summary>The default L3 MTU of eth0 in the wg mode.</summary>
    public const uint DefaultWireGuardMTU = 1420;

    /// <summary>The default address of the pre-bound UDP socket.</summary>
    public const string DefaultWireGuardListenAddr = ":0";

    private const uint MinMTU = 576;
    private const uint MinMTUWithIPv6 = 1280;
    private const long MaxKeepaliveSecs = (1 << 16) - 1;

    /// <summary>wireguard-go's device.MaxContentSize.</summary>
    public const uint MaxContentSize = 65535 - 32;

    private const long Second = 1_000_000_000;

    private static bool IsZero(byte[] k) => k.AsSpan().IndexOfAnyExcept((byte)0) < 0;

    /// <summary>
    /// Parses a wg-quick INI configuration with one [Interface] and one [Peer]
    /// section (ParseWireGuardINI).
    /// </summary>
    public static GoError? ParseWireGuardINI(string iniText, out WireGuardConfig cfg)
    {
        cfg = new WireGuardConfig();
        var c = new WireGuardConfig { MTU = DefaultWireGuardMTU };
        int section = 0;
        int peers = 0;
        bool haveAddr4 = false, haveAddr6 = false;
        string[] lines = iniText.Split('\n');
        for (int lineNo = 0; lineNo < lines.Length; lineNo++)
        {
            string line = lines[lineNo];
            int hash = line.IndexOf('#');
            if (hash >= 0)
            {
                line = line[..hash];
            }
            line = line.Trim();
            if (line.Length == 0 || line.StartsWith(';'))
            {
                continue;
            }
            int n = lineNo + 1;
            GoError Where(GoError err) => new($"netbackend: WireGuard config line {n}: {err.Message}", err);
            GoError WhereText(string text) => Where(new GoError(text));
            if (line.StartsWith('['))
            {
                switch (line.ToLowerInvariant())
                {
                    case "[interface]":
                        if (section != 0)
                        {
                            return WhereText("[Interface] must be the first section");
                        }
                        section = 1;
                        break;
                    case "[peer]":
                        peers++;
                        if (peers > 1)
                        {
                            return WhereText("only one [Peer] section is supported");
                        }
                        section = 2;
                        break;
                    default:
                        return WhereText($"unknown section {GoText.Quote(line)}");
                }
                continue;
            }
            int eq = line.IndexOf('=');
            if (eq == -1)
            {
                return WhereText($"{GoText.Quote(line)} is not a key = value pair");
            }
            string key = line[..eq].Trim().ToLowerInvariant();
            string val = line[(eq + 1)..].Trim();
            GoError? err;
            switch (section)
            {
                case 1:
                    switch (key)
                    {
                        case "privatekey":
                            err = DecodeWGKey(val, out byte[] pk);
                            if (err is not null)
                            {
                                return Where(new GoError("invalid PrivateKey: " + err.Message, err));
                            }
                            c.PrivateKey = pk;
                            break;
                        case "address":
                            foreach (string part in val.Split(','))
                            {
                                err = ParseWGAddress(part.Trim(), out GoNetip.Prefix pfx);
                                if (err is not null)
                                {
                                    return Where(err);
                                }
                                if (pfx.Addr.Is4 && !haveAddr4)
                                {
                                    c.GuestIPv4 = pfx;
                                    haveAddr4 = true;
                                }
                                else if (pfx.Addr.Is6 && !haveAddr6)
                                {
                                    c.GuestIPv6 = pfx;
                                    haveAddr6 = true;
                                }
                                else
                                {
                                    return WhereText($"Address {pfx} repeats an address family; the guest NIC takes one IPv4 and one IPv6 address");
                                }
                            }
                            break;
                        case "mtu":
                            err = ParseUint(val, 32, out ulong m);
                            if (err is not null)
                            {
                                return Where(new GoError($"invalid MTU {GoText.Quote(val)}: {err.Message}", err));
                            }
                            c.MTU = (uint)m;
                            break;
                        case "listenport":
                            err = ParseUint(val, 16, out ulong p);
                            if (err is not null)
                            {
                                return Where(new GoError($"invalid ListenPort {GoText.Quote(val)}: {err.Message}", err));
                            }
                            c.ListenUDPAddr = ":" + p.ToString(CultureInfo.InvariantCulture);
                            break;
                        case "dns":
                            err = NormalizeDNSServers(val.Split(','), true, out string[] servers);
                            if (err is not null)
                            {
                                return Where(err);
                            }
                            c.DNSServers.AddRange(servers);
                            break;
                        case "fwmark":
                        case "table":
                        case "preup":
                        case "postup":
                        case "predown":
                        case "postdown":
                        case "saveconfig":
                            return WhereText($"[Interface] key {GoText.Quote(key)} is not supported");
                        default:
                            return WhereText($"unknown [Interface] key {GoText.Quote(key)}");
                    }
                    break;
                case 2:
                    switch (key)
                    {
                        case "publickey":
                            err = DecodeWGKey(val, out byte[] pub);
                            if (err is not null)
                            {
                                return Where(new GoError("invalid PublicKey: " + err.Message, err));
                            }
                            c.PeerPublicKey = pub;
                            break;
                        case "presharedkey":
                            err = DecodeWGKey(val, out byte[] psk);
                            if (err is not null)
                            {
                                return Where(new GoError("invalid PresharedKey: " + err.Message, err));
                            }
                            c.PresharedKey = psk;
                            break;
                        case "endpoint":
                            c.PeerEndpoint = val;
                            break;
                        case "allowedips":
                            foreach (string part in val.Split(','))
                            {
                                string pt = part.Trim();
                                if (pt.Length == 0)
                                {
                                    continue;
                                }
                                err = ParseWGAddress(pt, out GoNetip.Prefix pfx);
                                if (err is not null)
                                {
                                    return Where(new GoError("invalid AllowedIPs entry: " + err.Message, err));
                                }
                                c.AllowedIPs.Add(pfx);
                            }
                            break;
                        case "persistentkeepalive":
                            if (string.Equals(val, "off", StringComparison.OrdinalIgnoreCase))
                            {
                                c.PersistentKeepalive = 0;
                                break;
                            }
                            err = ParseUint(val, 16, out ulong secs);
                            if (err is not null)
                            {
                                return Where(new GoError($"invalid PersistentKeepalive {GoText.Quote(val)}: {err.Message}", err));
                            }
                            c.PersistentKeepalive = (long)secs * Second;
                            break;
                        default:
                            return WhereText($"unknown [Peer] key {GoText.Quote(key)}");
                    }
                    break;
                default:
                    return WhereText($"key {GoText.Quote(key)} appears before any section");
            }
        }
        if (IsZero(c.PrivateKey))
        {
            return new GoError("netbackend: WireGuard config has no [Interface] PrivateKey");
        }
        if (peers == 0 || IsZero(c.PeerPublicKey))
        {
            return new GoError("netbackend: WireGuard config has no [Peer] PublicKey");
        }
        cfg = c;
        return null;
    }

    private static GoError? ParseUint(string s, int bits, out ulong v)
    {
        try
        {
            v = GoText.ParseUint(s, 10, bits);
            return null;
        }
        catch (GoNumError e)
        {
            v = 0;
            return new GoError(e.Message);
        }
    }

    // parseWGAddress: "ip/bits" or a bare IP, which becomes a host prefix.
    private static GoError? ParseWGAddress(string s, out GoNetip.Prefix pfx)
    {
        try
        {
            pfx = GoNetip.ParsePrefix(s);
            return null;
        }
        catch (GoNetipException)
        {
        }
        try
        {
            IpAddr a = GoNetip.ParseAddr(s);
            pfx = GoNetip.PrefixFrom(a, a.BitLen);
            return null;
        }
        catch (GoNetipException)
        {
            pfx = default;
            return new GoError($"invalid address {GoText.Quote(s)}");
        }
    }

    // decodeWGKey: 32 bytes in standard base64 or hex.
    private static GoError? DecodeWGKey(string s, out byte[] key)
    {
        key = new byte[32];
        byte[]? b = null;
        if (IsStdBase64(s))
        {
            try
            {
                b = Convert.FromBase64String(s);
            }
            catch (FormatException)
            {
            }
        }
        if (b is { Length: 32 })
        {
            key = b;
            return null;
        }
        if (s.Length == 64 && s.All(char.IsAsciiHexDigit))
        {
            key = Convert.FromHexString(s);
            return null;
        }
        return new GoError("expected 32-byte base64 or hex WireGuard key");
    }

    // base64.StdEncoding accepts only its alphabet with padding, and ignores \r and \n.
    private static bool IsStdBase64(string s)
    {
        foreach (char ch in s)
        {
            if (!(char.IsAsciiLetterOrDigit(ch) || ch is '+' or '/' or '=' or '\r' or '\n'))
            {
                return false;
            }
        }
        string t = s.Replace("\r", "", StringComparison.Ordinal).Replace("\n", "", StringComparison.Ordinal);
        return t.Length % 4 == 0;
    }

    /// <summary>validateWireGuardConfig: checks keys, addresses, the MTU, and the keepalive; masks AllowedIPs.</summary>
    public static GoError? ValidateWireGuardConfig(WireGuardConfig cfg)
    {
        if (IsZero(cfg.PrivateKey))
        {
            return new GoError("netbackend: WireGuard PrivateKey is not set");
        }
        if (IsZero(cfg.PeerPublicKey))
        {
            return new GoError("netbackend: WireGuard PeerPublicKey is not set");
        }
        byte[] shared = X25519.ScalarMult(cfg.PrivateKey, cfg.PeerPublicKey);
        if (IsZero(shared))
        {
            return new GoError("netbackend: WireGuard PeerPublicKey is not a valid curve point: crypto/ecdh: bad X25519 remote ECDH input: low order point");
        }
        if (X25519.PublicKey(cfg.PrivateKey).AsSpan().SequenceEqual(cfg.PeerPublicKey))
        {
            return new GoError("netbackend: WireGuard PeerPublicKey equals the public key of PrivateKey");
        }
        if (!cfg.GuestIPv4.Addr.Is4)
        {
            return new GoError($"netbackend: WireGuard GuestIPv4 {cfg.GuestIPv4} is not an IPv4 prefix");
        }
        uint minMTU = MinMTU;
        if (cfg.GuestIPv6.IsValid)
        {
            if (!cfg.GuestIPv6.Addr.Is6 || cfg.GuestIPv6.Addr.Is4In6)
            {
                return new GoError($"netbackend: WireGuard GuestIPv6 {cfg.GuestIPv6} is not an IPv6 prefix");
            }
            minMTU = MinMTUWithIPv6;
        }
        if (cfg.MTU < minMTU || cfg.MTU > MaxContentSize)
        {
            return new GoError($"netbackend: WireGuard MTU {cfg.MTU} is outside {minMTU}..{MaxContentSize}");
        }
        for (int i = 0; i < cfg.AllowedIPs.Count; i++)
        {
            if (!cfg.AllowedIPs[i].IsValid)
            {
                return new GoError($"netbackend: WireGuard AllowedIPs[{i}] is not a valid prefix");
            }
            cfg.AllowedIPs[i] = cfg.AllowedIPs[i].Masked();
        }
        long ka = cfg.PersistentKeepalive;
        if (ka < 0 || ka % Second != 0 || ka / Second > MaxKeepaliveSecs)
        {
            return new GoError($"netbackend: WireGuard PersistentKeepalive {new Duration(ka)} must be 0..{MaxKeepaliveSecs} whole seconds");
        }
        return null;
    }

    /// <summary>checkWireGuardPeerEndpoint: the address unmapped, with a specific address and port.</summary>
    public static GoError? CheckWireGuardPeerEndpoint(string endpoint, GoNetip.AddrPort ap, out GoNetip.AddrPort result)
    {
        result = default;
        ap = new GoNetip.AddrPort(ap.Addr.Unmap(), ap.Port);
        if (ap.Addr.IsUnspecified || ap.Port == 0)
        {
            return new GoError($"netbackend: WireGuard peer endpoint {GoText.Quote(endpoint)} needs a specific address and a non-zero port");
        }
        result = ap;
        return null;
    }

    /// <summary>resolveWireGuardPeerEndpoint: a literal "ip:port", or a host name looked up with lookup.</summary>
    public static GoError? ResolveWireGuardPeerEndpoint(GoContext ctx, string endpoint, Func<GoContext, string, string, (IReadOnlyList<IpAddr> Addrs, GoError? Err)> lookup, out GoNetip.AddrPort result)
    {
        result = default;
        if (endpoint.Length == 0)
        {
            return null;
        }
        try
        {
            return CheckWireGuardPeerEndpoint(endpoint, GoNetip.ParseAddrPort(endpoint), out result);
        }
        catch (GoNetipException)
        {
        }
        if (!GoNet.SplitHostPort(endpoint, out string host, out string portStr, out string? serr))
        {
            return new GoError($"netbackend: invalid WireGuard peer endpoint {GoText.Quote(endpoint)}: {serr}");
        }
        GoError? err = ParseUint(portStr, 16, out ulong port);
        if (err is not null)
        {
            return new GoError($"netbackend: invalid WireGuard peer endpoint port {GoText.Quote(portStr)}: {err.Message}", err);
        }
        (IReadOnlyList<IpAddr> addrs, GoError? lerr) = lookup(ctx, "ip", host);
        if (lerr is not null)
        {
            return new GoError($"netbackend: resolve WireGuard peer endpoint {GoText.Quote(endpoint)}: {lerr.Message}", lerr);
        }
        if (addrs.Count == 0)
        {
            return new GoError($"netbackend: WireGuard peer endpoint {GoText.Quote(endpoint)} has no addresses");
        }
        return CheckWireGuardPeerEndpoint(endpoint, new GoNetip.AddrPort(addrs[0].Unmap(), (ushort)port), out result);
    }

    /// <summary>wireGuardIPCConfig: the UAPI text that configures wireguard-go's device.</summary>
    public static string WireGuardIPCConfig(WireGuardConfig cfg, GoNetip.AddrPort peerEndpoint)
    {
        var b = new StringBuilder();
        b.Append("private_key=").Append(Convert.ToHexStringLower(cfg.PrivateKey)).Append('\n');
        b.Append("public_key=").Append(Convert.ToHexStringLower(cfg.PeerPublicKey)).Append('\n');
        if (!IsZero(cfg.PresharedKey))
        {
            b.Append("preshared_key=").Append(Convert.ToHexStringLower(cfg.PresharedKey)).Append('\n');
        }
        if (peerEndpoint.Addr.IsValid)
        {
            b.Append("endpoint=").Append(peerEndpoint.ToString()).Append('\n');
        }
        b.Append("persistent_keepalive_interval=").Append((cfg.PersistentKeepalive / Second).ToString(CultureInfo.InvariantCulture)).Append('\n');
        b.Append("replace_allowed_ips=true\n");
        foreach (GoNetip.Prefix p in cfg.AllowedIPs)
        {
            b.Append("allowed_ip=").Append(p.ToString()).Append('\n');
        }
        return b.ToString();
    }

    /// <summary>parseDNSServerAddrPort: "ip:port", or a bare IP on port 53. Unknown service names keep port 53.</summary>
    public static GoError? ParseDNSServerAddrPort(string server, out GoNetip.AddrPort ap)
    {
        ap = default;
        try
        {
            ap = GoNetip.ParseAddrPort(server);
            return null;
        }
        catch (GoNetipException)
        {
        }
        try
        {
            ap = new GoNetip.AddrPort(GoNetip.ParseAddr(server).Unmap(), DnsConfig.DefaultDNSPort);
            return null;
        }
        catch (GoNetipException)
        {
        }
        if (!GoNet.SplitHostPort(server, out string host, out string portStr, out string? serr))
        {
            return new GoError(serr!);
        }
        IpAddr ip;
        try
        {
            ip = GoNetip.ParseAddr(host);
        }
        catch (GoNetipException e)
        {
            return new GoError(e.Message);
        }
        ushort port = DnsConfig.DefaultDNSPort;
        if (LookupPort(portStr, out int p) && p > 0 && p <= 65535)
        {
            port = (ushort)p;
        }
        ap = new GoNetip.AddrPort(ip.Unmap(), port);
        return null;
    }

    // net.LookupPort("udp", service) for numeric services. A name needs the
    // host's services database; the port reports no match, as Go does on a
    // host without one.
    private static bool LookupPort(string service, out int port)
    {
        port = 0;
        if (service.Length == 0 || !service.All(char.IsAsciiDigit))
        {
            return false;
        }
        ulong v = 0;
        foreach (char ch in service)
        {
            v = (v * 10) + (ulong)(ch - '0');
            if (v > 0xFFFF)
            {
                return false;
            }
        }
        port = (int)v;
        return true;
    }

    /// <summary>ParseDNSServers: bare IPs or "ip:port" strings; skips empty entries and rejects the rest.</summary>
    public static GoError? ParseDNSServers(IReadOnlyList<string> raw, out GoNetip.AddrPort[] servers) => ParseDNSServers(raw, false, out servers);

    private static GoError? ParseDNSServers(IReadOnlyList<string> raw, bool skipInvalid, out GoNetip.AddrPort[] servers)
    {
        servers = [];
        var list = new List<GoNetip.AddrPort>();
        foreach (string item in raw)
        {
            string s = item.Trim();
            if (s.Length == 0)
            {
                continue;
            }
            GoError? err = ParseDNSServerAddrPort(s, out GoNetip.AddrPort ap);
            if (err is not null)
            {
                if (skipInvalid)
                {
                    continue;
                }
                return new GoError($"invalid DNS server {GoText.Quote(s)}: {err.Message}", err);
            }
            list.Add(ap);
        }
        servers = [.. list];
        return null;
    }

    /// <summary>normalizeDNSServers: canonical "ip:port" strings.</summary>
    public static GoError? NormalizeDNSServers(IReadOnlyList<string> raw, bool skipInvalid, out string[] servers)
    {
        GoError? err = ParseDNSServers(raw, skipInvalid, out GoNetip.AddrPort[] parsed);
        servers = err is null ? parsed.Select(a => a.ToString()).ToArray() : [];
        return err;
    }
}

/// <summary>RFC 7748 X25519 over BigInteger, for the configuration checks of crypto/ecdh.</summary>
internal static class X25519
{
    private static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
    private static readonly BigInteger A24 = 121665;

    public static byte[] PublicKey(byte[] scalar)
    {
        byte[] nine = new byte[32];
        nine[0] = 9;
        return ScalarMult(scalar, nine);
    }

    public static byte[] ScalarMult(byte[] scalar, byte[] point)
    {
        byte[] k = (byte[])scalar.Clone();
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;
        byte[] u = (byte[])point.Clone();
        u[31] &= 127;
        BigInteger kk = new(k, isUnsigned: true, isBigEndian: false);
        BigInteger x1 = new BigInteger(u, isUnsigned: true, isBigEndian: false) % P;
        BigInteger x2 = 1, z2 = 0, x3 = x1, z3 = 1;
        int swap = 0;
        for (int t = 254; t >= 0; t--)
        {
            int kt = (int)((kk >> t) & 1);
            swap ^= kt;
            if (swap != 0)
            {
                (x2, x3) = (x3, x2);
                (z2, z3) = (z3, z2);
            }
            swap = kt;
            BigInteger a = (x2 + z2) % P;
            BigInteger aa = a * a % P;
            BigInteger b = Mod(x2 - z2);
            BigInteger bb = b * b % P;
            BigInteger e = Mod(aa - bb);
            BigInteger c = (x3 + z3) % P;
            BigInteger d = Mod(x3 - z3);
            BigInteger da = d * a % P;
            BigInteger cb = c * b % P;
            x3 = BigInteger.Pow((da + cb) % P, 2) % P;
            z3 = x1 * BigInteger.Pow(Mod(da - cb), 2) % P;
            x2 = aa * bb % P;
            z2 = e * ((aa + (A24 * e)) % P) % P;
        }
        if (swap != 0)
        {
            (x2, x3) = (x3, x2);
            (z2, z3) = (z3, z2);
        }
        BigInteger r = x2 * BigInteger.ModPow(z2, P - 2, P) % P;
        byte[] outBytes = new byte[32];
        r.TryWriteBytes(outBytes, out _, isUnsigned: true, isBigEndian: false);
        return outBytes;
    }

    private static BigInteger Mod(BigInteger v)
    {
        v %= P;
        return v.Sign < 0 ? v + P : v;
    }
}
