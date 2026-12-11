// Port of the host resolver configuration of pkg/netbackend: the helpers of
// dns_relay.go (hostDNSConfig, dedupeStrings, sanitizeSearchDomain,
// capSearchDomains, sanitizeResolvOption, formatGuestResolvConf),
// dns_servers_unix.go (resolv.conf on Linux and macOS), and
// dns_servers_windows.go (GetAdaptersAddresses).

using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Interop;
using IpAddr = Gvx.GoNetip.Addr;

namespace Gvx.Netbackend;

/// <summary>Host resolver settings captured before lockdown (Go: hostDNSConfig).</summary>
public sealed record HostDNSConfig(string[] Servers, string[] Search, string[] Options)
{
    /// <summary>The zero value.</summary>
    public static readonly HostDNSConfig Empty = new([], [], []);
}

/// <summary>Resolver configuration helpers of pkg/netbackend.</summary>
public static class DnsConfig
{
    /// <summary>The standard UDP and TCP port of the virtual DNS relay.</summary>
    public const int DefaultDNSPort = 53;

    internal const string ResolvConfPath = "/etc/resolv.conf";
    internal const string SystemdResolvConfPath = "/run/systemd/resolve/resolv.conf";

    /// <summary>dedupeStrings: keeps the first of each string, in order.</summary>
    public static string[] DedupeStrings(IReadOnlyList<string> input)
    {
        if (input.Count == 0)
        {
            return [];
        }
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var outList = new List<string>(input.Count);
        foreach (string s in input)
        {
            if (seen.Add(s))
            {
                outList.Add(s);
            }
        }
        return [.. outList];
    }

    /// <summary>
    /// sanitizeSearchDomain: validates one search domain, so the guest
    /// resolv.conf never receives empty labels, spaces, or directives.
    /// </summary>
    public static bool SanitizeSearchDomain(string raw, out string domain)
    {
        domain = "";
        string d = raw.Trim();
        if (d.EndsWith('.'))
        {
            d = d[..^1];
        }
        if (d.Length == 0 || Encoding.UTF8.GetByteCount(d) > 253)
        {
            return false;
        }
        foreach (string label in d.Split('.'))
        {
            if (label.Length == 0 || label.Length > 63 || label[0] == '-' || label[^1] == '-')
            {
                return false;
            }
            foreach (char c in label)
            {
                if (!(char.IsAsciiLetterOrDigit(c) || c == '-' || c == '_'))
                {
                    return false;
                }
            }
        }
        domain = d;
        return true;
    }

    /// <summary>capSearchDomains: glibc's bounds of 6 domains and 256 bytes.</summary>
    public static string[] CapSearchDomains(IReadOnlyList<string> domains)
    {
        var outList = new List<string>();
        int total = 0;
        foreach (string d in domains)
        {
            if (outList.Count >= 6)
            {
                break;
            }
            int add = Encoding.UTF8.GetByteCount(d) + (outList.Count > 0 ? 1 : 0);
            if (total + add > 256)
            {
                break;
            }
            outList.Add(d);
            total += add;
        }
        return [.. outList];
    }

    /// <summary>sanitizeResolvOption: the safe subset of resolv.conf options.</summary>
    public static bool SanitizeResolvOption(string raw, out string option)
    {
        option = "";
        string opt = raw.Trim();
        switch (opt)
        {
            case "rotate":
            case "edns0":
            case "single-request":
            case "single-request-reopen":
            case "no-tld-query":
            case "trust-ad":
            case "use-vc":
                option = opt;
                return true;
        }
        int colon = opt.IndexOf(':');
        if (colon < 0)
        {
            return false;
        }
        string key = opt[..colon], val = opt[(colon + 1)..];
        if (!TryAtoi(val, out long n))
        {
            return false;
        }
        (long lo, long hi) = key switch
        {
            "ndots" => (0L, 15L),
            "timeout" => (1L, 30L),
            "attempts" => (1L, 5L),
            _ => (1L, 0L),
        };
        if (n < lo || n > hi)
        {
            return false;
        }
        option = key + ":" + n.ToString(CultureInfo.InvariantCulture);
        return true;
    }

    // strconv.Atoi: an optional sign, then decimal digits, within int64.
    private static bool TryAtoi(string s, out long n)
    {
        n = 0;
        if (s.Length == 0)
        {
            return false;
        }
        int i = s[0] is '+' or '-' ? 1 : 0;
        if (i == s.Length)
        {
            return false;
        }
        for (int j = i; j < s.Length; j++)
        {
            if (!char.IsAsciiDigit(s[j]))
            {
                return false;
            }
        }
        return long.TryParse(s, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out n);
    }

    /// <summary>formatGuestResolvConf: a guest resolv.conf that points at nameserver.</summary>
    public static string FormatGuestResolvConf(string nameserver, IReadOnlyList<string> search, IReadOnlyList<string> options)
    {
        var b = new StringBuilder();
        b.Append("nameserver ").Append(nameserver).Append('\n');
        if (search.Count > 0)
        {
            b.Append("search ").AppendJoin(' ', search).Append('\n');
        }
        if (options.Count > 0)
        {
            b.Append("options ").AppendJoin(' ', options).Append('\n');
        }
        return b.ToString();
    }

    // net.JoinHostPort.
    internal static string JoinHostPort(string host, string port) =>
        host.Contains(':') ? "[" + host + "]:" + port : host + ":" + port;

    // net.SplitHostPort for the well-formed "host:port" and "[host]:port".
    private static bool SplitHost(string hostport, out string host)
    {
        host = "";
        int colon = hostport.LastIndexOf(':');
        if (colon < 0)
        {
            return false;
        }
        if (hostport.StartsWith('['))
        {
            int end = hostport.IndexOf(']');
            if (end < 0 || end + 1 != colon)
            {
                return false;
            }
            host = hostport[1..end];
            return true;
        }
        host = hostport[..colon];
        return !host.Contains(':');
    }

    private static bool TryParseAddr(string s, out IpAddr addr)
    {
        try
        {
            addr = GoNetip.ParseAddr(s);
            return true;
        }
        catch (GoNetipException)
        {
            addr = default;
            return false;
        }
    }

    /// <summary>
    /// parseResolvConfConfig: nameservers, search domains, and safe options
    /// of a resolv.conf file. The last search or domain directive wins.
    /// </summary>
    public static HostDNSConfig ParseResolvConfConfig(string text)
    {
        var servers = new List<string>();
        string[] search = [];
        var options = new List<string>();
        foreach (string raw in text.Split('\n'))
        {
            string line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(';'))
            {
                continue;
            }
            string[] fields = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length < 2)
            {
                continue;
            }
            switch (fields[0].ToLowerInvariant())
            {
                case "nameserver":
                    if (!TryParseAddr(fields[1], out IpAddr addr) || addr.IsUnspecified)
                    {
                        continue;
                    }
                    servers.Add(JoinHostPort(addr.ToString(), "53"));
                    break;
                case "search":
                {
                    var domains = new List<string>();
                    foreach (string f in fields.AsSpan(1))
                    {
                        if (f.StartsWith('#') || f.StartsWith(';'))
                        {
                            break;
                        }
                        if (SanitizeSearchDomain(f, out string d))
                        {
                            domains.Add(d);
                        }
                    }
                    if (domains.Count > 0)
                    {
                        search = DedupeStrings(domains);
                    }
                    break;
                }
                case "domain":
                    if (SanitizeSearchDomain(fields[1], out string dom))
                    {
                        search = [dom];
                    }
                    break;
                case "options":
                    foreach (string f in fields.AsSpan(1))
                    {
                        if (f.StartsWith('#') || f.StartsWith(';'))
                        {
                            break;
                        }
                        if (SanitizeResolvOption(f, out string opt))
                        {
                            options.Add(opt);
                        }
                    }
                    break;
            }
        }
        return new HostDNSConfig(DedupeStrings(servers), CapSearchDomains(search), DedupeStrings(options));
    }

    /// <summary>parseResolvConf: the nameservers of a resolv.conf file.</summary>
    public static string[] ParseResolvConf(string text) => ParseResolvConfConfig(text).Servers;

    /// <summary>isOnlySystemdStub.</summary>
    public static bool IsOnlySystemdStub(IReadOnlyList<string> servers) => servers.Count == 1 && servers[0] == "127.0.0.53:53";

    /// <summary>mergeSystemdFallback: adds the non-loopback upstream servers of the fallback.</summary>
    public static HostDNSConfig MergeSystemdFallback(HostDNSConfig primary, HostDNSConfig fallback)
    {
        var servers = new List<string>(primary.Servers);
        foreach (string s in fallback.Servers)
        {
            if (!SplitHost(s, out string host) || !TryParseAddr(host, out IpAddr addr) || addr.IsLoopback)
            {
                continue;
            }
            servers.Add(s);
        }
        return new HostDNSConfig(
            DedupeStrings(servers),
            primary.Search.Length == 0 ? fallback.Search : primary.Search,
            primary.Options.Length == 0 ? fallback.Options : primary.Options);
    }

    /// <summary>
    /// discoverHostDNSConfig: the host's resolver settings, read before
    /// lockdown. Linux and macOS read resolv.conf; Windows asks its adapters.
    /// </summary>
    public static HostDNSConfig DiscoverHostDNSConfig()
    {
        if (OperatingSystem.IsWindows())
        {
            return AdapterDNSConfig(out HostDNSConfig cfg) == 0 ? cfg : HostDNSConfig.Empty;
        }
        string raw;
        try
        {
            raw = Encoding.UTF8.GetString(File.ReadAllBytes(ResolvConfPath));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return HostDNSConfig.Empty;
        }
        HostDNSConfig c = ParseResolvConfConfig(raw);
        if (IsOnlySystemdStub(c.Servers))
        {
            try
            {
                string fb = Encoding.UTF8.GetString(File.ReadAllBytes(SystemdResolvConfPath));
                c = MergeSystemdFallback(c, ParseResolvConfConfig(fb));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
            }
        }
        return c;
    }

    /// <summary>isSiteLocalDNSPlaceholder: fec0::/10-style placeholders Windows lists without IPv6 DNS.</summary>
    public static bool IsSiteLocalDNSPlaceholder(IpAddr addr)
    {
        if (!addr.Is6)
        {
            return false;
        }
        byte[] b = addr.As16();
        return b[0] == 0xfe && b[1] == 0xc0;
    }

    // IP_ADAPTER_ADDRESSES_LH field offsets on 64-bit Windows.
    private const int OffNext = 8;
    private const int OffFirstDns = 48;
    private const int OffDnsSuffix = 56;
    private const int OffIfType = 100;
    private const int OffOperStatus = 104;
    private const int OffIpv6IfIndex = 108;

    /// <summary>
    /// adapterDNSConfig: DNS servers and suffixes of the operational
    /// non-loopback adapters. Returns 0 or a Win32 error code.
    /// </summary>
    internal static int AdapterDNSConfig(out HostDNSConfig cfg)
    {
        cfg = HostDNSConfig.Empty;
        const uint flags = 0x1 | 0x2 | 0x4 | 0x20; // skip unicast, anycast, multicast, friendly name
        const int errorBufferOverflow = 111;
        uint size = 15 * 1024;
        byte[]? buf = null;
        for (int i = 0; i < 8; i++)
        {
            if (size == 0)
            {
                return errorBufferOverflow;
            }
            buf = GC.AllocateArray<byte>((int)size, pinned: true);
            int err = Win32Net.GetAdaptersAddresses(0, flags, buf, ref size);
            if (err == 0)
            {
                break;
            }
            if (err != errorBufferOverflow)
            {
                return err;
            }
            buf = null;
        }
        if (buf is null)
        {
            return errorBufferOverflow;
        }
        var servers = new List<string>();
        var search = new List<string>();
        for (nint aa = Marshal.UnsafeAddrOfPinnedArrayElement(buf, 0); aa != 0; aa = Marshal.ReadIntPtr(aa, OffNext))
        {
            if (Marshal.ReadInt32(aa, OffOperStatus) != 1 || Marshal.ReadInt32(aa, OffIfType) == 24)
            {
                continue;
            }
            nint suffix = Marshal.ReadIntPtr(aa, OffDnsSuffix);
            if (suffix != 0 && SanitizeSearchDomain(Marshal.PtrToStringUni(suffix) ?? "", out string d))
            {
                search.Add(d);
            }
            uint ipv6IfIndex = (uint)Marshal.ReadInt32(aa, OffIpv6IfIndex);
            // IP_ADAPTER_DNS_SERVER_ADDRESS: Length, Reserved, Next, then SOCKET_ADDRESS.
            for (nint dns = Marshal.ReadIntPtr(aa, OffFirstDns); dns != 0; dns = Marshal.ReadIntPtr(dns, 8))
            {
                nint sa = Marshal.ReadIntPtr(dns, 16);
                if (sa == 0)
                {
                    continue;
                }
                IpAddr addr;
                switch (Marshal.ReadInt16(sa, 0))
                {
                    case 2:
                    {
                        byte[] ip4 = new byte[4];
                        Marshal.Copy(sa + 4, ip4, 0, 4);
                        addr = IpAddr.From4(ip4);
                        break;
                    }
                    case 23:
                    {
                        byte[] ip6 = new byte[16];
                        Marshal.Copy(sa + 8, ip6, 0, 16);
                        addr = IpAddr.From16(ip6);
                        break;
                    }
                    default:
                        continue;
                }
                addr = addr.Unmap();
                if (addr.IsUnspecified || IsSiteLocalDNSPlaceholder(addr))
                {
                    continue;
                }
                if (addr.Is6 && addr.IsLinkLocalUnicast)
                {
                    // A link-local server is reachable only through its interface.
                    addr = addr.WithZone(ipv6IfIndex.ToString(CultureInfo.InvariantCulture));
                }
                servers.Add(JoinHostPort(addr.ToString(), "53"));
            }
        }
        GC.KeepAlive(buf);
        cfg = new HostDNSConfig(DedupeStrings(servers), CapSearchDomains(DedupeStrings(search)), []);
        return 0;
    }
}
