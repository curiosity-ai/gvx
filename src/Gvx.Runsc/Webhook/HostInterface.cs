// Port of ChooseHostInterface from k8s.io/apimachinery
// pkg/util/net/interface.go: the address of the interface that carries the
// default IPv4 route (then IPv6), falling back to a global address on a
// loopback interface, or, without /proc/net/route, the first global
// address of any up interface. Interface flags come from
// /sys/class/net/NAME/flags, the IFF bits Go's net.Interface reports.

using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace Gvx.Webhook;

/// <summary>Go: k8s.io/apimachinery/pkg/util/net.ChooseHostInterface.</summary>
internal static class HostInterface
{
    private const string Ipv4RouteFile = "/proc/net/route";
    private const string Ipv6RouteFile = "/proc/net/ipv6_route";

    private const int FlagUp = 0x1;
    private const int FlagLoopback = 0x8;
    private const int FlagPointToPoint = 0x10;

    private sealed record Route(string Interface, IPAddress Gateway, int Family);

    private sealed record Intf(string Name, int Flags, List<IPAddress> Addrs);

    /// <summary>Returns the chosen address, or null and Go's error text.</summary>
    public static IPAddress? Choose(out string? err)
    {
        err = null;
        if (!File.Exists(Ipv4RouteFile))
        {
            return ChooseFromHostInterfaces(out err);
        }
        var routes = new List<Route>();
        try
        {
            routes.AddRange(ParseV4(File.ReadAllText(Ipv4RouteFile)));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or FormatException)
        {
            err = e.Message;
            return null;
        }
        try
        {
            routes.AddRange(ParseV6(File.ReadAllText(Ipv6RouteFile)));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or FormatException)
        {
        }
        if (routes.Count == 0)
        {
            err = $"no default routes found in {GoText.Quote(Ipv4RouteFile)} or {GoText.Quote(Ipv6RouteFile)}";
            return null;
        }
        foreach (int family in new[] { 4, 6 })
        {
            foreach (Route r in routes)
            {
                if (r.Family != family)
                {
                    continue;
                }
                Intf? intf = Interfaces().FirstOrDefault(i => i.Name == r.Interface);
                if (intf is null)
                {
                    err = $"route ip+net: no such network interface";
                    return null;
                }
                if ((intf.Flags & FlagUp) != 0 && GlobalIP(intf.Addrs, family) is { } ip)
                {
                    return ip;
                }
                foreach (Intf lo in Interfaces())
                {
                    if ((lo.Flags & FlagUp) != 0 && (lo.Flags & FlagLoopback) != 0 && GlobalIP(lo.Addrs, family) is { } lip)
                    {
                        return lip;
                    }
                }
            }
        }
        err = "unable to select an IP from default routes.";
        return null;
    }

    private static IPAddress? ChooseFromHostInterfaces(out string? err)
    {
        err = null;
        List<Intf> intfs = Interfaces();
        if (intfs.Count == 0)
        {
            err = "no interfaces found on host.";
            return null;
        }
        foreach (int family in new[] { 4, 6 })
        {
            foreach (Intf intf in intfs)
            {
                if ((intf.Flags & FlagUp) == 0 || (intf.Flags & (FlagLoopback | FlagPointToPoint)) != 0)
                {
                    continue;
                }
                if (GlobalIP(intf.Addrs, family) is { } ip)
                {
                    return ip;
                }
            }
        }
        err = "no acceptable interface with global unicast address found on host";
        return null;
    }

    private static IPAddress? GlobalIP(List<IPAddress> addrs, int family)
    {
        foreach (IPAddress a in addrs)
        {
            bool v4 = a.AddressFamily == AddressFamily.InterNetwork || a.IsIPv4MappedToIPv6;
            if ((family == 4) != v4)
            {
                continue;
            }
            if (IsGlobalUnicast(a))
            {
                return a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a;
            }
        }
        return null;
    }

    // Go: net.IP.IsGlobalUnicast.
    private static bool IsGlobalUnicast(IPAddress a)
    {
        byte[] b = a.GetAddressBytes();
        if (a.AddressFamily == AddressFamily.InterNetwork)
        {
            return !(b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0) && b[0] != 127 && b[0] < 224 &&
                !(b[0] == 169 && b[1] == 254) && !(b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255);
        }
        return !a.Equals(IPAddress.IPv6None) && !a.Equals(IPAddress.IPv6Loopback) && b[0] != 0xff &&
            !(b[0] == 0xfe && (b[1] & 0xc0) == 0x80);
    }

    // net.Interfaces with their IFF flags and addresses, IPv4 first.
    private static List<Intf> Interfaces()
    {
        var list = new List<Intf>();
        foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            int flags = 0;
            try
            {
                string f = File.ReadAllText($"/sys/class/net/{ni.Name}/flags").Trim();
                flags = int.Parse(f.StartsWith("0x", StringComparison.Ordinal) ? f[2..] : f, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or FormatException)
            {
                flags = (ni.OperationalStatus == OperationalStatus.Up ? FlagUp : 0) |
                    (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ? FlagLoopback : 0);
            }
            var addrs = ni.GetIPProperties().UnicastAddresses.Select(u => u.Address)
                .OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1).ToList();
            list.Add(new Intf(ni.Name, flags, addrs));
        }
        return list;
    }

    private static IEnumerable<Route> ParseV4(string text)
    {
        foreach (string line in text.Split('\n'))
        {
            if (line.Length == 0 || line.StartsWith("Iface", StringComparison.Ordinal))
            {
                continue;
            }
            string[] f = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            byte[] dest = ParseHexIP(f[1], 4);
            byte[] gw = ParseHexIP(f[2], 4);
            if (dest.Any(b => b != 0))
            {
                continue;
            }
            yield return new Route(f[0], new IPAddress(gw), 4);
        }
    }

    private static IEnumerable<Route> ParseV6(string text)
    {
        foreach (string line in text.Split('\n'))
        {
            if (line.Length == 0)
            {
                continue;
            }
            string[] f = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            byte[] dest = ParseHexIP(f[0], 6);
            byte[] gw = ParseHexIP(f[4], 6);
            if (dest.Any(b => b != 0) || gw.All(b => b == 0))
            {
                continue;
            }
            yield return new Route(f[9], new IPAddress(gw), 6);
        }
    }

    // Go: parseIP; IPv4 route entries are little-endian.
    private static byte[] ParseHexIP(string s, int family)
    {
        byte[] b = Convert.FromHexString(s);
        if (family == 4)
        {
            if (b.Length != 4)
            {
                throw new FormatException("invalid IPv4 address in route");
            }
            return [b[3], b[2], b[1], b[0]];
        }
        if (b.Length != 16)
        {
            throw new FormatException("invalid IPv6 address in route");
        }
        return b;
    }
}
