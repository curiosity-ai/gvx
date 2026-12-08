// Port of runsc/gofer/net/egressfilter/egressfilter.go.

using System.Net;
using System.Net.NetworkInformation;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;
using HeaderPkg = Gvx.Tcpip.Header.Header;

namespace Gvx.Runsc.Gofer.Net.EgressFilter;

/// <summary>Configures an egress <see cref="Filter"/> (Go <c>egressfilter.Options</c>).</summary>
public sealed class Options
{
    /// <summary>Whether loopback destinations (127.0.0.0/8 and ::1) are allowed.</summary>
    public bool AllowLoopback;

    /// <summary>
    /// The host interface addresses to reject. When null, New queries the host
    /// interfaces, which must happen before seccomp filters are installed.
    /// </summary>
    public IPAddress[]? LocalAddrs;
}

/// <summary>
/// Decides whether netgofer may send traffic to a destination (Go
/// <c>egressfilter.Filter</c>). It rejects host interface addresses,
/// multicast, link-local, broadcast, and unspecified addresses, and loopback
/// unless allowed.
/// </summary>
public sealed class Filter
{
    internal readonly bool AllowLoopback;
    internal readonly HashSet<Address> LocalAddrs;

    private Filter(bool allowLoopback, HashSet<Address> localAddrs)
    {
        AllowLoopback = allowLoopback;
        LocalAddrs = localAddrs;
    }

    /// <summary>Creates a filter. Throws with Go's message if the host interfaces cannot be read.</summary>
    public static Filter New(Options opts)
    {
        var localAddrs = new HashSet<Address>();
        if (opts.LocalAddrs is not null)
        {
            foreach (IPAddress ip in opts.LocalAddrs)
            {
                RecordLocalIP(localAddrs, ip);
            }
        }
        else
        {
            try
            {
                foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    foreach (UnicastIPAddressInformation a in nic.GetIPProperties().UnicastAddresses)
                    {
                        RecordLocalIP(localAddrs, a.Address);
                    }
                }
            }
            catch (NetworkInformationException e)
            {
                throw new InvalidOperationException($"querying interface addresses: {e.Message}", e);
            }
        }
        return new Filter(opts.AllowLoopback, localAddrs);
    }

    internal static void RecordLocalIP(HashSet<Address> m, IPAddress? ip)
    {
        if (ip is null)
        {
            return;
        }
        byte[] b = ip.GetAddressBytes();
        if (b.Length is not (4 or 16))
        {
            return;
        }
        ReadOnlySpan<byte> u = NetAddr.Unmap(b);
        if (NetAddr.IsLoopback(u))
        {
            return;
        }
        m.Add(u.Length == 4 ? Address.AddrFrom4(u) : Address.AddrFrom16(u));
    }
}

/// <summary>Filter checks; like Go's methods, they accept a null filter and then reject everything.</summary>
public static class FilterExtensions
{
    /// <summary>Reports whether (addr, port) is allowed. Port 0 never is.</summary>
    public static bool Allows(this Filter? f, Address addr, ushort port) => port != 0 && f.AllowsAddr(addr);

    /// <summary>
    /// Reports whether the address is allowed, with the address rules of
    /// Allows and no port rule; for ICMP or later IP fragments.
    /// </summary>
    public static bool AllowsAddr(this Filter? f, Address addr)
    {
        if (f is null)
        {
            return false;
        }
        if (addr.BitLen() != HeaderPkg.IPv4AddressSizeBits && addr.BitLen() != HeaderPkg.IPv6AddressSizeBits)
        {
            return false;
        }
        Address orig = addr;
        ReadOnlySpan<byte> u = NetAddr.Unmap(orig.AsSlice());
        addr = u.Length == 4 ? Address.AddrFrom4(u) : Address.AddrFrom16(u);
        if (f.LocalAddrs.Contains(addr))
        {
            return false;
        }
        if (NetAddr.IsLoopback(u))
        {
            return f.AllowLoopback;
        }
        if (NetAddr.IsUnspecified(u) || NetAddr.IsMulticast(u) || NetAddr.IsLinkLocalUnicast(u) ||
            NetAddr.IsLinkLocalMulticast(u) || NetAddr.IsInterfaceLocalMulticast(u))
        {
            return false;
        }
        if (addr == HeaderPkg.IPv4Broadcast || HeaderPkg.IPv4CurrentNetworkSubnet.Contains(addr))
        {
            return false;
        }
        return true;
    }

    /// <summary>Reports whether loopback destinations are allowed.</summary>
    public static bool AllowsLoopback(this Filter? f) => f is not null && f.AllowLoopback;
}

/// <summary>The net/netip address predicates over 4- or 16-byte addresses.</summary>
internal static class NetAddr
{
    /// <summary>Strips an IPv4-mapped IPv6 prefix (netip Addr.Unmap).</summary>
    public static ReadOnlySpan<byte> Unmap(ReadOnlySpan<byte> b) =>
        b.Length == 16 && b[..10].IndexOfAnyExcept((byte)0) < 0 && b[10] == 0xff && b[11] == 0xff ? b[12..] : b;

    public static bool IsLoopback(ReadOnlySpan<byte> b) =>
        b.Length == 4 ? b[0] == 127 : b[..15].IndexOfAnyExcept((byte)0) < 0 && b[15] == 1;

    public static bool IsUnspecified(ReadOnlySpan<byte> b) => b.IndexOfAnyExcept((byte)0) < 0;

    public static bool IsMulticast(ReadOnlySpan<byte> b) => b.Length == 4 ? (b[0] & 0xf0) == 0xe0 : b[0] == 0xff;

    public static bool IsLinkLocalUnicast(ReadOnlySpan<byte> b) =>
        b.Length == 4 ? b[0] == 169 && b[1] == 254 : b[0] == 0xfe && (b[1] & 0xc0) == 0x80;

    public static bool IsLinkLocalMulticast(ReadOnlySpan<byte> b) =>
        b.Length == 4 ? b[0] == 224 && b[1] == 0 && b[2] == 0 : b[0] == 0xff && (b[1] & 0x0f) == 0x02;

    public static bool IsInterfaceLocalMulticast(ReadOnlySpan<byte> b) => b.Length == 16 && b[0] == 0xff && (b[1] & 0x0f) == 0x01;
}
