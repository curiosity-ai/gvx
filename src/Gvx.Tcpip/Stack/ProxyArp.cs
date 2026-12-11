// Port of pkg/tcpip/stack/proxyarp_xplat.go.

namespace Gvx.Tcpip.Stack;

/// <summary>
/// Tells whether a NIC answers ARP requests for addresses that the host routes
/// to another NIC (stack.ProxyARPPolicy), as net.ipv4.conf.*.proxy_arp does.
/// </summary>
public delegate bool ProxyARPPolicy(NICID nic);

public sealed partial class Stack
{
    private ProxyARPPolicy? _proxyARP;

    /// <summary>Installs the proxy ARP policy. Without one the stack answers only for its own addresses (SetProxyARPPolicy).</summary>
    public void SetProxyARPPolicy(ProxyARPPolicy? p) => Volatile.Write(ref _proxyARP, p);

    /// <summary>
    /// Reports whether NIC nicID answers an ARP request from sender for
    /// target, which the host forwards through another NIC (ProxyARPReply).
    /// </summary>
    public bool ProxyARPReply(NICID nicID, Address sender, Address target)
    {
        if (sender.Unspecified() || Header.Header.IsV4MulticastAddress(target) || Header.Header.IsV4LoopbackAddress(target))
        {
            return false;
        }
        ProxyARPPolicy? policy = Volatile.Read(ref _proxyARP);
        if (policy is null || !policy(nicID))
        {
            return false;
        }
        bool forwarding;
        _mu.RLock();
        try
        {
            forwarding = _nics.TryGetValue(nicID, out Nic? nic) && IsNICForwarding(nic, Header.Header.IPv4ProtocolNumber);
        }
        finally
        {
            _mu.RUnlock();
        }
        if (!forwarding)
        {
            return false;
        }
        Error? err = LookupRoute(new RouteFlow { InputNIC = nicID, Source = sender }, 0, default, target, Header.Header.IPv4ProtocolNumber, out Gvx.Tcpip.Route? rt);
        return err is null && rt!.NIC != nicID && rt.RouteAttrs.RouteType() == RouteType.RouteTypeUnicast;
    }

    /// <summary>
    /// The primary IPv4 address of the first NIC by ID, other than exclude and
    /// loopback NICs, for ARP requests from a NIC with no address (FallbackARPSource).
    /// </summary>
    public bool FallbackARPSource(NICID exclude, out Address addr)
    {
        _mu.RLock();
        try
        {
            foreach (Nic nic in SortedNICsRLocked())
            {
                if (nic.ID() == exclude || nic.IsLoopback())
                {
                    continue;
                }
                if (nic.PrimaryAddress(Header.Header.IPv4ProtocolNumber, out AddressWithPrefix a) is null && a.Address.BitLen() != 0)
                {
                    addr = a.Address;
                    return true;
                }
            }
            addr = default;
            return false;
        }
        finally
        {
            _mu.RUnlock();
        }
    }
}
