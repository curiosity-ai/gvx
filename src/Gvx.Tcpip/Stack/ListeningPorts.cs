// Port of pkg/tcpip/stack/listening_ports_xplat.go: the listening and bound
// endpoints that pkg/netbackend's auto-publish scans, and the markers it
// finds by interface assertion on iptables targets and matchers.

using static Gvx.Tcpip.Header.Header;

namespace Gvx.Tcpip.Stack;

/// <summary>A local transport endpoint registered in a stack (stack.BoundEndpoint).</summary>
public readonly record struct BoundEndpoint(NetworkProtocolNumber NetProto, TransportProtocolNumber TransProto, Address LocalAddr, ushort LocalPort);

/// <summary>An iptables DNAT target or a wrapper of one (the IsDNATTarget method).</summary>
public interface IDNATTargetMarker
{
    bool IsDNATTarget();
}

/// <summary>A matcher of a destination port range (the DestinationPortRange method).</summary>
public interface IDestinationPortRangeMatcher
{
    (ushort Start, ushort End, bool Inverted) DestinationPortRange();
}

public sealed partial record DNATTarget : IDNATTargetMarker
{
    /// <summary>Reports that this is an iptables DNAT target (IsDNATTarget).</summary>
    public bool IsDNATTarget() => true;
}

public sealed partial class Stack
{
    /// <summary>
    /// Every registered TCP listening endpoint (ListeningEndpoints). A
    /// dual-stack wildcard listener yields one entry per network protocol.
    /// The order is unspecified.
    /// </summary>
    public List<BoundEndpoint> ListeningEndpoints()
    {
        var output = new List<BoundEndpoint>();
        if (Demux is null)
        {
            return output;
        }
        foreach (NetworkProtocolNumber netProto in (ReadOnlySpan<NetworkProtocolNumber>)[IPv4ProtocolNumber, IPv6ProtocolNumber])
        {
            TransportEndpoints? eps = Demux.Endpoints(netProto, TCPProtocolNumber);
            if (eps is null)
            {
                continue;
            }
            eps.Mu.RLock();
            try
            {
                foreach (TransportEndpointID id in eps.Endpoints.Keys)
                {
                    if (id.LocalPort != 0 && id.RemotePort == 0 && id.RemoteAddress.Len() == 0)
                    {
                        output.Add(new BoundEndpoint(netProto, TCPProtocolNumber, id.LocalAddress, id.LocalPort));
                    }
                }
            }
            finally
            {
                eps.Mu.RUnlock();
            }
        }
        return output;
    }

    /// <summary>
    /// Reports whether the stack has an endpoint for netProto, transProto,
    /// localAddr, and localPort with no remote peer (HasBoundEndpoint).
    /// </summary>
    public bool HasBoundEndpoint(NetworkProtocolNumber netProto, TransportProtocolNumber transProto, Address localAddr, ushort localPort)
    {
        if (Demux is null || localPort == 0)
        {
            return false;
        }
        TransportEndpoints? eps = Demux.Endpoints(netProto, transProto);
        if (eps is null)
        {
            return false;
        }
        var id = new TransportEndpointID { LocalPort = localPort, LocalAddress = localAddr };
        eps.Mu.RLock();
        try
        {
            return eps.Endpoints.ContainsKey(id);
        }
        finally
        {
            eps.Mu.RUnlock();
        }
    }
}
