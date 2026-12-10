// The egress proxy hook of the NAT forwarder. This is a C#-only extension
// with no Go source; see docs/port/http-proxy.md. With no proxy configured
// (NATConfig.EgressProxy is null) the forwarder behaves exactly as Go's.

using Gvx.Errors;
using IpAddr = Gvx.GoNetip.Addr;

namespace Gvx.Netbackend;

/// <summary>What the forwarder does with a guest TCP connection.</summary>
public enum EgressTcpVerdict : byte
{
    /// <summary>Relay the flow as the NAT forwarder always does.</summary>
    Relay,

    /// <summary>Refuse the connection with a reset.</summary>
    Deny,

    /// <summary>Accept the connection and hand it to the proxy, which dials upstream itself.</summary>
    Proxy,
}

/// <summary>Opens upstream connections on behalf of the proxy.</summary>
public interface IEgressDialer
{
    /// <summary>
    /// Dials host (a DNS name or an IP literal) on port over TCP. Names
    /// resolve through the host's DNS; every address passes the same
    /// checks as a guest flow (IsolateLAN, the NAT policy, the control
    /// listener exclusion).
    /// </summary>
    GoError? Dial(GoContext ctx, string host, int port, out INetConn? conn);
}

/// <summary>One guest connection that the proxy serves.</summary>
public sealed class EgressFlow
{
    /// <summary>The destination the guest dialed.</summary>
    public IpAddr Destination;

    /// <summary>The destination port.</summary>
    public int Port;

    /// <summary>Whether the guest dialed the explicit proxy address.</summary>
    public bool Explicit;

    /// <summary>The guest side of the connection.</summary>
    public INetConn Guest = null!;

    /// <summary>The dialer for upstream connections.</summary>
    public IEgressDialer Dialer = null!;

    /// <summary>The sandbox's bandwidth shaper, or null.</summary>
    public BandwidthShaper? Shaper;
}

/// <summary>An egress proxy that the NAT forwarder consults for every outbound flow.</summary>
public interface IEgressProxy
{
    /// <summary>Classifies a guest TCP connection to dst:port before any host dial.</summary>
    EgressTcpVerdict ClassifyTcp(IpAddr dst, int port, bool explicitAddress);

    /// <summary>Whether a guest UDP flow to dst:port (other than the DNS relay) may pass.</summary>
    bool AllowsUdp(IpAddr dst, int port);

    /// <summary>Serves one proxied connection until it ends. It must not throw.</summary>
    void Serve(GoContext ctx, EgressFlow flow);
}
