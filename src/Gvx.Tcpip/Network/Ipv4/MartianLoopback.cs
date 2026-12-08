// The martian loopback setting of the IPv4 endpoint as an interface, for
// pkg/sentry/socket/netstack/linkconf_xplat.go (martianLoopbackEndpoint),
// which type-asserts the endpoint to a local interface.

namespace Gvx.Tcpip.Network.Ipv4;

/// <summary>An endpoint that can accept martian loopback packets (route_localnet).</summary>
public interface IMartianLoopbackEndpoint
{
    void SetAllowMartianLoopback(bool allow);

    bool AllowMartianLoopback();
}

internal sealed partial class Endpoint : IMartianLoopbackEndpoint;
