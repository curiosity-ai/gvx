// Port of the PACKET_RX_RING and mmap paths of
// pkg/sentry/socket/netstack/netstack.go. They need
// pkg/sentry/socket/netstack/packetmmap, which is not ported: the port
// accepts the ring request on the endpoint, then fails with EOPNOTSUPP
// instead of installing a mapped ring (docs/port/divergences.md).

using Gvx.Errors;
using Gvx.Sentry.Memmap;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using KTask = Gvx.Sentry.Kernel.Task;
using SysErr = Gvx.Syserr.Error;

namespace Gvx.Sentry.Socket.Netstack;

public sealed partial class Sock
{
    private SysErr? SetPacketRxRing(KTask t, Tcpip.TpacketReq req)
    {
        if (Endpoint is not IMappablePacketEndpoint)
        {
            return SyserrNetstack.ErrNotSupported;
        }
        // Go initializes a packetmmap.Endpoint here.
        return SyserrNetstack.ErrNotSupported;
    }

    public override Errno ConfigureMMap(IContext ctx, MMapOpts opts) =>
        // Without packetmmap no endpoint ever has a ring to map.
        Errno.ENODEV;
}
