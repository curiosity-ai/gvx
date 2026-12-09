// Port of the PACKET_RX_RING and mmap paths of
// pkg/sentry/socket/netstack/netstack.go (setSockOptPacket and
// sock.ConfigureMMap), which install a packetmmap.Endpoint.

using Gvx.Errors;
using Gvx.Sentry.Memmap;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using KTask = Gvx.Sentry.Kernel.Task;
using PacketMMapEndpoint = Gvx.Sentry.Socket.Netstack.Packetmmap.Endpoint;
using SysErr = Gvx.Syserr.Error;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Socket.Netstack;

public sealed partial class Sock
{
    private SysErr? SetPacketRxRing(KTask t, Tcpip.TpacketReq req)
    {
        if (Endpoint is not IMappablePacketEndpoint ep)
        {
            return SyserrNetstack.ErrNotSupported;
        }
        PacketMMapEndpoint pme;
        if (ep.GetPacketMMapEndpoint() is { } existing)
        {
            pme = (PacketMMapEndpoint)existing;
            if (pme.Mapped())
            {
                return Syserr.ErrBusy;
            }
        }
        else
        {
            pme = new PacketMMapEndpoint();
        }
        PacketMMapOpts opts = ep.GetPacketMMapOpts(req, true);
        if (opts.Req!.TpFrameNr != 0 || opts.Req.TpBlockNr != 0)
        {
            Errno err = pme.Init(t, opts);
            if (err != Errno.NOERRNO)
            {
                return Syserr.FromError(err);
            }
            ep.SetPacketMMapEndpoint(pme);
        }
        return null;
    }

    public override Errno ConfigureMMap(IContext ctx, MMapOpts opts)
    {
        if (Endpoint is IMappablePacketEndpoint mappablePacketEP)
        {
            if (mappablePacketEP.GetPacketMMapEndpoint() is not PacketMMapEndpoint ep)
            {
                return Errno.ENODEV;
            }
            Errno err = VfsFns.GenericConfigureMMap(Vfsfd, ep, opts);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return ep.ConfigureMMap(ctx, opts);
        }
        return Errno.ENODEV;
    }
}
