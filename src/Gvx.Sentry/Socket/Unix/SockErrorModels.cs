// The state model of socket error queues: tcpip.SockError entries
// (pkg/tcpip/socketops.go, sock_err_list.go, and tcpip_state_autogen.go),
// their causes (tcpip.LocalSockError and the ICMP errors of
// pkg/tcpip/network/ipv4/icmp.go and ipv6/icmp.go), and their payloads
// (buffer.View, pkg/buffer/view.go and chunk.go).

using Gvx.Sentry.Socket.Netstack;
using Gvx.State;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;
using MB = Gvx.Sentry.StateModel.Buffer;
using MIpv4 = Gvx.Sentry.StateModel.Tcpip.Network.Ipv4;
using MIpv6 = Gvx.Sentry.StateModel.Tcpip.Network.Ipv6;
using MTcpip = Gvx.Sentry.StateModel.Tcpip;
using S = Gvx.Sentry.StateModel.ModelSaver;
using V4 = Gvx.Tcpip.Network.Ipv4.Icmpv4SockError;
using V6 = Gvx.Tcpip.Network.Ipv6.Icmpv6SockError;
using View = Gvx.View;

namespace Gvx.Sentry.Socket.Unix.Transport;

/// <summary>Converts socket error queues to their models and back.</summary>
internal static class SockErrorModels
{
    /// <summary>The model of an error queue: a linked list of SockError entries.</summary>
    internal static MTcpip.SockErrorList QueueModel(SockError[] queue)
    {
        var list = default(MTcpip.SockErrorList);
        MTcpip.SockError? prev = null;
        foreach (SockError e in queue)
        {
            var m = new MTcpip.SockError
            {
                Err = TransportState.ErrorModel(e.Err),
                Cause = CauseModel(e.Cause),
                Payload = ViewModel(e.Payload),
                Dst = TcpipEndpointSave.Full(e.Dst),
                Offender = TcpipEndpointSave.Full(e.Offender),
                NetProto = (uint)e.NetProto,
            };
            m.sockErrorEntry.prev = prev;
            if (prev is null)
            {
                list.head = m;
            }
            else
            {
                prev.sockErrorEntry.next = m;
            }
            prev = m;
        }
        list.tail = prev;
        return list;
    }

    /// <summary>The live entries of an error queue model, in queue order.</summary>
    internal static SockError[] QueueFromModel(in MTcpip.SockErrorList list)
    {
        var q = new List<SockError>();
        for (MTcpip.SockError? m = list.head; m is not null; m = m.sockErrorEntry.next)
        {
            q.Add(new SockError
            {
                Err = TransportState.ErrorFromModel(m.Err),
                Cause = CauseFromModel(m.Cause),
                Payload = ViewFromModel(m.Payload),
                Dst = TcpipEndpointLoad.Full(m.Dst),
                Offender = TcpipEndpointLoad.Full(m.Offender),
                NetProto = (NetworkProtocolNumber)m.NetProto,
            });
        }
        return [.. q];
    }

    // Go's ICMP causes are distinct types, one per code; the port has one
    // type per protocol.
    private static object? CauseModel(ISockErrorCause? c) => c switch
    {
        null => null,
        LocalSockError l => new MTcpip.LocalSockError { info = l.Info() },
        V4 e when e.Code() == (byte)ICMPv4Code.ICMPv4HostUnreachable => new MIpv4.Icmpv4DestinationHostUnreachableSockError(),
        V4 e when e.Code() == (byte)ICMPv4Code.ICMPv4NetUnreachable => new MIpv4.Icmpv4DestinationNetUnreachableSockError(),
        V4 e when e.Code() == (byte)ICMPv4Code.ICMPv4PortUnreachable => new MIpv4.Icmpv4DestinationPortUnreachableSockError(),
        V4 e when e.Code() == (byte)ICMPv4Code.ICMPv4ProtoUnreachable => new MIpv4.Icmpv4DestinationProtoUnreachableSockError(),
        V4 e when e.Code() == (byte)ICMPv4Code.ICMPv4SourceRouteFailed => new MIpv4.Icmpv4SourceRouteFailedSockError(),
        V4 e when e.Code() == (byte)ICMPv4Code.ICMPv4SourceHostIsolated => new MIpv4.Icmpv4SourceHostIsolatedSockError(),
        V4 e when e.Code() == (byte)ICMPv4Code.ICMPv4DestinationHostUnknown => new MIpv4.Icmpv4DestinationHostUnknownSockError(),
        V4 e when e.Code() == (byte)ICMPv4Code.ICMPv4FragmentationNeeded => new MIpv4.Icmpv4FragmentationNeededSockError { mtu = e.Info() },
        V6 e when e.Type() == (byte)ICMPv6Type.ICMPv6PacketTooBig => new MIpv6.Icmpv6PacketTooBigSockError { mtu = e.Info() },
        V6 e when e.Code() == (byte)ICMPv6Code.ICMPv6NetworkUnreachable => new MIpv6.Icmpv6DestinationNetworkUnreachableSockError(),
        V6 e when e.Code() == (byte)ICMPv6Code.ICMPv6PortUnreachable => new MIpv6.Icmpv6DestinationPortUnreachableSockError(),
        V6 e when e.Code() == (byte)ICMPv6Code.ICMPv6AddressUnreachable => new MIpv6.Icmpv6DestinationAddressUnreachableSockError(),
        _ => throw new StateException($"socket error cause {c.GetType().Name} is not saved by the port"),
    };

    private static ISockErrorCause? CauseFromModel(object? m) => m switch
    {
        null => null,
        MTcpip.LocalSockError l => new LocalSockError(l.info),
        MIpv4.Icmpv4DestinationHostUnreachableSockError => V4.DestinationHostUnreachable,
        MIpv4.Icmpv4DestinationNetUnreachableSockError => V4.DestinationNetUnreachable,
        MIpv4.Icmpv4DestinationPortUnreachableSockError => V4.DestinationPortUnreachable,
        MIpv4.Icmpv4DestinationProtoUnreachableSockError => V4.DestinationProtoUnreachable,
        MIpv4.Icmpv4SourceRouteFailedSockError => V4.SourceRouteFailed,
        MIpv4.Icmpv4SourceHostIsolatedSockError => V4.SourceHostIsolated,
        MIpv4.Icmpv4DestinationHostUnknownSockError => V4.DestinationHostUnknown,
        MIpv4.Icmpv4FragmentationNeededSockError f => V4.FragmentationNeeded(f.mtu),
        MIpv6.Icmpv6PacketTooBigSockError p => V6.PacketTooBig(p.mtu),
        MIpv6.Icmpv6DestinationNetworkUnreachableSockError => V6.DestinationNetworkUnreachable,
        MIpv6.Icmpv6DestinationPortUnreachableSockError => V6.DestinationPortUnreachable,
        MIpv6.Icmpv6DestinationAddressUnreachableSockError => V6.DestinationAddressUnreachable,
        _ => throw new StateException($"socket error cause {m.GetType().Name} is not restored by the port"),
    };

    private static MB.View? ViewModel(View? v)
    {
        if (v is null)
        {
            return null;
        }
        v.StateFields(out int read, out int write, out ReadOnlySpan<byte> data, out long refs);
        return new MB.View
        {
            read = read,
            write = write,
            chunk = new MB.Chunk { chunkRefs = new MB.ChunkRefs { refCount = S.I64(refs) }, data = new GoSlice<byte>(data.ToArray(), data.Length) },
        };
    }

    private static View? ViewFromModel(MB.View? m)
    {
        if (m is null)
        {
            return null;
        }
        if (m.chunk is null)
        {
            throw new StateException("a buffer view without a chunk is not restored by the port");
        }
        return View.FromState((int)m.read, (int)m.write, m.chunk.data.Span);
    }
}
