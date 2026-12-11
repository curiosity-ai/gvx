// Port of pkg/tcpip/transport/udp/forwarder.go and the Release method of
// relay_owner_xplat.go.
//
// The NAT relay owner of the first packet is not set on the new endpoint,
// because the stack's NAT input is not ported and is always nil.

using Gvx.Tcpip.Stack;
using Gvx.Waiter;
using StackT = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Tcpip.Transport.Udp;

/// <summary>Decides whether to handle a forwarded packet (udp.ForwarderHandler).</summary>
public delegate bool ForwarderHandler(ForwarderRequest request);

/// <summary>
/// Hands UDP packets for which no endpoint exists to a handler, which may
/// create an endpoint for them (udp.Forwarder). Install HandlePacket with
/// Stack.SetTransportProtocolHandler.
/// </summary>
public sealed class Forwarder(StackT s, ForwarderHandler handler)
{
    /// <summary>Returns a forwarder (NewForwarder).</summary>
    public static Forwarder NewForwarder(StackT s, ForwarderHandler handler) => new(s, handler);

    /// <summary>Hands the packet to the handler (HandlePacket).</summary>
    public bool HandlePacket(TransportEndpointID id, PacketBuffer pkt)
    {
        var r = ForwarderRequest.NewForwarderRequest(s, id, pkt);
        bool handled = handler(r);
        if (!handled && r.Pkt is not null)
        {
            r.Pkt.DecRef();
            r.Pkt = null;
        }
        return handled;
    }
}

/// <summary>A forwarded packet the handler may accept with CreateEndpoint (udp.ForwarderRequest).</summary>
public sealed class ForwarderRequest
{
    private readonly StackT _stack;
    private readonly TransportEndpointID _id;
    internal PacketBuffer? Pkt;

    private ForwarderRequest(StackT stack, TransportEndpointID id, PacketBuffer pkt)
    {
        _stack = stack;
        _id = id;
        Pkt = pkt.Clone();
    }

    /// <summary>Returns a request for a packet; it holds a clone of pkt (NewForwarderRequest).</summary>
    public static ForwarderRequest NewForwarderRequest(StackT stack, TransportEndpointID id, PacketBuffer pkt) => new(stack, id, pkt);

    /// <summary>The 4-tuple of the packet (ID).</summary>
    public TransportEndpointID ID() => _id;

    /// <summary>Creates a connected endpoint and queues the packet on it (CreateEndpoint).</summary>
    public Error? CreateEndpoint(Queue queue, out IEndpoint? endpoint)
    {
        endpoint = null;
        PacketBuffer pkt = Pkt!;
        try
        {
            var ep = new Endpoint(_stack, pkt.NetworkProtocolNumber, queue);
            if (pkt.NATInput().RelayOwner() is { } owner)
            {
                ep.SetOwner(owner);
            }
            ep.Mu.Lock();
            try
            {
                Address dst = Stack.IPTablesNat.NetworkDestination(pkt);
                Address src = Stack.IPTablesNat.NetworkSource(pkt);
                Error? err = ep.Net.Bind(new FullAddress { NIC = pkt.NICID, Addr = dst, Port = _id.LocalPort });
                if (err is not null)
                {
                    ep.CloseLocked();
                    return err;
                }

                err = ep.Net.Connect(new FullAddress { NIC = pkt.NICID, Addr = src, Port = _id.RemotePort });
                if (err is not null)
                {
                    ep.CloseLocked();
                    return err;
                }

                err = _stack.RegisterTransportEndpoint([pkt.NetworkProtocolNumber], Udp.ProtocolNumber, _id, ep, ep.PortFlags, (NICID)ep.SocketOptions().GetBindToDevice());
                if (err is not null)
                {
                    ep.CloseLocked();
                    return err;
                }

                ep.LocalPort = _id.LocalPort;
                ep.RemotePort = _id.RemotePort;
                ep.EffectiveNetProtos = [pkt.NetworkProtocolNumber];
                ep.BoundPortFlags = ep.PortFlags;
                ep.SetRcvReady();

                ep.HandlePacket(_id, pkt);
                endpoint = ep;
                return null;
            }
            finally
            {
                ep.Mu.Unlock();
            }
        }
        finally
        {
            pkt.DecRef();
            Pkt = null;
        }
    }

    /// <summary>Drops the request's packet reference if the handler kept the request (Release).</summary>
    public void Release()
    {
        if (Pkt is not null)
        {
            Pkt.DecRef();
            Pkt = null;
        }
    }
}
