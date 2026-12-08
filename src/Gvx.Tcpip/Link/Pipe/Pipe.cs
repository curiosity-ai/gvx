// Port of pkg/tcpip/link/pipe/pipe.go.

using Gvx.Sync;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;

namespace Gvx.Tcpip.Link.Pipe;

/// <summary>One end of a pipe: writes are delivered to the other end (pipe.Endpoint).</summary>
public sealed class Endpoint : ILinkEndpoint
{
    private Endpoint _linked = null!;
    private RWMutex _mu;
    private INetworkDispatcher? _dispatcher;
    private LinkAddress _linkAddr;
    private uint _mtu;

    private Endpoint(LinkAddress linkAddr, uint mtu)
    {
        _linkAddr = linkAddr;
        _mtu = mtu;
    }

    /// <summary>Creates a connected pair (New).</summary>
    internal static (Endpoint, Endpoint) NewPair(LinkAddress linkAddr1, LinkAddress linkAddr2, uint mtu)
    {
        var ep1 = new Endpoint(linkAddr1, mtu);
        var ep2 = new Endpoint(linkAddr2, mtu);
        ep1._linked = ep2;
        ep2._linked = ep1;
        return (ep1, ep2);
    }

    private void DeliverPackets(PacketBufferList pkts)
    {
        _linked._mu.RLock();
        INetworkDispatcher? d = _linked._dispatcher;
        _linked._mu.RUnlock();
        if (d is null)
        {
            return;
        }
        foreach (PacketBuffer pkt in pkts.AsSlice())
        {
            // The new packet has no headers: they are parsed again on the way in.
            PacketBuffer newPkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = pkt.ToBuffer() });
            d.DeliverNetworkPacket(pkt.NetworkProtocolNumber, newPkt);
            newPkt.DecRef();
        }
    }

    /// <summary>Delivers the packets to the linked end (WritePackets).</summary>
    public Error? WritePackets(PacketBufferList pkts, out long n)
    {
        n = pkts.Len();
        DeliverPackets(pkts);
        return null;
    }

    public void Attach(INetworkDispatcher? dispatcher)
    {
        _mu.Lock();
        _dispatcher = dispatcher;
        _mu.Unlock();
    }

    public bool IsAttached()
    {
        _mu.RLock();
        bool a = _dispatcher is not null;
        _mu.RUnlock();
        return a;
    }

    public void Wait()
    {
    }

    public uint MTU()
    {
        _mu.RLock();
        uint m = _mtu;
        _mu.RUnlock();
        return m;
    }

    public void SetMTU(uint mtu)
    {
        _mu.Lock();
        _mtu = mtu;
        _mu.Unlock();
    }

    public LinkEndpointCapabilities Capabilities() => 0;

    public ushort MaxHeaderLength() => 0;

    public LinkAddress LinkAddress()
    {
        _mu.RLock();
        LinkAddress a = _linkAddr;
        _mu.RUnlock();
        return a;
    }

    public void SetLinkAddress(LinkAddress addr)
    {
        _mu.Lock();
        _linkAddr = addr;
        _mu.Unlock();
    }

    public ARPHardwareType ARPHardwareType() => Header.ARPHardwareType.ARPHardwareNone;

    public void AddHeader(PacketBuffer pkt)
    {
    }

    public bool ParseHeader(PacketBuffer pkt) => true;

    public void Close()
    {
    }

    public void SetOnCloseAction(Action? action)
    {
    }
}

/// <summary>Functions of package pipe.</summary>
public static class Pipe
{
    /// <summary>Creates two connected endpoints (New).</summary>
    public static (Endpoint, Endpoint) New(LinkAddress linkAddr1, LinkAddress linkAddr2, uint mtu) => Endpoint.NewPair(linkAddr1, linkAddr2, mtu);
}
