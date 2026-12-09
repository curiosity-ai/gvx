// Port of pkg/tcpip/link/loopback/loopback.go.

using Gvx.Sync;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;

namespace Gvx.Tcpip.Link.Loopback;

/// <summary>A link endpoint that delivers every written packet back to the stack (loopback.endpoint).</summary>
internal sealed class Endpoint : ILinkEndpoint
{
    internal RWMutex _mu;
    internal INetworkDispatcher? _dispatcher;
    internal LinkAddress _addr;
    internal uint _mtu = Loopback.LoopbackMTU;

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

    public LinkEndpointCapabilities Capabilities() =>
        LinkEndpointCapabilities.CapabilityRXChecksumOffload | LinkEndpointCapabilities.CapabilityTXChecksumOffload |
        LinkEndpointCapabilities.CapabilitySaveRestore | LinkEndpointCapabilities.CapabilityLoopback;

    public ushort MaxHeaderLength() => 0;

    public LinkAddress LinkAddress()
    {
        _mu.RLock();
        LinkAddress a = _addr;
        _mu.RUnlock();
        return a;
    }

    public void SetLinkAddress(LinkAddress addr)
    {
        _mu.Lock();
        _addr = addr;
        _mu.Unlock();
    }

    public void Wait()
    {
    }

    /// <summary>Delivers each packet, as a new inbound packet, to the dispatcher (WritePackets).</summary>
    public Error? WritePackets(PacketBufferList pkts, out long n)
    {
        _mu.RLock();
        INetworkDispatcher? d = _dispatcher;
        _mu.RUnlock();
        // Transport work deferred during the delivery runs at its end, on
        // this thread, instead of on a processor thread (InlineDelivery).
        InlineDelivery.Enter();
        try
        {
            foreach (PacketBuffer pkt in pkts.AsSlice())
            {
                // The new packet has no headers: they are parsed again on the way in.
                PacketBuffer newPkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = pkt.ToBuffer() });
                d?.DeliverNetworkPacket(pkt.NetworkProtocolNumber, newPkt);
                newPkt.DecRef();
            }
        }
        finally
        {
            InlineDelivery.Exit();
        }
        n = pkts.Len();
        return null;
    }

    public ARPHardwareType ARPHardwareType() => Header.ARPHardwareType.ARPHardwareLoopback;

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

/// <summary>Functions of package loopback.</summary>
public static class Loopback
{
    internal const uint LoopbackMTU = 65536;

    /// <summary>Creates a loopback endpoint (New).</summary>
    public static ILinkEndpoint New() => new Endpoint();
}
