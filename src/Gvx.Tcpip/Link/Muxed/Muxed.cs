// Port of pkg/tcpip/link/muxed/injectable.go.
//
// The MTU, capabilities, and header length fold over the routes with min and
// and, so Go's map order does not change them.

using Gvx.Sync;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;

namespace Gvx.Tcpip.Link.Muxed;

/// <summary>An injectable endpoint that sends each packet to the endpoint of its remote address (muxed.InjectableEndpoint).</summary>
public sealed class InjectableEndpoint : IInjectableLinkEndpoint
{
    private readonly Dictionary<Address, IInjectableLinkEndpoint> _routes;
    private RWMutex _mu;
    private INetworkDispatcher? _dispatcher;

    private InjectableEndpoint(Dictionary<Address, IInjectableLinkEndpoint> routes) => _routes = routes;

    internal static InjectableEndpoint Create(Dictionary<Address, IInjectableLinkEndpoint> routes) => new(routes);

    /// <summary>The smallest MTU of the routes (MTU).</summary>
    public uint MTU()
    {
        uint minMTU = uint.MaxValue;
        foreach (IInjectableLinkEndpoint ep in _routes.Values)
        {
            uint m = ep.MTU();
            if (m < minMTU)
            {
                minMTU = m;
            }
        }
        return minMTU;
    }

    /// <summary>Sets the MTU of every route (SetMTU).</summary>
    public void SetMTU(uint mtu)
    {
        foreach (IInjectableLinkEndpoint ep in _routes.Values)
        {
            ep.SetMTU(mtu);
        }
    }

    /// <summary>The capabilities every route has (Capabilities).</summary>
    public LinkEndpointCapabilities Capabilities()
    {
        var c = (LinkEndpointCapabilities)ulong.MaxValue;
        foreach (IInjectableLinkEndpoint ep in _routes.Values)
        {
            c &= ep.Capabilities();
        }
        return c;
    }

    /// <summary>The smallest header length of the routes (MaxHeaderLength).</summary>
    public ushort MaxHeaderLength()
    {
        ushort min = ushort.MaxValue;
        foreach (IInjectableLinkEndpoint ep in _routes.Values)
        {
            ushort h = ep.MaxHeaderLength();
            if (h < min)
            {
                min = h;
            }
        }
        return min;
    }

    public LinkAddress LinkAddress() => default;

    public void SetLinkAddress(LinkAddress addr)
    {
    }

    /// <summary>Attaches the dispatcher to every route (Attach).</summary>
    public void Attach(INetworkDispatcher? dispatcher)
    {
        foreach (IInjectableLinkEndpoint ep in _routes.Values)
        {
            ep.Attach(dispatcher);
        }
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

    /// <summary>Delivers an inbound packet. Throws (Go panics) when detached (InjectInbound).</summary>
    public void InjectInbound(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        _mu.RLock();
        INetworkDispatcher? d = _dispatcher;
        _mu.RUnlock();
        d!.DeliverNetworkPacket(protocol, pkt);
    }

    /// <summary>Writes each packet to the endpoint of its remote address (WritePackets).</summary>
    public Error? WritePackets(PacketBufferList pkts, out long n)
    {
        n = 0;
        foreach (PacketBuffer pkt in pkts.AsSlice())
        {
            if (!_routes.TryGetValue(pkt.EgressRoute.RemoteAddress, out IInjectableLinkEndpoint? ep))
            {
                return ErrHostUnreachable.Instance;
            }
            var tmp = default(PacketBufferList);
            tmp.PushBack(pkt);
            Error? err = ep.WritePackets(tmp, out long written);
            if (err is not null)
            {
                return err;
            }
            n += written;
        }
        return null;
    }

    /// <summary>Writes a raw packet to the endpoint of dest (InjectOutbound).</summary>
    public Error? InjectOutbound(Address dest, View packet) =>
        _routes.TryGetValue(dest, out IInjectableLinkEndpoint? ep) ? ep.InjectOutbound(dest, packet) : ErrHostUnreachable.Instance;

    public void Wait()
    {
        foreach (IInjectableLinkEndpoint ep in _routes.Values)
        {
            ep.Wait();
        }
    }

    /// <summary>Throws, as Go panics (ARPHardwareType).</summary>
    public ARPHardwareType ARPHardwareType() => throw new InvalidOperationException("unsupported operation");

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

/// <summary>Functions of package muxed.</summary>
public static class Muxed
{
    /// <summary>Creates an endpoint that routes by remote address (NewInjectableEndpoint).</summary>
    public static InjectableEndpoint NewInjectableEndpoint(Dictionary<Address, IInjectableLinkEndpoint> routes) => InjectableEndpoint.Create(routes);
}
