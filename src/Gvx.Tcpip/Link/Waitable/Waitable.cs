// Port of pkg/tcpip/link/waitable/waitable.go.

using Gvx.Sync;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;

namespace Gvx.Tcpip.Link.Waitable;

/// <summary>
/// A link endpoint that can wait for in-flight writes and dispatches to
/// finish, and then stops new ones (waitable.Endpoint).
/// </summary>
public sealed class Endpoint : INetworkDispatcher, ILinkEndpoint
{
    private Gate _dispatchGate;
    private RWMutex _mu;
    private INetworkDispatcher? _dispatcher;
    private Gate _writeGate;
    private readonly ILinkEndpoint _lower;

    private Endpoint(ILinkEndpoint lower) => _lower = lower;

    /// <summary>Creates an endpoint over lower (New).</summary>
    internal static Endpoint Create(ILinkEndpoint lower) => new(lower);

    private INetworkDispatcher? Dispatcher()
    {
        _mu.RLock();
        INetworkDispatcher? d = _dispatcher;
        _mu.RUnlock();
        return d;
    }

    /// <summary>Delivers a packet unless WaitDispatch was called (DeliverNetworkPacket).</summary>
    public void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        if (!_dispatchGate.Enter())
        {
            return;
        }
        Dispatcher()?.DeliverNetworkPacket(protocol, pkt);
        _dispatchGate.Leave();
    }

    /// <summary>Delivers a link packet unless WaitDispatch was called (DeliverLinkPacket).</summary>
    public void DeliverLinkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        if (!_dispatchGate.Enter())
        {
            return;
        }
        Dispatcher()?.DeliverLinkPacket(protocol, pkt);
        _dispatchGate.Leave();
    }

    public void Attach(INetworkDispatcher? dispatcher)
    {
        _mu.Lock();
        _dispatcher = dispatcher;
        _mu.Unlock();
        _lower.Attach(this);
    }

    public bool IsAttached() => Dispatcher() is not null;

    public uint MTU() => _lower.MTU();

    public void SetMTU(uint mtu) => _lower.SetMTU(mtu);

    public LinkEndpointCapabilities Capabilities() => _lower.Capabilities();

    public ushort MaxHeaderLength() => _lower.MaxHeaderLength();

    public LinkAddress LinkAddress() => _lower.LinkAddress();

    public void SetLinkAddress(LinkAddress addr)
    {
        _mu.Lock();
        try
        {
            _lower.SetLinkAddress(addr);
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Writes unless WaitWrite was called; then reports success and drops the packets (WritePackets).</summary>
    public Error? WritePackets(PacketBufferList pkts, out long n)
    {
        if (!_writeGate.Enter())
        {
            n = pkts.Len();
            return null;
        }
        Error? err = _lower.WritePackets(pkts, out n);
        _writeGate.Leave();
        return err;
    }

    /// <summary>Waits for in-flight writes and stops new ones (WaitWrite).</summary>
    public void WaitWrite() => _writeGate.Close();

    /// <summary>Waits for in-flight dispatches and stops new ones (WaitDispatch).</summary>
    public void WaitDispatch() => _dispatchGate.Close();

    public void Wait()
    {
    }

    public ARPHardwareType ARPHardwareType() => _lower.ARPHardwareType();

    public void AddHeader(PacketBuffer pkt) => _lower.AddHeader(pkt);

    public bool ParseHeader(PacketBuffer pkt) => _lower.ParseHeader(pkt);

    public void SetOnCloseAction(Action? action) => _lower.SetOnCloseAction(action);

    public void Close() => _lower.Close();
}

/// <summary>Functions of package waitable.</summary>
public static class Waitable
{
    /// <summary>Creates an endpoint over lower (New).</summary>
    public static Endpoint New(ILinkEndpoint lower) => Endpoint.Create(lower);
}
