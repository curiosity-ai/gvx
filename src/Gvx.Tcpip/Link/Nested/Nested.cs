// Port of pkg/tcpip/link/nested/nested.go.
//
// Go embeds nested.Endpoint in other link endpoints, which shadow some of its
// methods. Here the shadowing types derive from Endpoint and override its
// virtual methods; the embedder is the derived object.

using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;

namespace Gvx.Tcpip.Link.Nested;

/// <summary>
/// A link endpoint that wraps a child endpoint and receives its packets
/// through an embedder (nested.Endpoint).
/// </summary>
public class Endpoint : ILinkEndpoint, IGSOEndpoint, INetworkDispatcher
{
    private ILinkEndpoint _child = null!;
    private INetworkDispatcher _embedder = null!;
    private Gvx.Sync.RWMutex _mu;
    private INetworkDispatcher? _dispatcher;

    /// <summary>Sets the child and the embedder that receives the child's packets (Init).</summary>
    public void Init(ILinkEndpoint child, INetworkDispatcher embedder)
    {
        _child = child;
        _embedder = embedder;
    }

    internal INetworkDispatcher? Dispatcher()
    {
        _mu.RLock();
        INetworkDispatcher? d = _dispatcher;
        _mu.RUnlock();
        return d;
    }

    public virtual void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt) =>
        Dispatcher()?.DeliverNetworkPacket(protocol, pkt);

    public virtual void DeliverLinkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt) =>
        Dispatcher()?.DeliverLinkPacket(protocol, pkt);

    /// <summary>Attaches the dispatcher; the child delivers to the embedder while one is set (Attach).</summary>
    public virtual void Attach(INetworkDispatcher? dispatcher)
    {
        _mu.Lock();
        _dispatcher = dispatcher;
        _mu.Unlock();
        // The child stops delivering when the embedder detaches.
        _child.Attach(dispatcher is not null ? _embedder : null);
    }

    public virtual bool IsAttached() => Dispatcher() is not null;

    public virtual uint MTU() => _child.MTU();

    public virtual void SetMTU(uint mtu) => _child.SetMTU(mtu);

    public virtual LinkEndpointCapabilities Capabilities() => _child.Capabilities();

    public virtual ushort MaxHeaderLength() => _child.MaxHeaderLength();

    public virtual LinkAddress LinkAddress() => _child.LinkAddress();

    public virtual void SetLinkAddress(LinkAddress addr)
    {
        _mu.Lock();
        try
        {
            _child.SetLinkAddress(addr);
        }
        finally
        {
            _mu.Unlock();
        }
    }

    public virtual Error? WritePackets(PacketBufferList pkts, out long n) => _child.WritePackets(pkts, out n);

    public virtual void Wait() => _child.Wait();

    public virtual uint GSOMaxSize() => _child is IGSOEndpoint g ? g.GSOMaxSize() : 0;

    public virtual SupportedGSO SupportedGSO() => _child is IGSOEndpoint g ? g.SupportedGSO() : Stack.SupportedGSO.GSONotSupported;

    public virtual ARPHardwareType ARPHardwareType() => _child.ARPHardwareType();

    public virtual void AddHeader(PacketBuffer pkt) => _child.AddHeader(pkt);

    public virtual bool ParseHeader(PacketBuffer pkt) => _child.ParseHeader(pkt);

    public virtual void Close() => _child.Close();

    public virtual void SetOnCloseAction(Action? action) => _child.SetOnCloseAction(action);

    /// <summary>The wrapped endpoint (Child).</summary>
    public ILinkEndpoint Child() => _child;
}
