// Loads a netstack inet.Stack from the checkpoint state model (Go:
// netstack.Stack's stateify load and loadStack in netstack_state.go), and
// the creator of restored child namespaces (Go: restoredStackCreator in
// namespace_restore_xplat.go).

using Gvx.Errors;
using Gvx.Sentry.Inet;
using Gvx.Sentry.StateModel;
using Gvx.State;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using M = Gvx.Sentry.StateModel.Sentry.Socket.Netstack;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Sentry.Socket.Netstack;

public sealed partial class Stack : IStackCreatorProvider, IInterfaceEventSubscriberEnsurer
{
    internal static Stack? Load(ModelLoader l, M.Stack? m) => l.Obj(m, m =>
    {
        TcpipStack st = TcpipLoad.Stack(l, m.Stack_ ?? throw new StateException("a netstack without a tcpip stack"));
        // Go: loadStack binds the stack's policies, as NewStack does.
        return new Stack(st, m.id);
    }, (s, m) =>
    {
        s._sysctls = m.sysctls.values?.ToDictionary(kv => ModelLoader.Str(kv.Key), kv => ModelLoader.Str(kv.Value));
        s._offloads = m.offloads.links?.ToDictionary(kv => (NICID)kv.Key,
            kv => new LinkFeatures { Hw = kv.Value!.hw, Wanted = kv.Value.wanted, Active = kv.Value.active });
        s._rpFilterAll = m.rpFilter.all;
        s._rpFilterDef = m.rpFilter.def;
        s._rpFilterLinks = m.rpFilter.links?.ToDictionary(kv => (NICID)kv.Key, kv => kv.Value);
        s._linkConf = m.linkConf.values?.ToDictionary(kv => (NICID)kv.Key,
            kv => (kv.Value ?? []).ToDictionary(v => ModelLoader.Str(v.Key), v => v.Value));
        s._ipv6KeepAddrOnDown = ModelLoader.B(m.ipv6KeepAddrOnDown) ? 1 : 0;
        if (m.eventSubscriber is not null)
        {
            l.Late(() => s._eventSubscriber ??= (IInterfaceEventSubscriber?)ModelLoad.Iface(l, m.eventSubscriber));
        }
    });

    /// <summary>A creator of child namespace stacks configured from this stack (Go: RestoreNetworkNamespaceCreator).</summary>
    public INetworkStackCreator? RestoreNetworkNamespaceCreator() => new RestoredStackCreator(this);

    /// <summary>Sets sub as the interface event subscriber when none is registered yet (Go: EnsureInterfaceEventSubscriber).</summary>
    public void EnsureInterfaceEventSubscriber(IInterfaceEventSubscriber sub) => _eventSubscriber ??= sub;
}

/// <summary>
/// Creates the stacks of child network namespaces from a root stack: a
/// loopback NIC with the loopback addresses and routes (Go:
/// netstack.restoredStackCreator).
/// </summary>
internal sealed class RestoredStackCreator(Stack? root) : INetworkStackCreator
{
    internal readonly Stack? Root = root;
    internal ulong NextID;

    public Errno CreateStack(out IStack? stack)
    {
        stack = null;
        IClock? clock = Root?.TcpipStack.Clock();
        ulong baseID = Root?.Id ?? 0;
        TcpipStack st = TcpipStack.New(new Options
        {
            NetworkProtocols = [Gvx.Tcpip.Network.Ipv4.Ipv4.NewProtocol, Gvx.Tcpip.Network.Ipv6.Ipv6.NewProtocol, Gvx.Tcpip.Network.Arp.Arp.NewProtocol],
            TransportProtocols = [Gvx.Tcpip.Transport.Tcp.Tcp.NewProtocol, Gvx.Tcpip.Transport.Udp.Udp.NewProtocol, Gvx.Tcpip.Transport.Icmp.Icmp.NewProtocol4, Gvx.Tcpip.Transport.Icmp.Icmp.NewProtocol6],
            RawFactory = new Gvx.Tcpip.Transport.Raw.EndpointFactory(),
            Clock = clock,
            HandleLocal = true,
            AllowPacketEndpointWrite = true,
        });
        ILinkEndpoint loEP = Gvx.Tcpip.Link.PacketSocket.PacketSocket.New(Gvx.Tcpip.Link.Ethernet.Ethernet.New(Gvx.Tcpip.Link.Loopback.Loopback.New()));
        if (st.CreateNICWithOptions((NICID)1, loEP, new NICOptions { Name = "lo", DeliverLinkPackets = true }) is { } err)
        {
            st.Destroy();
            throw new InvalidOperationException($"create loopback NIC: {err}");
        }
        if (st.AddProtocolAddress((NICID)1, new ProtocolAddress
        {
            Protocol = Gvx.Tcpip.Network.Ipv4.Ipv4.ProtocolNumber,
            AddressWithPrefix = new AddressWithPrefix(Address.AddrFrom4([127, 0, 0, 1]), 8),
        }, default) is { } err4)
        {
            st.Destroy();
            throw new InvalidOperationException($"add IPv4 loopback address: {err4}");
        }
        if (st.AddProtocolAddress((NICID)1, new ProtocolAddress
        {
            Protocol = Gvx.Tcpip.Network.Ipv6.Ipv6.ProtocolNumber,
            AddressWithPrefix = new AddressWithPrefix(Gvx.Tcpip.Header.Header.IPv6Loopback, 128),
        }, default) is { } err6)
        {
            st.Destroy();
            throw new InvalidOperationException($"add IPv6 loopback address: {err6}");
        }
        Gvx.Tcpip.Subnet.NewSubnet(Address.AddrFrom4([127, 0, 0, 0]), AddressMask.MaskFromBytes([255, 0, 0, 0]), out Gvx.Tcpip.Subnet lo4);
        Gvx.Tcpip.Subnet.NewSubnet(Gvx.Tcpip.Header.Header.IPv6Loopback, AddressMask.MaskFromBytes(Enumerable.Repeat((byte)0xff, 16).ToArray()), out Gvx.Tcpip.Subnet lo6);
        st.SetRouteTable([new Gvx.Tcpip.Route { Destination = lo4, NIC = (NICID)1 }, new Gvx.Tcpip.Route { Destination = lo6, NIC = (NICID)1 }]);
        var ns = new Stack(st, baseID + Interlocked.Increment(ref NextID));
        if (Root is not null)
        {
            _ = ns.InheritForwarding(Root);
            ns.InheritRPFilter(Root);
            ns.InitConntrackLimit(Root);
        }
        stack = ns;
        return Errno.NOERRNO;
    }

    internal M.RestoredStackCreator ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.RestoredStackCreator m))
        {
            return m;
        }
        m = s.Add(this, new M.RestoredStackCreator());
        m.root = Root?.ToModel(s);
        m.nextID = Volatile.Read(ref NextID);
        return m;
    }

    internal static RestoredStackCreator? Load(ModelLoader l, M.RestoredStackCreator? m) =>
        l.Obj(m, m => new RestoredStackCreator(Stack.Load(l, m.root)) { NextID = m.nextID }, static (_, _) => { });
}
