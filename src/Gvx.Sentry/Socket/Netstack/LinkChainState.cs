// Checkpoint conversions of the link endpoints of veth NICs: the stateify
// code of pkg/sentry/socket/netstack (hostFilterEndpoint, vethLink and its
// afterLoad) and of pkg/tcpip/link (nested, packetsocket, ethernet, veth).
//
// Go's vethLink embeds *veth.Endpoint, which the Ethernet wrapper attaches
// to; the port's VethLink wraps the veth endpoint, which delivers to the
// VethLink. The saved veth endpoint names the Ethernet wrapper as its
// dispatcher, as Go's does.

using Gvx.Sentry.StateModel;
using Gvx.State;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using EthernetEP = Gvx.Tcpip.Link.Ethernet.Endpoint;
using MEth = Gvx.Sentry.StateModel.Tcpip.Link.Ethernet;
using MNested = Gvx.Sentry.StateModel.Tcpip.Link.Nested;
using MNs = Gvx.Sentry.StateModel.Sentry.Socket.Netstack;
using MPs = Gvx.Sentry.StateModel.Tcpip.Link.Packetsocket;
using MVeth = Gvx.Sentry.StateModel.Tcpip.Link.Veth;
using NestedEndpoint = Gvx.Tcpip.Link.Nested.Endpoint;
using PacketSocketEP = Gvx.Tcpip.Link.PacketSocket.Endpoint;
using VethEndpoint = Gvx.Tcpip.Link.Veth.Endpoint;

namespace Gvx.Sentry.Socket.Netstack;

/// <summary>The save and load of the link endpoint layers of veth NICs.</summary>
internal static class LinkChainState
{
    /// <summary>The model of a link layer that a Go interface holds, or null when live is not one.</summary>
    internal static object? Iface(ModelSaver s, object live) => live switch
    {
        HostFilterEndpoint h => HostFilter(s, h),
        VethLink v => VethLinkModel(s, v),
        EthernetEP e => Ethernet(s, e),
        PacketSocketEP p => PacketSocket(s, p),
        VethEndpoint v => Veth(s, v),
        _ => null,
    };

    private static MNested.Endpoint Nested(ModelSaver s, NestedEndpoint e) => new()
    {
        child = s.Iface(e.Child()),
        embedder = s.Iface(e),
        dispatcher = s.Iface(e.Dispatcher()),
    };

    private static MNs.HostFilterEndpoint HostFilter(ModelSaver s, HostFilterEndpoint h)
    {
        if (s.TryGet(h, out MNs.HostFilterEndpoint m))
        {
            return m;
        }
        m = s.Add(h, new MNs.HostFilterEndpoint());
        m.bridged = ModelSaver.B(Volatile.Read(ref h._bridged) != 0);
        m.Endpoint = Nested(s, h);
        return m;
    }

    private static MEth.Endpoint Ethernet(ModelSaver s, EthernetEP e)
    {
        if (s.TryGet(e, out MEth.Endpoint m))
        {
            return m;
        }
        m = s.Add(e, new MEth.Endpoint { networkMTU = e.NetworkMTU });
        m.Endpoint_ = Nested(s, e);
        return m;
    }

    private static MPs.Endpoint PacketSocket(ModelSaver s, PacketSocketEP p)
    {
        if (s.TryGet(p, out MPs.Endpoint m))
        {
            return m;
        }
        m = s.Add(p, new MPs.Endpoint());
        m.Endpoint_ = Nested(s, p);
        return m;
    }

    private static MNs.VethLink VethLinkModel(ModelSaver s, VethLink v)
    {
        if (s.TryGet(v, out MNs.VethLink m))
        {
            return m;
        }
        m = s.Add(v, new MNs.VethLink { mtu = ModelSaver.U32(v.MTU()) });
        m.Endpoint = Veth(s, (VethEndpoint)v.Child());
        return m;
    }

    private static MVeth.Endpoint Veth(ModelSaver s, VethEndpoint e)
    {
        if (s.TryGet(e, out MVeth.Endpoint m))
        {
            return m;
        }
        Gvx.Tcpip.Link.Veth.VethPair pair = e.SaveFields().Veth;
        var pm = s.Add(pair, new MVeth.Veth());
        pair.Mu.RLock();
        try
        {
            pm.closed = pair.Closed;
            pm.mtu = pair.Mtu;
        }
        finally
        {
            pair.Mu.RUnlock();
        }
        for (int i = 0; i < 2; i++)
        {
            pm.endpoints[i] = s.Add(pair.Endpoints[i], new MVeth.Endpoint());
        }
        for (int i = 0; i < 2; i++)
        {
            (VethEndpoint peer, _, INetworkDispatcher? d, LinkAddress addr) = pair.Endpoints[i].SaveFields();
            MVeth.Endpoint em = pm.endpoints[i];
            em.peer = s.TryGet(peer, out MVeth.Endpoint pmodel) ? pmodel : null;
            em.veth = pm;
            // Go's veth endpoint delivers to the Ethernet wrapper, which the
            // port's VethLink delivers to.
            em.dispatcher = s.Iface(d is VethLink vl ? vl.Dispatcher() : d);
            em.linkAddr = addr.Length == 0 ? default : new ByteString(addr.AsSpan().ToArray());
        }
        s.TryGet(e, out m);
        return m;
    }

    /// <summary>The live link layer of a model, or null when m is not one.</summary>
    internal static object? Load(ModelLoader l, object m) => m switch
    {
        MNs.HostFilterEndpoint h => l.Obj(h, h => new HostFilterEndpoint(Child(l, h.Endpoint)), static (_, _) => { }),
        MPs.Endpoint p => l.Obj(p, p => PacketSocketEP.Create(Child(l, p.Endpoint_)), static (_, _) => { }),
        MEth.Endpoint e => l.Obj(e, e => EthernetEP.Create(Child(l, e.Endpoint_), e.networkMTU), static (_, _) => { }),
        MNs.VethLink v => l.Obj(v, v => new VethLink(VethLoad(l, v.Endpoint), v.mtu.value - Gvx.Tcpip.Header.Header.EthernetMinimumSize), (vl, _) =>
        {
            // Go: vethLink.afterLoad restarts the backlog of the pair.
            l.AfterLoad(() => ((VethEndpoint)vl.Child()).Restore());
        }),
        MVeth.Endpoint ve => VethLoad(l, ve),
        _ => null,
    };

    private static ILinkEndpoint Child(ModelLoader l, MNested.Endpoint m) =>
        ModelLoad.Iface(l, m.child) as ILinkEndpoint ?? throw new StateException($"link endpoint {m.child?.GetType().FullName ?? "nil"} is not restored by the port");

    private static VethEndpoint VethLoad(ModelLoader l, MVeth.Endpoint? m)
    {
        if (m is null)
        {
            throw new StateException("a veth link without its endpoint is not restored by the port");
        }
        if (l.TryGet(m, out VethEndpoint live))
        {
            return live;
        }
        MVeth.Veth pm = m.veth ?? throw new StateException("a veth endpoint without its pair is not restored by the port");
        MVeth.Endpoint m0 = pm.endpoints[0], m1 = pm.endpoints[1];
        (VethEndpoint a, VethEndpoint b) = VethEndpoint.LoadPair(pm.mtu, pm.closed, new LinkAddress(m0.linkAddr.Span), new LinkAddress(m1.linkAddr.Span));
        l.Add(m0, a);
        l.Add(m1, b);
        if (ReferenceEquals(m, m0))
        {
            return a;
        }
        if (ReferenceEquals(m, m1))
        {
            return b;
        }
        throw new StateException("a veth endpoint outside its pair is not restored by the port");
    }
}
