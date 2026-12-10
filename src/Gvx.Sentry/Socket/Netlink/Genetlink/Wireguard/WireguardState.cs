// Checkpoint conversions of guest wireguard links: the stateify code and the
// beforeSave and afterLoad hooks of
// pkg/sentry/socket/netlink/genetlink/wireguard (link.go, bind.go, config.go,
// memory.go) and of the channel endpoint it embeds
// (pkg/tcpip/link/channel/channel.go: saveC, loadC, afterLoad).
//
// Go's linkEndpoint embeds *channel.Endpoint, which the stack attaches to the
// NIC; the port's link wraps the channel endpoint, which delivers to the
// link. The saved channel names the NIC as its dispatcher, as Go's does.

using Gvx.Sentry.Socket.Netstack;
using Gvx.Sentry.StateModel;
using Gvx.State;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using ChannelEP = Gvx.Sentry.StateModel.Tcpip.Link.Channel.Endpoint;
using LiveChannel = Gvx.Tcpip.Link.Channel.Endpoint;
using MC = Gvx.Sentry.StateModel.Tcpip.Link.Channel;
using MW = Gvx.Sentry.StateModel.Sentry.Socket.Netlink.Genetlink.Wireguard;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Sentry.Socket.Netlink.Genetlink.Wireguard;

/// <summary>The checkpoint conversions of the channel endpoint of pkg/tcpip/link/channel.</summary>
internal static class ChannelState
{
    /// <summary>The model of ch; dispatcher is the NIC that the link of ch is attached to.</summary>
    internal static ChannelEP Save(ModelSaver s, LiveChannel ch, INetworkDispatcher? dispatcher)
    {
        if (s.TryGet(ch, out ChannelEP m))
        {
            return m;
        }
        m = s.Add(ch, new ChannelEP());
        (_, LinkAddress addr, uint mtu) = ch.SaveFields();
        m.LinkEPCapabilities = (ulong)ch.LinkEPCapabilities;
        m.SupportedGSOKind = (long)ch.SupportedGSOKind;
        m.dispatcher = s.Iface(dispatcher);
        m.linkAddr = addr.Length == 0 ? default : new ByteString(addr.AsSpan().ToArray());
        m.mtu = mtu;
        (PacketBuffer[] pkts, Gvx.Tcpip.Link.Channel.NotificationHandle[] notify, bool closed) = ch.Queue.Save();
        if (notify.Length != 0)
        {
            throw new StateException("channel notifications are not saved by the port");
        }
        m.q = new MC.Queue
        {
            // Go: saveC makes the packet slice with make(..., 0, len(q.c)).
            c = new MC.SavedQueue
            {
                packets = new GoSlice<Gvx.Sentry.StateModel.Tcpip.Stack.PacketBuffer?>(
                    [.. pkts.Select(p => TcpipEndpointSave.Packet(s, p))], pkts.Length),
                capacity = ch.Queue.Capacity,
            },
            closed = closed,
        };
        return m;
    }

    /// <summary>A channel endpoint with the saved queue, link address, and MTU; the stack attaches it again.</summary>
    internal static LiveChannel Load(ModelLoader l, ChannelEP m)
    {
        if (l.TryGet(m, out LiveChannel live))
        {
            return live;
        }
        long capacity = m.q?.c?.capacity ?? 0;
        live = l.Add(m, Gvx.Tcpip.Link.Channel.Channel.New(capacity, m.mtu, new LinkAddress(m.linkAddr.Span)));
        live.LinkEPCapabilities = (LinkEndpointCapabilities)m.LinkEPCapabilities;
        live.SupportedGSOKind = (SupportedGSO)m.SupportedGSOKind;
        if (m.q is { } q)
        {
            if (q.notify.Length != 0)
            {
                throw new StateException("channel notifications are not restored by the port");
            }
            var pkts = new List<PacketBuffer>();
            foreach (Gvx.Sentry.StateModel.Tcpip.Stack.PacketBuffer? p in q.c is { } sq ? sq.packets.Span : [])
            {
                if (TcpipEndpointLoad.Packet(l, p) is { } pkt)
                {
                    pkts.Add(pkt);
                }
            }
            live.Queue.Load(pkts, q.closed);
        }
        return live;
    }
}

internal sealed partial class NetBind
{
    internal MW.NetBind ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out MW.NetBind m))
        {
            return m;
        }
        m = s.Add(this, new MW.NetBind { stack = Stack is null ? null : TcpipSave.Stack(s, Stack) });
        lock (_mu)
        {
            m.incoming = _incoming;
            m.mark = _mark;
            m.gone = _gone;
        }
        return m;
    }

    internal static NetBind? Load(ModelLoader l, MW.NetBind? m) => l.Obj(m, m => new NetBind(m.stack is null ? null : TcpipLoad.Stack(l, m.stack)), (b, m) =>
    {
        b._incoming = m.incoming;
        b._mark = m.mark;
        b._gone = m.gone;
    });
}

internal sealed partial class PeerSet
{
    internal MW.PeerSet ToModel()
    {
        var seq = new Dictionary<byte[], ulong>(_seq.Count);
        foreach ((WgKey k, ulong v) in _seq)
        {
            seq[k.ToBytes()] = v;
        }
        return new MW.PeerSet { next = _next, seq = seq };
    }

    /// <summary>Sets the saved creation order (Go: the stateify load and afterLoad's peers.init).</summary>
    internal void Load(in MW.PeerSet m)
    {
        _next = m.next;
        _seq.Clear();
        foreach ((byte[] k, ulong v) in m.seq ?? [])
        {
            _seq[WgKey.From(k)] = v;
        }
    }
}

internal static class WireguardConfigState
{
    internal static MW.DeviceInfo? Save(DeviceInfo? d) => d is null ? null : new MW.DeviceInfo
    {
        privateKey = [.. d.PrivateKey],
        listenPort = d.ListenPort,
        fwmark = d.Fwmark,
        peers = d.Peers.Count == 0 ? default : d.Peers.Select(Save).ToArray(),
    };

    private static MW.PeerInfo Save(PeerInfo p) => new()
    {
        publicKey = [.. p.PublicKey],
        presharedKey = [.. p.PresharedKey],
        endpoint = ModelSaver.S(p.SaveEndpoint()),
        keepalive = p.Keepalive,
        handshakeSec = p.HandshakeSec,
        handshakeNsec = p.HandshakeNsec,
        rxBytes = p.RxBytes,
        txBytes = p.TxBytes,
        allowedIPs = p.SaveAllowedIPs()?.Select(ModelSaver.S).ToArray(),
    };

    internal static DeviceInfo? Load(MW.DeviceInfo? m)
    {
        if (m is null)
        {
            return null;
        }
        var d = new DeviceInfo { ListenPort = m.listenPort, Fwmark = m.fwmark };
        m.privateKey.AsSpan().CopyTo(d.PrivateKey);
        foreach (MW.PeerInfo pm in m.peers.Span)
        {
            var p = new PeerInfo
            {
                Keepalive = pm.keepalive,
                HandshakeSec = pm.handshakeSec,
                HandshakeNsec = pm.handshakeNsec,
                RxBytes = pm.rxBytes,
                TxBytes = pm.txBytes,
            };
            pm.publicKey.AsSpan().CopyTo(p.PublicKey);
            pm.presharedKey.AsSpan().CopyTo(p.PresharedKey);
            p.LoadEndpoint(ModelLoader.Str(pm.endpoint));
            ByteString[]? ips = pm.allowedIPs.Array is null ? null : pm.allowedIPs.Span.ToArray();
            p.LoadAllowedIPs(ips?.Select(ModelLoader.Str).ToArray());
            d.Peers.Add(p);
        }
        return d;
    }
}

internal sealed partial class LinkEndpoint
{
    /// <summary>The model of the link (Go: beforeSave, which suspends the device, then the stateify save).</summary>
    internal MW.LinkEndpoint ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out MW.LinkEndpoint m))
        {
            return m;
        }
        SuspendForSave();
        m = s.Add(this, new MW.LinkEndpoint());
        m.Endpoint = ChannelState.Save(s, Channel, Dispatcher());
        m.name = ModelSaver.S(Name);
        m.bind = Bind.ToModel(s);
        m.userNS = UserNS?.ToModel(s);
        lock (UpdateMu)
        {
            m.up = Up;
            m.closed = Closed;
            m.fwmark = Fwmark;
            m.hasKey = HasKey;
            m.@public = Public.ToBytes();
            m.peers = Peers.ToModel();
            m.savedConfig = WireguardConfigState.Save(SavedConfig);
            m.charged = Charged;
        }
        return m;
    }

    /// <summary>
    /// The loaded link (Go: the stateify load and afterLoad). It has no
    /// device until Restore, or until a request or LinkUp needs one.
    /// </summary>
    internal static LinkEndpoint? Load(ModelLoader l, MW.LinkEndpoint? m) => l.Obj(m, m =>
    {
        LiveChannel ch = m.Endpoint is null
            ? throw new StateException("a wireguard link without a channel endpoint is not restored by the port")
            : ChannelState.Load(l, m.Endpoint);
        NetBind bind = NetBind.Load(l, m.bind) ?? new NetBind(null);
        return new LinkEndpoint(ch, ModelLoader.Str(m.name), null, bind, Kernel.Auth.UserNamespace.Load(l, m.userNS), null, m.charged);
    }, (e, m) =>
    {
        e.Up = m.up;
        e.Closed = m.closed;
        e.Fwmark = m.fwmark;
        e.HasKey = m.hasKey;
        e.Public = WgKey.From(m.@public);
        e.Peers.Load(m.peers);
        e.SavedConfig = WireguardConfigState.Load(m.savedConfig);
        l.AfterLoad(() => e.AfterLoad(l));
    });

    // Go: afterLoad.
    private void AfterLoad(ModelLoader l)
    {
        if (Closed)
        {
            return;
        }
        Acct = l.Kernel is { } k ? k.MemoryFile()!.Accounting() : Wireguard.AccountingOf(l.Ctx);
        if (Charged > 0 && Wireguard.ChargeMemory(Acct, Charged) is not null)
        {
            Charged = 0;
        }
        Wireguard.RegisterBirthplace(this);
        RegisterHooks();
        Bind.Stack?.RegisterRestoredEndpoint(this);
    }

    // Go: bringUpRestored.
    private void BringUpRestored()
    {
        lock (UpdateMu)
        {
            if (Closed)
            {
                return;
            }
            EnsureDeviceLocked();
            if (!Up || Dev is null || Bind.Gone)
            {
                return;
            }
            _ = Dev.Up();
        }
    }

    /// <summary>Brings the device of a restored link up (Go: Restore).</summary>
    public void Restore(TcpipStack s) => BringUpRestored();
}
