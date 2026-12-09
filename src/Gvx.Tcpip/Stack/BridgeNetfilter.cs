// Port of pkg/tcpip/stack/bridge_netfilter_xplat.go: the br_netfilter
// behavior of Linux. With bridge-nf-call-iptables or bridge-nf-call-ip6tables
// at 1, an IP frame that a bridge forwards between two ports passes the
// iptables hooks PREROUTING, FORWARD, and POSTROUTING. Both interface names
// of a bridged frame (-i and -o) are the name of the bridge.
//
// Go keeps the switches of stacks that differ from the default in a global
// weak map, and copies them into the stack's checkpoint state. Here the stack
// holds them in fields; checkpointing is not ported.
//
// Ref: net/bridge/br_netfilter_hooks.c.

using Gvx.Sync;
using Gvx.Tcpip.Header;
using static Gvx.Tcpip.Header.Header;

namespace Gvx.Tcpip.Stack;

internal sealed partial class BridgePort
{
    /// <summary>
    /// Runs the iptables hooks for an IP frame that the bridge forwards from
    /// this port to another, and forwards it (netfilterForward). Returns false
    /// when the frame does not take this path; the caller then forwards it
    /// without the hooks.
    /// </summary>
    internal bool NetfilterForward(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        if (protocol != IPv4ProtocolNumber && protocol != IPv6ProtocolNumber)
        {
            return false;
        }
        Stack stk = Nic.Stack;
        if (!stk.BridgeNetfilter(protocol) || !stk.IPTables().HasRules())
        {
            return false;
        }
        return NetfilterForwardSlow(protocol, pkt);
    }

    private bool NetfilterForwardSlow(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        Stack stk = Nic.Stack;
        Span<byte> ethBytes = pkt.LinkHeader().Slice();
        if (ethBytes.Length < EthernetMinimumSize)
        {
            return false;
        }
        LinkAddress dstMAC = new Ethernet(ethBytes).DestinationAddress();
        if (IsMulticastEthernetAddress(dstMAC))
        {
            return false;
        }
        BridgeEndpoint b = Bridge;
        b.Mu.RLock();
        bool attached = b.IsPortRLocked(this);
        bool isLocal = b.IsLocalAddressLocked(dstMAC);
        INetworkDispatcher? dispatcher = b.DispatcherLocked;
        b.Mu.RUnlock();
        if (!attached)
        {
            return true;
        }
        if (isLocal)
        {
            return false;
        }
        if (dispatcher is not Nic bridgeNIC)
        {
            return false;
        }
        if (bridgeNIC.GetNetworkEndpoint(protocol) is not IAddressableEndpoint addressEP)
        {
            return false;
        }

        PacketBuffer? work = ParseForNetfilter(protocol, pkt);
        if (work is null)
        {
            return false;
        }
        // From here the bridge owns the frame. Every path ends with work.DecRef.
        work.InputNICID = bridgeNIC.ID();
        work.NICID = bridgeNIC.ID();
        // The physdev match sees the port of arrival from PREROUTING on.
        work.Bridged = true;
        work.BridgedFrom = Nic.Name();
        Address oldDst = DestinationOf(protocol, work);
        string name = bridgeNIC.Name();
        IPTables it = stk.IPTables();
        if (!it.CheckPrerouting(work, addressEP, name))
        {
            work.DecRef();
            return true;
        }
        Address newDst = DestinationOf(protocol, work);
        if (newDst == oldDst)
        {
            NetfilterFinish(bridgeNIC, addressEP, work);
            return true;
        }

        // A DNAT rule changed the destination. Linux looks up the route
        // again. A destination on the bridge gets a new Ethernet address from
        // the bridge's neighbor cache; any other goes up to the IP layer.
        if (stk.CheckLocalAddress(0, protocol, newDst) != 0)
        {
            NetfilterDeliverUp(dispatcher, protocol, pkt, work);
            return true;
        }
        if (stk.FindRoute(bridgeNIC.ID(), default, newDst, protocol, false, out Route? r) is not null)
        {
            work.DecRef();
            return true;
        }
        if (r!.OutgoingNIC() != bridgeNIC.ID() || (r.NextHop().BitLen() != 0 && r.NextHop() != newDst))
        {
            r.Release();
            NetfilterDeliverUp(dispatcher, protocol, pkt, work);
            return true;
        }
        return NetfilterResolve(bridgeNIC, addressEP, work, r);
    }

    // The neighbor cache may call back while it holds the entry lock, so the
    // callback never sends a frame. A callback before ResolvedFields returns
    // stores the result; a later one continues on a new thread, as Go starts
    // a goroutine.
    private bool NetfilterResolve(Nic bridgeNIC, IAddressableEndpoint addressEP, PacketBuffer work, Route r)
    {
        var mu = new Lock();
        bool returned = false;
        bool called = false;
        ResolvedFieldsResult resolved = default;
        Error? resolveErr = r.ResolvedFields(res =>
        {
            lock (mu)
            {
                if (!returned)
                {
                    resolved = res;
                    called = true;
                    return;
                }
            }
            ThreadPool.UnsafeQueueUserWorkItem(_ =>
            {
                try
                {
                    NetfilterResolved(bridgeNIC, addressEP, work, res);
                }
                finally
                {
                    r.Release();
                }
            }, null);
        });
        bool ranInline;
        lock (mu)
        {
            returned = true;
            ranInline = called;
        }
        if (resolveErr is ErrWouldBlock && !ranInline)
        {
            // The callback owns the route and the frame.
            return true;
        }
        try
        {
            if (resolveErr is not null && !ranInline)
            {
                work.DecRef();
                return true;
            }
            NetfilterResolved(bridgeNIC, addressEP, work, resolved);
            return true;
        }
        finally
        {
            r.Release();
        }
    }

    private static Address DestinationOf(NetworkProtocolNumber protocol, PacketBuffer pkt) =>
        protocol == IPv4ProtocolNumber ? new IPv4(pkt.NetworkHeader().Slice()).DestinationAddress() : new IPv6(pkt.NetworkHeader().Slice()).DestinationAddress();

    /// <summary>
    /// Returns a private copy of the frame with the link, network, and
    /// transport headers parsed, or null when it is not a valid IP packet
    /// (parseForNetfilter). The caller owns the copy.
    /// </summary>
    private PacketBuffer? ParseForNetfilter(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        Buffer frame = pkt.ToBuffer();
        PacketBuffer work;
        try
        {
            work = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = frame.DeepClone() });
        }
        finally
        {
            frame.Release();
        }
        work.NetworkProtocolNumber = protocol;
        // The frame skips nic.DeliverNetworkPacket, which sets this flag.
        work.RXChecksumValidated = (Nic.Link.Capabilities() & LinkEndpointCapabilities.CapabilityRXChecksumOffload) != 0;
        if (!work.LinkHeader().Consume(EthernetMinimumSize, out _))
        {
            work.DecRef();
            return null;
        }
        Stack stk = Nic.Stack;
        if (stk.NetworkProtocolInstance(protocol) is not { } netProto)
        {
            work.DecRef();
            return null;
        }
        if (!netProto.Parse(work, out TransportProtocolNumber transProto, out bool hasTransport))
        {
            work.DecRef();
            return null;
        }
        if (protocol == IPv4ProtocolNumber)
        {
            var h = new IPv4(work.NetworkHeader().Slice());
            if (!h.IsValid(work.Size() - work.LinkHeader().Slice().Length) || (!work.RXChecksumValidated && !h.IsChecksumValid()))
            {
                work.DecRef();
                return null;
            }
        }
        if (!hasTransport)
        {
            return work;
        }
        if (transProto == ICMPv4ProtocolNumber)
        {
            if (work.TransportHeader().Consume(ICMPv4MinimumSize, out _))
            {
                work.TransportProtocolNumber = transProto;
            }
        }
        else if (transProto == ICMPv6ProtocolNumber)
        {
            if (work.TransportHeader().Consume(ICMPv6EchoMinimumSize, out _))
            {
                work.TransportProtocolNumber = transProto;
            }
        }
        else
        {
            // A transport header that does not parse leaves the packet
            // without one; conntrack then skips it, as in the IP layer.
            _ = stk.ParsePacketBufferTransport(transProto, work);
        }
        return work;
    }

    // Continues a frame after DNAT changed its destination; takes work
    // (netfilterResolved).
    private void NetfilterResolved(Nic bridgeNIC, IAddressableEndpoint addressEP, PacketBuffer work, ResolvedFieldsResult res)
    {
        if (res.Err is not null || res.RouteInfo.RemoteLinkAddress.Length == 0)
        {
            work.DecRef();
            return;
        }
        var eth = new Ethernet(work.LinkHeader().Slice());
        eth.Encode(new EthernetFields
        {
            SrcAddr = eth.SourceAddress(),
            DstAddr = res.RouteInfo.RemoteLinkAddress,
            Type = eth.Type(),
        });
        NetfilterFinish(bridgeNIC, addressEP, work);
    }

    /// <summary>
    /// Learns the source MAC, picks the forwarding targets (dropping blocked
    /// frames before FORWARD, as should_deliver does), runs the FORWARD and
    /// POSTROUTING hooks, and forwards the frame (netfilterFinish). Takes work.
    /// </summary>
    private void NetfilterFinish(Nic bridgeNIC, IAddressableEndpoint addressEP, PacketBuffer work)
    {
        List<BridgePort>? targets = null;
        try
        {
            var eth = new Ethernet(work.LinkHeader().Slice());
            LinkAddress src = eth.SourceAddress();
            LinkAddress dst = eth.DestinationAddress();
            BridgeEndpoint b = Bridge;
            b.LearnSource(src, this);
            targets = BridgeEndpoint.RentTargets();
            b.Mu.RLock();
            b.ForwardTargetsLocked(this, dst, targets);
            b.Mu.RUnlock();
            if (targets.Count == 0)
            {
                return;
            }
            IPTables it = Nic.Stack.IPTables();
            string name = bridgeNIC.Name();
            if (targets.Count == 1)
            {
                work.BridgedTo = targets[0].Nic.Name();
            }
            if (!it.CheckForward(work, name, name))
            {
                return;
            }
            // The route of a bridged frame is the bridge. It tells NAT whether
            // to update the transport checksum, which a bridge does not offload.
            if (!it.CheckPostrouting(work, Route.ForOutgoingNIC(bridgeNIC), addressEP, name))
            {
                return;
            }
            BridgeEndpoint.SendToBridgeTargets(targets, work);
        }
        finally
        {
            if (targets is not null)
            {
                BridgeEndpoint.ReturnTargets(targets);
            }
            work.DecRef();
        }
    }

    /// <summary>
    /// Gives the original frame to the bridge's IP layer and drops work, the
    /// rewritten copy (netfilterDeliverUp). The IP layer must see the frame as
    /// it arrived, so its PREROUTING hook finds the bridge's connection.
    /// </summary>
    private void NetfilterDeliverUp(INetworkDispatcher d, NetworkProtocolNumber protocol, PacketBuffer orig, PacketBuffer work)
    {
        Span<byte> eth = orig.LinkHeader().Slice();
        if (eth.Length >= EthernetMinimumSize)
        {
            Bridge.LearnSource(new Ethernet(eth).SourceAddress(), this);
        }
        work.DecRef();
        PacketBuffer up = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = orig.ToBuffer() });
        try
        {
            if (!up.LinkHeader().Consume(EthernetMinimumSize, out _))
            {
                return;
            }
            d.DeliverNetworkPacket(protocol, up);
        }
        finally
        {
            up.DecRef();
        }
    }
}

public sealed partial class BridgeEndpoint
{
    // Reports whether p is still the port of its NIC. Callers hold Mu.
    internal bool IsPortRLocked(BridgePort p) => IsPortLocked(p);
}

public sealed partial class Stack
{
    // The value of both switches in a namespace that no write changed: the
    // value Linux has after "modprobe br_netfilter" (bridgeNetfilterDefault).
    private const bool BridgeNetfilterDefault = true;

    // Whether a write set the switches (Go: extState records them on write).
    internal bool BridgeNetfilterSet;

    internal volatile bool _bridgeNetfilterIPv4 = BridgeNetfilterDefault;
    internal volatile bool _bridgeNetfilterIPv6 = BridgeNetfilterDefault;

    /// <summary>
    /// Reports whether an IP frame of the protocol that a bridge of the stack
    /// forwards between two ports passes the iptables hooks (BridgeNetfilter).
    /// </summary>
    public bool BridgeNetfilter(NetworkProtocolNumber protocol) =>
        protocol == IPv6ProtocolNumber ? _bridgeNetfilterIPv6 : _bridgeNetfilterIPv4;

    /// <summary>
    /// Sets bridge-nf-call-iptables for IPv4 or bridge-nf-call-ip6tables for
    /// IPv6 (SetBridgeNetfilter).
    /// </summary>
    public void SetBridgeNetfilter(NetworkProtocolNumber protocol, bool enable)
    {
        BridgeNetfilterSet = true;
        if (protocol == IPv6ProtocolNumber)
        {
            _bridgeNetfilterIPv6 = enable;
        }
        else
        {
            _bridgeNetfilterIPv4 = enable;
        }
    }
}
