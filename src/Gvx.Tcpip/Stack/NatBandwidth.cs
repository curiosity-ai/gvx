// Port of pkg/tcpip/stack/nat_bandwidth_xplat.go: the provenance of packets
// that enter a private NAT stack through its pipe, the packet meter that
// admits packet-only effects, the per-epoch fragment reassemblers, and the
// demuxer paths that deliver those packets.
//
// Go calls several NATPacketInput methods on a nil receiver; here they are
// extension methods on a nullable reference (NATPacketInputExtensions).

using Gvx.Errors;
using static Gvx.Tcpip.Header.Header;

namespace Gvx.Tcpip.Stack;

/// <summary>
/// Identifies packets and endpoints of one private NAT stack
/// (stack.NATRelayOwner). The pipe does not copy Owner to the guest stack.
/// </summary>
public sealed class NATRelayOwner : IPacketOwner
{
    public uint KUID() => 0;

    public uint KGID() => 0;
}

/// <summary>
/// Admits a packet on the private peer of a NAT pipe (stack.NATPacketMeter).
/// Enqueue borrows pkt and must take a reference if it defers deliver. It
/// calls release, if not null, once it no longer needs deliver.
/// </summary>
public interface INATPacketMeter
{
    bool Enabled();

    void Enqueue(PacketBuffer pkt, long bytes, Action<PacketBuffer> deliver, Action? release);

    bool Allows(PacketBuffer pkt);

    bool Run(Action deliver);
}

/// <summary>Owns one address family's fragment buffers for a pipe epoch (stack.NATReassembler).</summary>
public interface INATReassembler
{
    void Release();
}

/// <summary>An endpoint that a private NAT relay may own (the NATRelayOwner method Go finds by assertion).</summary>
public interface INATRelayEndpoint
{
    NATRelayOwner? NATRelayOwner();
}

/// <summary>
/// Receives the disposition of packet-only effects of a metered local
/// delivery (the done callback of DeliverNATLocalTransportPacket). Callers
/// pass a struct so that the relay path allocates nothing.
/// </summary>
public interface INATLocalDone
{
    void Done(PacketBuffer pkt, TransportPacketDisposition res);
}

/// <summary>An INATLocalDone over a delegate.</summary>
public readonly struct ActionNATLocalDone(Action<PacketBuffer, TransportPacketDisposition> done) : INATLocalDone
{
    public void Done(PacketBuffer pkt, TransportPacketDisposition res) => done(pkt, res);
}

// The done of an unmetered delivery; it is never called.
internal readonly struct NoNATLocalDone : INATLocalDone
{
    public void Done(PacketBuffer pkt, TransportPacketDisposition res)
    {
    }
}

/// <summary>Runs one reassembly step on the epoch's reassembler (the process callback of ReassembleNAT).</summary>
public delegate GoError? NATReassemble<in R>(R reassembler, out PacketBuffer? resPkt, out byte proto, out bool done);

internal sealed class NatInputScope(INATPacketMeter meter, NATRelayOwner? relay)
{
    internal readonly INATPacketMeter Meter = meter;
    internal readonly NATRelayOwner? Relay = relay;
    internal readonly Lock FragmentsMu = new();

    // Guarded by FragmentsMu.
    internal readonly INATReassembler?[] Fragments = new INATReassembler?[2];
    internal bool Retired;
}

/// <summary>
/// Transient metadata on packets the private peer receives
/// (stack.NATPacketInput). All packets of one attachment epoch share its
/// initial value.
/// </summary>
public sealed class NATPacketInput : IPacketOwner
{
    internal readonly NatInputScope? Scope;
    internal long WireBytes;

    // Marks a reassembly that spans more than one epoch (natStaleReassembly).
    internal static readonly NATPacketInput StaleReassembly = new(null, 0);

    private NATPacketInput(NatInputScope? scope, long wireBytes)
    {
        Scope = scope;
        WireBytes = wireBytes;
    }

    /// <summary>Starts a new attachment epoch (NewNATPacketInput). Only the private peer uses it.</summary>
    public static NATPacketInput NewNATPacketInput(INATPacketMeter meter, NATRelayOwner? relay) => new(new NatInputScope(meter, relay), 0);

    public uint KUID() => 0;

    public uint KGID() => 0;

    /// <summary>
    /// Serializes fragment insertion through completion and release
    /// (ReassembleNAT). Each family creates its reassembler on the first
    /// fragment of an epoch.
    /// </summary>
    public static GoError? ReassembleNAT<R>(NATPacketInput input, NetworkProtocolNumber protocol, Func<R> create, NATReassemble<R> process, out PacketBuffer? resPkt, out byte proto, out bool done)
        where R : class, INATReassembler
    {
        resPkt = null;
        proto = 0;
        done = false;
        NatInputScope? scope = input.Scope;
        if (scope is null)
        {
            return null;
        }
        lock (scope.FragmentsMu)
        {
            if (scope.Retired)
            {
                return null;
            }
            int index = protocol == IPv6ProtocolNumber ? 1 : 0;
            if (scope.Fragments[index] is not { } reassembler)
            {
                R r = create();
                scope.Fragments[index] = r;
                return process(r, out resPkt, out proto, out done);
            }
            return process((R)reassembler, out resPkt, out proto, out done);
        }
    }

    /// <summary>
    /// Discards incomplete fragments and cancels their timers
    /// (RetireReassembly). Call after draining packet delivery for this epoch.
    /// </summary>
    public void RetireReassembly()
    {
        NatInputScope scope = Scope!;
        lock (scope.FragmentsMu)
        {
            scope.Retired = true;
            for (int i = 0; i < scope.Fragments.Length; i++)
            {
                if (scope.Fragments[i] is { } r)
                {
                    r.Release();
                    scope.Fragments[i] = null;
                }
            }
        }
    }

    /// <summary>
    /// Fences timeout effects with the epoch's drain (GuardReassemblyTimeout).
    /// The result runs deliver only against the epoch that received the packet.
    /// </summary>
    public Action<PacketBuffer?> GuardReassemblyTimeout(Action<PacketBuffer> deliver) => pkt =>
    {
        if (pkt is not null)
        {
            Scope!.Meter.Run(() =>
            {
                if (Scope.Meter.Allows(pkt))
                {
                    deliver(pkt);
                }
            });
        }
    };

    // Reports whether ep belongs to this epoch's relay (relayed).
    internal bool Relayed(ITransportEndpoint ep) => ep is INATRelayEndpoint relay && relay.NATRelayOwner() == Scope!.Relay;

    /// <summary>Queues the original L3 byte count or drops a stale reassembly (Admit). Call only if Metered is true.</summary>
    public void Admit(PacketBuffer pkt, Action<PacketBuffer> deliver) => AdmitWithRelease(pkt, deliver, null);

    /// <summary>
    /// Admits the packet and releases an additional reference at the end of
    /// delivery or on drop (AdmitWithRelease).
    /// </summary>
    public void AdmitWithRelease(PacketBuffer pkt, Action<PacketBuffer> deliver, Action? release)
    {
        if (Scope is not null)
        {
            Scope.Meter.Enqueue(pkt, Bytes(pkt), deliver, release);
        }
        else
        {
            release?.Invoke();
        }
    }

    /// <summary>Marks an egress copy of a packet already admitted in TX (Forwarded).</summary>
    public void Forwarded(PacketBuffer pkt) => pkt.Owner = Scope!.Relay;

    private long Bytes(PacketBuffer pkt)
    {
        if (WireBytes > 0)
        {
            return WireBytes;
        }
        if (pkt.NetworkProtocolNumber == IPv4ProtocolNumber)
        {
            return new Header.IPv4(pkt.NetworkHeader().Slice()).TotalLength();
        }
        if (pkt.NetworkProtocolNumber == IPv6ProtocolNumber)
        {
            return IPv6MinimumSize + new Header.IPv6(pkt.NetworkHeader().Slice()).PayloadLength();
        }
        throw new InvalidOperationException("unexpected NAT input network protocol");
    }

    // Carries the NAT input of frag into dst during reassembly (mergeNATInput).
    internal static void Merge(PacketBuffer dst, PacketBuffer frag)
    {
        NATPacketInput? input = dst.NATInput();
        NATPacketInput? next = frag.NATInput();
        if (input is null && next is null)
        {
            return;
        }
        if (input is null || input.Scope is null || next is null || input.Scope != next.Scope)
        {
            dst.Owner = StaleReassembly;
            return;
        }
        if (input.WireBytes == 0)
        {
            // Only the reassembled packet owns this accumulator. Fragments
            // keep the shared epoch marker, including the copy held for the
            // timeout ICMP.
            dst.Owner = new NATPacketInput(input.Scope, input.Bytes(dst) + next.Bytes(frag));
        }
        else
        {
            input.WireBytes += next.Bytes(frag);
        }
    }

    /// <summary>
    /// Admits packet-only local effects but bypasses the meter for an
    /// admitted L4 relay (DeliverNATLocalTransportPacket). done runs with a
    /// borrowed packet and can run after this call returns.
    /// </summary>
    public static void DeliverNATLocalTransportPacket(ITransportDispatcher d, TransportProtocolNumber protocol, PacketBuffer pkt, Action<PacketBuffer, TransportPacketDisposition> done) =>
        DeliverNATLocalTransportPacket(d, protocol, pkt, new ActionNATLocalDone(done));

    /// <summary>DeliverNATLocalTransportPacket with a struct callback, which the relay path does not allocate.</summary>
    public static void DeliverNATLocalTransportPacket<TDone>(ITransportDispatcher d, TransportProtocolNumber protocol, PacketBuffer pkt, TDone done)
        where TDone : struct, INATLocalDone
    {
        if (d is Nic n)
        {
            n.DeliverTransportPacket(protocol, pkt, done, true, out _);
            return;
        }
        AdmitDispatch(d, protocol, pkt, done);
    }

    private static void AdmitDispatch<TDone>(ITransportDispatcher d, TransportProtocolNumber protocol, PacketBuffer pkt, TDone done)
        where TDone : struct, INATLocalDone =>
        pkt.NATInput()!.Admit(pkt, p => done.Done(p, d.DeliverTransportPacket(protocol, p)));
}

/// <summary>NATPacketInput methods that Go calls on a nil receiver, and PacketBuffer.NATInput.</summary>
public static class NATPacketInputExtensions
{
    /// <summary>The provenance set by the private pipe, if any (PacketBuffer.NATInput).</summary>
    public static NATPacketInput? NATInput(this PacketBuffer pk) => pk.Owner as NATPacketInput;

    /// <summary>The owner a TCP forwarder gives its first SYN-ACK (RelayOwner).</summary>
    public static IPacketOwner? RelayOwner(this NATPacketInput? input) => input?.Scope?.Relay;

    /// <summary>Reports a reassembly that spans more than one pipe epoch (Stale).</summary>
    public static bool Stale(this NATPacketInput? input) => input is not null && input.Scope is null;

    /// <summary>Reports whether packet-only effects need admission (Metered).</summary>
    public static bool Metered(this NATPacketInput? input) => input is not null && (input.Scope is null || input.Scope.Meter.Enabled());
}

public sealed partial class Stack
{
    /// <summary>
    /// Sets an admitting relay as the default handler on a private NAT stack
    /// (SetNATRelayTransportHandler). Call only while the stack is set up.
    /// </summary>
    public void SetNATRelayTransportHandler(TransportProtocolNumber p, Func<TransportEndpointID, PacketBuffer, bool>? h)
    {
        if (TransportProtocols.TryGetValue(p, out TransportProtocolState? state))
        {
            state.DefaultHandler = h;
            state.NatRelay = h is not null;
        }
    }
}

internal sealed partial class TransportDemuxer
{
    // Delivers a packet that entered through the private pipe (deliverNATPacket).
    internal bool DeliverNATPacket(TransportProtocolNumber protocol, PacketBuffer pkt, TransportEndpointID id, NATPacketInput input)
    {
        var protos = new ProtocolIDs(pkt.NetworkProtocolNumber, protocol);
        if (protocol == UDPProtocolNumber && IsInboundMulticastOrBroadcast(pkt, id.LocalAddress))
        {
            return DeliverNATMulticastUDP(protos, pkt, id, input);
        }
        if (protocol == TCPProtocolNumber && (!IsSpecified(id.LocalAddress) || !IsSpecified(id.RemoteAddress) || IsInboundMulticastOrBroadcast(pkt, id.LocalAddress)))
        {
            return DeliverPacket(protocol, pkt, id);
        }
        ITransportEndpoint? ep = FindTransportEndpoint(pkt.NetworkProtocolNumber, protocol, id, pkt.NICID);
        if (ep is null)
        {
            if (protocol == UDPProtocolNumber)
            {
                _stack.StatsValue.UDP.UnknownPortErrors.Increment();
            }
            return false;
        }
        // Keep the selected endpoint through admission. A lookup after the
        // wait could deliver the packet to a newly published relay.
        if (input.Relayed(ep))
        {
            DeliverNATPacketTo(ep, protos, id, pkt);
        }
        else
        {
            AdmitTo(input, ep, protos, id, pkt);
        }
        return true;
    }

    // Separate so that the relay path does not allocate the closure.
    private void AdmitTo(NATPacketInput input, ITransportEndpoint ep, ProtocolIDs protos, TransportEndpointID id, PacketBuffer pkt) =>
        input.Admit(pkt, p => DeliverNATPacketTo(ep, protos, id, p));

    // deliverNATMulticastUDP.
    private bool DeliverNATMulticastUDP(ProtocolIDs protos, PacketBuffer pkt, TransportEndpointID id, NATPacketInput input)
    {
        if (!_protocol.TryGetValue(protos, out TransportEndpoints? eps))
        {
            return false;
        }
        var sockets = new List<ITransportEndpoint>();
        eps.Mu.RLock();
        foreach (EndpointsByNIC group in eps.FindAllEndpointsLocked(id))
        {
            group.AppendNATMulticastEndpoints(pkt.NICID, sockets);
        }
        eps.Mu.RUnlock();
        if (sockets.Count == 0)
        {
            _stack.StatsValue.UDP.UnknownPortErrors.Increment();
            return false;
        }

        // Relay payloads keep their own accounting. Charge the IP packet once,
        // and only when packet-only recipients also need it.
        var packetOnly = new List<ITransportEndpoint>();
        for (int index = 0; index < sockets.Count; index++)
        {
            ITransportEndpoint endpoint = sockets[index];
            if (!input.Relayed(endpoint))
            {
                packetOnly.Add(endpoint);
                continue;
            }
            if (index == sockets.Count - 1 && packetOnly.Count == 0)
            {
                endpoint.HandlePacket(id, pkt);
            }
            else
            {
                PacketBuffer clone = pkt.Clone();
                endpoint.HandlePacket(id, clone);
                clone.DecRef();
            }
        }
        if (packetOnly.Count != 0)
        {
            input.Admit(pkt, p =>
            {
                for (int i = 0; i < packetOnly.Count - 1; i++)
                {
                    PacketBuffer clone = p.Clone();
                    packetOnly[i].HandlePacket(id, clone);
                    clone.DecRef();
                }
                packetOnly[^1].HandlePacket(id, p);
            });
        }
        return true;
    }

    // deliverNATPacketTo.
    private void DeliverNATPacketTo(ITransportEndpoint ep, ProtocolIDs protos, TransportEndpointID id, PacketBuffer pkt)
    {
        if (_queuedProtocols.TryGetValue(protos, out IQueuedTransportProtocol? queued))
        {
            queued.QueuePacket(ep, id, pkt);
            return;
        }
        ep.HandlePacket(id, pkt);
    }
}

internal sealed partial class EndpointsByNIC
{
    // Appends the endpoints bound to nic, or to any NIC (appendNATMulticastEndpoints).
    internal void AppendNATMulticastEndpoints(NICID nic, List<ITransportEndpoint> sockets)
    {
        Mu.RLock();
        try
        {
            if (!Endpoints.TryGetValue(nic, out MultiPortEndpoint? endpoints) && !Endpoints.TryGetValue(0, out endpoints))
            {
                return;
            }
            endpoints.AppendEndpoints(sockets);
        }
        finally
        {
            Mu.RUnlock();
        }
    }
}

internal sealed partial class MultiPortEndpoint
{
    // Appends the endpoints in order under the read lock.
    internal void AppendEndpoints(List<ITransportEndpoint> sockets)
    {
        _mu.RLock();
        sockets.AddRange(_endpoints);
        _mu.RUnlock();
    }
}
