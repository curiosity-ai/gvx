// Port of pkg/tcpip/stack/bridge.go and the forwarding decisions of
// bridge_forward_xplat.go (needsLearningLocked, portBlockedLocked,
// forwardTargetsLocked, egressTargetsLocked, IsBridgePort, and the port flags).
// The coordinator functions of that file live in StackNICInfo.cs. Not ported:
// HasNICName and SetNICStackWithName, which need the preserved NICs of
// preserve_restore_xplat.go.
//
// Go builds a new target slice per frame; here a per-thread list is rented,
// so forwarding allocates nothing.
//
// The bridge keeps its ports in a Dictionary. Go iterates a map, so the order
// in which a flooded frame reaches the ports is random there; each port writes
// to its own link, so the order is not visible on any one link.

using Gvx.AtomicBitops;
using Gvx.Sync;
using Gvx.Tcpip.Header;
using static Gvx.Tcpip.Header.Header;

namespace Gvx.Tcpip.Stack;

/// <summary>The MAC address of a device behind a bridge port (stack.BridgeFDBKey).</summary>
public readonly record struct BridgeFDBKey(LinkAddress Addr);

/// <summary>The metadata of one forwarding database record (stack.BridgeFDBEntry).</summary>
public readonly struct BridgeFDBEntry
{
    internal readonly BridgePort? Port;

    internal BridgeFDBEntry(BridgePort port) => Port = port;

    /// <summary>The MAC address of the device bound to the bridge port, or empty (PortLinkAddress).</summary>
    public LinkAddress PortLinkAddress() => Port is null ? default : Port.Nic.LinkAddress();
}

/// <summary>
/// One port of a bridge (stack.bridgePort). It is the dispatcher of the
/// link endpoint of the enslaved NIC.
/// </summary>
internal sealed partial class BridgePort(BridgeEndpoint bridge, Nic nic) : INetworkDispatcher
{
    internal readonly BridgeEndpoint Bridge = bridge;
    internal readonly Nic Nic = nic;

    // The link address of the NIC as counted in Bridge.LocalAddrs. Guarded by Bridge.Mu.
    internal LinkAddress Addr;

    // Blocks forwarding between two isolated ports (BR_ISOLATED). Guarded by Bridge.Mu.
    internal bool Isolated;

    // Allows same-port reflection (BR_HAIRPIN_MODE). Guarded by Bridge.Mu.
    internal bool Hairpin;

    /// <summary>Consumes the Ethernet header (ParseHeader).</summary>
    public bool ParseHeader(PacketBuffer pkt) => pkt.LinkHeader().Consume(EthernetMinimumSize, out _);

    public void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        if (NetfilterForward(protocol, pkt))
        {
            return;
        }
        INetworkDispatcher? d = Bridge.ForwardFrame(this, pkt, out bool deliverUp);
        // As in Linux, only group frames and frames for the bridge or one of
        // its ports go up, and only while the arrival port stays attached.
        // The dispatcher may take the stack lock, which is ordered above the
        // bridge lock, so the bridge lock is not held here.
        if (d is not null && deliverUp)
        {
            d.DeliverNetworkPacket(protocol, pkt);
        }
    }

    public void DeliverLinkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
    }
}

/// <summary>A link endpoint that joins NICs into one Ethernet segment (stack.BridgeEndpoint).</summary>
public sealed partial class BridgeEndpoint : ILinkEndpoint, ICoordinatorNIC
{
    internal RWMutex Mu;

    // Guarded by Mu.
    private Dictionary<NICID, BridgePort> _ports = [];

    // Counts the ports with each link address, like the BR_FDB_LOCAL entries
    // Linux keeps for its ports. Guarded by Mu.
    private Dictionary<LinkAddress, long> _localAddrs = [];

    // Guarded by Mu.
    private INetworkDispatcher? _dispatcher;
    private LinkAddress _addr;
    private uint _mtu;
    private Dictionary<BridgeFDBKey, BridgeFDBEntry> _fdbTable = [];

    private Uint32 _maxHeaderLength;

    private BridgeEndpoint(uint mtu, LinkAddress addr)
    {
        _mtu = mtu;
        _addr = addr;
    }

    /// <summary>Creates a bridge with a random MAC address (NewBridgeEndpoint).</summary>
    public static BridgeEndpoint NewBridgeEndpoint(uint mtu) => new(mtu, Tcpip.GetRandMacAddr());

    /// <summary>The dispatcher of the bridge NIC. Callers hold Mu.</summary>
    internal INetworkDispatcher? DispatcherLocked => _dispatcher;

    // A target list reused per thread. A nested forward on the same thread
    // finds the slot empty and allocates its own list.
    [ThreadStatic]
    private static List<BridgePort>? t_targets;

    internal static List<BridgePort> RentTargets()
    {
        List<BridgePort> l = t_targets ?? new List<BridgePort>(4);
        t_targets = null;
        return l;
    }

    internal static void ReturnTargets(List<BridgePort> l)
    {
        l.Clear();
        t_targets = l;
    }

    public Error? WritePackets(PacketBufferList pkts, out long n)
    {
        ReadOnlySpan<PacketBuffer> slice = pkts.AsSlice();
        n = slice.Length;
        List<BridgePort> targets = RentTargets();
        try
        {
            foreach (PacketBuffer pkt in slice)
            {
                targets.Clear();
                Mu.RLock();
                EgressTargetsLocked(pkt.EgressRoute.RemoteLinkAddress, targets);
                Mu.RUnlock();
                WriteToTargets(pkt, targets);
            }
        }
        finally
        {
            ReturnTargets(targets);
        }
        return null;
    }

    private static void WriteToTargets(PacketBuffer pkt, List<BridgePort> targets)
    {
        foreach (BridgePort p in targets)
        {
            // A fresh packet that holds only the payload loops back to
            // the inbound side without headers or struct fields.
            PacketBuffer newPkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
            {
                Payload = pkt.ToBuffer(),
                ReserveHeaderBytes = p.Nic.MaxHeaderLength(),
            });
            newPkt.EgressRoute = pkt.EgressRoute;
            newPkt.NetworkProtocolNumber = pkt.NetworkProtocolNumber;
            p.Nic.WritePacketInner(newPkt);
            newPkt.DecRef();
        }
    }

    /// <summary>Adds the NIC to the bridge (AddNIC).</summary>
    public Error? AddNIC(INetworkInterface n)
    {
        var nic = (Nic)n;
        Mu.Lock();
        try
        {
            var port = new BridgePort(this, nic);
            nic.Link.Attach(port);
            _ports[nic.ID()] = port;
            AddPortAddrLocked(port);
            if (_maxHeaderLength.Load() < nic.MaxHeaderLength())
            {
                _maxHeaderLength.Store(nic.MaxHeaderLength());
            }
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>
    /// Updates the bridge after the link address of the NIC changed, as
    /// br_fdb_changeaddr does on NETDEV_CHANGEADDR (NICAddressChanged).
    /// </summary>
    public void NICAddressChanged(INetworkInterface n)
    {
        Mu.Lock();
        try
        {
            if (!_ports.TryGetValue(n.ID(), out BridgePort? port))
            {
                return;
            }
            RemovePortAddrLocked(port);
            AddPortAddrLocked(port);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    private void AddPortAddrLocked(BridgePort p)
    {
        LinkAddress addr = p.Nic.LinkAddress();
        p.Addr = addr;
        _localAddrs[addr] = _localAddrs.GetValueOrDefault(addr) + 1;
    }

    private void RemovePortAddrLocked(BridgePort p)
    {
        LinkAddress addr = p.Addr;
        long left = _localAddrs.GetValueOrDefault(addr) - 1;
        if (left == 0)
        {
            _localAddrs.Remove(addr);
        }
        else
        {
            _localAddrs[addr] = left;
        }
    }

    /// <summary>Removes the NIC from the bridge (DelNIC).</summary>
    public Error? DelNIC(INetworkInterface n)
    {
        var nic = (Nic)n;
        Mu.Lock();
        if (!_ports.TryGetValue(nic.ID(), out BridgePort? port))
        {
            Mu.Unlock();
            return null;
        }
        List<BridgeFDBKey>? stale = null;
        foreach (KeyValuePair<BridgeFDBKey, BridgeFDBEntry> kv in _fdbTable)
        {
            if (kv.Value.Port == port)
            {
                (stale ??= []).Add(kv.Key);
            }
        }
        if (stale is not null)
        {
            foreach (BridgeFDBKey k in stale)
            {
                _fdbTable.Remove(k);
            }
        }
        RemovePortAddrLocked(port);
        _ports.Remove(nic.ID());
        Mu.Unlock();
        nic.Link.Attach(nic);
        return null;
    }

    public uint MTU()
    {
        Mu.RLock();
        uint m = _mtu;
        Mu.RUnlock();
        return m;
    }

    public void SetMTU(uint mtu)
    {
        Mu.Lock();
        _mtu = mtu;
        Mu.Unlock();
    }

    public ushort MaxHeaderLength() => (ushort)_maxHeaderLength.Load();

    public LinkAddress LinkAddress()
    {
        Mu.RLock();
        LinkAddress a = _addr;
        Mu.RUnlock();
        return a;
    }

    public void SetLinkAddress(LinkAddress addr)
    {
        Mu.Lock();
        _addr = addr;
        Mu.Unlock();
    }

    public LinkEndpointCapabilities Capabilities() =>
        LinkEndpointCapabilities.CapabilityRXChecksumOffload | LinkEndpointCapabilities.CapabilitySaveRestore | LinkEndpointCapabilities.CapabilityResolutionRequired;

    /// <summary>Sets the dispatcher. A nil dispatcher detaches every port (Attach).</summary>
    public void Attach(INetworkDispatcher? dispatcher)
    {
        Mu.Lock();
        _dispatcher = dispatcher;
        if (dispatcher is not null)
        {
            Mu.Unlock();
            return;
        }
        BridgePort[] detached = [.. _ports.Values];
        foreach (BridgePort p in detached)
        {
            p.Nic.Primary = null;
        }
        _ports = [];
        _localAddrs = [];
        _fdbTable = [];
        Mu.Unlock();
        foreach (BridgePort p in detached)
        {
            p.Nic.Link.Attach(p.Nic);
        }
    }

    public bool IsAttached()
    {
        Mu.RLock();
        bool a = _dispatcher is not null;
        Mu.RUnlock();
        return a;
    }

    public void Wait()
    {
    }

    public ARPHardwareType ARPHardwareType() => Header.ARPHardwareType.ARPHardwareEther;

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

    // Records that addr lives behind source (addFDBEntryLocked). Go has a
    // TODO to limit the table size; it is unbounded there too.
    private void AddFDBEntryLocked(LinkAddress addr, BridgePort source) =>
        _fdbTable[new BridgeFDBKey(addr)] = new BridgeFDBEntry(source);

    // Reports whether addr is the address of the bridge or of one of its
    // ports, the BR_FDB_LOCAL entries of Linux (isLocalAddressLocked).
    internal bool IsLocalAddressLocked(LinkAddress addr) => addr == _addr || _localAddrs.GetValueOrDefault(addr) > 0;

    // Reports whether a frame from addr on p adds an FDB entry (shouldLearnLocked).
    internal bool ShouldLearnLocked(BridgePort p, LinkAddress addr)
    {
        if (IsMulticastEthernetAddress(addr) || IsLocalAddressLocked(addr) || !IsPortLocked(p))
        {
            return false;
        }
        return !_fdbTable.ContainsKey(new BridgeFDBKey(addr));
    }

    private bool IsPortLocked(BridgePort p) => _ports.TryGetValue(p.Nic.ID(), out BridgePort? cur) && cur == p;

    /// <summary>Returns the FDB entry of addr, or an empty entry (FindFDBEntry).</summary>
    public BridgeFDBEntry FindFDBEntry(LinkAddress addr)
    {
        Mu.RLock();
        try
        {
            return _fdbTable.GetValueOrDefault(new BridgeFDBKey(addr));
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    // Reports whether the FDB must record that src lives behind from: a new
    // address, or one that moved to another port (needsLearningLocked).
    internal bool NeedsLearningLocked(LinkAddress src, BridgePort from)
    {
        if (IsMulticastEthernetAddress(src) || IsLocalAddressLocked(src) || !IsPortLocked(from))
        {
            return false;
        }
        return !_fdbTable.TryGetValue(new BridgeFDBKey(src), out BridgeFDBEntry entry) || entry.Port != from;
    }

    // Reports whether a frame from from must not reach to, as
    // br_forward.c:should_deliver decides (portBlockedLocked).
    private static bool PortBlockedLocked(BridgePort from, BridgePort to)
    {
        if (from.Isolated && to.Isolated)
        {
            return true;
        }
        return to == from && !to.Hairpin;
    }

    // Adds the ports that get a frame to dst from from to targets
    // (forwardTargetsLocked).
    internal void ForwardTargetsLocked(BridgePort from, LinkAddress dst, List<BridgePort> targets)
    {
        if (!IsPortLocked(from) || IsLocalAddressLocked(dst))
        {
            return;
        }
        if (_fdbTable.TryGetValue(new BridgeFDBKey(dst), out BridgeFDBEntry entry) && !IsMulticastEthernetAddress(dst))
        {
            if (!PortBlockedLocked(from, entry.Port!))
            {
                targets.Add(entry.Port!);
            }
            return;
        }
        foreach (BridgePort port in _ports.Values)
        {
            if (!PortBlockedLocked(from, port))
            {
                targets.Add(port);
            }
        }
    }

    // Adds the ports that get a frame the bridge's IP layer sends to dst to
    // targets (egressTargetsLocked).
    private void EgressTargetsLocked(LinkAddress dst, List<BridgePort> targets)
    {
        if (dst.Length == EthernetAddressSize && !IsMulticastEthernetAddress(dst) && _fdbTable.TryGetValue(new BridgeFDBKey(dst), out BridgeFDBEntry entry))
        {
            targets.Add(entry.Port!);
            return;
        }
        foreach (BridgePort port in _ports.Values)
        {
            targets.Add(port);
        }
    }

    /// <summary>Reports whether d is the dispatcher a bridge gives to a port's link endpoint (IsBridgePort).</summary>
    public static bool IsBridgePort(INetworkDispatcher? d) => d is BridgePort;

    // Updates the isolated and hairpin settings of port id at once (setPortFlags).
    internal Error? SetPortFlags(NICID id, bool setIsolated, bool isolated, bool setHairpin, bool hairpin, out bool changed)
    {
        changed = false;
        Mu.Lock();
        try
        {
            if (!_ports.TryGetValue(id, out BridgePort? p))
            {
                return ErrNotSupported.Instance;
            }
            if (setIsolated && p.Isolated != isolated)
            {
                p.Isolated = isolated;
                changed = true;
            }
            if (setHairpin && p.Hairpin != hairpin)
            {
                p.Hairpin = hairpin;
                changed = true;
            }
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    // Returns the isolated and hairpin settings of port id (portFlags).
    internal bool PortFlags(NICID id, out bool isolated, out bool hairpin)
    {
        isolated = hairpin = false;
        Mu.RLock();
        try
        {
            if (!_ports.TryGetValue(id, out BridgePort? p))
            {
                return false;
            }
            isolated = p.Isolated;
            hairpin = p.Hairpin;
            return true;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    // Records src on port from when needed (learnSource).
    internal void LearnSource(LinkAddress src, BridgePort from)
    {
        Mu.RLock();
        bool learn = NeedsLearningLocked(src, from);
        Mu.RUnlock();
        if (!learn)
        {
            return;
        }
        Mu.Lock();
        if (NeedsLearningLocked(src, from))
        {
            AddFDBEntryLocked(src, from);
        }
        Mu.Unlock();
    }

    internal static void SendToBridgeTargets(List<BridgePort> targets, PacketBuffer frame)
    {
        foreach (BridgePort port in targets)
        {
            PacketBuffer o = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
            {
                ReserveHeaderBytes = port.Nic.MaxHeaderLength(),
                Payload = frame.ToBuffer(),
            });
            port.Nic.WriteRawPacket(o);
            o.DecRef();
        }
    }

    /// <summary>
    /// Learns the source of the frame and sends it to the port of its
    /// destination, or to every unblocked port when the destination is unknown
    /// (forwardFrame). Returns the bridge dispatcher; deliverUp reports whether
    /// the frame goes up to the bridge's IP layer.
    /// </summary>
    internal INetworkDispatcher? ForwardFrame(BridgePort from, PacketBuffer frame, out bool deliverUp)
    {
        var eth = new Ethernet(frame.LinkHeader().Slice());
        LinkAddress src = eth.SourceAddress();
        LinkAddress dst = eth.DestinationAddress();
        bool isMulticast = IsMulticastEthernetAddress(dst);

        Mu.RLock();
        if (!IsPortLocked(from))
        {
            Mu.RUnlock();
            deliverUp = false;
            return null;
        }
        INetworkDispatcher? dispatcher = _dispatcher;
        bool isLocal = !isMulticast && IsLocalAddressLocked(dst);
        if (dst == EthernetBroadcastAddress)
        {
            frame.PktType = PacketType.PacketBroadcast;
        }
        else if (isMulticast)
        {
            frame.PktType = PacketType.PacketMulticast;
        }
        else if (isLocal)
        {
            frame.PktType = PacketType.PacketHost;
        }
        else
        {
            frame.PktType = PacketType.PacketOtherHost;
        }
        bool learn = NeedsLearningLocked(src, from);
        List<BridgePort> targets = RentTargets();
        ForwardTargetsLocked(from, dst, targets);
        Mu.RUnlock();

        try
        {
            if (learn)
            {
                Mu.Lock();
                // The port or the bridge addresses may have changed meanwhile.
                if (NeedsLearningLocked(src, from))
                {
                    AddFDBEntryLocked(src, from);
                }
                Mu.Unlock();
            }
            SendToBridgeTargets(targets, frame);
        }
        finally
        {
            ReturnTargets(targets);
        }
        deliverUp = isMulticast || isLocal;
        return dispatcher;
    }
}

public sealed partial class Stack
{
    // The bridge of NIC id, or null when id is not enslaved to one. Callers hold _mu.
    private bool BridgeOfRLocked(NICID id, out Nic? nic, out BridgeEndpoint? br)
    {
        br = null;
        if (!_nics.TryGetValue(id, out nic))
        {
            return false;
        }
        br = nic.Primary?.Link as BridgeEndpoint;
        return true;
    }

    /// <summary>
    /// Updates the isolated and hairpin flags of bridge port id
    /// (SetBridgePortFlags). Returns ErrUnknownNICID for an unknown NIC and
    /// ErrNotSupported for a NIC outside a bridge.
    /// </summary>
    public Error? SetBridgePortFlags(NICID id, bool setIsolated, bool isolated, bool setHairpin, bool hairpin, out bool changed)
    {
        changed = false;
        _mu.RLock();
        try
        {
            if (!BridgeOfRLocked(id, out _, out BridgeEndpoint? br))
            {
                return ErrUnknownNICID.Instance;
            }
            if (br is null)
            {
                return ErrNotSupported.Instance;
            }
            return br.SetPortFlags(id, setIsolated, isolated, setHairpin, hairpin, out changed);
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>
    /// Returns the isolated and hairpin flags of bridge port id
    /// (BridgePortFlags). Returns false for an unknown NIC or one outside a bridge.
    /// </summary>
    public bool BridgePortFlags(NICID id, out bool isolated, out bool hairpin)
    {
        isolated = hairpin = false;
        _mu.RLock();
        try
        {
            return BridgeOfRLocked(id, out _, out BridgeEndpoint? br) && br is not null && br.PortFlags(id, out isolated, out hairpin);
        }
        finally
        {
            _mu.RUnlock();
        }
    }
}
