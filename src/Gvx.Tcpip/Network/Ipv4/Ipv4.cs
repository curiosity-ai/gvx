// Port of pkg/tcpip/network/ipv4/ipv4.go, martian_xplat.go, and
// local_delivery_xplat.go: the IPv4 network protocol (RFC 791), with
// forwarding, fragmentation, reassembly, options, and multicast forwarding,
// including the NAT input metering of a private NAT stack.

using System.Runtime.CompilerServices;
using Gvx.AtomicBitops;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Internal.Fragmentation;
using Gvx.Tcpip.Network.Internal.Ip;
using Gvx.Tcpip.Network.Internal.Multicast;
using Gvx.Tcpip.Stack;
using Gvx.Time;
using H = Gvx.Tcpip.Header.Header;
using HeaderParse = Gvx.Tcpip.Header.Parse.Parse;
using IPv4View = Gvx.Tcpip.Header.IPv4;
using StackRoute = Gvx.Tcpip.Stack.Route;
using StackT = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Tcpip.Network.Ipv4;

/// <summary>Options of the IPv4 protocol (ipv4.Options).</summary>
public struct Options
{
    /// <summary>The IGMP options.</summary>
    public IGMPOptions IGMP;

    /// <summary>Accepts inbound martian loopback packets.</summary>
    public bool AllowExternalLoopbackTraffic;
}

/// <summary>The package functions and constants (package ipv4).</summary>
public static class Ipv4
{
    /// <summary>How long a packet stays in the reassembly system (ReassembleTimeout).</summary>
    public static readonly Duration ReassembleTimeout = Duration.FromSeconds(30);

    /// <summary>The IPv4 protocol number.</summary>
    public const NetworkProtocolNumber ProtocolNumber = H.IPv4ProtocolNumber;

    /// <summary>The largest size the 16-bit total length can hold.</summary>
    public const int MaxTotalSize = 0xffff;

    /// <summary>The default time-to-live.</summary>
    public const byte DefaultTTL = 64;

    /// <summary>The longest delay of an unsolicited IGMP report.</summary>
    public static readonly Duration UnsolicitedReportIntervalMax = Duration.FromSeconds(10);

    internal const int FragmentblockSize = 8;

    /// <summary>A factory for IPv4 with options (NewProtocolWithOptions).</summary>
    public static NetworkProtocolFactory NewProtocolWithOptions(Options opts) => s => new Protocol(s, opts);

    /// <summary>Creates IPv4 with the default options (NewProtocol).</summary>
    public static INetworkProtocol NewProtocol(StackT s) => NewProtocolWithOptions(default)(s);

    // calculateNetworkMTU: the network-layer payload MTU for a link MTU.
    internal static Error? CalculateNetworkMTU(uint linkMTU, uint networkHeaderSize, out uint mtu)
    {
        mtu = 0;
        if (linkMTU < H.IPv4MinimumMTU)
        {
            return ErrInvalidEndpointState.Instance;
        }
        if (networkHeaderSize > H.IPv4MaximumHeaderSize)
        {
            return ErrMalformedHeader.Instance;
        }
        uint networkMTU = linkMTU;
        if (networkMTU > MaxTotalSize)
        {
            networkMTU = MaxTotalSize;
        }
        mtu = networkMTU - networkHeaderSize;
        return null;
    }

    internal static bool PacketMustBeFragmented(PacketBuffer pkt, uint networkMTU)
    {
        int payload = pkt.TransportHeader().Slice().Length + pkt.Data().Size();
        return pkt.GSOOptions.Type == GSOType.GSONone && (uint)payload > networkMTU;
    }

    // buildNextFragment: the next fragment with a copy of the original header.
    internal static PacketBuffer BuildNextFragment(ref PacketFragmenter pf, ReadOnlySpan<byte> originalIPHeader, out bool more)
    {
        PacketBuffer fragPkt = pf.BuildNextFragment(out int offset, out int copied, out more);
        fragPkt.NetworkProtocolNumber = ProtocolNumber;
        IPv4View next = fragPkt.NetworkHeader().Push(originalIPHeader.Length);
        fragPkt.NetworkProtocolNumber = ProtocolNumber;
        originalIPHeader.CopyTo(next.AsSpan());
        byte flags = ((IPv4View)MemoryMarshalSpan(originalIPHeader)).Flags();
        if (more)
        {
            flags |= H.IPv4FlagMoreFragments;
        }
        next.SetFlagsFragmentOffset(flags, (ushort)offset);
        next.SetTotalLength((ushort)(next.HeaderLength() + copied));
        next.SetChecksum(0);
        next.SetChecksum((ushort)~next.CalculateChecksum());
        return fragPkt;
    }

    private static Span<byte> MemoryMarshalSpan(ReadOnlySpan<byte> s) =>
        System.Runtime.InteropServices.MemoryMarshal.CreateSpan(ref System.Runtime.InteropServices.MemoryMarshal.GetReference(s), s.Length);

    // validateAddressesForForwarding: RFC 5735 forbids forwarding from 0.0.0.0/8.
    internal static ForwardingError? ValidateAddressesForForwarding(IPv4View h) =>
        H.IPv4CurrentNetworkSubnet.Contains(h.SourceAddress()) ? ErrInitializingSourceAddress.Instance : null;

    // recalculateChecksum recalculates the transport checksum from the network header.
    internal static Error? RecalculateChecksum(PacketBuffer pkt)
    {
        if (pkt.RXChecksumValidated)
        {
            return null;
        }
        if (pkt.GSOOptions.Type != GSOType.GSONone && pkt.GSOOptions.NeedsCsum)
        {
            return null;
        }
        Span<byte> transportHeader = pkt.TransportHeader().Slice();
        IPv4View netHdr = pkt.NetworkHeader().Slice();
        switch (pkt.TransportProtocolNumber)
        {
            case H.TCPProtocolNumber:
            {
                if (transportHeader.Length < H.TCPMinimumSize)
                {
                    return ErrMalformedHeader.Instance;
                }
                TCP tcp = transportHeader;
                ushort xsum = H.PseudoHeaderChecksum(H.TCPProtocolNumber, netHdr.SourceAddress(), netHdr.DestinationAddress(), netHdr.PayloadLength());
                xsum = Gvx.Tcpip.Checksum.Combine(xsum, pkt.Data().Checksum());
                tcp.SetChecksum(0);
                tcp.SetChecksum((ushort)~tcp.CalculateChecksum(xsum));
                break;
            }
            case H.UDPProtocolNumber:
            {
                if (transportHeader.Length < H.UDPMinimumSize)
                {
                    return ErrMalformedHeader.Instance;
                }
                UDP udp = transportHeader;
                ushort xsum = H.PseudoHeaderChecksum(H.UDPProtocolNumber, netHdr.SourceAddress(), netHdr.DestinationAddress(), netHdr.PayloadLength());
                xsum = Gvx.Tcpip.Checksum.Combine(xsum, pkt.Data().Checksum());
                udp.SetChecksum(0);
                ushort csum = (ushort)~udp.CalculateChecksum(xsum);
                if (csum == 0)
                {
                    csum = 0xFFFF;
                }
                udp.SetChecksum(csum);
                break;
            }
            case H.ICMPv4ProtocolNumber:
            {
                if (transportHeader.Length < H.ICMPv4MinimumSize)
                {
                    return ErrMalformedHeader.Instance;
                }
                ICMPv4 icmp = transportHeader;
                icmp.SetChecksum(H.ICMPv4Checksum(icmp, pkt.Data().Checksum()));
                break;
            }
        }
        return null;
    }
}

/// <summary>What to do with an option (ipv4.optionAction).</summary>
internal enum OptionAction : byte
{
    OptionRemove,
    OptionProcess,
    OptionVerify,
    OptionPass,
}

/// <summary>The option actions of a scenario (ipv4.optionsUsage implementations).</summary>
internal enum OptionsUsage : byte
{
    Verify,
    Receive,
    Forward,
    Echo,
}

/// <summary>Which options were seen (ipv4.optionTracker).</summary>
internal struct OptionTracker
{
    internal bool Timestamp;
    internal bool RecordRoute;
    internal bool RouterAlert;
}

/// <summary>An IPv4 endpoint of a NIC (ipv4.endpoint).</summary>
internal sealed partial class Endpoint :
    INetworkEndpoint, ILinkResolvableNetworkEndpoint, IMulticastForwardingNetworkEndpoint, IGroupAddressableEndpoint,
    IAddressableEndpoint, IRestorableNetworkEndpoint, IIGMPEndpoint
{
    private const uint ForwardingDisabled = 0;
    private const uint ForwardingEnabled = 1;

    private static readonly AddressWithPrefix IPv4BroadcastAddr = H.IPv4Broadcast.WithPrefix();
    private static readonly ILogger MartianPacketLogger = Log.BasicRateLimitedLogger(Duration.MinuteNs);

    internal readonly INetworkInterface Nic;
    internal readonly ITransportDispatcher _dispatcher;
    internal readonly Protocol Proto;
    internal readonly SharedStats Stats_ = new();
    internal Uint32 _enabled;
    internal Uint32 _forwarding;
    internal Uint32 _multicastForwarding;

    // mu is an RWMutex in Go. The generic multicast protocol and its jobs take
    // a Lock, so reads take it exclusively here.
    internal readonly Lock Mu = new();
    internal readonly AddressableEndpointState _addressableEndpointState = new();
    internal readonly IgmpState Igmp;

    internal Endpoint(Protocol p, INetworkInterface nic, ITransportDispatcher dispatcher)
    {
        Nic = nic;
        _dispatcher = dispatcher;
        Proto = p;
        Igmp = new IgmpState(this);
        lock (Mu)
        {
            _addressableEndpointState.Init(this, new AddressableEndpointStateOptions { HiddenWhileDisabled = false });
            Igmp.Init();
        }
        Stats_.LocalStats.IP.Init();
        Stats_.LocalStats.IGMP.Init();
        Stats_.LocalStats.ICMP.Init();
        Gvx.Tcpip.Stats stackStats = p.Stack.Stats();
        Stats_.IP.Init(Stats_.LocalStats.IP, stackStats.IP);
        Stats_.ICMP.Init(Stats_.LocalStats.ICMP, stackStats.ICMP.V4);
        Stats_.IGMP.Init(Stats_.LocalStats.IGMP, stackStats.IGMP);
        p.AddEndpoint(nic.ID(), this);
        ClearMartianLoopback();
    }

    public void Restore()
    {
        lock (Mu)
        {
            Igmp.Restore();
        }
        Proto.AddEndpoint(Nic.ID(), this);
    }

    public IGMPVersion SetIGMPVersion(IGMPVersion v)
    {
        lock (Mu)
        {
            return Igmp.SetVersion(v);
        }
    }

    public IGMPVersion GetIGMPVersion()
    {
        lock (Mu)
        {
            return Igmp.GetVersion();
        }
    }

    public void HandleLinkResolutionFailure(PacketBuffer pkt)
    {
        if (pkt.NetworkPacketInfo.IsForwardedPacket)
        {
            Proto.ReturnError(IcmpReason.HostUnreachable, pkt, deliveredLocally: false);
            Stats_.IP.Forwarding.Errors.Increment();
            Stats_.IP.Forwarding.HostUnreachable.Increment();
            return;
        }
        pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = pkt.ToBuffer() });
        try
        {
            pkt.NICID = Nic.ID();
            pkt.NetworkProtocolNumber = Ipv4.ProtocolNumber;
            HandleControl(Icmpv4SockError.DestinationHostUnreachable, pkt);
        }
        finally
        {
            pkt.DecRef();
        }
    }

    public bool Forwarding() => _forwarding.Load() == ForwardingEnabled;

    private bool SetForwardingInner(bool v) => _forwarding.Swap(v ? ForwardingEnabled : ForwardingDisabled) != ForwardingDisabled;

    public bool SetForwarding(bool forwarding)
    {
        lock (Mu)
        {
            bool prevForwarding = SetForwardingInner(forwarding);
            if (prevForwarding == forwarding)
            {
                return prevForwarding;
            }
            if (forwarding)
            {
                if (JoinGroupLocked(H.IPv4AllRoutersGroup) is { } err)
                {
                    throw new InvalidOperationException($"e.joinGroupLocked({H.IPv4AllRoutersGroup}): {err}");
                }
                return prevForwarding;
            }
            switch (LeaveGroupLocked(H.IPv4AllRoutersGroup))
            {
                case null:
                case ErrBadLocalAddress:
                    break;
                case { } err:
                    throw new InvalidOperationException($"e.leaveGroupLocked({H.IPv4AllRoutersGroup}): {err}");
            }
            return prevForwarding;
        }
    }

    public bool MulticastForwarding() => _multicastForwarding.Load() == ForwardingEnabled;

    public bool SetMulticastForwarding(bool forwarding) =>
        _multicastForwarding.Swap(forwarding ? ForwardingEnabled : ForwardingDisabled) != ForwardingDisabled;

    public Error? Enable()
    {
        lock (Mu)
        {
            return EnableLocked();
        }
    }

    private Error? EnableLocked()
    {
        if (!Nic.Enabled())
        {
            return ErrNotPermitted.Instance;
        }
        if (!SetEnabled(true))
        {
            return null;
        }
        _addressableEndpointState.OnNetworkEndpointEnabledChanged();
        if (_addressableEndpointState.AddAndAcquirePermanentAddress(IPv4BroadcastAddr, new AddressProperties { PEB = PrimaryEndpointBehavior.NeverPrimaryEndpoint }, out IAddressEndpoint? ep) is { } err)
        {
            return err;
        }
        ep!.DecRef();
        Igmp.InitializeAll();
        if (JoinGroupLocked(H.IPv4AllSystems) is { } jerr)
        {
            throw new InvalidOperationException($"e.joinGroupLocked({H.IPv4AllSystems}): {jerr}");
        }
        return null;
    }

    public bool Enabled() => Nic.Enabled() && IsEnabled();

    private bool IsEnabled() => _enabled.Load() == 1;

    private bool SetEnabled(bool v) => v ? _enabled.Swap(1) == 0 : _enabled.Swap(0) == 1;

    public void Disable()
    {
        lock (Mu)
        {
            DisableLocked();
        }
    }

    private void DisableLocked()
    {
        if (!IsEnabled())
        {
            return;
        }
        switch (LeaveGroupLocked(H.IPv4AllSystems))
        {
            case null:
            case ErrBadLocalAddress:
                break;
            case { } err:
                throw new InvalidOperationException($"unexpected error when leaving group = {H.IPv4AllSystems}: {err}");
        }
        Igmp.SoftLeaveAll();
        switch (_addressableEndpointState.RemovePermanentAddress(IPv4BroadcastAddr.Address))
        {
            case null:
            case ErrBadLocalAddress:
                break;
            case { } err:
                throw new InvalidOperationException($"unexpected error when removing address = {IPv4BroadcastAddr.Address}: {err}");
        }
        Igmp.ResetV1Present();
        if (!SetEnabled(false))
        {
            throw new InvalidOperationException("should have only done work to disable the endpoint if it was enabled");
        }
        _addressableEndpointState.OnNetworkEndpointEnabledChanged();
    }

    private void EmitMissingRoute(MulticastPacketContext ctx) => Proto.MulticastForwardingDisp()?.OnMissingRoute(ctx);

    public byte DefaultTTL() => Proto.DefaultTTL();

    public uint MTU() => Ipv4.CalculateNetworkMTU(Nic.MTU(), H.IPv4MinimumSize, out uint mtu) is null ? mtu : 0;

    public uint EndpointHeaderSize() => H.IPv4MinimumSize;

    public ushort MaxHeaderLength() => (ushort)(Nic.MaxHeaderLength() + H.IPv4MaximumHeaderSize);

    public NetworkProtocolNumber NetworkProtocolNumber() => Ipv4.ProtocolNumber;

    // getID: a random non-zero ID.
    private ushort GetID()
    {
        Gvx.Rand.RNG rng = Proto.Stack.SecureRNG();
        ushort id = rng.Uint16();
        while (id == 0)
        {
            id = rng.Uint16();
        }
        return id;
    }

    internal Error? AddIPHeader(Address srcAddr, Address dstAddr, PacketBuffer pkt, NetworkHeaderParams parameters, IPv4OptionsSerializer options)
    {
        if (parameters.ExperimentOptionValue is var expVal and not 0)
        {
            options = options.Append(new IPv4SerializableExperimentOption { Tag = expVal });
        }
        int hdrLen = H.IPv4MinimumSize;
        int optLen = options.Count != 0 ? options.Length() : 0;
        hdrLen += optLen;
        if (hdrLen > H.IPv4MaximumHeaderSize)
        {
            return ErrMessageTooLong.Instance;
        }
        IPv4View ipH = pkt.NetworkHeader().Push(hdrLen);
        int length = pkt.Size();
        if (length > ushort.MaxValue)
        {
            return ErrMessageTooLong.Instance;
        }
        var fields = new IPv4Fields
        {
            TotalLength = (ushort)length,
            TTL = parameters.TTL,
            TOS = parameters.TOS,
            Protocol = (byte)parameters.Protocol,
            SrcAddr = srcAddr,
            DstAddr = dstAddr,
            Options = options,
        };
        if (parameters.DF)
        {
            fields.Flags = H.IPv4FlagDontFragment;
        }
        else
        {
            fields.ID = GetID();
        }
        ipH.Encode(fields);
        ipH.SetChecksum((ushort)~ipH.CalculateChecksum());
        pkt.NetworkProtocolNumber = Ipv4.ProtocolNumber;
        return null;
    }

    // handleFragments fragments pkt and writes each fragment to the NIC. It
    // returns how many fragments were sent and how many were left.
    private Error? WriteFragments(StackRoute r, uint networkMTU, PacketBuffer pkt, out int sent, out int remain)
    {
        uint fragmentPayloadSize = networkMTU & ~7u;
        ReadOnlySpan<byte> networkHeader = pkt.NetworkHeader().Slice();
        PacketFragmenter pf = PacketFragmenter.MakePacketFragmenter(pkt, fragmentPayloadSize, pkt.AvailableHeaderBytes() + networkHeader.Length);
        try
        {
            sent = 0;
            while (true)
            {
                PacketBuffer fragPkt = Ipv4.BuildNextFragment(ref pf, pkt.NetworkHeader().Slice(), out bool more);
                if (pkt.Owner is NATRelayOwner owner)
                {
                    fragPkt.Owner = owner;
                }
                Error? err = Nic.WritePacket(r, fragPkt);
                fragPkt.DecRef();
                if (err is not null)
                {
                    remain = pf.RemainingFragmentCount() + 1;
                    return err;
                }
                sent++;
                if (!more)
                {
                    remain = pf.RemainingFragmentCount();
                    return null;
                }
            }
        }
        finally
        {
            pf.Release();
        }
    }

    public Error? WritePacket(StackRoute r, NetworkHeaderParams parameters, PacketBuffer pkt)
    {
        if (AddIPHeader(r.LocalAddress(), r.RemoteAddress(), pkt, parameters, default) is { } err)
        {
            return err;
        }
        return WritePacketInner(r, pkt);
    }

    internal Error? WritePacketInner(StackRoute r, PacketBuffer pkt)
    {
        Address dstAddr = ((IPv4View)pkt.NetworkHeader().Slice()).DestinationAddress();
        StackT stk = Proto.Stack;
        string outNicName = stk.FindNICNameFromID(Nic.ID());
        if (!stk.IPTables().CheckOutput(pkt, r, outNicName))
        {
            Stats_.IP.IPTablesOutputDropped.Increment();
            return null;
        }
        if (stk.NFTables() is { } nft && stk.IsNFTablesConfigured() && !nft.CheckOutput(pkt, r, r.OutgoingNIC(), Gvx.Tcpip.Stack.AddressFamily.IP))
        {
            // nftables is telling us to drop the packet.
            return null;
        }
        Address newDstAddr = ((IPv4View)pkt.NetworkHeader().Slice()).DestinationAddress();
        if (dstAddr != newDstAddr)
        {
            return WriteRewrittenPacket(r, pkt, newDstAddr);
        }
        return WritePacketPostRouting(r, pkt, headerIncluded: false);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private Error? WriteRewrittenPacket(StackRoute r, PacketBuffer pkt, Address newDstAddr)
    {
        if (Proto.FindEndpointWithAddress(newDstAddr) is { } ep)
        {
            ep.HandleLocalPacket(pkt, canSkipRXChecksum: true);
            return null;
        }
        StackT stk = Proto.Stack;
        if (stk.FindRoute(0, default, newDstAddr, H.IPv4ProtocolNumber, false, out StackRoute? newRoute) is { } err)
        {
            Stats_.IP.OutgoingPacketErrors.Increment();
            return err;
        }
        try
        {
            if (!r.RequiresTXTransportChecksum() && newRoute!.RequiresTXTransportChecksum())
            {
                if (Ipv4.RecalculateChecksum(pkt) is { } cerr)
                {
                    Stats_.IP.OutgoingPacketErrors.Increment();
                    return cerr;
                }
            }
            r = newRoute!;
            if (!Proto.GetEndpointForNIC(r.NICID(), out Endpoint? forwardToEp))
            {
                Stats_.IP.OutgoingPacketErrors.Increment();
                return ErrUnknownNICID.Instance;
            }
            return forwardToEp!.WritePacketPostRouting(r, pkt, headerIncluded: true);
        }
        finally
        {
            newRoute!.Release();
        }
    }

    internal Error? WritePacketPostRouting(StackRoute r, PacketBuffer pkt, bool headerIncluded)
    {
        if ((r.Loop() & PacketLooping.PacketLoop) != 0)
        {
            HandleLocalPacket(pkt, canSkipRXChecksum: !headerIncluded);
        }
        if ((r.Loop() & PacketLooping.PacketOut) == 0)
        {
            return null;
        }
        StackT stk = Proto.Stack;
        string outNicName = stk.FindNICNameFromID(Nic.ID());
        if (!stk.IPTables().CheckPostrouting(pkt, r, this, outNicName))
        {
            Stats_.IP.IPTablesPostroutingDropped.Increment();
            return null;
        }
        if (stk.NFTables() is { } nft && stk.IsNFTablesConfigured() && !nft.CheckPostrouting(pkt, r, r.OutgoingNIC(), Gvx.Tcpip.Stack.AddressFamily.IP))
        {
            // nftables is telling us to drop the packet.
            return null;
        }
        ref MultiCounterIPStats stats = ref Stats_.IP;
        if (Ipv4.CalculateNetworkMTU(Nic.MTU(), (uint)pkt.NetworkHeader().Slice().Length, out uint networkMTU) is { } err)
        {
            stats.OutgoingPacketErrors.Increment();
            return err;
        }
        if (Ipv4.PacketMustBeFragmented(pkt, networkMTU))
        {
            IPv4View h = pkt.NetworkHeader().Slice();
            if ((h.Flags() & H.IPv4FlagDontFragment) != 0 && pkt.NetworkPacketInfo.IsForwardedPacket)
            {
                return ErrMessageTooLong.Instance;
            }
            Error? ferr = WriteFragments(r, networkMTU, pkt, out int sent, out int remain);
            stats.PacketsSent.IncrementBy((ulong)sent);
            stats.OutgoingPacketErrors.IncrementBy((ulong)remain);
            return ferr;
        }
        if (Nic.WritePacket(r, pkt) is { } werr)
        {
            stats.OutgoingPacketErrors.Increment();
            return werr;
        }
        stats.PacketsSent.Increment();
        return null;
    }

    public Error? WriteHeaderIncludedPacket(StackRoute r, PacketBuffer pkt)
    {
        if (!pkt.Data().PullUp(H.IPv4MinimumSize, out Span<byte> h))
        {
            return ErrMalformedHeader.Instance;
        }
        byte hdrLen = ((IPv4View)h).HeaderLength();
        if (hdrLen < H.IPv4MinimumSize)
        {
            return ErrMalformedHeader.Instance;
        }
        if (!pkt.Data().PullUp(hdrLen, out h))
        {
            return ErrMalformedHeader.Instance;
        }
        IPv4View ipH = h;
        int pktSize = pkt.Data().Size();
        ipH.SetTotalLength((ushort)pktSize);
        if (ipH.SourceAddress() == H.IPv4Any)
        {
            ipH.SetSourceAddress(r.LocalAddress());
        }
        if (ipH.ID() == 0)
        {
            if ((ipH.Flags() & H.IPv4FlagDontFragment) == 0 || (ipH.Flags() & H.IPv4FlagMoreFragments) != 0 || ipH.FragmentOffset() > 0)
            {
                ipH.SetID(GetID());
            }
        }
        ipH.SetChecksum(0);
        ipH.SetChecksum((ushort)~ipH.CalculateChecksum());
        if (!HeaderParse.IPv4(pkt) || !((IPv4View)pkt.NetworkHeader().Slice()).IsValid(pktSize))
        {
            return ErrMalformedHeader.Instance;
        }
        return WritePacketPostRouting(r, pkt, headerIncluded: true);
    }

    // forwardPacketWithRoute emits pkt on route. This endpoint received pkt.
    private ForwardingError? ForwardPacketWithRoute(StackRoute route, PacketBuffer pkt, bool updateOptions)
    {
        StackT stk = Proto.Stack;
        string inNicName = stk.FindNICNameFromID(Nic.ID());
        string outNicName = stk.FindNICNameFromID(route.NICID());
        if (!stk.IPTables().CheckForward(pkt, inNicName, outNicName))
        {
            Stats_.IP.IPTablesForwardDropped.Increment();
            return null;
        }
        if (stk.NFTables() is { } nft && stk.IsNFTablesConfigured() && !nft.CheckForward(pkt, route, route.OutgoingNIC(), Gvx.Tcpip.Stack.AddressFamily.IP))
        {
            // nftables is telling us to drop the packet.
            return null;
        }
        PacketBuffer newPkt = pkt.DeepCopyForForwarding(route.MaxHeaderLength());
        try
        {
            if (pkt.NATInput() is { } input)
            {
                newPkt.NICID = pkt.NICID;
                newPkt.NetworkPacketInfo.LocalAddressBroadcast = pkt.NetworkPacketInfo.LocalAddressBroadcast;
                if (input.Metered())
                {
                    AdmitForwarded(input, route, newPkt, updateOptions);
                    return null;
                }
                input.Forwarded(newPkt);
            }
            return WriteForwardedPacket(route, pkt, newPkt, updateOptions);
        }
        finally
        {
            newPkt.DecRef();
        }
    }

    // The metered forwarding path; separate so that its closure is not
    // allocated on the ordinary path.
    private void AdmitForwarded(NATPacketInput input, StackRoute route, PacketBuffer newPkt, bool updateOptions)
    {
        route.Acquire();
        input.AdmitWithRelease(newPkt, p =>
        {
            input.Forwarded(p);
            HandleForwardingError(WriteForwardedPacket(route, null, p, updateOptions));
        }, route.Release);
    }

    private ForwardingError? WriteForwardedPacket(StackRoute route, PacketBuffer? original, PacketBuffer newPkt, bool updateOptions)
    {
        if (!Proto.GetEndpointForNIC(route.NICID(), out Endpoint? forwardToEp))
        {
            return ErrUnknownOutputEndpoint.Instance;
        }
        if (updateOptions)
        {
            if (forwardToEp!.UpdateOptionsForForwarding(newPkt) is { } oerr)
            {
                return oerr;
            }
        }
        IPv4View newHdr = newPkt.NetworkHeader().Slice();
        byte ttl = newHdr.TTL();
        newHdr.SetTTL((byte)(ttl - 1));
        newHdr.SetChecksum(0);
        newHdr.SetChecksum((ushort)~newHdr.CalculateChecksum());
        if (route.RequiresTXTransportChecksum())
        {
            newPkt.CalculateTransportChecksum();
        }
        switch (forwardToEp!.WritePacketPostRouting(route, newPkt, headerIncluded: true))
        {
            case null:
                return null;
            case ErrMessageTooLong:
                Proto.ReturnError(IcmpReason.FragmentationNeeded(forwardToEp.Nic.MTU()), original ?? newPkt, deliveredLocally: false);
                return Internal.Ip.ErrMessageTooLong.Instance;
            case ErrNoBufferSpace:
                return ErrOutgoingDeviceNoBufferSpace.Instance;
            case { } err:
                return new ErrOther(err);
        }
    }

    // forwardUnicastPacket forwards pkt to its final destination.
    private ForwardingError? ForwardUnicastPacket(PacketBuffer pkt)
    {
        IPv4View h = pkt.NetworkHeader().Slice();
        Address dstAddr = h.DestinationAddress();
        if (Ipv4.ValidateAddressesForForwarding(h) is { } verr)
        {
            return verr;
        }
        if (h.TTL() == 0)
        {
            ReplyToPacketError(IcmpReason.TTLExceeded, pkt, local: false);
            return ErrTTLExceeded.Instance;
        }
        if (UpdateOptionsForForwarding(pkt) is { } oerr)
        {
            return oerr;
        }
        h = pkt.NetworkHeader().Slice();
        StackT stk = Proto.Stack;
        Error? err = stk.FindRouteFlow(new RouteFlow { Mark = pkt.Mark, InputNIC = pkt.NICID, Source = h.SourceAddress() }, 0, default, dstAddr, Ipv4.ProtocolNumber, false, out StackRoute? r);
        switch (err)
        {
            case null:
                break;
            case ErrNetworkUnreachable:
                ReplyToPacketError(IcmpReason.NetworkUnreachable, pkt, local: false);
                return Internal.Ip.ErrHostUnreachable.Instance;
            case Gvx.Tcpip.ErrHostUnreachable:
                ReplyToPacketError(IcmpReason.HostUnreachable, pkt, local: false);
                return Internal.Ip.ErrHostUnreachable.Instance;
            case ErrRouteProhibited:
                ReplyToPacketError(IcmpReason.AdministrativelyProhibited, pkt, local: false);
                return Internal.Ip.ErrHostUnreachable.Instance;
            case ErrRouteBlackhole:
                return Internal.Ip.ErrHostUnreachable.Instance;
            default:
                return new ErrOther(err);
        }
        try
        {
            return ForwardPacketWithRoute(r!, pkt, updateOptions: false);
        }
        finally
        {
            r!.Release();
        }
    }

    public void HandlePacket(PacketBuffer pkt)
    {
        if (pkt.PktType == PacketType.PacketOtherHost)
        {
            return;
        }
        ref MultiCounterIPStats stats = ref Stats_.IP;
        stats.PacketsReceived.Increment();
        if (!IsEnabled())
        {
            stats.DisabledPacketsReceived.Increment();
            return;
        }
        if (!Proto.ParseAndValidate(pkt))
        {
            stats.MalformedPacketsReceived.Increment();
            return;
        }
        if (!Nic.IsLoopback() && !HandleExternalPacket(pkt))
        {
            return;
        }
        HandleValidatedPacket(pkt, Nic.Name());
    }

    // The checks HandlePacket does for packets from outside the host.
    private bool HandleExternalPacket(PacketBuffer pkt)
    {
        ref MultiCounterIPStats stats = ref Stats_.IP;
        IPv4View h = pkt.NetworkHeader().Slice();
        if (!Proto.AllowExternalLoopbackTraffic.Load() && !Nic.AllowExternalIPv4LoopbackTraffic())
        {
            if (H.IsV4LoopbackAddress(h.SourceAddress()) && !AllowMartianLoopback())
            {
                LogMartian("source");
                stats.InvalidSourceAddressesReceived.Increment();
                return false;
            }
            if (H.IsV4LoopbackAddress(h.DestinationAddress()) && !AllowMartianLoopback())
            {
                LogMartian("destination");
                stats.InvalidDestinationAddressesReceived.Increment();
                return false;
            }
        }
        StackT stk = Proto.Stack;
        if (stk.HandleLocal())
        {
            IAddressEndpoint? addressEndpoint = AcquireAssignedAddress(h.SourceAddress(), Nic.Promiscuous(), PrimaryEndpointBehavior.CanBePrimaryEndpoint, readOnly: true);
            if (addressEndpoint is not null)
            {
                stats.InvalidSourceAddressesReceived.Increment();
                return false;
            }
        }
        NICID nicID = Nic.ID();
        string inNicName = stk.FindNICNameFromID(nicID);
        pkt.InputNICID = nicID;
        if (!stk.IPTables().CheckPrerouting(pkt, this, inNicName))
        {
            stats.IPTablesPreroutingDropped.Increment();
            return false;
        }
        if (stk.NFTables() is { } nft && stk.IsNFTablesConfigured() && !nft.CheckPrerouting(pkt, null, Gvx.Tcpip.Stack.AddressFamily.IP))
        {
            // nftables is telling us to drop the packet.
            return false;
        }
        h = pkt.NetworkHeader().Slice();
        if (!stk.SourceAddressValid(nicID, h.SourceAddress(), h.DestinationAddress(), pkt.Mark, h.TransportProtocol()))
        {
            stats.InvalidSourceAddressesReceived.Increment();
            return false;
        }
        return true;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void LogMartian(string which) =>
        MartianPacketLogger.Infof($"Martian packet dropped with loopback {which} address. If your traffic is unexpectedly dropped, you may want to allow martian packets.");

    // handleLocalPacket is HandlePacket without prerouting and martian checks.
    internal void HandleLocalPacket(PacketBuffer pkt, bool canSkipRXChecksum)
    {
        ref MultiCounterIPStats stats = ref Stats_.IP;
        stats.PacketsReceived.Increment();
        if (!IsEnabled())
        {
            stats.DisabledPacketsReceived.Increment();
            return;
        }
        pkt = pkt.CloneToInbound();
        try
        {
            pkt.RXChecksumValidated = canSkipRXChecksum;
            if (!Proto.ParseAndValidate(pkt))
            {
                stats.MalformedPacketsReceived.Increment();
                return;
            }
            HandleValidatedPacket(pkt, Nic.Name());
        }
        finally
        {
            pkt.DecRef();
        }
    }

    // forwardMulticastPacket validates a multicast pkt and forwards it.
    private ForwardingError? ForwardMulticastPacket(PacketBuffer pkt)
    {
        IPv4View h = pkt.NetworkHeader().Slice();
        if (Ipv4.ValidateAddressesForForwarding(h) is { } verr)
        {
            return verr;
        }
        if (h.Options().Length != 0)
        {
            Span<byte> scratch = stackalloc byte[H.IPv4MaximumOptionsSize];
            if (ProcessIPOptions(pkt, h.Options(), OptionsUsage.Verify, scratch, out _, out _) is not null)
            {
                return ErrParameterProblem.Instance;
            }
            h = pkt.NetworkHeader().Slice();
        }
        var routeKey = new UnicastSourceAndMulticastDestination(h.SourceAddress(), h.DestinationAddress());
        if (!Proto.MulticastRouteTable.GetRouteOrInsertPending(routeKey, pkt, out GetRouteResult result))
        {
            return ErrNoMulticastPendingQueueBufferSpace.Instance;
        }
        switch (result.GetRouteResultState)
        {
            case GetRouteResultState.InstalledRouteFound:
                return ForwardValidatedMulticastPacket(pkt, result.InstalledRoute!);
            case GetRouteResultState.NoRouteFoundAndPendingInserted:
                EmitMissingRoute(new MulticastPacketContext(routeKey, Nic.ID()));
                break;
            case GetRouteResultState.PacketQueuedInPendingRoute:
                break;
            default:
                throw new InvalidOperationException($"unexpected GetRouteResultState: {result.GetRouteResultState}");
        }
        return Internal.Ip.ErrHostUnreachable.Instance;
    }

    private ForwardingError? UpdateOptionsForForwarding(PacketBuffer pkt)
    {
        IPv4View h = pkt.NetworkHeader().Slice();
        Span<byte> opts = h.Options().AsSpan();
        if (opts.Length != 0)
        {
            Span<byte> newOpts = stackalloc byte[H.IPv4MaximumOptionsSize];
            IPv4OptParameterProblem? optProblem = ProcessIPOptions(pkt, opts, OptionsUsage.Forward, newOpts, out int newLen, out _);
            if (optProblem is { } p)
            {
                if (p.NeedICMP)
                {
                    ReplyToPacketError(IcmpReason.ParamProblem(p.Pointer), pkt, local: false);
                }
                return ErrParameterProblem.Instance;
            }
            ReplaceOptions(opts, newOpts[..newLen]);
        }
        return null;
    }

    // Copies newOpts over opts and pads the rest with End of List (zero), as
    // RFC 791 page 23 asks.
    internal static void ReplaceOptions(Span<byte> opts, ReadOnlySpan<byte> newOpts)
    {
        int copied = Math.Min(opts.Length, newOpts.Length);
        newOpts[..copied].CopyTo(opts);
        if (copied != newOpts.Length)
        {
            throw new InvalidOperationException($"copied {copied} bytes of new options, expected {newOpts.Length} bytes");
        }
        opts[copied..].Fill((byte)IPv4OptionType.IPv4OptionListEndType);
    }

    // forwardValidatedMulticastPacket forwards pkt using installedRoute.
    internal ForwardingError? ForwardValidatedMulticastPacket(PacketBuffer pkt, InstalledRoute installedRoute)
    {
        if (Nic.ID() != installedRoute.MulticastRoute.ExpectedInputInterface)
        {
            IPv4View h = pkt.NetworkHeader().Slice();
            Proto.MulticastForwardingDisp()?.OnUnexpectedInputInterface(
                new MulticastPacketContext(new UnicastSourceAndMulticastDestination(h.SourceAddress(), h.DestinationAddress()), Nic.ID()),
                installedRoute.MulticastRoute.ExpectedInputInterface);
            return ErrUnexpectedMulticastInputInterface.Instance;
        }
        foreach (MulticastRouteOutgoingInterface outgoingInterface in installedRoute.MulticastRoute.OutgoingInterfaces)
        {
            if (ForwardMulticastPacketForOutgoingInterface(pkt, outgoingInterface) is { } err)
            {
                HandleForwardingError(err);
                continue;
            }
            installedRoute.SetLastUsedTimestamp(Proto.Stack.Clock().NowMonotonic());
        }
        return null;
    }

    private ForwardingError? ForwardMulticastPacketForOutgoingInterface(PacketBuffer pkt, MulticastRouteOutgoingInterface outgoingInterface)
    {
        IPv4View h = pkt.NetworkHeader().Slice();
        if (outgoingInterface.MinTTL > h.TTL())
        {
            return ErrTTLExceeded.Instance;
        }
        StackRoute? route = Proto.Stack.NewRouteForMulticast(outgoingInterface.ID, h.DestinationAddress(), NetworkProtocolNumber());
        if (route is null)
        {
            return Internal.Ip.ErrHostUnreachable.Instance;
        }
        try
        {
            return ForwardPacketWithRoute(route, pkt, updateOptions: true);
        }
        finally
        {
            route.Release();
        }
    }

    private struct BroadcastMatcher(Address localAddr, bool loopback) : IAddressMatcher
    {
        public readonly bool HasMatcher => true;

        public readonly bool Match(IAddressEndpoint addressEndpoint)
        {
            Subnet subnet = addressEndpoint.Subnet();
            return subnet.IsBroadcast(localAddr) || (loopback && subnet.Contains(localAddr));
        }
    }

    private void HandleValidatedPacket(PacketBuffer pkt, string inNICName)
    {
        pkt.NICID = Nic.ID();
        IPv4View h = pkt.NetworkHeader().Slice();
        if (!h.More() && h.FragmentOffset() == 0)
        {
            _dispatcher.DeliverRawPacket(h.TransportProtocol(), pkt);
            h = pkt.NetworkHeader().Slice();
        }
        ref MultiCounterIPStats stats = ref Stats_.IP;
        stats.ValidPacketsReceived.Increment();
        Address srcAddr = h.SourceAddress();
        Address dstAddr = h.DestinationAddress();
        if (srcAddr == H.IPv4Broadcast || H.IsV4MulticastAddress(srcAddr))
        {
            stats.InvalidSourceAddressesReceived.Increment();
            return;
        }
        if (AcquireAssignedAddress(srcAddr, false, PrimaryEndpointBehavior.NeverPrimaryEndpoint, readOnly: true) is { } srcEP)
        {
            if (srcEP.Subnet().IsBroadcast(srcAddr))
            {
                stats.InvalidSourceAddressesReceived.Increment();
                return;
            }
        }
        if (H.IsV4MulticastAddress(dstAddr))
        {
            bool multicastForwarding = MulticastForwarding() && Proto.MulticastForwarding();
            if (multicastForwarding)
            {
                HandleForwardingError(ForwardMulticastPacket(pkt));
            }
            if (IsInGroup(dstAddr))
            {
                DeliverPacketLocally(pkt, inNICName);
                return;
            }
            if (!multicastForwarding)
            {
                stats.InvalidDestinationAddressesReceived.Increment();
            }
            return;
        }
        if (AcquireAssignedAddress(dstAddr, Nic.Promiscuous(), PrimaryEndpointBehavior.CanBePrimaryEndpoint, readOnly: true) is { } addressEndpoint)
        {
            pkt.NetworkPacketInfo.LocalAddressTemporary = addressEndpoint.Temporary();
            Subnet subnet = addressEndpoint.AddressWithPrefix().Subnet();
            pkt.NetworkPacketInfo.LocalAddressBroadcast = subnet.IsBroadcast(dstAddr) || dstAddr == H.IPv4Broadcast;
            DeliverPacketLocally(pkt, inNICName);
        }
        else if (Proto.FindEndpointWithAddress(dstAddr) is { } owner && owner.Enabled())
        {
            DeliverForOtherNIC(owner, pkt);
        }
        else if (Forwarding())
        {
            HandleForwardingError(ForwardUnicastPacket(pkt));
        }
        else
        {
            stats.InvalidDestinationAddressesReceived.Increment();
        }
    }

    // deliverForOtherNIC (local_delivery_xplat.go) delivers a packet for an
    // address of another NIC, as Linux does for the weak host model.
    private void DeliverForOtherNIC(Endpoint owner, PacketBuffer pkt)
    {
        IPv4View h = pkt.NetworkHeader().Slice();
        Address srcAddr = h.SourceAddress();
        Address dstAddr = h.DestinationAddress();
        if (owner.AcquireAssignedAddress(srcAddr, false, PrimaryEndpointBehavior.NeverPrimaryEndpoint, readOnly: true) is { } srcEP)
        {
            if (srcEP.Subnet().IsBroadcast(srcAddr))
            {
                owner.Stats_.IP.InvalidSourceAddressesReceived.Increment();
                return;
            }
        }
        // LocalAddressTemporary stays false, as in Go.
        pkt.NetworkPacketInfo.LocalAddressBroadcast = dstAddr == H.IPv4Broadcast;
        if (owner.AcquireAssignedAddress(dstAddr, false, PrimaryEndpointBehavior.NeverPrimaryEndpoint, readOnly: true) is { } dstEP)
        {
            Subnet subnet = dstEP.AddressWithPrefix().Subnet();
            pkt.NetworkPacketInfo.LocalAddressBroadcast = subnet.IsBroadcast(dstAddr) || dstAddr == H.IPv4Broadcast;
        }
        DeliverPacketLocally(pkt, Nic.Name());
    }

    internal void HandleForwardingError(ForwardingError? err)
    {
        ref MultiCounterIPStats stats = ref Stats_.IP;
        switch (err)
        {
            case null:
                return;
            case ErrInitializingSourceAddress:
                stats.Forwarding.InitializingSource.Increment();
                break;
            case ErrLinkLocalSourceAddress:
                stats.Forwarding.LinkLocalSource.Increment();
                break;
            case ErrLinkLocalDestinationAddress:
                stats.Forwarding.LinkLocalDestination.Increment();
                break;
            case ErrTTLExceeded:
                stats.Forwarding.ExhaustedTTL.Increment();
                break;
            case Internal.Ip.ErrHostUnreachable:
                stats.Forwarding.Unrouteable.Increment();
                break;
            case ErrParameterProblem:
                stats.MalformedPacketsReceived.Increment();
                break;
            case Internal.Ip.ErrMessageTooLong:
                stats.Forwarding.PacketTooBig.Increment();
                break;
            case ErrNoMulticastPendingQueueBufferSpace:
                stats.Forwarding.NoMulticastPendingQueueBufferSpace.Increment();
                break;
            case ErrUnexpectedMulticastInputInterface:
                stats.Forwarding.UnexpectedMulticastInputInterface.Increment();
                break;
            case ErrUnknownOutputEndpoint:
                stats.Forwarding.UnknownOutputEndpoint.Increment();
                break;
            case ErrOutgoingDeviceNoBufferSpace:
                stats.Forwarding.OutgoingDeviceNoBufferSpace.Increment();
                break;
            case ErrOther other:
                if (other.Err is ErrClosedForSend)
                {
                    stats.Forwarding.OutgoingDeviceClosedForSend.Increment();
                    break;
                }
                throw new InvalidOperationException($"unrecognized tcpip forwarding error: {other.Err}");
            default:
                throw new InvalidOperationException($"unrecognized forwarding error: {err}");
        }
        stats.Forwarding.Errors.Increment();
    }

    private void DeliverPacketLocally(PacketBuffer pkt, string inNICName)
    {
        ref MultiCounterIPStats stats = ref Stats_.IP;
        StackT stk = Proto.Stack;
        if (!stk.IPTables().CheckInput(pkt, inNICName))
        {
            stats.IPTablesInputDropped.Increment();
            return;
        }
        if (stk.NFTables() is { } nft && stk.IsNFTablesConfigured() && !nft.CheckInput(pkt, null, Gvx.Tcpip.Stack.AddressFamily.IP))
        {
            // nftables is telling us to drop the packet.
            return;
        }
        IPv4View h = pkt.NetworkHeader().Slice();
        PacketBuffer? resPkt = null;
        try
        {
            if (h.More() || h.FragmentOffset() != 0)
            {
                if (!ReassembleLocal(ref pkt, out resPkt))
                {
                    return;
                }
                h = pkt.NetworkHeader().Slice();
            }
            stats.PacketsDelivered.Increment();
            TransportProtocolNumber p = h.TransportProtocol();
            if (p == H.ICMPv4ProtocolNumber)
            {
                pkt.TransportProtocolNumber = p;
                if (pkt.NATInput() is { } icmpInput && icmpInput.Metered())
                {
                    icmpInput.Admit(pkt, HandleICMP);
                    return;
                }
                HandleICMP(pkt);
                return;
            }
            bool hasRouterAlertOption = false;
            Span<byte> opts = h.Options().AsSpan();
            if (opts.Length != 0)
            {
                Span<byte> newOpts = stackalloc byte[H.IPv4MaximumOptionsSize];
                IPv4OptParameterProblem? optProblem = ProcessIPOptions(pkt, opts, OptionsUsage.Receive, newOpts, out int newLen, out OptionTracker processedOpts);
                if (optProblem is { } pp)
                {
                    if (pp.NeedICMP)
                    {
                        ReplyToPacketError(IcmpReason.ParamProblem(pp.Pointer), pkt, local: true);
                        stats.MalformedPacketsReceived.Increment();
                    }
                    return;
                }
                hasRouterAlertOption = processedOpts.RouterAlert;
                ReplaceOptions(pkt.NetworkHeader().Slice()[H.IPv4MinimumSize..h.HeaderLength()], newOpts[..newLen]);
            }
            if (p == H.IGMPProtocolNumber)
            {
                if (pkt.NATInput() is { } igmpInput && igmpInput.Metered())
                {
                    AdmitIGMP(igmpInput, pkt, hasRouterAlertOption);
                    return;
                }
                DeliverIGMP(pkt, hasRouterAlertOption);
                return;
            }
            if (pkt.NATInput() is { } input && input.Metered())
            {
                NATPacketInput.DeliverNATLocalTransportPacket(_dispatcher, p, pkt, new LocalDone(this));
                return;
            }
            LocalTransportDisposition(pkt, _dispatcher.DeliverTransportPacket(p, pkt));
        }
        finally
        {
            resPkt?.DecRef();
        }
    }

    // Reassembles a fragment. Returns false when the packet is consumed;
    // otherwise pkt is the reassembled packet, which resPkt owns.
    private bool ReassembleLocal(ref PacketBuffer pkt, out PacketBuffer? resPkt)
    {
        resPkt = null;
        ref MultiCounterIPStats stats = ref Stats_.IP;
        IPv4View h = pkt.NetworkHeader().Slice();
        if (pkt.Data().Size() + pkt.TransportHeader().Slice().Length == 0)
        {
            stats.MalformedPacketsReceived.Increment();
            stats.MalformedFragmentsReceived.Increment();
            return false;
        }
        if (h.Options().Length != 0)
        {
            Span<byte> scratch = stackalloc byte[H.IPv4MaximumOptionsSize];
            if (ProcessIPOptions(pkt, h.Options(), OptionsUsage.Verify, scratch, out _, out _) is { } optProblem)
            {
                if (optProblem.NeedICMP)
                {
                    ReplyToPacketError(IcmpReason.ParamProblem(optProblem.Pointer), pkt, local: true);
                    Stats_.IP.MalformedPacketsReceived.Increment();
                }
                return false;
            }
            h = pkt.NetworkHeader().Slice();
        }
        ushort start = h.FragmentOffset();
        if (start + pkt.Data().Size() > H.IPv4MaximumPayloadSize)
        {
            stats.MalformedPacketsReceived.Increment();
            stats.MalformedFragmentsReceived.Increment();
            return false;
        }
        byte proto = h.Protocol();
        var id = new FragmentID(h.SourceAddress(), h.DestinationAddress(), h.ID(), proto);
        Gvx.Errors.GoError? err = Proto.Fragmentation.ProcessOnIngress(id, start, (ushort)(start + (ushort)pkt.Data().Size() - 1), h.More(), proto, pkt,
            out PacketBuffer? res, out byte transProtoNum, out bool ready);
        if (err is not null)
        {
            stats.MalformedPacketsReceived.Increment();
            stats.MalformedFragmentsReceived.Increment();
            return false;
        }
        if (!ready)
        {
            return false;
        }
        resPkt = res;
        if (res!.NATInput().Stale())
        {
            return false;
        }
        pkt = res!;
        h = pkt.NetworkHeader().Slice();
        int totalLength = pkt.Data().Size() + h.AsSpan().Length;
        if (totalLength > ushort.MaxValue)
        {
            stats.MalformedPacketsReceived.Increment();
            stats.MalformedFragmentsReceived.Increment();
            return false;
        }
        h.SetTotalLength((ushort)totalLength);
        h.SetFlagsFragmentOffset(0, 0);
        Proto.ParseTransport(pkt, (TransportProtocolNumber)transProtoNum);
        _dispatcher.DeliverRawPacket(((IPv4View)pkt.NetworkHeader().Slice()).TransportProtocol(), pkt);
        return true;
    }

    // The done of a metered local delivery (localTransportDisposition).
    private readonly struct LocalDone(Endpoint e) : INATLocalDone
    {
        public void Done(PacketBuffer pkt, TransportPacketDisposition res) => e.LocalTransportDisposition(pkt, res);
    }

    private void DeliverIGMP(PacketBuffer pkt, bool hasRouterAlertOption)
    {
        lock (Mu)
        {
            Igmp.HandleIGMP(pkt, hasRouterAlertOption);
        }
    }

    private void AdmitIGMP(NATPacketInput input, PacketBuffer pkt, bool hasRouterAlertOption) =>
        input.Admit(pkt, p => DeliverIGMP(p, hasRouterAlertOption));

    // An IP error before transport dispatch is a packet-only effect.
    private void ReplyToPacketError(IcmpReason reason, PacketBuffer pkt, bool local)
    {
        if (pkt.NATInput() is { } input && input.Metered())
        {
            AdmitError(input, reason, pkt, local);
            return;
        }
        Proto.ReturnError(reason, pkt, local);
    }

    private void AdmitError(NATPacketInput input, IcmpReason reason, PacketBuffer pkt, bool local) =>
        input.Admit(pkt, p => Proto.ReturnError(reason, p, local));

    private void LocalTransportDisposition(PacketBuffer pkt, TransportPacketDisposition res)
    {
        switch (res)
        {
            case TransportPacketDisposition.TransportPacketHandled:
                break;
            case TransportPacketDisposition.TransportPacketDestinationPortUnreachable:
                Proto.ReturnError(IcmpReason.PortUnreachable, pkt, deliveredLocally: true);
                break;
            case TransportPacketDisposition.TransportPacketProtocolUnreachable:
                Proto.ReturnError(IcmpReason.ProtoUnreachable, pkt, deliveredLocally: true);
                break;
            default:
                throw new InvalidOperationException($"unrecognized result from DeliverTransportPacket = {(long)res}");
        }
    }

    public void Close()
    {
        lock (Mu)
        {
            DisableLocked();
            _addressableEndpointState.Cleanup();
        }
        Proto.ForgetEndpoint(Nic.ID());
        ClearMartianLoopback();
    }

    public Error? AddAndAcquirePermanentAddress(AddressWithPrefix addr, AddressProperties properties, out IAddressEndpoint? ep)
    {
        lock (Mu)
        {
            Error? err = _addressableEndpointState.AddAndAcquireAddress(addr, properties, AddressKind.Permanent, out ep);
            if (err is null)
            {
                Igmp.SendQueuedReports();
            }
            return err;
        }
    }

    public Error? RemovePermanentAddress(Address addr)
    {
        lock (Mu)
        {
            return _addressableEndpointState.RemovePermanentAddress(addr);
        }
    }

    public Error? SetDeprecated(Address addr, bool deprecated)
    {
        lock (Mu)
        {
            return _addressableEndpointState.SetDeprecated(addr, deprecated);
        }
    }

    public Error? SetLifetimes(Address addr, AddressLifetimes lifetimes)
    {
        lock (Mu)
        {
            return _addressableEndpointState.SetLifetimes(addr, lifetimes);
        }
    }

    public AddressWithPrefix MainAddress()
    {
        lock (Mu)
        {
            return _addressableEndpointState.MainAddress();
        }
    }

    public IAddressEndpoint? AcquireAssignedAddress(Address localAddr, bool allowTemp, PrimaryEndpointBehavior tempPEB, bool readOnly)
    {
        lock (Mu)
        {
            var m = new BroadcastMatcher(localAddr, Nic.IsLoopback());
            return _addressableEndpointState.AcquireAssignedAddressOrMatching(localAddr, ref m, allowTemp, tempPEB, readOnly);
        }
    }

    public IAddressEndpoint? AcquireOutgoingPrimaryAddress(Address remoteAddr, Address srcHint, bool allowExpired)
    {
        lock (Mu)
        {
            return AcquireOutgoingPrimaryAddressRLocked(remoteAddr, srcHint, allowExpired);
        }
    }

    internal IAddressEndpoint? AcquireOutgoingPrimaryAddressRLocked(Address remoteAddr, Address srcHint, bool allowExpired) =>
        _addressableEndpointState.AcquireOutgoingPrimaryAddress(remoteAddr, srcHint, allowExpired);

    public List<AddressWithPrefix> PrimaryAddresses()
    {
        lock (Mu)
        {
            return _addressableEndpointState.PrimaryAddresses();
        }
    }

    public List<AddressWithPrefix> PermanentAddresses()
    {
        lock (Mu)
        {
            return _addressableEndpointState.PermanentAddresses();
        }
    }

    public List<AddressInfo> AddressInfos()
    {
        lock (Mu)
        {
            return _addressableEndpointState.AddressInfos();
        }
    }

    internal void ForEachPrimaryEndpointLocked(Func<IAddressEndpoint, bool> f) => _addressableEndpointState.ForEachPrimaryEndpoint(f);

    public Error? JoinGroup(Address addr)
    {
        lock (Mu)
        {
            return JoinGroupLocked(addr);
        }
    }

    private Error? JoinGroupLocked(Address addr)
    {
        if (!H.IsV4MulticastAddress(addr))
        {
            return ErrBadAddress.Instance;
        }
        Igmp.JoinGroup(addr);
        return null;
    }

    public Error? LeaveGroup(Address addr)
    {
        lock (Mu)
        {
            return LeaveGroupLocked(addr);
        }
    }

    private Error? LeaveGroupLocked(Address addr) => Igmp.LeaveGroup(addr);

    public bool IsInGroup(Address addr)
    {
        lock (Mu)
        {
            return Igmp.IsInGroup(addr);
        }
    }

    public INetworkEndpointStats Stats() => Stats_.LocalStats;

    // ---- martian_xplat.go ----

    internal const string MartianLoopbackExtKey = "ipv4/route_localnet";

    internal sealed class MartianLoopbackState
    {
        internal readonly Lock Mu = new();
        internal readonly Dictionary<NICID, bool> Enabled = [];
    }

    private MartianLoopbackState? MartianState(bool create)
    {
        if (!create)
        {
            return Proto.Stack.ExtensionState(MartianLoopbackExtKey, out object? raw) ? raw as MartianLoopbackState : null;
        }
        return Proto.Stack.LoadOrStoreExtensionState(MartianLoopbackExtKey, static () => new MartianLoopbackState()) as MartianLoopbackState;
    }

    /// <summary>Accepts or drops martian loopback packets on this NIC (route_localnet).</summary>
    public void SetAllowMartianLoopback(bool allow)
    {
        MartianLoopbackState? st = MartianState(allow);
        if (st is null)
        {
            return;
        }
        NICID id = Nic.ID();
        lock (st.Mu)
        {
            if (allow)
            {
                st.Enabled[id] = true;
            }
            else
            {
                st.Enabled.Remove(id);
            }
        }
    }

    /// <summary>Reports whether martian loopback packets are accepted on this NIC.</summary>
    public bool AllowMartianLoopback()
    {
        MartianLoopbackState? st = MartianState(false);
        if (st is null)
        {
            return false;
        }
        lock (st.Mu)
        {
            return st.Enabled.TryGetValue(Nic.ID(), out bool allowed) && allowed;
        }
    }

    private void ClearMartianLoopback()
    {
        MartianLoopbackState? st = MartianState(false);
        if (st is null)
        {
            return;
        }
        lock (st.Mu)
        {
            st.Enabled.Remove(Nic.ID());
        }
    }

    // ---- IP options ----

    private static OptionAction TimestampAction(OptionsUsage u) => u == OptionsUsage.Verify ? OptionAction.OptionVerify : OptionAction.OptionProcess;

    private static OptionAction RecordRouteAction(OptionsUsage u) => u == OptionsUsage.Verify ? OptionAction.OptionVerify : OptionAction.OptionProcess;

    private static OptionAction UnknownAction(OptionsUsage u) =>
        u is OptionsUsage.Verify or OptionsUsage.Echo ? OptionAction.OptionRemove : OptionAction.OptionPass;

    private static IPv4OptParameterProblem? HandleTimestamp(IPv4OptionTimestamp tsOpt, Address localAddress, IClock clock, OptionsUsage usage)
    {
        IPv4OptTSFlags flags = tsOpt.Flags();
        byte entrySize;
        switch (flags)
        {
            case IPv4OptTSFlags.IPv4OptionTimestampOnlyFlag:
                entrySize = H.IPv4OptionTimestampSize;
                break;
            case IPv4OptTSFlags.IPv4OptionTimestampWithIPFlag:
            case IPv4OptTSFlags.IPv4OptionTimestampWithPredefinedIPFlag:
                entrySize = H.IPv4OptionTimestampWithAddrSize;
                break;
            default:
                return new IPv4OptParameterProblem { Pointer = H.IPv4OptTSOFLWAndFLGOffset, NeedICMP = true };
        }
        byte pointer = tsOpt.Pointer();
        if (pointer <= H.IPv4OptionTimestampHdrLength)
        {
            return new IPv4OptParameterProblem { Pointer = H.IPv4OptTSPointerOffset, NeedICMP = true };
        }
        byte nextSlot = (byte)(pointer - (H.IPv4OptionTimestampHdrLength + 1));
        byte optLen = tsOpt.Size();
        byte dataLength = (byte)(optLen - H.IPv4OptionTimestampHdrLength);
        if (pointer > optLen)
        {
            if (flags == IPv4OptTSFlags.IPv4OptionTimestampWithPredefinedIPFlag)
            {
                return null;
            }
            if (tsOpt.IncOverflow() != 0)
            {
                return null;
            }
            return new IPv4OptParameterProblem { Pointer = H.IPv4OptTSOFLWAndFLGOffset, NeedICMP = true };
        }
        if ((byte)(nextSlot + entrySize) > dataLength)
        {
            return new IPv4OptParameterProblem { Pointer = H.IPv4OptTSPointerOffset, NeedICMP = true };
        }
        if (TimestampAction(usage) == OptionAction.OptionProcess)
        {
            tsOpt.UpdateTimestamp(localAddress, clock);
        }
        return null;
    }

    private static IPv4OptParameterProblem? HandleRecordRoute(IPv4OptionRecordRoute rrOpt, Address localAddress, OptionsUsage usage)
    {
        byte optlen = rrOpt.Size();
        if (optlen < H.IPv4AddressSize + H.IPv4OptionRecordRouteHdrLength)
        {
            return new IPv4OptParameterProblem { Pointer = H.IPv4OptionLengthOffset, NeedICMP = true };
        }
        byte pointer = rrOpt.Pointer();
        if (pointer <= H.IPv4OptionRecordRouteHdrLength)
        {
            return new IPv4OptParameterProblem { Pointer = H.IPv4OptRRPointerOffset, NeedICMP = true };
        }
        if (pointer > optlen)
        {
            return null;
        }
        // Go compares uint8 sums, which wrap.
        if ((byte)(pointer + H.IPv4AddressSize) > (byte)(optlen + 1))
        {
            return new IPv4OptParameterProblem { Pointer = H.IPv4OptRRPointerOffset, NeedICMP = true };
        }
        if (RecordRouteAction(usage) == OptionAction.OptionVerify)
        {
            return null;
        }
        rrOpt.StoreAddress(localAddress);
        return null;
    }

    private static IPv4OptParameterProblem? HandleRouterAlert(IPv4OptionRouterAlert raOpt)
    {
        if (raOpt.Value() != H.IPv4OptionRouterAlertValue)
        {
            return new IPv4OptParameterProblem { Pointer = H.IPv4OptionRouterAlertValueOffset, NeedICMP = true };
        }
        return null;
    }

    /// <summary>
    /// Parses the options and writes the options for the next step of
    /// processing into newOpts (processIPOptions). The original stays unchanged.
    /// </summary>
    internal IPv4OptParameterProblem? ProcessIPOptions(PacketBuffer pkt, IPv4Options opts, OptionsUsage usage, Span<byte> newOpts, out int newLen, out OptionTracker processed)
    {
        ref MultiCounterIPStats stats = ref Stats_.IP;
        IPv4OptionIterator optIter = opts.MakeIterator();
        Span<bool> seenOptions = stackalloc bool[byte.MaxValue + 1];
        newLen = 0;
        processed = default;
        Address localAddress = MainAddress().Address;
        if (localAddress.BitLen() == 0)
        {
            IPv4View h = pkt.NetworkHeader().Slice();
            Address dstAddr = h.DestinationAddress();
            if (pkt.NetworkPacketInfo.LocalAddressBroadcast || H.IsV4MulticastAddress(dstAddr))
            {
                return new IPv4OptParameterProblem { NeedICMP = false };
            }
            localAddress = dstAddr;
        }
        OptionTracker optionsProcessed = default;
        while (true)
        {
            IPv4OptParameterProblem? optProblem = optIter.Next(out IPv4Option option, out bool done);
            if (done || optProblem is not null)
            {
                IPv4Options fin = optIter.Finalize();
                fin.AsSpan().CopyTo(newOpts);
                newLen = fin.Length;
                processed = optionsProcessed;
                return optProblem;
            }
            IPv4OptionType optType = option.Type();
            if (optType == IPv4OptionType.IPv4OptionNOPType)
            {
                optIter.PushNOPOrEnd(optType);
                continue;
            }
            if (optType == IPv4OptionType.IPv4OptionListEndType)
            {
                optIter.PushNOPOrEnd(optType);
                IPv4Options fin = optIter.Finalize();
                fin.AsSpan().CopyTo(newOpts);
                newLen = fin.Length;
                processed = optionsProcessed;
                return null;
            }
            if (seenOptions[(byte)optType])
            {
                return new IPv4OptParameterProblem { Pointer = optIter.ErrCursor, NeedICMP = true };
            }
            seenOptions[(byte)optType] = true;

            int optLen = 0;
            optProblem = null;
            switch (option.Kind)
            {
                case IPv4OptionKind.Timestamp:
                    stats.OptionTimestampReceived.Increment();
                    optionsProcessed.Timestamp = true;
                    {
                        Span<byte> newBuffer = optIter.InitReplacement(option).AsSpan();
                        optProblem = HandleTimestamp(new IPv4OptionTimestamp(newBuffer), localAddress, Proto.Stack.Clock(), usage);
                        optLen = newBuffer.Length;
                    }
                    break;
                case IPv4OptionKind.RecordRoute:
                    stats.OptionRecordRouteReceived.Increment();
                    optionsProcessed.RecordRoute = true;
                    {
                        Span<byte> newBuffer = optIter.InitReplacement(option).AsSpan();
                        optProblem = HandleRecordRoute(new IPv4OptionRecordRoute(newBuffer), localAddress, usage);
                        optLen = newBuffer.Length;
                    }
                    break;
                case IPv4OptionKind.RouterAlert:
                    stats.OptionRouterAlertReceived.Increment();
                    optionsProcessed.RouterAlert = true;
                    {
                        Span<byte> newBuffer = optIter.InitReplacement(option).AsSpan();
                        optProblem = HandleRouterAlert(new IPv4OptionRouterAlert(newBuffer));
                        optLen = newBuffer.Length;
                    }
                    break;
                default:
                    stats.OptionUnknownReceived.Increment();
                    if (UnknownAction(usage) == OptionAction.OptionPass)
                    {
                        optLen = optIter.InitReplacement(option).Length;
                    }
                    break;
            }
            if (optProblem is { } pp)
            {
                pp.Pointer += optIter.ErrCursor;
                return pp;
            }
            optIter.ConsumeBuffer(optLen);
        }
    }
}

/// <summary>The IPv4 protocol of a stack (ipv4.protocol).</summary>
internal sealed partial class Protocol : IMulticastForwardingNetworkProtocol, IRejectIPv4WithHandler, ITimeoutHandler
{
    internal readonly StackT Stack;
    internal readonly Lock _mu = new();
    internal readonly Dictionary<NICID, Endpoint> _eps = [];
    internal readonly HashSet<ICMPv4Type> _icmpRateLimitedTypes;
    internal Uint32 _defaultTTL;
    internal readonly Fragmentation Fragmentation;
    internal readonly Options Options;
    internal Bool AllowExternalLoopbackTraffic;
    internal readonly RouteTable MulticastRouteTable = new();
    internal IMulticastForwardingEventDispatcher? _multicastForwardingDisp;

    internal Protocol(StackT s, Options opts)
    {
        Stack = s;
        _defaultTTL = new Uint32(Ipv4.DefaultTTL);
        Options = opts;
        AllowExternalLoopbackTraffic.Store(opts.AllowExternalLoopbackTraffic);
        Fragmentation = Fragmentation.NewFragmentation(Ipv4.FragmentblockSize, Fragmentation.HighFragThreshold, Fragmentation.LowFragThreshold, Ipv4.ReassembleTimeout, s.Clock(), this);
        _icmpRateLimitedTypes = [ICMPv4Type.ICMPv4DstUnreachable, ICMPv4Type.ICMPv4SrcQuench, ICMPv4Type.ICMPv4TimeExceeded, ICMPv4Type.ICMPv4ParamProblem];
        if (MulticastRouteTable.Init(RouteTable.DefaultConfig(s.Clock())) is { } err)
        {
            throw new InvalidOperationException($"p.multicastRouteTable.Init(_): {err}");
        }
    }

    public NetworkProtocolNumber Number() => Ipv4.ProtocolNumber;

    public (Address Src, Address Dst) ParseAddresses(ReadOnlySpan<byte> v)
    {
        IPv4View h = System.Runtime.InteropServices.MemoryMarshal.CreateSpan(ref System.Runtime.InteropServices.MemoryMarshal.GetReference(v), v.Length);
        return (h.SourceAddress(), h.DestinationAddress());
    }

    public INetworkEndpoint NewEndpoint(INetworkInterface nic, ITransportDispatcher dispatcher) => new Endpoint(this, nic, dispatcher);

    internal void AddEndpoint(NICID id, Endpoint e)
    {
        lock (_mu)
        {
            _eps[id] = e;
        }
    }

    // Go iterates a map here, so with one address on several NICs the
    // endpoint Go picks varies; this picks the first NIC created.
    internal Endpoint? FindEndpointWithAddress(Address addr)
    {
        lock (_mu)
        {
            foreach (Endpoint e in _eps.Values)
            {
                if (e.AcquireAssignedAddress(addr, false, PrimaryEndpointBehavior.NeverPrimaryEndpoint, readOnly: true) is not null)
                {
                    return e;
                }
            }
            return null;
        }
    }

    internal bool GetEndpointForNIC(NICID id, out Endpoint? ep)
    {
        lock (_mu)
        {
            return _eps.TryGetValue(id, out ep);
        }
    }

    internal void ForgetEndpoint(NICID nicID)
    {
        lock (_mu)
        {
            _eps.Remove(nicID);
        }
    }

    public Error? SetOption(ISettableNetworkProtocolOption option)
    {
        switch (option)
        {
            case DefaultTTLOption v:
                SetDefaultTTL(v.Value);
                return null;
            case AllowExternalLoopbackTrafficOption v:
                AllowExternalLoopbackTraffic.Store(v.Value);
                return null;
            default:
                return ErrUnknownProtocolOption.Instance;
        }
    }

    public Error? Option(IGettableNetworkProtocolOption option)
    {
        switch (option)
        {
            case DefaultTTLOption v:
                v.Value = DefaultTTL();
                return null;
            case AllowExternalLoopbackTrafficOption v:
                v.Value = AllowExternalLoopbackTraffic.Load();
                return null;
            default:
                return ErrUnknownProtocolOption.Instance;
        }
    }

    public void SetDefaultTTL(byte ttl) => _defaultTTL.Store(ttl);

    public byte DefaultTTL() => (byte)_defaultTTL.Load();

    public void Close()
    {
        Fragmentation.Release();
        MulticastRouteTable.Close();
    }

    public void Wait()
    {
    }

    private Error? ValidateUnicastSourceAndMulticastDestination(UnicastSourceAndMulticastDestination addresses)
    {
        if (!IsUnicastAddress(addresses.Source))
        {
            return ErrBadAddress.Instance;
        }
        if (!H.IsV4MulticastAddress(addresses.Destination))
        {
            return ErrBadAddress.Instance;
        }
        return null;
    }

    internal IMulticastForwardingEventDispatcher? MulticastForwardingDisp()
    {
        lock (_mu)
        {
            return _multicastForwardingDisp;
        }
    }

    internal bool MulticastForwarding() => MulticastForwardingDisp() is not null;

    private Error? NewInstalledRoute(MulticastRoute route, out InstalledRoute? installed)
    {
        installed = null;
        if (route.OutgoingInterfaces is null || route.OutgoingInterfaces.Length == 0)
        {
            return ErrMissingRequiredFields.Instance;
        }
        if (!Stack.HasNIC(route.ExpectedInputInterface))
        {
            return ErrUnknownNICID.Instance;
        }
        foreach (MulticastRouteOutgoingInterface outgoingInterface in route.OutgoingInterfaces)
        {
            if (route.ExpectedInputInterface == outgoingInterface.ID)
            {
                return ErrMulticastInputCannotBeOutput.Instance;
            }
            if (!Stack.HasNIC(outgoingInterface.ID))
            {
                return ErrUnknownNICID.Instance;
            }
        }
        installed = MulticastRouteTable.NewInstalledRoute(route);
        return null;
    }

    public Error? AddMulticastRoute(UnicastSourceAndMulticastDestination addresses, MulticastRoute route)
    {
        if (!MulticastForwarding())
        {
            return ErrNotPermitted.Instance;
        }
        if (ValidateUnicastSourceAndMulticastDestination(addresses) is { } err)
        {
            return err;
        }
        if (NewInstalledRoute(route, out InstalledRoute? installedRoute) is { } rerr)
        {
            return rerr;
        }
        List<PacketBuffer>? pendingPackets = MulticastRouteTable.AddInstalledRoute(addresses, installedRoute!);
        foreach (PacketBuffer pkt in pendingPackets ?? [])
        {
            ForwardPendingMulticastPacket(pkt, installedRoute!);
        }
        return null;
    }

    public Error? RemoveMulticastRoute(UnicastSourceAndMulticastDestination addresses)
    {
        if (ValidateUnicastSourceAndMulticastDestination(addresses) is { } err)
        {
            return err;
        }
        return MulticastRouteTable.RemoveInstalledRoute(addresses) ? null : Gvx.Tcpip.ErrHostUnreachable.Instance;
    }

    public Error? EnableMulticastForwarding(IMulticastForwardingEventDispatcher? disp, out bool alreadyEnabled)
    {
        lock (_mu)
        {
            if (_multicastForwardingDisp is not null)
            {
                alreadyEnabled = true;
                return null;
            }
            alreadyEnabled = false;
            if (disp is null)
            {
                return ErrInvalidOptionValue.Instance;
            }
            _multicastForwardingDisp = disp;
            return null;
        }
    }

    public void DisableMulticastForwarding()
    {
        lock (_mu)
        {
            _multicastForwardingDisp = null;
            MulticastRouteTable.RemoveAllInstalledRoutes();
        }
    }

    public Error? MulticastRouteLastUsedTime(UnicastSourceAndMulticastDestination addresses, out MonotonicTime t)
    {
        t = default;
        if (ValidateUnicastSourceAndMulticastDestination(addresses) is { } err)
        {
            return err;
        }
        if (!MulticastRouteTable.GetLastUsedTimestamp(addresses, out t))
        {
            return Gvx.Tcpip.ErrHostUnreachable.Instance;
        }
        return null;
    }

    private void ForwardPendingMulticastPacket(PacketBuffer pkt, InstalledRoute installedRoute)
    {
        try
        {
            if (!GetEndpointForNIC(pkt.NICID, out Endpoint? ep))
            {
                return;
            }
            if (!ep!.MulticastForwarding())
            {
                return;
            }
            ep.HandleForwardingError(ep.ForwardValidatedMulticastPacket(pkt, installedRoute));
        }
        finally
        {
            pkt.DecRef();
        }
    }

    private bool IsUnicastAddress(Address addr)
    {
        if (addr.BitLen() != H.IPv4AddressSizeBits)
        {
            return false;
        }
        if (addr == H.IPv4Any || addr == H.IPv4Broadcast)
        {
            return false;
        }
        if (IsSubnetLocalBroadcastAddress(addr))
        {
            return false;
        }
        return !H.IsV4MulticastAddress(addr);
    }

    private bool IsSubnetLocalBroadcastAddress(Address addr)
    {
        lock (_mu)
        {
            foreach (Endpoint e in _eps.Values)
            {
                if (e.AcquireAssignedAddress(addr, false, PrimaryEndpointBehavior.NeverPrimaryEndpoint, readOnly: true) is { } ep)
                {
                    if (ep.Subnet().IsBroadcast(addr))
                    {
                        return true;
                    }
                }
            }
            return false;
        }
    }

    // parseAndValidate parses the packet, including its transport header.
    internal bool ParseAndValidate(PacketBuffer pkt)
    {
        if (!Parse(pkt, out TransportProtocolNumber transProtoNum, out bool hasTransportHdr))
        {
            return false;
        }
        IPv4View h = pkt.NetworkHeader().Slice();
        if (!h.IsValid(pkt.Size() - pkt.LinkHeader().Slice().Length))
        {
            return false;
        }
        if (!pkt.RXChecksumValidated && !h.IsChecksumValid())
        {
            return false;
        }
        if (hasTransportHdr)
        {
            ParseTransport(pkt, transProtoNum);
        }
        return true;
    }

    internal void ParseTransport(PacketBuffer pkt, TransportProtocolNumber transProtoNum)
    {
        if (transProtoNum == H.ICMPv4ProtocolNumber)
        {
            _ = HeaderParse.ICMPv4(pkt);
            return;
        }
        switch (Stack.ParsePacketBufferTransport(transProtoNum, pkt))
        {
            case ParseResult.ParsedOK:
            case ParseResult.UnknownTransportProtocol:
            case ParseResult.TransportLayerParseError:
                break;
            case var err:
                throw new InvalidOperationException($"unexpected error parsing transport header = {(long)err}");
        }
    }

    public bool Parse(PacketBuffer pkt, out TransportProtocolNumber proto, out bool hasTransportHdr)
    {
        if (!HeaderParse.IPv4(pkt))
        {
            proto = 0;
            hasTransportHdr = false;
            return false;
        }
        IPv4View ipHdr = pkt.NetworkHeader().Slice();
        proto = ipHdr.TransportProtocol();
        hasTransportHdr = !ipHdr.More() && ipHdr.FragmentOffset() == 0;
        return true;
    }

    // allowICMPReply reports whether the rate mask and limiter allow a reply.
    internal bool AllowICMPReply(ICMPv4Type icmpType, ICMPv4Code code)
    {
        if (icmpType == ICMPv4Type.ICMPv4DstUnreachable && code == ICMPv4Code.ICMPv4FragmentationNeeded)
        {
            return true;
        }
        lock (_mu)
        {
            if (_icmpRateLimitedTypes.Contains(icmpType))
            {
                return Stack.AllowICMPMessage();
            }
            return true;
        }
    }

    // The route's endpoint for returnError.
    internal bool EndpointForNIC(NICID id, out Endpoint? ep) => GetEndpointForNIC(id, out ep);

    public void OnReassemblyTimeout(PacketBuffer? pkt)
    {
        if (pkt is not null)
        {
            ReturnError(IcmpReason.ReassemblyTimeout, pkt, deliveredLocally: true);
        }
    }

    /// <summary>Sends the error that a REJECT target asks for (SendRejectionError).</summary>
    public Error? SendRejectionError(PacketBuffer pkt, RejectIPv4WithICMPType rejectWith, Hook hook)
    {
        bool inputHook = hook == Hook.Input;
        return rejectWith switch
        {
            RejectIPv4WithICMPType.RejectIPv4WithICMPNetUnreachable => ReturnError(IcmpReason.NetworkUnreachable, pkt, inputHook),
            RejectIPv4WithICMPType.RejectIPv4WithICMPHostUnreachable => ReturnError(IcmpReason.HostUnreachable, pkt, inputHook),
            RejectIPv4WithICMPType.RejectIPv4WithICMPPortUnreachable => ReturnError(IcmpReason.PortUnreachable, pkt, inputHook),
            RejectIPv4WithICMPType.RejectIPv4WithICMPNetProhibited => ReturnError(IcmpReason.NetworkProhibited, pkt, inputHook),
            RejectIPv4WithICMPType.RejectIPv4WithICMPHostProhibited => ReturnError(IcmpReason.HostProhibited, pkt, inputHook),
            RejectIPv4WithICMPType.RejectIPv4WithICMPAdminProhibited => ReturnError(IcmpReason.AdministrativelyProhibited, pkt, inputHook),
            RejectIPv4WithICMPType.RejectIPv4WithTCPReset => Ip.RejectWithTCPReset(pkt, Ipv4.ProtocolNumber, Stack, hook),
            _ => throw new InvalidOperationException($"unhandled stack.RejectIPv4WithICMPType = {(long)rejectWith}"),
        };
    }
}
