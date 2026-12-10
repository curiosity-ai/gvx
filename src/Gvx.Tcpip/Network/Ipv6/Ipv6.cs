// Port of pkg/tcpip/network/ipv6/ipv6.go and local_delivery_xplat.go: the
// IPv6 network protocol (RFC 8200), with extension header processing,
// forwarding, fragmentation, reassembly, multicast forwarding, source
// address selection (RFC 6724), and the iptables hooks.
//
// It includes the NAT input metering of a private NAT stack. Not ported: the
// save/restore of DAD, NDP, and MLD timers.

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
using IPv6View = Gvx.Tcpip.Header.IPv6;
using NdpConfigs = Gvx.Tcpip.Network.Ipv6.NDPConfigurations;
using StackRoute = Gvx.Tcpip.Stack.Route;
using StackT = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Tcpip.Network.Ipv6;

/// <summary>
/// Returns a stable name for a NIC, used to generate opaque interface
/// identifiers (ipv6.NICNameFromID).
/// </summary>
public delegate string NICNameFromID(NICID nicID, string nicName);

/// <summary>Options for opaque interface identifiers, RFC 7217 (ipv6.OpaqueInterfaceIdentifierOptions).</summary>
public struct OpaqueInterfaceIdentifierOptions
{
    /// <summary>Returns a stable NIC name; opaque IIDs are generated only when set.</summary>
    public NICNameFromID? NICNameFromID;

    /// <summary>The secret key of RFC 7217; may be null.</summary>
    public byte[]? SecretKey;
}

/// <summary>Options of the IPv6 protocol (ipv6.Options).</summary>
public struct Options
{
    /// <summary>The default NDP configurations of interfaces.</summary>
    public NdpConfigs NDPConfigs;

    /// <summary>Generates a link-local address for enabled non-loopback NICs.</summary>
    public bool AutoGenLinkLocal;

    /// <summary>Receives NDP events.</summary>
    public INDPDispatcher? NDPDisp;

    /// <summary>Options for opaque interface identifiers.</summary>
    public OpaqueInterfaceIdentifierOptions OpaqueIIDOpts;

    /// <summary>Seeds the history of temporary interface identifiers.</summary>
    public byte[]? TempIIDSeed;

    /// <summary>The MLD options.</summary>
    public MLDOptions MLD;

    /// <summary>The default DAD configurations of endpoints.</summary>
    public DADConfigurations DADConfigs;

    /// <summary>Accepts inbound martian loopback packets.</summary>
    public bool AllowExternalLoopbackTraffic;
}

/// <summary>The package functions and constants (package ipv6).</summary>
public static class Ipv6
{
    /// <summary>How long fragments are held for reassembly (RFC 8200 section 4.5).</summary>
    public static readonly Duration ReassembleTimeout = Duration.FromSeconds(60);

    /// <summary>The IPv6 protocol number.</summary>
    public const NetworkProtocolNumber ProtocolNumber = H.IPv6ProtocolNumber;

    internal const int MaxPayloadSize = 0xffff;

    /// <summary>The default hop limit.</summary>
    public const byte DefaultTTL = 64;

    /// <summary>The longest delay of an unsolicited MLD report (RFC 2710 section 7.10).</summary>
    public static readonly Duration UnsolicitedReportIntervalMax = Duration.FromSeconds(10);

    // policyTable is the default policy table of RFC 6724 section 2.1,
    // sorted by prefix length.
    private static readonly (Subnet Subnet, byte Label)[] PolicyTable =
    [
        (H.IPv6Loopback.WithPrefix().Subnet(), 0),
        (H.IPv4MappedIPv6Subnet, 4),
        (new AddressWithPrefix(Address.AddrFrom16([0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), 32).Subnet(), 5),
        (new AddressWithPrefix(Address.AddrFrom16([0x20, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), 16).Subnet(), 2),
        (new AddressWithPrefix(Address.AddrFrom16([0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), 7).Subnet(), 13),
        (H.IPv6EmptySubnet, 1),
    ];

    internal static byte GetLabel(Address addr)
    {
        foreach ((Subnet subnet, byte label) in PolicyTable)
        {
            if (subnet.Contains(addr))
            {
                return label;
            }
        }
        throw new InvalidOperationException($"should have a label for address = {addr}");
    }

    /// <summary>A factory for IPv6 with options (NewProtocolWithOptions).</summary>
    public static NetworkProtocolFactory NewProtocolWithOptions(Options opts)
    {
        opts.NDPConfigs.Validate();
        return s => new Protocol(s, opts);
    }

    /// <summary>Creates IPv6 with the default options (NewProtocol).</summary>
    public static INetworkProtocol NewProtocol(StackT s) => NewProtocolWithOptions(default)(s);

    // calculateNetworkMTU: the network-layer payload MTU for a link MTU.
    internal static Error? CalculateNetworkMTU(uint linkMTU, uint networkHeadersLen, out uint mtu)
    {
        mtu = 0;
        if (linkMTU < H.IPv6MinimumMTU)
        {
            return ErrInvalidEndpointState.Instance;
        }
        if (networkHeadersLen > H.IPv6MinimumMTU)
        {
            return ErrMalformedHeader.Instance;
        }
        uint networkMTU = linkMTU - networkHeadersLen;
        if (networkMTU > MaxPayloadSize)
        {
            networkMTU = MaxPayloadSize;
        }
        mtu = networkMTU;
        return null;
    }

    // addIPHeader pushes an IPv6 header with the extension headers.
    internal static Error? AddIPHeader(Address srcAddr, Address dstAddr, PacketBuffer pkt, NetworkHeaderParams parameters, IPv6ExtHdrSerializer extensionHeaders)
    {
        if (parameters.ExperimentOptionValue != 0)
        {
            extensionHeaders = extensionHeaders.Append(new IPv6ExperimentExtHdr(parameters.ExperimentOptionValue));
        }
        int extHdrsLen = extensionHeaders.Length();
        int length = pkt.Size() + extHdrsLen;
        if (length > ushort.MaxValue)
        {
            return ErrMessageTooLong.Instance;
        }
        IPv6View h = pkt.NetworkHeader().Push(H.IPv6MinimumSize + extHdrsLen);
        h.Encode(new IPv6Fields
        {
            PayloadLength = (ushort)length,
            TransportProtocol = parameters.Protocol,
            HopLimit = parameters.TTL,
            TrafficClass = parameters.TOS,
            SrcAddr = srcAddr,
            DstAddr = dstAddr,
            ExtensionHeaders = extensionHeaders,
        });
        pkt.NetworkProtocolNumber = ProtocolNumber;
        return null;
    }

    internal static bool PacketMustBeFragmented(PacketBuffer pkt, uint networkMTU)
    {
        int payload = pkt.TransportHeader().Slice().Length + pkt.Data().Size();
        return pkt.GSOOptions.Type == GSOType.GSONone && (uint)payload > networkMTU;
    }

    internal static int CalculateFragmentReserve(PacketBuffer pkt) =>
        pkt.AvailableHeaderBytes() + pkt.NetworkHeader().Slice().Length + H.IPv6FragmentHeaderSize;

    // buildNextFragment returns the next fragment with a copy of the original
    // headers and a fragment extension header.
    internal static PacketBuffer BuildNextFragment(ref PacketFragmenter pf, ReadOnlySpan<byte> originalIPHeaders, TransportProtocolNumber transportProto, uint id, out bool more)
    {
        PacketBuffer fragPkt = pf.BuildNextFragment(out int offset, out int copied, out more);
        fragPkt.NetworkProtocolNumber = ProtocolNumber;
        int originalIPHeadersLength = originalIPHeaders.Length;
        int fragmentIPHeadersLength = originalIPHeadersLength + H.IPv6FragmentHeaderSize;
        IPv6View fragmentIPHeaders = fragPkt.NetworkHeader().Push(fragmentIPHeadersLength);
        Span<byte> b = fragmentIPHeaders.AsSpan();
        originalIPHeaders.CopyTo(b);

        // header.IPv6SerializableFragmentExtHdr.serializeInto, which leaves
        // the reserved byte untouched.
        Span<byte> f = b[originalIPHeadersLength..];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(f[4..], id);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(f[2..], (ushort)((offset / H.IPv6FragmentExtHdrFragmentOffsetBytesPerUnit) << 3));
        f[0] = (byte)transportProto;
        if (more)
        {
            f[3] |= 1;
        }

        fragmentIPHeaders.SetNextHeader(H.IPv6FragmentHeader);
        fragmentIPHeaders.SetPayloadLength((ushort)(copied + fragmentIPHeadersLength - H.IPv6MinimumSize));
        return fragPkt;
    }

    // checkV4Mapped drops IPv4-mapped addresses (RFC 6890 section 2.2.3).
    internal static bool CheckV4Mapped(IPv6View h, ref MultiCounterIPStats stats)
    {
        bool ret = true;
        if (H.IsV4MappedAddress(h.SourceAddress()))
        {
            stats.InvalidSourceAddressesReceived.Increment();
            ret = false;
        }
        if (H.IsV4MappedAddress(h.DestinationAddress()))
        {
            stats.InvalidDestinationAddressesReceived.Increment();
            ret = false;
        }
        return ret;
    }

    internal static ForwardingError? ValidateAddressesForForwarding(IPv6View h)
    {
        Address srcAddr = h.SourceAddress();
        if (srcAddr.Unspecified())
        {
            return ErrInitializingSourceAddress.Instance;
        }
        if (H.IsV6LinkLocalUnicastAddress(srcAddr))
        {
            return ErrLinkLocalSourceAddress.Instance;
        }
        Address dstAddr = h.DestinationAddress();
        if (H.IsV6LinkLocalUnicastAddress(dstAddr) || H.IsV6LinkLocalMulticastAddress(dstAddr))
        {
            return ErrLinkLocalDestinationAddress.Instance;
        }
        return null;
    }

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
        IPv6View netHdr = pkt.NetworkHeader().Slice();
        int payload = transportHeader.Length + pkt.Data().Size();
        if (payload > ushort.MaxValue)
        {
            return ErrMessageTooLong.Instance;
        }
        ushort payloadLength = (ushort)payload;
        switch (pkt.TransportProtocolNumber)
        {
            case H.TCPProtocolNumber:
            {
                if (transportHeader.Length < H.TCPMinimumSize)
                {
                    return ErrMalformedHeader.Instance;
                }
                TCP tcp = transportHeader;
                ushort xsum = H.PseudoHeaderChecksum(H.TCPProtocolNumber, netHdr.SourceAddress(), netHdr.DestinationAddress(), payloadLength);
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
                ushort xsum = H.PseudoHeaderChecksum(H.UDPProtocolNumber, netHdr.SourceAddress(), netHdr.DestinationAddress(), payloadLength);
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
            case H.ICMPv6ProtocolNumber:
            {
                if (transportHeader.Length < H.ICMPv6MinimumSize)
                {
                    return ErrMalformedHeader.Instance;
                }
                ICMPv6 icmp = transportHeader;
                icmp.SetChecksum(H.ICMPv6Checksum(new ICMPv6ChecksumParams
                {
                    Header = icmp,
                    Src = netHdr.SourceAddress(),
                    Dst = netHdr.DestinationAddress(),
                    PayloadCsum = pkt.Data().Checksum(),
                    PayloadLen = pkt.Data().Size(),
                }));
                break;
            }
        }
        return null;
    }
}

/// <summary>An IPv6 endpoint of a NIC (ipv6.endpoint).</summary>
internal sealed partial class Endpoint :
    INetworkEndpoint, IDuplicateAddressDetector, ILinkAddressResolver, ILinkResolvableNetworkEndpoint,
    IMulticastForwardingNetworkEndpoint, IGroupAddressableEndpoint, IAddressableEndpoint, IRestorableNetworkEndpoint,
    Gvx.Tcpip.Stack.INDPEndpoint, IMLDEndpoint, INDPEndpoint
{
    private const uint ForwardingDisabled = 0;
    private const uint ForwardingEnabled = 1;

    // NDP options are 8-byte aligned and need 2 bytes of type and length,
    // which leaves 6 bytes for a nonce without padding.
    private const byte NonceSize = 6;

    // MAX_MULTICAST_SOLICIT of RFC 4861 section 10 (RFC 7527 section 4.1).
    private const byte MaxMulticastSolicit = 3;

    private static readonly Address[] AllRoutersGroups =
    [
        H.IPv6AllRoutersInterfaceLocalMulticastAddress,
        H.IPv6AllRoutersLinkLocalMulticastAddress,
        H.IPv6AllRoutersSiteLocalMulticastAddress,
    ];

    internal readonly INetworkInterface Nic;
    internal readonly ITransportDispatcher _dispatcher;
    internal readonly Protocol Proto;
    internal readonly SharedStats Stats_ = new();
    internal Uint32 _enabled;
    internal Uint32 _forwarding;
    internal Uint32 _multicastForwarding;

    // mu is an RWMutex in Go. The generic multicast protocol, DAD, and the
    // NDP jobs take a Lock, so reads take it exclusively here.
    internal readonly Lock Mu = new();
    internal readonly AddressableEndpointState _addressableEndpointState = new();
    internal readonly NdpState _ndp = new();
    internal readonly MldState _mld;

    // dad checks whether an arbitrary address is assigned to a neighbor.
    // Lock order: Mu, then _dadMu.
    internal readonly Lock _dadMu = new();
    internal readonly DAD _dad = new();

    internal Endpoint(Protocol p, INetworkInterface nic, ITransportDispatcher dispatcher)
    {
        Nic = nic;
        _dispatcher = dispatcher;
        Proto = p;
        _mld = new MldState(this);
        StackT stk = p.Stack;
        var dadOptions = new DADOptions
        {
            Clock = stk.Clock(),
            SecureRNG = stk.SecureRNG().Reader,
            NonceSize = NonceSize,
            ExtendDADTransmits = MaxMulticastSolicit,
            Protocol = _ndp,
            NICID = nic.ID(),
        };
        lock (Mu)
        {
            _addressableEndpointState.Init(this, new AddressableEndpointStateOptions { HiddenWhileDisabled = true });
            _ndp.Init(this, dadOptions);
            _mld.Init();
            lock (_dadMu)
            {
                _dad.Init(_dadMu, p.Options.DADConfigs, dadOptions);
            }
        }
        Stats_.LocalStats.IP.Init();
        Stats_.LocalStats.ICMP.Init();
        Gvx.Tcpip.Stats stackStats = stk.Stats();
        Stats_.IP.Init(Stats_.LocalStats.IP, stackStats.IP);
        Stats_.ICMP.Init(Stats_.LocalStats.ICMP, stackStats.ICMP.V6);
        p.AddEndpoint(nic.ID(), this);
    }

    /// <summary>
    /// Restarts the endpoint of a restored NIC (Restore): DAD, MLD, router
    /// solicitation, and the DAD of tentative addresses. The port saves no
    /// NDP route, prefix, or SLAAC job.
    /// </summary>
    public void Restore()
    {
        lock (Mu)
        {
            lock (_dadMu)
            {
                _dad.Restore(_dadMu, Proto.Stack.SecureRNG().Reader);
            }
            _mld.Restore();
            _ndp.Dad.Restore(Mu, Proto.Stack.SecureRNG().Reader);
            _ndp.RestoreRouterSolicitation();
            if (Enabled())
            {
                _addressableEndpointState.ForEachEndpoint(addressEndpoint =>
                {
                    Address addr = addressEndpoint.AddressWithPrefix().Address;
                    if (H.IsV6UnicastAddress(addr) && addressEndpoint.GetKind() == AddressKind.PermanentTentative)
                    {
                        _ = _ndp.StartDuplicateAddressDetection(addr, addressEndpoint);
                    }
                    return true;
                });
            }
        }
        Proto.AddEndpoint(Nic.ID(), this);
    }

    public DADCheckAddressDisposition CheckDuplicateAddress(Address addr, DADCompletionHandler h)
    {
        lock (_dadMu)
        {
            return _dad.CheckDuplicateAddressLocked(addr, h);
        }
    }

    public void SetDADConfigurations(DADConfigurations c)
    {
        lock (Mu)
        {
            lock (_dadMu)
            {
                _ndp.Dad.SetConfigsLocked(c);
                _dad.SetConfigsLocked(c);
            }
        }
    }

    public NetworkProtocolNumber DuplicateAddressProtocol() => Ipv6.ProtocolNumber;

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
            pkt.NetworkProtocolNumber = Ipv6.ProtocolNumber;
            HandleControl(Icmpv6SockError.DestinationAddressUnreachable, pkt);
        }
        finally
        {
            pkt.DecRef();
        }
    }

    // onAddressAssignedLocked sends queued MLD reports once a link-local
    // address is assigned (RFC 3590 section 4).
    internal void OnAddressAssignedLocked(Address addr)
    {
        if (H.IsV6LinkLocalUnicastAddress(addr))
        {
            _mld.SendQueuedReports();
        }
    }

    public void InvalidateDefaultRouter(Address rtr)
    {
        lock (Mu)
        {
            _ndp.InvalidateOffLinkRoute(new OffLinkRoute(H.IPv6EmptySubnet, rtr));
        }
    }

    public MLDVersion SetMLDVersion(MLDVersion v)
    {
        lock (Mu)
        {
            return _mld.SetVersion(v);
        }
    }

    public MLDVersion GetMLDVersion()
    {
        lock (Mu)
        {
            return _mld.GetVersion();
        }
    }

    public void SetNDPConfigurations(NdpConfigs c)
    {
        c.Validate();
        lock (Mu)
        {
            _ndp.Configs = c;
        }
    }

    public NdpConfigs NDPConfigurations()
    {
        lock (Mu)
        {
            return _ndp.Configs;
        }
    }

    private bool HasTentativeAddr(Address addr)
    {
        IAddressEndpoint? addressEndpoint;
        lock (Mu)
        {
            addressEndpoint = GetAddressRLocked(addr);
        }
        return addressEndpoint is not null && addressEndpoint.GetKind() == AddressKind.PermanentTentative;
    }

    // dupTentativeAddrDetected removes a tentative address that is a
    // duplicate on the link and regenerates SLAAC addresses.
    private Error? DupTentativeAddrDetected(Address addr, LinkAddress holderLinkAddr, ReadOnlySpan<byte> nonce)
    {
        lock (Mu)
        {
            IAddressEndpoint? addressEndpoint = GetAddressRLocked(addr);
            if (addressEndpoint is null)
            {
                return ErrBadAddress.Instance;
            }
            if (addressEndpoint.GetKind() != AddressKind.PermanentTentative)
            {
                return ErrInvalidEndpointState.Instance;
            }
            ExtendIfNonceEqualLockedDisposition result = _ndp.Dad.ExtendIfNonceEqualLocked(addr, nonce);
            switch (result)
            {
                case ExtendIfNonceEqualLockedDisposition.Extended:
                case ExtendIfNonceEqualLockedDisposition.AlreadyExtended:
                    return null;
                case ExtendIfNonceEqualLockedDisposition.NoDADStateFound:
                    throw new InvalidOperationException($"expected DAD state for tentative address {addr}");
                case ExtendIfNonceEqualLockedDisposition.NonceDisabled:
                case ExtendIfNonceEqualLockedDisposition.NonceNotEqual:
                {
                    if (RemovePermanentEndpointLocked(addressEndpoint, allowSLAACInvalidation: false, AddressRemovalReason.AddressRemovalDADFailed, new DADDupAddrDetected(holderLinkAddr)) is { } err)
                    {
                        return err;
                    }
                    Subnet prefix = addressEndpoint.Subnet();
                    switch (addressEndpoint.ConfigType())
                    {
                        case AddressConfigType.AddressConfigStatic:
                            break;
                        case AddressConfigType.AddressConfigSlaac:
                            if (addressEndpoint.Temporary())
                            {
                                _ndp.RegenerateTempSLAACAddr(prefix, resetGenAttempts: false);
                            }
                            else
                            {
                                _ndp.RegenerateSLAACAddr(prefix);
                            }
                            break;
                        case var t:
                            throw new InvalidOperationException($"unrecognized address config type = {(long)t}");
                    }
                    return null;
                }
                default:
                    throw new InvalidOperationException($"unhandled result = {(long)result}");
            }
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
                foreach (Address g in AllRoutersGroups)
                {
                    if (JoinGroupLocked(g) is { } err)
                    {
                        throw new InvalidOperationException($"e.joinGroupLocked({g}): {err}");
                    }
                }
            }
            else
            {
                foreach (Address g in AllRoutersGroups)
                {
                    switch (LeaveGroupLocked(g))
                    {
                        case null:
                        case ErrBadLocalAddress:
                            break;
                        case { } err:
                            throw new InvalidOperationException($"e.leaveGroupLocked({g}): {err}");
                    }
                }
            }
            _ndp.ForwardingChanged(forwarding);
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
            if (!Nic.Enabled())
            {
                return ErrNotPermitted.Instance;
            }
            if (!SetEnabled(true))
            {
                return null;
            }
            Error? err = null;
            _addressableEndpointState.ForEachEndpoint(addressEndpoint =>
            {
                Address addr = addressEndpoint.AddressWithPrefix().Address;
                if (!H.IsV6UnicastAddress(addr))
                {
                    return true;
                }
                switch (addressEndpoint.GetKind())
                {
                    case AddressKind.Permanent:
                        addressEndpoint.SetKind(AddressKind.PermanentTentative);
                        err = _ndp.StartDuplicateAddressDetection(addr, addressEndpoint);
                        return err is null;
                    case AddressKind.PermanentTentative:
                        err = _ndp.StartDuplicateAddressDetection(addr, addressEndpoint);
                        return err is null;
                    case AddressKind.Temporary:
                    case AddressKind.PermanentExpired:
                        return true;
                    case var kind:
                        throw new InvalidOperationException($"address {addressEndpoint.AddressWithPrefix()} has unknown kind {(long)kind}");
                }
            });
            _addressableEndpointState.OnNetworkEndpointEnabledChanged();
            if (err is not null)
            {
                return err;
            }
            _mld.InitializeAll();
            if (JoinGroupLocked(H.IPv6AllNodesMulticastAddress) is { } jerr)
            {
                throw new InvalidOperationException($"e.joinGroupLocked({H.IPv6AllNodesMulticastAddress}): {jerr}");
            }
            if (Proto.Options.AutoGenLinkLocal && !Nic.IsLoopback())
            {
                _ndp.DoSLAAC(H.IPv6LinkLocalPrefix.Subnet(), H.NDPInfiniteLifetime, H.NDPInfiniteLifetime);
            }
            _ndp.StartSolicitingRouters();
            return null;
        }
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
        _ndp.StopSolicitingRouters();
        _ndp.CleanupState();
        switch (LeaveGroupLocked(H.IPv6AllNodesMulticastAddress))
        {
            case null:
            case ErrBadLocalAddress:
                break;
            case { } err:
                throw new InvalidOperationException($"unexpected error when leaving group = {H.IPv6AllNodesMulticastAddress}: {err}");
        }
        _mld.SoftLeaveAll();
        _addressableEndpointState.ForEachEndpoint(addressEndpoint =>
        {
            AddressWithPrefix addrWithPrefix = addressEndpoint.AddressWithPrefix();
            switch (addressEndpoint.GetKind())
            {
                case AddressKind.Permanent:
                case AddressKind.PermanentTentative:
                    if (H.IsV6UnicastAddress(addrWithPrefix.Address))
                    {
                        _ndp.StopDuplicateAddressDetection(addrWithPrefix.Address, DADAborted.Instance);
                    }
                    break;
                case AddressKind.Temporary:
                case AddressKind.PermanentExpired:
                    break;
                case var kind:
                    throw new InvalidOperationException($"address {addrWithPrefix} has unknown address kind {(long)kind}");
            }
            return true;
        });
        if (!SetEnabled(false))
        {
            throw new InvalidOperationException("should have only done work to disable the endpoint if it was enabled");
        }
        _addressableEndpointState.OnNetworkEndpointEnabledChanged();
    }

    public byte DefaultTTL() => Proto.DefaultTTL();

    public uint MTU() => Ipv6.CalculateNetworkMTU(Nic.MTU(), H.IPv6MinimumSize, out uint mtu) is null ? mtu : 0;

    public uint EndpointHeaderSize() => H.IPv6MinimumSize;

    public ushort MaxHeaderLength() => (ushort)(Nic.MaxHeaderLength() + H.IPv6MinimumSize);

    public NetworkProtocolNumber NetworkProtocolNumber() => Ipv6.ProtocolNumber;

    // getFragmentID returns a random non-zero fragment identifier.
    private uint GetFragmentID()
    {
        Gvx.Rand.RNG rng = Proto.Stack.SecureRNG();
        uint id = rng.Uint32();
        while (id == 0)
        {
            id = rng.Uint32();
        }
        return id;
    }

    // handleFragments fragments pkt and writes each fragment to the NIC. It
    // returns how many fragments were sent and how many were left.
    private Error? WriteFragments(StackRoute r, uint networkMTU, PacketBuffer pkt, TransportProtocolNumber transProto, out int sent, out int remain)
    {
        sent = 0;
        uint fragmentPayloadLen = (networkMTU - H.IPv6FragmentHeaderSize) & ~7u;
        if (fragmentPayloadLen < H.IPv6FragmentExtHdrFragmentOffsetBytesPerUnit)
        {
            remain = 1;
            return ErrMessageTooLong.Instance;
        }
        if (fragmentPayloadLen < (uint)pkt.TransportHeader().Slice().Length)
        {
            remain = 1;
            return ErrMessageTooLong.Instance;
        }
        PacketFragmenter pf = PacketFragmenter.MakePacketFragmenter(pkt, fragmentPayloadLen, Ipv6.CalculateFragmentReserve(pkt));
        try
        {
            uint id = GetFragmentID();
            while (true)
            {
                PacketBuffer fragPkt = Ipv6.BuildNextFragment(ref pf, pkt.NetworkHeader().Slice(), transProto, id, out bool more);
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
        Address dstAddr = r.RemoteAddress();
        if (Ipv6.AddIPHeader(r.LocalAddress(), dstAddr, pkt, parameters, default) is { } err)
        {
            return err;
        }
        StackT stk = Proto.Stack;
        string outNicName = stk.FindNICNameFromID(Nic.ID());
        if (!stk.IPTables().CheckOutput(pkt, r, outNicName))
        {
            Stats_.IP.IPTablesOutputDropped.Increment();
            return null;
        }
        if (stk.NFTables() is { } nft && stk.IsNFTablesConfigured() && !nft.CheckOutput(pkt, r, r.OutgoingNIC(), Gvx.Tcpip.Stack.AddressFamily.IP6))
        {
            // nftables is telling us to drop the packet.
            return null;
        }
        Address newDstAddr = ((IPv6View)pkt.NetworkHeader().Slice()).DestinationAddress();
        if (dstAddr != newDstAddr)
        {
            return WriteRewrittenPacket(r, pkt, newDstAddr, parameters.Protocol);
        }
        return WritePacketInner(r, pkt, parameters.Protocol, headerIncluded: false);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private Error? WriteRewrittenPacket(StackRoute r, PacketBuffer pkt, Address newDstAddr, TransportProtocolNumber protocol)
    {
        if (Proto.FindEndpointWithAddress(newDstAddr) is { } ep)
        {
            ep.HandleLocalPacket(pkt, canSkipRXChecksum: true);
            return null;
        }
        StackT stk = Proto.Stack;
        if (stk.FindRoute(0, default, newDstAddr, Ipv6.ProtocolNumber, false, out StackRoute? newRoute) is { } err)
        {
            Stats_.IP.OutgoingPacketErrors.Increment();
            return err;
        }
        try
        {
            if (!r.RequiresTXTransportChecksum() && newRoute!.RequiresTXTransportChecksum())
            {
                if (Ipv6.RecalculateChecksum(pkt) is { } cerr)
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
            return forwardToEp!.WritePacketInner(r, pkt, protocol, headerIncluded: true);
        }
        finally
        {
            newRoute!.Release();
        }
    }

    // writePacket runs the postrouting hook, fragments when needed, and
    // writes pkt to the NIC.
    internal Error? WritePacketInner(StackRoute r, PacketBuffer pkt, TransportProtocolNumber protocol, bool headerIncluded)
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
        if (stk.NFTables() is { } nft && stk.IsNFTablesConfigured() && !nft.CheckPostrouting(pkt, r, r.OutgoingNIC(), Gvx.Tcpip.Stack.AddressFamily.IP6))
        {
            // nftables is telling us to drop the packet.
            return null;
        }
        ref MultiCounterIPStats stats = ref Stats_.IP;
        if (Ipv6.CalculateNetworkMTU(Nic.MTU(), (uint)pkt.NetworkHeader().Slice().Length, out uint networkMTU) is { } err)
        {
            stats.OutgoingPacketErrors.Increment();
            return err;
        }
        if (Ipv6.PacketMustBeFragmented(pkt, networkMTU))
        {
            if (pkt.NetworkPacketInfo.IsForwardedPacket)
            {
                return ErrMessageTooLong.Instance;
            }
            Error? ferr = WriteFragments(r, networkMTU, pkt, protocol, out int sent, out int remain);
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
        if (!pkt.Data().PullUp(H.IPv6MinimumSize, out Span<byte> h))
        {
            return ErrMalformedHeader.Instance;
        }
        IPv6View ipH = h;
        int pktSize = pkt.Data().Size();
        ipH.SetPayloadLength((ushort)(pktSize - H.IPv6MinimumSize));
        if (ipH.SourceAddress() == H.IPv6Any)
        {
            ipH.SetSourceAddress(r.LocalAddress());
        }
        if (!HeaderParse.IPv6(pkt, out TransportProtocolNumber proto, out _, out _, out _) ||
            !((IPv6View)pkt.NetworkHeader().Slice()).IsValid(pktSize))
        {
            return ErrMalformedHeader.Instance;
        }
        return WritePacketInner(r, pkt, proto, headerIncluded: true);
    }

    // forwardUnicastPacket forwards pkt to its final destination.
    private ForwardingError? ForwardUnicastPacket(PacketBuffer pkt)
    {
        IPv6View h = pkt.NetworkHeader().Slice();
        if (Ipv6.ValidateAddressesForForwarding(h) is { } verr)
        {
            return verr;
        }
        if (h.HopLimit() <= 1)
        {
            ReplyToPacketError(IcmpReason.HopLimitExceeded, pkt, local: false);
            return ErrTTLExceeded.Instance;
        }
        StackT stk = Proto.Stack;
        Address dstAddr = h.DestinationAddress();
        if (ProcessExtensionHeaders(pkt, forwarding: true))
        {
            return ErrParameterProblem.Instance;
        }
        h = pkt.NetworkHeader().Slice();
        Error? err = stk.FindRouteFlow(new RouteFlow { Mark = pkt.Mark, InputNIC = pkt.NICID, Source = h.SourceAddress() }, 0, default, dstAddr, Ipv6.ProtocolNumber, false, out StackRoute? r);
        switch (err)
        {
            case null:
                break;
            case ErrNetworkUnreachable:
            case ErrBadLocalAddress:
            case Gvx.Tcpip.ErrHostUnreachable:
                ReplyToPacketError(IcmpReason.NetUnreachable, pkt, local: false);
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
            return ForwardPacketWithRoute(r!, pkt);
        }
        finally
        {
            r!.Release();
        }
    }

    // forwardPacketWithRoute emits pkt on route. This endpoint received pkt.
    private ForwardingError? ForwardPacketWithRoute(StackRoute route, PacketBuffer pkt)
    {
        StackT stk = Proto.Stack;
        string inNicName = stk.FindNICNameFromID(Nic.ID());
        string outNicName = stk.FindNICNameFromID(route.NICID());
        if (!stk.IPTables().CheckForward(pkt, inNicName, outNicName))
        {
            Stats_.IP.IPTablesForwardDropped.Increment();
            return null;
        }
        if (stk.NFTables() is { } nft && stk.IsNFTablesConfigured() && !nft.CheckForward(pkt, route, route.OutgoingNIC(), Gvx.Tcpip.Stack.AddressFamily.IP6))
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
                if (input.Metered())
                {
                    AdmitForwarded(input, route, newPkt);
                    return null;
                }
                input.Forwarded(newPkt);
            }
            return WriteForwardedPacket(route, pkt, newPkt);
        }
        finally
        {
            newPkt.DecRef();
        }
    }

    // The metered forwarding path; separate so that its closure is not
    // allocated on the ordinary path.
    private void AdmitForwarded(NATPacketInput input, StackRoute route, PacketBuffer newPkt)
    {
        route.Acquire();
        input.AdmitWithRelease(newPkt, p =>
        {
            input.Forwarded(p);
            HandleForwardingError(WriteForwardedPacket(route, null, p));
        }, route.Release);
    }

    private ForwardingError? WriteForwardedPacket(StackRoute route, PacketBuffer? original, PacketBuffer newPkt)
    {
        IPv6View newHdr = newPkt.NetworkHeader().Slice();
        byte hopLimit = newHdr.HopLimit();
        newHdr.SetHopLimit((byte)(hopLimit - 1));
        if (route.RequiresTXTransportChecksum())
        {
            newPkt.CalculateTransportChecksum();
        }
        if (!Proto.GetEndpointForNIC(route.NICID(), out Endpoint? forwardToEp))
        {
            return ErrUnknownOutputEndpoint.Instance;
        }
        switch (forwardToEp!.WritePacketInner(route, newPkt, newPkt.TransportProtocolNumber, headerIncluded: true))
        {
            case null:
                return null;
            case ErrMessageTooLong:
                if (original is null)
                {
                    ((IPv6View)newPkt.NetworkHeader().Slice()).SetHopLimit(hopLimit);
                    original = newPkt;
                }
                Proto.ReturnError(IcmpReason.PacketTooBig, original, deliveredLocally: false);
                return Internal.Ip.ErrMessageTooLong.Instance;
            case ErrNoBufferSpace:
                return ErrOutgoingDeviceNoBufferSpace.Instance;
            case { } err:
                return new ErrOther(err);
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
        if (!Ipv6.CheckV4Mapped(pkt.NetworkHeader().Slice(), ref stats))
        {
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
        IPv6View h = pkt.NetworkHeader().Slice();
        if (!Proto.Options.AllowExternalLoopbackTraffic)
        {
            if (H.IsV6LoopbackAddress(h.SourceAddress()))
            {
                stats.InvalidSourceAddressesReceived.Increment();
                return false;
            }
            if (H.IsV6LoopbackAddress(h.DestinationAddress()))
            {
                stats.InvalidDestinationAddressesReceived.Increment();
                return false;
            }
        }
        StackT stk = Proto.Stack;
        if (stk.HandleLocal())
        {
            if (AcquireAssignedAddress(h.SourceAddress(), Nic.Promiscuous(), PrimaryEndpointBehavior.CanBePrimaryEndpoint, readOnly: true) is not null)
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
        if (stk.NFTables() is { } nft && stk.IsNFTablesConfigured() && !nft.CheckPrerouting(pkt, null, Gvx.Tcpip.Stack.AddressFamily.IP6))
        {
            // nftables is telling us to drop the packet.
            return false;
        }
        return true;
    }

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
            if (!Ipv6.CheckV4Mapped(pkt.NetworkHeader().Slice(), ref stats))
            {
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
        IPv6View h = pkt.NetworkHeader().Slice();
        if (Ipv6.ValidateAddressesForForwarding(h) is { } verr)
        {
            return verr;
        }
        var routeKey = new UnicastSourceAndMulticastDestination(h.SourceAddress(), h.DestinationAddress());
        if (ProcessExtensionHeaders(pkt, forwarding: true))
        {
            return ErrParameterProblem.Instance;
        }
        if (!Proto.MulticastRouteTable.GetRouteOrInsertPending(routeKey, pkt, out GetRouteResult result))
        {
            return ErrNoMulticastPendingQueueBufferSpace.Instance;
        }
        switch (result.GetRouteResultState)
        {
            case GetRouteResultState.InstalledRouteFound:
                return ForwardValidatedMulticastPacket(pkt, result.InstalledRoute!);
            case GetRouteResultState.NoRouteFoundAndPendingInserted:
                Proto.MulticastForwardingDisp()?.OnMissingRoute(new MulticastPacketContext(routeKey, Nic.ID()));
                break;
            case GetRouteResultState.PacketQueuedInPendingRoute:
                break;
            default:
                throw new InvalidOperationException($"unexpected GetRouteResultState: {result.GetRouteResultState}");
        }
        return Internal.Ip.ErrHostUnreachable.Instance;
    }

    // forwardValidatedMulticastPacket forwards pkt using installedRoute.
    internal ForwardingError? ForwardValidatedMulticastPacket(PacketBuffer pkt, InstalledRoute installedRoute)
    {
        if (Nic.ID() != installedRoute.MulticastRoute.ExpectedInputInterface)
        {
            IPv6View h = pkt.NetworkHeader().Slice();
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
        IPv6View h = pkt.NetworkHeader().Slice();
        if (outgoingInterface.MinTTL > h.HopLimit())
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
            return ForwardPacketWithRoute(route, pkt);
        }
        finally
        {
            route.Release();
        }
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
                stats.Forwarding.ExtensionHeaderProblem.Increment();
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

    private void HandleValidatedPacket(PacketBuffer pkt, string inNICName)
    {
        pkt.NICID = Nic.ID();
        IPv6View h = pkt.NetworkHeader().Slice();
        _dispatcher.DeliverRawPacket((TransportProtocolNumber)h.NextHeader(), pkt);
        h = pkt.NetworkHeader().Slice();

        ref MultiCounterIPStats stats = ref Stats_.IP;
        stats.ValidPacketsReceived.Increment();
        Address srcAddr = h.SourceAddress();
        Address dstAddr = h.DestinationAddress();
        if (H.IsV6MulticastAddress(srcAddr))
        {
            stats.InvalidSourceAddressesReceived.Increment();
            return;
        }
        if (H.IsV6MulticastAddress(dstAddr))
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
        if (AcquireAssignedAddress(dstAddr, Nic.Promiscuous(), PrimaryEndpointBehavior.CanBePrimaryEndpoint, readOnly: true) is not null)
        {
            DeliverPacketLocally(pkt, inNICName);
        }
        else if (OwnerOfOtherNICAddress(dstAddr) is not null)
        {
            DeliverForOtherNIC(pkt);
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

    // ownerOfOtherNICAddress (local_delivery_xplat.go) returns the endpoint of
    // another NIC that owns addr. A link-local address belongs to its link.
    private Endpoint? OwnerOfOtherNICAddress(Address addr) =>
        H.IsV6LinkLocalUnicastAddress(addr) ? null : Proto.FindEndpointWithAddress(addr);

    // deliverForOtherNIC (local_delivery_xplat.go) delivers a packet for an
    // address of another NIC on the receiving interface, as Linux does.
    private void DeliverForOtherNIC(PacketBuffer pkt) => DeliverPacketLocally(pkt, Nic.Name());

    private void DeliverPacketLocally(PacketBuffer pkt, string inNICName)
    {
        StackT stk = Proto.Stack;
        if (!stk.IPTables().CheckInput(pkt, inNICName))
        {
            Stats_.IP.IPTablesInputDropped.Increment();
            return;
        }
        if (stk.NFTables() is { } nft && stk.IsNFTablesConfigured() && !nft.CheckInput(pkt, null, Gvx.Tcpip.Stack.AddressFamily.IP6))
        {
            // nftables is telling us to drop the packet.
            return;
        }
        _ = ProcessExtensionHeaders(pkt, forwarding: false);
    }

    // processExtensionHeaders processes the extension headers of pkt. It
    // returns true when processing failed or the packet must be dropped; Go
    // returns an error whose text nothing observes.
    private bool ProcessExtensionHeaders(PacketBuffer pkt, bool forwarding)
    {
        IPv6View h = pkt.NetworkHeader().Slice();
        if (h.PayloadLength() == 0 && h.NextHeader() == (byte)IPv6ExtensionHeaderIdentifier.IPv6HopByHopOptionsExtHdrIdentifier)
        {
            // Jumbograms are unsupported (RFC 2675 section 3).
            Stats_.IP.MalformedPacketsReceived.Increment();
            ReplyToPacketError(IcmpReason.ParameterProblem(ICMPv6Code.ICMPv6ErroneousHeader, H.IPv6PayloadLenOffset), pkt, local: !forwarding);
            return true;
        }

        // The iterator walks the bytes after the fixed header: the extension
        // headers, the transport header, and the data. Go joins views into a
        // buffer; a packet in one view is read in place.
        var nextHdr = (IPv6ExtensionHeaderIdentifier)h.NextHeader();
        IPv6PayloadIterator it;
        if (pkt.TryContiguousFrom(HeaderType.NetworkHeader, H.IPv6MinimumSize, out ReadOnlyMemory<byte> rest))
        {
            it = H.MakeIPv6PayloadIterator(nextHdr, rest);
        }
        else
        {
            View? v = pkt.NetworkHeader().View();
            v?.TrimFront(H.IPv6MinimumSize);
            Gvx.Buffer buf = Gvx.Buffer.MakeWithView(v);
            buf.Append(pkt.TransportHeader().View());
            Gvx.Buffer dataBuf = pkt.Data().ToBuffer();
            buf.Merge(ref dataBuf);
            it = H.MakeIPv6PayloadIterator(nextHdr, buf);
        }

        // Fragment processing can replace the packet with the reassembled one,
        // so this method works on a clone it owns.
        PacketBuffer processingPkt = pkt.Clone();
        try
        {
            bool hasFragmentHeader = false;
            IPv6RouterAlertOption? routerAlert = null;
            while (true)
            {
                if (ProcessExtensionHeader(ref it, ref processingPkt, pkt, ref routerAlert, ref hasFragmentHeader, forwarding, out bool failed))
                {
                    return failed;
                }
            }
        }
        finally
        {
            processingPkt.DecRef();
            it.Release();
        }
    }

    // processExtensionHeader processes the next header. It returns true when
    // processing is done; failed reports an error.
    private bool ProcessExtensionHeader(ref IPv6PayloadIterator it, ref PacketBuffer pkt, PacketBuffer origPkt, ref IPv6RouterAlertOption? routerAlert, ref bool hasFragmentHeader, bool forwarding, out bool failed)
    {
        failed = false;
        IPv6View h = origPkt.NetworkHeader().Slice();
        Address dstAddr = h.DestinationAddress();
        uint previousHeaderStart = it.HeaderOffset();
        if (it.Next(out IPv6PayloadHeader? extHdr, out bool done) is not null)
        {
            Stats_.IP.MalformedPacketsReceived.Increment();
            failed = true;
            return true;
        }
        if (done)
        {
            return true;
        }
        try
        {
            if (forwarding && extHdr is not IPv6HopByHopOptionsExtHdr)
            {
                return true;
            }
            switch (extHdr)
            {
                case IPv6HopByHopOptionsExtHdr hbh:
                    if (ProcessIPv6HopByHopOptionsExtHdr(hbh, ref it, pkt, dstAddr, ref routerAlert, previousHeaderStart, forwarding))
                    {
                        failed = true;
                        return true;
                    }
                    break;
                case IPv6RoutingExtHdr routing:
                    if (ProcessIPv6RoutingExtHeader(routing, ref it, pkt))
                    {
                        failed = true;
                        return true;
                    }
                    break;
                case IPv6FragmentExtHdr frag:
                    hasFragmentHeader = true;
                    if (frag.IsAtomic())
                    {
                        return false;
                    }
                    if (ProcessFragmentExtHdr(frag, ref it, ref pkt, origPkt))
                    {
                        failed = true;
                        return true;
                    }
                    break;
                case IPv6DestinationOptionsExtHdr dest:
                    if (ProcessIPv6DestinationOptionsExtHdr(dest, ref it, pkt, dstAddr))
                    {
                        failed = true;
                        return true;
                    }
                    break;
                case IPv6RawPayloadHeader raw:
                    if (ProcessIPv6RawPayloadHeader(raw, pkt, routerAlert, previousHeaderStart, hasFragmentHeader))
                    {
                        failed = true;
                        return true;
                    }
                    break;
                case IPv6ExperimentExtHdr:
                    break;
                default:
                    throw new InvalidOperationException($"unrecognized type from it.Next() = {extHdr?.GetType().Name}");
            }
            return false;
        }
        finally
        {
            extHdr?.Release();
        }
    }

    private bool ProcessIPv6RawPayloadHeader(IPv6RawPayloadHeader extHdr, PacketBuffer pkt, IPv6RouterAlertOption? routerAlert, uint previousHeaderStart, bool hasFragmentHeader)
    {
        ref MultiCounterIPStats stats = ref Stats_.IP;
        // Consume all the data except the unparsed rest, and the transport
        // header of an unfragmented packet.
        int trim = pkt.Data().Size() - extHdr.Buf.Length;
        trim += pkt.TransportHeader().Slice().Length;
        if (!pkt.Data().Consume(trim, out _))
        {
            stats.MalformedPacketsReceived.Increment();
            return true;
        }
        var proto = (TransportProtocolNumber)extHdr.Identifier;
        if (pkt.TransportHeader().Slice().Length == 0)
        {
            Proto.ParseTransport(pkt, proto);
        }
        stats.PacketsDelivered.Increment();
        if (proto == H.ICMPv6ProtocolNumber)
        {
            if (pkt.NATInput() is { } icmpInput && icmpInput.Metered())
            {
                AdmitICMP(icmpInput, pkt, hasFragmentHeader, routerAlert);
                return false;
            }
            HandleICMP(pkt, hasFragmentHeader, routerAlert);
            return false;
        }
        if (pkt.NATInput() is { } input && input.Metered())
        {
            DeliverNATLocal(proto, pkt, previousHeaderStart);
            return false;
        }
        return LocalTransportDisposition(pkt, previousHeaderStart, _dispatcher.DeliverTransportPacket(proto, pkt));
    }

    // The metered local delivery paths; separate so that their closures are
    // not allocated on the ordinary path.
    private void AdmitICMP(NATPacketInput input, PacketBuffer pkt, bool hasFragmentHeader, IPv6RouterAlertOption? routerAlert) =>
        input.Admit(pkt, p => HandleICMP(p, hasFragmentHeader, routerAlert));

    private void DeliverNATLocal(TransportProtocolNumber proto, PacketBuffer pkt, uint previousHeaderStart) =>
        NATPacketInput.DeliverNATLocalTransportPacket(_dispatcher, proto, pkt, new LocalDone(this, previousHeaderStart));

    // The done of a metered local delivery (localTransportDisposition).
    private readonly struct LocalDone(Endpoint e, uint previousHeaderStart) : INATLocalDone
    {
        public void Done(PacketBuffer pkt, TransportPacketDisposition res) => e.LocalTransportDisposition(pkt, previousHeaderStart, res);
    }

    private bool LocalTransportDisposition(PacketBuffer pkt, uint previousHeaderStart, TransportPacketDisposition res)
    {
        switch (res)
        {
            case TransportPacketDisposition.TransportPacketHandled:
                return false;
            case TransportPacketDisposition.TransportPacketDestinationPortUnreachable:
                Proto.ReturnError(IcmpReason.PortUnreachable, pkt, deliveredLocally: true);
                return true;
            case TransportPacketDisposition.TransportPacketProtocolUnreachable:
            {
                // RFC 8200 section 4: an unknown protocol is an unrecognized
                // Next Header value.
                uint prevHdrIDOffset = H.IPv6NextHeaderOffset;
                if (previousHeaderStart != 0)
                {
                    prevHdrIDOffset = previousHeaderStart;
                }
                Proto.ReturnError(IcmpReason.ParameterProblem(ICMPv6Code.ICMPv6UnknownHeader, prevHdrIDOffset), pkt, deliveredLocally: true);
                return true;
            }
            default:
                throw new InvalidOperationException($"unrecognized result from DeliverTransportPacket = {(long)res}");
        }
    }

    // replyToPacketError sends an ICMP error before transport dispatch.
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

    private bool ProcessIPv6RoutingExtHeader(IPv6RoutingExtHdr extHdr, ref IPv6PayloadIterator it, PacketBuffer pkt)
    {
        // RFC 8200 section 4.4: no routing type is supported, so only a
        // header with zero segments left is skipped.
        if (extHdr.SegmentsLeft() == 0)
        {
            return false;
        }
        ReplyToPacketError(IcmpReason.ParameterProblem(ICMPv6Code.ICMPv6ErroneousHeader, it.ParseOffset()), pkt, local: true);
        return true;
    }

    private bool ProcessIPv6DestinationOptionsExtHdr(IPv6DestinationOptionsExtHdr extHdr, ref IPv6PayloadIterator it, PacketBuffer pkt, Address dstAddr)
    {
        IPv6OptionsExtHdrOptionsIterator optsIt = extHdr.Iter();
        while (true)
        {
            if (optsIt.Next(out IPv6ExtHdrOption? opt, out bool done) is not null)
            {
                Stats_.IP.MalformedPacketsReceived.Increment();
                return true;
            }
            if (done)
            {
                break;
            }
            switch (opt!.UnknownAction())
            {
                case IPv6OptionUnknownAction.IPv6OptionUnknownActionSkip:
                    break;
                case IPv6OptionUnknownAction.IPv6OptionUnknownActionDiscard:
                    return true;
                case IPv6OptionUnknownAction.IPv6OptionUnknownActionDiscardSendICMPNoMulticastDest:
                case IPv6OptionUnknownAction.IPv6OptionUnknownActionDiscardSendICMP:
                    if (opt.UnknownAction() == IPv6OptionUnknownAction.IPv6OptionUnknownActionDiscardSendICMPNoMulticastDest && H.IsV6MulticastAddress(dstAddr))
                    {
                        return true;
                    }
                    ReplyToPacketError(IcmpReason.ParameterProblem(ICMPv6Code.ICMPv6UnknownOption, it.ParseOffset() + optsIt.OptionOffset(), respondToMulticast: true), pkt, local: true);
                    return true;
                default:
                    throw new InvalidOperationException($"unrecognized action for an unrecognized Destination extension header option = {opt}");
            }
        }
        return false;
    }

    private bool ProcessIPv6HopByHopOptionsExtHdr(IPv6HopByHopOptionsExtHdr extHdr, ref IPv6PayloadIterator it, PacketBuffer pkt, Address dstAddr, ref IPv6RouterAlertOption? routerAlert, uint previousHeaderStart, bool forwarding)
    {
        ref MultiCounterIPStats stats = ref Stats_.IP;
        // RFC 8200 section 4.1: Hop-by-Hop must follow the fixed header.
        if (previousHeaderStart != 0)
        {
            ReplyToPacketError(IcmpReason.ParameterProblem(ICMPv6Code.ICMPv6UnknownHeader, previousHeaderStart), pkt, local: !forwarding);
            return true;
        }
        IPv6OptionsExtHdrOptionsIterator optsIt = extHdr.Iter();
        while (true)
        {
            if (optsIt.Next(out IPv6ExtHdrOption? opt, out bool done) is not null)
            {
                stats.MalformedPacketsReceived.Increment();
                return true;
            }
            if (done)
            {
                break;
            }
            if (opt is IPv6RouterAlertOption ra)
            {
                if (routerAlert is not null)
                {
                    // RFC 2711 section 3: at most one Router Alert option.
                    stats.MalformedPacketsReceived.Increment();
                    return true;
                }
                routerAlert = ra;
                stats.OptionRouterAlertReceived.Increment();
                continue;
            }
            switch (opt!.UnknownAction())
            {
                case IPv6OptionUnknownAction.IPv6OptionUnknownActionSkip:
                    break;
                case IPv6OptionUnknownAction.IPv6OptionUnknownActionDiscard:
                    return true;
                case IPv6OptionUnknownAction.IPv6OptionUnknownActionDiscardSendICMPNoMulticastDest:
                case IPv6OptionUnknownAction.IPv6OptionUnknownActionDiscardSendICMP:
                    if (opt.UnknownAction() == IPv6OptionUnknownAction.IPv6OptionUnknownActionDiscardSendICMPNoMulticastDest && H.IsV6MulticastAddress(dstAddr))
                    {
                        return true;
                    }
                    ReplyToPacketError(IcmpReason.ParameterProblem(ICMPv6Code.ICMPv6UnknownOption, it.ParseOffset() + optsIt.OptionOffset(), respondToMulticast: true), pkt, local: !forwarding);
                    return true;
                default:
                    throw new InvalidOperationException($"unrecognized action for an unrecognized Hop By Hop extension header option = {opt}");
            }
        }
        return false;
    }

    private bool ProcessFragmentExtHdr(IPv6FragmentExtHdr extHdr, ref IPv6PayloadIterator it, ref PacketBuffer pkt, PacketBuffer origPkt)
    {
        ref MultiCounterIPStats stats = ref Stats_.IP;
        uint fragmentFieldOffset = it.ParseOffset();

        // The first fragment keeps the iterator to check that it holds the
        // upper layer header.
        IPv6RawPayloadHeader rawPayload = it.AsRawHeader(extHdr.FragmentOffset() != 0);
        try
        {
            if (extHdr.FragmentOffset() == 0)
            {
                IPv6PayloadHeader? lastHdr = null;
                while (true)
                {
                    if (it.Next(out IPv6PayloadHeader? next, out bool done) is not null)
                    {
                        stats.MalformedPacketsReceived.Increment();
                        stats.MalformedFragmentsReceived.Increment();
                        return true;
                    }
                    if (done)
                    {
                        break;
                    }
                    next!.Release();
                    lastHdr = next;
                }
                if (lastHdr is not IPv6RawPayloadHeader)
                {
                    stats.MalformedPacketsReceived.Increment();
                    stats.MalformedFragmentsReceived.Increment();
                    return true;
                }
            }

            int fragmentPayloadLen = rawPayload.Buf.Length;
            if (fragmentPayloadLen == 0)
            {
                stats.MalformedPacketsReceived.Increment();
                stats.MalformedFragmentsReceived.Increment();
                return true;
            }
            if (extHdr.More() && fragmentPayloadLen % H.IPv6FragmentExtHdrFragmentOffsetBytesPerUnit != 0)
            {
                stats.MalformedPacketsReceived.Increment();
                stats.MalformedFragmentsReceived.Increment();
                ReplyToPacketError(IcmpReason.ParameterProblem(ICMPv6Code.ICMPv6ErroneousHeader, H.IPv6PayloadLenOffset), pkt, local: true);
                return true;
            }
            ushort start = (ushort)(extHdr.FragmentOffset() * H.IPv6FragmentExtHdrFragmentOffsetBytesPerUnit);
            int lengthAfterReassembly = start + fragmentPayloadLen;
            if (lengthAfterReassembly > H.IPv6MaximumPayloadSize)
            {
                stats.MalformedPacketsReceived.Increment();
                stats.MalformedFragmentsReceived.Increment();
                ReplyToPacketError(IcmpReason.ParameterProblem(ICMPv6Code.ICMPv6ErroneousHeader, fragmentFieldOffset), pkt, local: true);
                return true;
            }

            IPv6View h = origPkt.NetworkHeader().Slice();
            // IPv6 ignores the protocol in the ID (RFC 8200 section 4.5).
            var id = new FragmentID(h.SourceAddress(), h.DestinationAddress(), extHdr.ID(), 0);
            Gvx.Errors.GoError? err = Proto.Fragmentation.ProcessOnIngress(id, start, (ushort)(start + (ushort)fragmentPayloadLen - 1), extHdr.More(),
                (byte)rawPayload.Identifier, pkt, out PacketBuffer? resPkt, out byte proto, out bool ready);
            if (err is not null)
            {
                stats.MalformedPacketsReceived.Increment();
                stats.MalformedFragmentsReceived.Increment();
                return true;
            }
            if (ready)
            {
                if (resPkt!.NATInput().Stale())
                {
                    // The fragment attachment changed during reassembly.
                    resPkt!.DecRef();
                    return true;
                }
                // The reassembled payload may hold more extension headers
                // (RFC 8200 section 4.5).
                it.Release();
                // Go copies the data into a new buffer. Joining the views in
                // place gives the iterator one span without a copy per packet.
                PacketData resData = resPkt!.Data();
                if (resData.PullUp(resData.Size(), out _) && resPkt.TryContiguousData(out ReadOnlyMemory<byte> data))
                {
                    it = H.MakeIPv6PayloadIterator((IPv6ExtensionHeaderIdentifier)proto, data);
                }
                else
                {
                    it = H.MakeIPv6PayloadIterator((IPv6ExtensionHeaderIdentifier)proto, resData.ToBuffer());
                }
                pkt.DecRef();
                pkt = resPkt;
            }
            return false;
        }
        finally
        {
            rawPayload.Release();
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
    }

    public Error? AddAndAcquirePermanentAddress(AddressWithPrefix addr, AddressProperties properties, out IAddressEndpoint? ep)
    {
        lock (Mu)
        {
            // Registering the dispatcher after adding the address skips the
            // tentative state when DAD is disabled.
            IAddressDispatcher? addrDisp = properties.Disp;
            properties.Disp = null;
            Error? err = AddAndAcquirePermanentAddressLocked(addr, properties, out ep);
            if (addrDisp is not null && err is null)
            {
                ep!.RegisterDispatcher(addrDisp);
            }
            return err;
        }
    }

    // addAndAcquirePermanentAddressLocked adds addr, joins its
    // solicited-node group, and starts DAD.
    internal Error? AddAndAcquirePermanentAddressLocked(AddressWithPrefix addr, AddressProperties properties, out IAddressEndpoint? ep)
    {
        if (_addressableEndpointState.AddAndAcquireAddress(addr, properties, AddressKind.PermanentTentative, out IAddressEndpoint? addressEndpoint) is { } err)
        {
            ep = null;
            return err;
        }
        if (!H.IsV6UnicastAddress(addr.Address))
        {
            ep = addressEndpoint;
            return null;
        }
        if (Enabled())
        {
            if (_ndp.StartDuplicateAddressDetection(addr.Address, addressEndpoint!) is { } derr)
            {
                ep = null;
                return derr;
            }
        }
        Address snmc = H.SolicitedNodeAddr(addr.Address);
        if (JoinGroupLocked(snmc) is { } jerr)
        {
            throw new InvalidOperationException($"e.joinGroupLocked({snmc}): {jerr}");
        }
        ep = addressEndpoint;
        return null;
    }

    public Error? RemovePermanentAddress(Address addr)
    {
        lock (Mu)
        {
            IAddressEndpoint? addressEndpoint = GetAddressRLocked(addr);
            if (addressEndpoint is null || !addressEndpoint.GetKind().IsPermanent())
            {
                return ErrBadLocalAddress.Instance;
            }
            return RemovePermanentEndpointLocked(addressEndpoint, allowSLAACInvalidation: true, AddressRemovalReason.AddressRemovalManualAction, DADAborted.Instance);
        }
    }

    private Error? RemovePermanentEndpointLocked(IAddressEndpoint addressEndpoint, bool allowSLAACInvalidation, AddressRemovalReason reason, DADResult dadResult)
    {
        AddressWithPrefix addr = addressEndpoint.AddressWithPrefix();
        if (addressEndpoint.ConfigType() == AddressConfigType.AddressConfigSlaac)
        {
            if (addressEndpoint.Temporary())
            {
                _ndp.CleanupTempSLAACAddrResourcesAndNotify(addr);
            }
            else
            {
                _ndp.CleanupSLAACAddrResourcesAndNotify(addr, allowSLAACInvalidation);
            }
        }
        return RemovePermanentEndpointInnerLocked(addressEndpoint, reason, dadResult);
    }

    // removePermanentEndpointInnerLocked removes the address without
    // cleaning up its SLAAC state.
    internal Error? RemovePermanentEndpointInnerLocked(IAddressEndpoint addressEndpoint, AddressRemovalReason reason, DADResult dadResult)
    {
        AddressWithPrefix addr = addressEndpoint.AddressWithPrefix();
        _ndp.StopDuplicateAddressDetection(addr.Address, dadResult);
        if (_addressableEndpointState.RemovePermanentEndpoint(addressEndpoint, reason) is { } err)
        {
            return err;
        }
        Address snmc = H.SolicitedNodeAddr(addr.Address);
        Error? lerr = LeaveGroupLocked(snmc);
        return lerr is ErrBadLocalAddress ? null : lerr;
    }

    internal bool HasPermanentAddressRLocked(Address addr) => GetAddressRLocked(addr) is { } ep && ep.GetKind().IsPermanent();

    private IAddressEndpoint? GetAddressRLocked(Address localAddr) => _addressableEndpointState.GetAddress(localAddr);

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
            return _addressableEndpointState.AcquireAssignedAddress(localAddr, allowTemp, tempPEB, readOnly);
        }
    }

    public IAddressEndpoint? AcquireOutgoingPrimaryAddress(Address remoteAddr, Address srcHint, bool allowExpired)
    {
        lock (Mu)
        {
            return AcquireOutgoingPrimaryAddressRLocked(remoteAddr, srcHint, allowExpired);
        }
    }

    // getLinkLocalAddressRLocked returns an assigned link-local address from
    // the primary list, if any.
    internal Address GetLinkLocalAddressRLocked()
    {
        Address linkLocalAddr = default;
        _addressableEndpointState.ForEachPrimaryEndpoint(addressEndpoint =>
        {
            if (addressEndpoint.IsAssigned(false))
            {
                Address addr = addressEndpoint.AddressWithPrefix().Address;
                if (H.IsV6LinkLocalUnicastAddress(addr))
                {
                    linkLocalAddr = addr;
                    return false;
                }
            }
            return true;
        });
        return linkLocalAddr;
    }

    // A candidate for Source Address Selection (RFC 6724 section 5).
    private readonly record struct AddrCandidate(IAddressEndpoint AddressEndpoint, Address Addr, IPv6AddressScope Scope, byte Label, byte MatchingPrefix);

    // acquireOutgoingPrimaryAddressRLocked selects a source address for
    // remoteAddr with rules 1, 2, 3, 6, 7, and 8 of RFC 6724 section 5.
    private IAddressEndpoint? AcquireOutgoingPrimaryAddressRLocked(Address remoteAddr, Address srcHint, bool allowExpired)
    {
        if (remoteAddr.BitLen() == 0)
        {
            return _addressableEndpointState.AcquireOutgoingPrimaryAddress(remoteAddr, srcHint, allowExpired);
        }
        var cs = new List<AddrCandidate>();
        _addressableEndpointState.ForEachPrimaryEndpoint(addressEndpoint =>
        {
            if (!addressEndpoint.IsAssigned(allowExpired))
            {
                return true;
            }
            Address addr = addressEndpoint.AddressWithPrefix().Address;
            if (H.ScopeForIPv6Address(addr, out IPv6AddressScope scope) is { } err)
            {
                throw new InvalidOperationException($"header.ScopeForIPv6Address({addr}): {err}");
            }
            cs.Add(new AddrCandidate(addressEndpoint, addr, scope, Ipv6.GetLabel(addr), remoteAddr.MatchingPrefix(addr)));
            return true;
        });
        if (H.ScopeForIPv6Address(remoteAddr, out IPv6AddressScope remoteScope) is { } rerr)
        {
            throw new InvalidOperationException($"header.ScopeForIPv6Address({remoteAddr}): {rerr}");
        }
        byte remoteLabel = Ipv6.GetLabel(remoteAddr);
        GoSort.SliceByIndex(cs, (i, j) =>
        {
            AddrCandidate sa = cs[i];
            AddrCandidate sb = cs[j];
            if (sa.Addr == remoteAddr)
            {
                return true;
            }
            if (sb.Addr == remoteAddr)
            {
                return false;
            }
            if (sa.Scope < sb.Scope)
            {
                return sa.Scope >= remoteScope;
            }
            else if (sb.Scope < sa.Scope)
            {
                return sb.Scope < remoteScope;
            }
            bool saDep = sa.AddressEndpoint.Deprecated();
            bool sbDep = sb.AddressEndpoint.Deprecated();
            if (saDep != sbDep)
            {
                return sbDep;
            }
            bool saLabel = sa.Label == remoteLabel;
            bool sbLabel = sb.Label == remoteLabel;
            if (saLabel != sbLabel)
            {
                return saLabel;
            }
            bool saTemp = sa.AddressEndpoint.Temporary();
            bool sbTemp = sb.AddressEndpoint.Temporary();
            if (saTemp != sbTemp)
            {
                return saTemp;
            }
            if (sa.MatchingPrefix > sb.MatchingPrefix)
            {
                return true;
            }
            if (sb.MatchingPrefix > sa.MatchingPrefix)
            {
                return false;
            }
            return i < j;
        });
        foreach (AddrCandidate c in cs)
        {
            if (c.AddressEndpoint.TryIncRef())
            {
                return c.AddressEndpoint;
            }
        }
        return null;
    }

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

    public Error? JoinGroup(Address addr)
    {
        lock (Mu)
        {
            return JoinGroupLocked(addr);
        }
    }

    private Error? JoinGroupLocked(Address addr)
    {
        if (!H.IsV6MulticastAddress(addr))
        {
            return ErrBadAddress.Instance;
        }
        _mld.JoinGroup(addr);
        return null;
    }

    public Error? LeaveGroup(Address addr)
    {
        lock (Mu)
        {
            return LeaveGroupLocked(addr);
        }
    }

    private Error? LeaveGroupLocked(Address addr) => _mld.LeaveGroup(addr);

    public bool IsInGroup(Address addr)
    {
        lock (Mu)
        {
            return _mld.IsInGroup(addr);
        }
    }

    public INetworkEndpointStats Stats() => Stats_.LocalStats;
}

/// <summary>The IPv6 protocol of a stack (ipv6.protocol).</summary>
internal sealed partial class Protocol : IMulticastForwardingNetworkProtocol, IRejectIPv6WithHandler, ITimeoutHandler
{
    internal readonly StackT Stack;
    internal readonly Options Options;
    internal readonly Lock _mu = new();
    internal readonly Dictionary<NICID, Endpoint> _eps = [];
    internal readonly HashSet<ICMPv6Type> _icmpRateLimitedTypes = [];
    internal IMulticastForwardingEventDispatcher? _multicastForwardingDisp;
    internal Uint32 _defaultTTL;
    internal readonly Fragmentation Fragmentation;
    internal readonly RouteTable MulticastRouteTable = new();

    internal Protocol(StackT s, Options opts)
    {
        Stack = s;
        Options = opts;
        Fragmentation = Fragmentation.NewFragmentation(H.IPv6FragmentExtHdrFragmentOffsetBytesPerUnit, Fragmentation.HighFragThreshold, Fragmentation.LowFragThreshold, Ipv6.ReassembleTimeout, s.Clock(), this);
        SetDefaultTTL(Ipv6.DefaultTTL);
        // Linux defaults: rate limit ICMPv6 errors except Packet Too Big.
        for (int i = 0; i < (int)ICMPv6Type.ICMPv6EchoRequest; i++)
        {
            if (i != (int)ICMPv6Type.ICMPv6PacketTooBig)
            {
                _icmpRateLimitedTypes.Add((ICMPv6Type)i);
            }
        }
        if (MulticastRouteTable.Init(RouteTable.DefaultConfig(s.Clock())) is { } err)
        {
            throw new InvalidOperationException($"p.multicastRouteTable.Init(_): {err}");
        }
    }

    public NetworkProtocolNumber Number() => Ipv6.ProtocolNumber;

    public (Address Src, Address Dst) ParseAddresses(ReadOnlySpan<byte> v)
    {
        IPv6View h = System.Runtime.InteropServices.MemoryMarshal.CreateSpan(ref System.Runtime.InteropServices.MemoryMarshal.GetReference(v), v.Length);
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

    private static Error? ValidateUnicastSourceAndMulticastDestination(UnicastSourceAndMulticastDestination addresses)
    {
        if (!H.IsV6UnicastAddress(addresses.Source) || H.IsV6LinkLocalUnicastAddress(addresses.Source))
        {
            return ErrBadAddress.Instance;
        }
        if (!H.IsV6MulticastAddress(addresses.Destination) || H.IsV6LinkLocalMulticastAddress(addresses.Destination))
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

    // parseAndValidate parses the packet, including its transport header.
    internal bool ParseAndValidate(PacketBuffer pkt)
    {
        if (!Parse(pkt, out TransportProtocolNumber transProtoNum, out bool hasTransportHdr))
        {
            return false;
        }
        IPv6View h = pkt.NetworkHeader().Slice();
        if (!h.IsValid(pkt.Size() - pkt.LinkHeader().Slice().Length))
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
        if (transProtoNum == H.ICMPv6ProtocolNumber)
        {
            _ = HeaderParse.ICMPv6(pkt);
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
        if (!HeaderParse.IPv6(pkt, out proto, out _, out ushort fragOffset, out bool fragMore))
        {
            proto = 0;
            hasTransportHdr = false;
            return false;
        }
        hasTransportHdr = !fragMore && fragOffset == 0;
        return true;
    }

    // allowICMPReply reports whether the rate mask and limiter allow a reply.
    internal bool AllowICMPReply(ICMPv6Type icmpType)
    {
        lock (_mu)
        {
            if (_icmpRateLimitedTypes.Contains(icmpType))
            {
                return Stack.AllowICMPMessage();
            }
            return true;
        }
    }

    public Error? SendRejectionError(PacketBuffer pkt, RejectIPv6WithICMPType rejectWith, Hook hook)
    {
        bool inputHook = hook == Hook.Input;
        return rejectWith switch
        {
            RejectIPv6WithICMPType.RejectIPv6WithICMPNoRoute => ReturnError(IcmpReason.NetUnreachable, pkt, inputHook),
            RejectIPv6WithICMPType.RejectIPv6WithICMPAddrUnreachable => ReturnError(IcmpReason.HostUnreachable, pkt, inputHook),
            RejectIPv6WithICMPType.RejectIPv6WithICMPPortUnreachable => ReturnError(IcmpReason.PortUnreachable, pkt, inputHook),
            RejectIPv6WithICMPType.RejectIPv6WithICMPAdminProhibited => ReturnError(IcmpReason.AdministrativelyProhibited, pkt, inputHook),
            RejectIPv6WithICMPType.RejectIPv6WithTCPReset => Ip.RejectWithTCPReset(pkt, Ipv6.ProtocolNumber, Stack, hook),
            _ => throw new InvalidOperationException($"unhandled stack.RejectIPv6WithICMPType = {(long)rejectWith}"),
        };
    }
}
