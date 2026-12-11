// Port of pkg/tcpip/network/arp/arp.go and stats.go: ARP (RFC 826) for
// IPv4 over Ethernet, with duplicate address detection by ARP probes.

using Gvx.AtomicBitops;
using Gvx.Tcpip.Network.Internal.Ip;
using Gvx.Tcpip.Stack;
using HeaderParse = Gvx.Tcpip.Header.Parse.Parse;
using H = Gvx.Tcpip.Header.Header;
using ArpView = Gvx.Tcpip.Header.ARP;
using StackRoute = Gvx.Tcpip.Stack.Route;

namespace Gvx.Tcpip.Network.Arp;

/// <summary>The stats of an ARP endpoint (arp.Stats).</summary>
public sealed class Stats : INetworkEndpointStats
{
    public ARPStats ARP;

    public void IsNetworkEndpointStats()
    {
    }
}

/// <summary>Options for the ARP protocol (arp.Options).</summary>
public struct Options
{
    /// <summary>The DAD configurations of new endpoints.</summary>
    public DADConfigurations DADConfigs;
}

/// <summary>ARP stats kept per endpoint and per stack (arp.multiCounterARPStats).</summary>
internal struct MultiCounterARPStats
{
    internal MultiCounterStat PacketsReceived;
    internal MultiCounterStat DisabledPacketsReceived;
    internal MultiCounterStat MalformedPacketsReceived;
    internal MultiCounterStat RequestsReceived;
    internal MultiCounterStat RequestsReceivedUnknownTargetAddress;
    internal MultiCounterStat OutgoingRequestInterfaceHasNoLocalAddressErrors;
    internal MultiCounterStat OutgoingRequestBadLocalAddressErrors;
    internal MultiCounterStat OutgoingRequestsDropped;
    internal MultiCounterStat OutgoingRequestsSent;
    internal MultiCounterStat RepliesReceived;
    internal MultiCounterStat OutgoingRepliesDropped;
    internal MultiCounterStat OutgoingRepliesSent;

    internal void Init(in ARPStats a, in ARPStats b)
    {
        PacketsReceived.Init(a.PacketsReceived, b.PacketsReceived);
        DisabledPacketsReceived.Init(a.DisabledPacketsReceived, b.DisabledPacketsReceived);
        MalformedPacketsReceived.Init(a.MalformedPacketsReceived, b.MalformedPacketsReceived);
        RequestsReceived.Init(a.RequestsReceived, b.RequestsReceived);
        RequestsReceivedUnknownTargetAddress.Init(a.RequestsReceivedUnknownTargetAddress, b.RequestsReceivedUnknownTargetAddress);
        OutgoingRequestInterfaceHasNoLocalAddressErrors.Init(a.OutgoingRequestInterfaceHasNoLocalAddressErrors, b.OutgoingRequestInterfaceHasNoLocalAddressErrors);
        OutgoingRequestBadLocalAddressErrors.Init(a.OutgoingRequestBadLocalAddressErrors, b.OutgoingRequestBadLocalAddressErrors);
        OutgoingRequestsDropped.Init(a.OutgoingRequestsDropped, b.OutgoingRequestsDropped);
        OutgoingRequestsSent.Init(a.OutgoingRequestsSent, b.OutgoingRequestsSent);
        RepliesReceived.Init(a.RepliesReceived, b.RepliesReceived);
        OutgoingRepliesDropped.Init(a.OutgoingRepliesDropped, b.OutgoingRepliesDropped);
        OutgoingRepliesSent.Init(a.OutgoingRepliesSent, b.OutgoingRepliesSent);
    }
}

/// <summary>An ARP endpoint of a NIC (arp.endpoint).</summary>
internal sealed class Endpoint : INetworkEndpoint, IDuplicateAddressDetector, ILinkAddressResolver, IDADProtocol, IRestorableNetworkEndpoint
{
    internal readonly Protocol _protocol;
    internal readonly INetworkInterface _nic;
    internal Uint32 _enabled;
    internal readonly Stats _localStats = new();
    internal MultiCounterARPStats _arp;
    internal readonly Lock _mu = new();
    internal readonly DAD _dad = new();

    internal Endpoint(Protocol protocol, INetworkInterface nic)
    {
        _protocol = protocol;
        _nic = nic;
        lock (_mu)
        {
            _dad.Init(_mu, protocol.Opts.DADConfigs, new DADOptions
            {
                Clock = protocol.Stack.Clock(),
                SecureRNG = protocol.Stack.SecureRNG().Reader,
                NonceSize = 0,
                Protocol = this,
                NICID = nic.ID(),
            });
        }
        _localStats.ARP.Init();
        _arp.Init(_localStats.ARP, protocol.Stack.Stats().ARP);
    }

    /// <summary>Re-initializes DAD after a restore (Restore).</summary>
    public void Restore()
    {
        lock (_mu)
        {
            _dad.Restore(_mu, _protocol.Stack.SecureRNG().Reader);
        }
    }

    public DADCheckAddressDisposition CheckDuplicateAddress(Address addr, DADCompletionHandler h)
    {
        lock (_mu)
        {
            return _dad.CheckDuplicateAddressLocked(addr, h);
        }
    }

    public void SetDADConfigurations(DADConfigurations c)
    {
        lock (_mu)
        {
            _dad.SetConfigsLocked(c);
        }
    }

    public NetworkProtocolNumber DuplicateAddressProtocol() => H.IPv4ProtocolNumber;

    public Error? SendDADMessage(Address addr, ReadOnlySpan<byte> nonce) =>
        SendARPRequest(H.IPv4Any, addr, H.EthernetBroadcastAddress);

    public Error? Enable()
    {
        if (!_nic.Enabled())
        {
            return ErrNotPermitted.Instance;
        }
        SetEnabled(true);
        return null;
    }

    public bool Enabled() => _nic.Enabled() && IsEnabled();

    private bool IsEnabled() => _enabled.Load() == 1;

    private void SetEnabled(bool v) => _enabled.Store(v ? 1u : 0u);

    public void Disable() => SetEnabled(false);

    public byte DefaultTTL() => 0;

    public uint MTU() => _nic.MTU() - MaxHeaderLength();

    public uint EndpointHeaderSize() => H.ARPSize;

    public ushort MaxHeaderLength() => (ushort)(_nic.MaxHeaderLength() + H.ARPSize);

    public void Close()
    {
    }

    public Error? WritePacket(StackRoute r, NetworkHeaderParams parameters, PacketBuffer pkt) => ErrNotSupported.Instance;

    public NetworkProtocolNumber NetworkProtocolNumber() => H.ARPProtocolNumber;

    public Error? WriteHeaderIncludedPacket(StackRoute r, PacketBuffer pkt) => ErrNotSupported.Instance;

    public void HandlePacket(PacketBuffer pkt)
    {
        if (pkt.PktType == PacketType.PacketOtherHost)
        {
            return;
        }
        _arp.PacketsReceived.Increment();
        if (!IsEnabled())
        {
            _arp.DisabledPacketsReceived.Increment();
            return;
        }
        if (!_protocol.Parse(pkt, out _, out _))
        {
            _arp.MalformedPacketsReceived.Increment();
            return;
        }
        ArpView h = pkt.NetworkHeader().Slice();
        if (!h.IsValid())
        {
            _arp.MalformedPacketsReceived.Increment();
            return;
        }
        switch (h.Op())
        {
            case Header.ARPOp.ARPRequest:
                HandleRequest(h);
                break;
            case Header.ARPOp.ARPReply:
                HandleReply(h, pkt.PktType);
                break;
        }
    }

    private void HandleRequest(ArpView h)
    {
        _arp.RequestsReceived.Increment();
        Address localAddr = Address.AddrFrom4Slice(h.ProtocolAddressTarget());
        if (!_nic.CheckLocalAddress(H.IPv4ProtocolNumber, localAddr)
            && !_protocol.Stack.ProxyARPReply(_nic.ID(), Address.AddrFrom4Slice(h.ProtocolAddressSender()), localAddr))
        {
            _arp.RequestsReceivedUnknownTargetAddress.Increment();
            return;
        }
        Address remoteAddr = Address.AddrFrom4Slice(h.ProtocolAddressSender());
        var remoteLinkAddr = new LinkAddress(h.HardwareAddressSender());
        Error? err = _nic.HandleNeighborProbe(H.IPv4ProtocolNumber, remoteAddr, remoteLinkAddr);
        if (err is not null and not ErrNotSupported)
        {
            throw new InvalidOperationException($"unexpected error when informing NIC of neighbor probe message: {err}");
        }

        PacketBuffer respPkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = _nic.MaxHeaderLength() + H.ARPSize });
        try
        {
            ArpView packet = respPkt.NetworkHeader().Push(H.ARPSize);
            respPkt.NetworkProtocolNumber = H.ARPProtocolNumber;
            packet.SetIPv4OverEthernet();
            packet.SetOp(Header.ARPOp.ARPReply);
            CopyPrefix(_nic.LinkAddress().AsSpan(), packet.HardwareAddressSender());
            h.ProtocolAddressTarget().CopyTo(packet.ProtocolAddressSender());
            ReadOnlySpan<byte> origSender = h.HardwareAddressSender();
            origSender.CopyTo(packet.HardwareAddressTarget());
            h.ProtocolAddressSender().CopyTo(packet.ProtocolAddressTarget());
            if (_nic.WritePacketToRemote(new LinkAddress(origSender), respPkt) is not null)
            {
                _arp.OutgoingRepliesDropped.Increment();
            }
            else
            {
                _arp.OutgoingRepliesSent.Increment();
            }
        }
        finally
        {
            respPkt.DecRef();
        }
    }

    private void HandleReply(ArpView h, PacketType pktType)
    {
        _arp.RepliesReceived.Increment();
        Address addr = Address.AddrFrom4Slice(h.ProtocolAddressSender());
        var linkAddr = new LinkAddress(h.HardwareAddressSender());
        lock (_mu)
        {
            _dad.StopLocked(addr, new DADDupAddrDetected(linkAddr));
        }
        Error? err = _nic.HandleNeighborConfirmation(H.IPv4ProtocolNumber, addr, linkAddr, new ReachabilityConfirmationFlags
        {
            // Only unicast replies are solicited; broadcast replies are
            // gratuitous (RFC 5227).
            Solicited = pktType == PacketType.PacketHost,
            Override = false,
            IsRouter = false,
        });
        if (err is not null and not ErrNotSupported)
        {
            throw new InvalidOperationException($"unexpected error when informing NIC of neighbor confirmation message: {err}");
        }
    }

    // Go's copy: copies the shorter of the two lengths.
    private static void CopyPrefix(ReadOnlySpan<byte> src, Span<byte> dst)
    {
        int n = Math.Min(src.Length, dst.Length);
        src[..n].CopyTo(dst);
    }

    public INetworkEndpointStats Stats() => _localStats;

    public NetworkProtocolNumber LinkAddressProtocol() => H.IPv4ProtocolNumber;

    public Error? LinkAddressRequest(Address targetAddr, Address localAddr, LinkAddress remoteLinkAddr)
    {
        if (remoteLinkAddr.Length == 0)
        {
            remoteLinkAddr = H.EthernetBroadcastAddress;
        }
        if (localAddr.BitLen() == 0)
        {
            if (_nic.PrimaryAddress(H.IPv4ProtocolNumber, out AddressWithPrefix addr) is { } err)
            {
                return err;
            }
            if (addr.Address.BitLen() == 0)
            {
                if (!_protocol.Stack.FallbackARPSource(_nic.ID(), out Address from))
                {
                    _arp.OutgoingRequestInterfaceHasNoLocalAddressErrors.Increment();
                    return ErrNetworkUnreachable.Instance;
                }
                addr.Address = from;
            }
            localAddr = addr.Address;
        }
        else if (!_nic.CheckLocalAddress(H.IPv4ProtocolNumber, localAddr))
        {
            _arp.OutgoingRequestBadLocalAddressErrors.Increment();
            return ErrBadLocalAddress.Instance;
        }
        return SendARPRequest(localAddr, targetAddr, remoteLinkAddr);
    }

    private Error? SendARPRequest(Address localAddr, Address targetAddr, LinkAddress remoteLinkAddr)
    {
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = MaxHeaderLength() });
        try
        {
            ArpView h = pkt.NetworkHeader().Push(H.ARPSize);
            pkt.NetworkProtocolNumber = H.ARPProtocolNumber;
            h.SetIPv4OverEthernet();
            h.SetOp(Header.ARPOp.ARPRequest);
            CopyPrefix(_nic.LinkAddress().AsSpan(), h.HardwareAddressSender());
            if (localAddr.AsSlice().Length != H.IPv4AddressSize)
            {
                throw new InvalidOperationException($"copied {localAddr.AsSlice().Length} bytes, expected {H.IPv4AddressSize} bytes");
            }
            localAddr.AsSlice().CopyTo(h.ProtocolAddressSender());
            if (targetAddr.AsSlice().Length != H.IPv4AddressSize)
            {
                throw new InvalidOperationException($"copied {targetAddr.AsSlice().Length} bytes, expected {H.IPv4AddressSize} bytes");
            }
            targetAddr.AsSlice().CopyTo(h.ProtocolAddressTarget());
            if (_nic.WritePacketToRemote(remoteLinkAddr, pkt) is { } err)
            {
                _arp.OutgoingRequestsDropped.Increment();
                return err;
            }
            _arp.OutgoingRequestsSent.Increment();
            return null;
        }
        finally
        {
            pkt.DecRef();
        }
    }

    public bool ResolveStaticAddress(Address addr, out LinkAddress linkAddr)
    {
        if (addr == H.IPv4Broadcast)
        {
            linkAddr = H.EthernetBroadcastAddress;
            return true;
        }
        if (H.IsV4MulticastAddress(addr))
        {
            linkAddr = H.EthernetAddressFromMulticastIPv4Address(addr);
            return true;
        }
        linkAddr = default;
        return false;
    }
}

/// <summary>The ARP protocol of a stack (arp.protocol).</summary>
internal sealed class Protocol(Gvx.Tcpip.Stack.Stack stack, Options opts) : INetworkProtocol
{
    internal readonly Gvx.Tcpip.Stack.Stack Stack = stack;
    internal readonly Options Opts = opts;

    public NetworkProtocolNumber Number() => H.ARPProtocolNumber;

    public (Address Src, Address Dst) ParseAddresses(ReadOnlySpan<byte> b) => (default, default);

    public INetworkEndpoint NewEndpoint(INetworkInterface nic, ITransportDispatcher dispatcher) => new Endpoint(this, nic);

    public Error? SetOption(ISettableNetworkProtocolOption option) => ErrUnknownProtocolOption.Instance;

    public Error? Option(IGettableNetworkProtocolOption option) => ErrUnknownProtocolOption.Instance;

    public void Close()
    {
    }

    public void Wait()
    {
    }

    public bool Parse(PacketBuffer pkt, out TransportProtocolNumber proto, out bool hasTransportHdr)
    {
        proto = 0;
        hasTransportHdr = false;
        return HeaderParse.ARP(pkt);
    }
}

/// <summary>The ARP package functions (package arp).</summary>
public static class Arp
{
    /// <summary>The ARP protocol number.</summary>
    public const NetworkProtocolNumber ProtocolNumber = H.ARPProtocolNumber;

    /// <summary>A factory for ARP with options (NewProtocolWithOptions).</summary>
    public static NetworkProtocolFactory NewProtocolWithOptions(Options opts) => s => new Protocol(s, opts);

    /// <summary>Creates ARP with the default options (NewProtocol).</summary>
    public static INetworkProtocol NewProtocol(Gvx.Tcpip.Stack.Stack s) => NewProtocolWithOptions(default)(s);
}
