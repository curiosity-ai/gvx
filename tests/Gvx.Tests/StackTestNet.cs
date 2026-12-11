// Test network and transport protocols and a channel-style link endpoint,
// mirroring those of oracle/golden_stack_core.go. Shared with the benchmarks.

using System.Buffers.Binary;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using Gvx.Waiter;
using StackRoute = Gvx.Tcpip.Stack.Route;

namespace Gvx.Tests;

internal static class TestNet
{
    public const NetworkProtocolNumber TnProto = (NetworkProtocolNumber)0x88b5;
    public const TransportProtocolNumber TtProto = (TransportProtocolNumber)253;
    public const int TnHdrLen = 10;
    public const int TtHdrLen = 4;

    /// <summary>Lowercase hex, or "-" when empty (the oracle's tcpHex).</summary>
    public static string Hex(ReadOnlySpan<byte> b) => b.IsEmpty ? "-" : Convert.ToHexStringLower(b);
}

/// <summary>The tnProtocol of the oracle.</summary>
internal sealed class TnProtocol(NetworkProtocolNumber num = TestNet.TnProto, Action<string>? log = null, bool noRes = false) : INetworkProtocol
{
    public readonly List<TnEndpoint> Eps = [];

    public NetworkProtocolNumber Number() => num;

    public (Address Src, Address Dst) ParseAddresses(ReadOnlySpan<byte> b) => (Address.AddrFrom4Slice(b[4..8]), Address.AddrFrom4Slice(b[0..4]));

    public INetworkEndpoint NewEndpoint(INetworkInterface nic, ITransportDispatcher dispatcher)
    {
        if (noRes)
        {
            return new TnEndpointCore(nic, dispatcher, num, log);
        }
        var e = new TnEndpoint(nic, dispatcher, num, log);
        Eps.Add(e);
        return e;
    }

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
        if (!pkt.NetworkHeader().Consume(TestNet.TnHdrLen, out Span<byte> h))
        {
            return false;
        }
        proto = (TransportProtocolNumber)h[8];
        hasTransportHdr = true;
        return true;
    }
}

/// <summary>The tnEndpoint of the oracle with link address resolution.</summary>
internal sealed class TnEndpoint(INetworkInterface nic, ITransportDispatcher disp, NetworkProtocolNumber num = TestNet.TnProto, Action<string>? log = null)
    : TnEndpointCore(nic, disp, num, log), ILinkAddressResolver
{
    public Error? LinkAddressRequest(Address targetAddr, Address localAddr, LinkAddress remoteLinkAddr)
    {
        _log?.Invoke($"req:{targetAddr}:{localAddr}:{remoteLinkAddr}");
        return null;
    }

    public bool ResolveStaticAddress(Address addr, out LinkAddress linkAddr)
    {
        if (addr == Address.AddrFrom4(255, 255, 255, 255))
        {
            linkAddr = new LinkAddress([0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
            return true;
        }
        linkAddr = default;
        return false;
    }

    public NetworkProtocolNumber LinkAddressProtocol() => _num;
}

/// <summary>
/// The tnEndpoint of the oracle without the resolver (tnPlainEndpoint). Go
/// embeds AddressableEndpointState; this delegates to it.
/// </summary>
internal class TnEndpointCore : INetworkEndpoint, IAddressableEndpoint
{
    private readonly AddressableEndpointState _addrs = new();
    private readonly INetworkInterface _nic;
    private readonly ITransportDispatcher _disp;
    private bool _enabled;
    protected readonly NetworkProtocolNumber _num;
    protected readonly Action<string>? _log;

    public INetworkInterface Nic => _nic;

    public TnEndpointCore(INetworkInterface nic, ITransportDispatcher disp, NetworkProtocolNumber num = TestNet.TnProto, Action<string>? log = null)
    {
        _num = num;
        _log = log;
        _nic = nic;
        _disp = disp;
        _addrs.Init(this, default);
    }

    public Error? Enable()
    {
        _enabled = true;
        return null;
    }

    public bool Enabled() => _enabled;

    public void Disable() => _enabled = false;

    public byte DefaultTTL() => 64;

    public uint MTU() => 1500 - TestNet.TnHdrLen;

    public uint EndpointHeaderSize() => TestNet.TnHdrLen;

    public ushort MaxHeaderLength() => TestNet.TnHdrLen;

    public Error? WritePacket(StackRoute r, NetworkHeaderParams parameters, PacketBuffer pkt)
    {
        Span<byte> h = pkt.NetworkHeader().Push(TestNet.TnHdrLen);
        r.RemoteAddress().AsSlice().CopyTo(h[0..4]);
        r.LocalAddress().AsSlice().CopyTo(h[4..8]);
        h[8] = (byte)parameters.Protocol;
        h[9] = parameters.TTL;
        pkt.NetworkProtocolNumber = _num;
        if ((r.Loop() & PacketLooping.PacketLoop) != 0)
        {
            PacketBuffer inbound = pkt.CloneToInbound();
            HandlePacket(inbound);
            inbound.DecRef();
        }
        if ((r.Loop() & PacketLooping.PacketOut) == 0)
        {
            return null;
        }
        return _nic.WritePacket(r, pkt);
    }

    public Error? WriteHeaderIncludedPacket(StackRoute r, PacketBuffer pkt) => ErrNotSupported.Instance;

    public void HandlePacket(PacketBuffer pkt)
    {
        if (!pkt.NetworkHeader().Consume(TestNet.TnHdrLen, out Span<byte> h))
        {
            return;
        }
        Address dst = Address.AddrFrom4Slice(h[0..4]);
        byte transport = h[8];
        IAddressEndpoint? ep = _addrs.AcquireAssignedAddress(dst, _nic.Promiscuous(), PrimaryEndpointBehavior.CanBePrimaryEndpoint, false);
        if (ep is null)
        {
            return;
        }
        ep.DecRef();
        pkt.NetworkProtocolNumber = _num;
        if (!pkt.TransportHeader().Consume(TestNet.TtHdrLen, out _))
        {
            return;
        }
        _disp.DeliverTransportPacket((TransportProtocolNumber)transport, pkt);
    }

    public void Close() => _addrs.Cleanup();

    public NetworkProtocolNumber NetworkProtocolNumber() => _num;

    public INetworkEndpointStats Stats() => null!;

    public Error? AddAndAcquirePermanentAddress(AddressWithPrefix addr, AddressProperties properties, out IAddressEndpoint? ep) =>
        _addrs.AddAndAcquirePermanentAddress(addr, properties, out ep);

    public Error? RemovePermanentAddress(Address addr) => _addrs.RemovePermanentAddress(addr);

    public Error? SetLifetimes(Address addr, AddressLifetimes lifetimes) => _addrs.SetLifetimes(addr, lifetimes);

    public AddressWithPrefix MainAddress() => _addrs.MainAddress();

    public IAddressEndpoint? AcquireAssignedAddress(Address localAddr, bool allowTemp, PrimaryEndpointBehavior tempPEB, bool readOnly) =>
        _addrs.AcquireAssignedAddress(localAddr, allowTemp, tempPEB, readOnly);

    public IAddressEndpoint? AcquireOutgoingPrimaryAddress(Address remoteAddr, Address srcHint, bool allowExpired) =>
        _addrs.AcquireOutgoingPrimaryAddress(remoteAddr, srcHint, allowExpired);

    public List<AddressWithPrefix> PrimaryAddresses() => _addrs.PrimaryAddresses();

    public List<AddressWithPrefix> PermanentAddresses() => _addrs.PermanentAddresses();

    public List<AddressInfo> AddressInfos() => _addrs.AddressInfos();
}

/// <summary>The ttProtocol of the oracle.</summary>
internal sealed class TtProtocol : ITransportProtocol
{
    public int Unknown;

    public TransportProtocolNumber Number() => TestNet.TtProto;

    public Error? NewEndpoint(NetworkProtocolNumber netProto, Queue waitQueue, out IEndpoint? ep)
    {
        ep = null;
        return ErrNotSupported.Instance;
    }

    public Error? NewRawEndpoint(NetworkProtocolNumber netProto, Queue waitQueue, out IEndpoint? ep)
    {
        ep = null;
        return ErrNotSupported.Instance;
    }

    public Error? ParsePorts(ReadOnlySpan<byte> b, out ushort src, out ushort dst)
    {
        src = dst = 0;
        if (b.Length < TestNet.TtHdrLen)
        {
            return ErrMalformedHeader.Instance;
        }
        src = BinaryPrimitives.ReadUInt16BigEndian(b);
        dst = BinaryPrimitives.ReadUInt16BigEndian(b[2..]);
        return null;
    }

    public UnknownDestinationPacketDisposition HandleUnknownDestinationPacket(TransportEndpointID id, PacketBuffer pkt)
    {
        Unknown++;
        return UnknownDestinationPacketDisposition.UnknownDestinationPacketUnhandled;
    }

    public Error? SetOption(ISettableTransportProtocolOption option) => ErrUnknownProtocolOption.Instance;

    public Error? Option(IGettableTransportProtocolOption option) => ErrUnknownProtocolOption.Instance;

    public void Close()
    {
    }

    public void Wait()
    {
    }

    public void Pause()
    {
    }

    public void Resume()
    {
    }

    public void Restore()
    {
    }

    public bool Parse(PacketBuffer pkt) => true;
}

/// <summary>The ttEndpoint of the oracle: logs each received packet.</summary>
internal sealed class TtEndpoint(string name, List<string> log) : ITransportEndpoint
{
    public void HandlePacket(TransportEndpointID id, PacketBuffer pkt)
    {
        byte[]? v = pkt.Data().AsRange().ToSlice();
        log.Add($"{name}:{id.LocalPort}:{id.LocalAddress}:{id.RemotePort}:{id.RemoteAddress}:{(int)pkt.NICID}:{TestNet.Hex(v)}");
    }

    public void HandleError(ITransportError err, PacketBuffer pkt)
    {
    }

    public void Abort()
    {
    }

    public void Wait()
    {
    }
}

/// <summary>The chanLink of the oracle: records written packets.</summary>
internal sealed class ChanLink(LinkAddress addr, LinkEndpointCapabilities caps) : ILinkEndpoint
{
    public INetworkDispatcher? Disp;
    public readonly List<string> Written = [];
    private uint _mtu = 1500;
    private LinkAddress _addr = addr;

    public uint MTU() => _mtu;

    public void SetMTU(uint mtu) => _mtu = mtu;

    public ushort MaxHeaderLength() => 0;

    public LinkAddress LinkAddress() => _addr;

    public void SetLinkAddress(LinkAddress addr) => _addr = addr;

    public LinkEndpointCapabilities Capabilities() => caps;

    public void Attach(INetworkDispatcher? dispatcher) => Disp = dispatcher;

    public bool IsAttached() => Disp is not null;

    public void Wait()
    {
    }

    public ARPHardwareType ARPHardwareType() => Gvx.Tcpip.Header.ARPHardwareType.ARPHardwareNone;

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

    public Error? WritePackets(PacketBufferList pkts, out long n)
    {
        // Timers that are due immediately write from the thread pool.
        lock (Written)
        {
            foreach (PacketBuffer p in pkts.AsSlice())
            {
                View v = p.ToView();
                Written.Add($"{(uint)p.NetworkProtocolNumber}:{p.EgressRoute.RemoteLinkAddress}:{TestNet.Hex(v.AsSlice())}");
                v.Release();
            }
        }
        n = pkts.Len();
        return null;
    }
}
