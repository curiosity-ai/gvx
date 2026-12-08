// C# twins of oracle/bench_ipv4_test.go: the IPv4 receive path, the write
// path with and without fragmentation, and reassembly.
using System.Buffers.Binary;
using BenchmarkDotNet.Attributes;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Stack;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using StackRoute = Gvx.Tcpip.Stack.Route;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Benchmarks;

/// <summary>An endless stream of splitmix64 bytes (ip4Reader).</summary>
internal sealed class IpBenchReader(ulong seed) : Stream
{
    private readonly SplitMix _s = new(seed);

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        for (int i = 0; i < buffer.Length; i++)
        {
            buffer[i] = (byte)_s.Int63();
        }
        return buffer.Length;
    }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

/// <summary>A link that counts written packets (ip4NullLink).</summary>
internal sealed class IpNullLink(LinkAddress addr) : ILinkEndpoint
{
    public INetworkDispatcher? Disp;
    public long N;
    private uint _mtu = 1500;
    private LinkAddress _addr = addr;

    public uint MTU() => _mtu;

    public void SetMTU(uint mtu) => _mtu = mtu;

    public ushort MaxHeaderLength() => 0;

    public LinkAddress LinkAddress() => _addr;

    public void SetLinkAddress(LinkAddress addr) => _addr = addr;

    public LinkEndpointCapabilities Capabilities() => LinkEndpointCapabilities.CapabilityNone;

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
        N += pkts.Len();
        n = pkts.Len();
        return null;
    }
}

/// <summary>A transport with a 4-byte port header (ip4Transport, and ip6Transport with number 250).</summary>
internal sealed class IpBenchTransport(TransportProtocolNumber number = IpBenchTransport.Proto) : ITransportProtocol
{
    public const TransportProtocolNumber Proto = (TransportProtocolNumber)253;

    /// <summary>The IPv6 test protocol; 253 is the IPv6 experiment extension header.</summary>
    public const TransportProtocolNumber Proto6 = (TransportProtocolNumber)250;

    public TransportProtocolNumber Number() => number;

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
        if (b.Length < 4)
        {
            return ErrMalformedHeader.Instance;
        }
        src = BinaryPrimitives.ReadUInt16BigEndian(b);
        dst = BinaryPrimitives.ReadUInt16BigEndian(b[2..]);
        return null;
    }

    public UnknownDestinationPacketDisposition HandleUnknownDestinationPacket(TransportEndpointID id, PacketBuffer pkt) =>
        UnknownDestinationPacketDisposition.UnknownDestinationPacketUnhandled;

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

    public bool Parse(PacketBuffer pkt) => pkt.TransportHeader().Consume(4, out _);
}

/// <summary>Counts delivered packets (ip4NullEndpoint).</summary>
internal sealed class IpNullEndpoint : ITransportEndpoint
{
    public long N;

    public void HandlePacket(TransportEndpointID id, PacketBuffer pkt) => N++;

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

[Config(typeof(PortConfig))]
public class Ipv4Bench
{
    private static readonly Address Local = Address.AddrFrom4(10, 0, 0, 1);
    private static readonly Address Remote = Address.AddrFrom4(10, 0, 0, 2);

    private Stack _s = null!;
    private IpNullLink _link = null!;
    private StackRoute _rt = null!;
    private byte[] _frame = [];
    private byte[] _small = [];
    private byte[] _large = [];
    private byte[] _first = [];
    private byte[] _second = [];

    internal static byte[] Payload(int n)
    {
        byte[] p = new byte[n];
        BinaryPrimitives.WriteUInt16BigEndian(p, 4000);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(2), 80);
        for (int i = 4; i < n; i++)
        {
            p[i] = (byte)i;
        }
        return p;
    }

    private static byte[] Datagram(ushort id, byte flags, ushort off, ReadOnlySpan<byte> payload)
    {
        byte[] b = new byte[H.IPv4MinimumSize + payload.Length];
        var h = new IPv4(b);
        h.Encode(new IPv4Fields
        {
            TotalLength = (ushort)b.Length,
            ID = id,
            Flags = flags,
            FragmentOffset = off,
            TTL = 64,
            Protocol = (byte)IpBenchTransport.Proto,
            SrcAddr = Remote,
            DstAddr = Local,
        });
        h.SetChecksum((ushort)~h.CalculateChecksum());
        payload.CopyTo(b.AsSpan(H.IPv4MinimumSize));
        return b;
    }

    [GlobalSetup]
    public void Setup()
    {
        _s = Stack.New(new Gvx.Tcpip.Stack.Options
        {
            NetworkProtocols = [Ipv4.NewProtocol],
            TransportProtocols = [_ => new IpBenchTransport()],
            Clock = ManualClock.NewManualClock(),
            RandSource = new SplitMix(7),
            SecureRNG = new IpBenchReader(8),
        });
        _link = new IpNullLink(new LinkAddress([2, 0, 0, 0, 0, 1]));
        _s.CreateNIC((NICID)1, _link);
        _s.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = H.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(Local, 24) }, default);
        _s.SetRouteTable([new TcpipRoute { Destination = new AddressWithPrefix(Local, 24).Subnet(), NIC = (NICID)1 }]);
        _s.RegisterTransportEndpoint([H.IPv4ProtocolNumber], IpBenchTransport.Proto, new TransportEndpointID(80, default, 0, default), new IpNullEndpoint(), default, 0);
        _s.FindRoute(0, default, Remote, H.IPv4ProtocolNumber, false, out StackRoute? rt);
        _rt = rt!;
        _frame = Datagram(1, 0, 0, Payload(44));
        _small = Payload(100);
        _large = Payload(3000);
        byte[] payload = Payload(1024);
        _first = Datagram(9, H.IPv4FlagMoreFragments, 0, payload.AsSpan(0, 512));
        _second = Datagram(9, 0, 512, payload.AsSpan(512));
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _rt.Release();
        _s.Destroy();
    }

    private void Deliver(byte[] frame)
    {
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(frame) });
        _link.Disp!.DeliverNetworkPacket(H.IPv4ProtocolNumber, pkt);
        pkt.DecRef();
    }

    private void Write(byte[] data)
    {
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = _rt.MaxHeaderLength(), Payload = Gvx.Buffer.MakeWithData(data) });
        if (_rt.WritePacket(new NetworkHeaderParams { Protocol = IpBenchTransport.Proto, TTL = 64 }, pkt) is { } err)
        {
            throw new InvalidOperationException(err.ToString());
        }
        pkt.DecRef();
    }

    [Benchmark(Description = "Ipv4Receive/Deliver")]
    public void Receive() => Deliver(_frame);

    [Benchmark(Description = "Ipv4Write/Small")]
    public void WriteSmall() => Write(_small);

    [Benchmark(Description = "Ipv4Write/Fragment")]
    public void WriteFragment() => Write(_large);

    [Benchmark(Description = "Ipv4Reassemble/TwoFragments")]
    public void Reassemble()
    {
        Deliver(_first);
        Deliver(_second);
    }
}
