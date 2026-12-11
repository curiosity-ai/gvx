// C# twins of oracle/bench_stack_core_test.go. The test protocols come from
// tests/Gvx.Tests/StackTestNet.cs, linked into this project.
using System.Buffers.Binary;
using BenchmarkDotNet.Attributes;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Ports;
using Gvx.Tcpip.Stack;
using Gvx.Tests;
using StackRoute = Gvx.Tcpip.Stack.Route;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Benchmarks;

internal sealed class CountEndpoint : ITransportEndpoint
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

internal sealed class SplitMix(ulong s) : Gvx.MathRand.ISource
{
    private ulong _s = s;

    public void Seed(long seed) => _s = (ulong)seed;

    public long Int63()
    {
        _s += 0x9e3779b97f4a7c15;
        ulong z = _s;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
        z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
        return (long)((z ^ (z >> 31)) >> 1);
    }
}

[Config(typeof(PortConfig))]
public class StackCoreBench
{
    private Stack _s = null!;

    internal Stack S => _s;
    private ChanLink _link = null!;
    private CountEndpoint _target = null!;
    private byte[] _frame = [];
    private TransportEndpointID _id;
    private Address _gatewayDst;
    private Address _defaultDst;

    [GlobalSetup]
    public void Setup()
    {
        _s = Stack.New(new Options
        {
            NetworkProtocols = [_ => new TnProtocol()],
            TransportProtocols = [_ => new TtProtocol()],
            Clock = ManualClock.NewManualClock(),
            RandSource = new SplitMix(7),
            SecureRNG = new MemoryStream(new byte[64]),
        });
        for (int i = 1; i <= 3; i++)
        {
            var id = (NICID)i;
            var l = new ChanLink(new LinkAddress([2, 0, 0, 0, 0, (byte)i]), 0);
            _s.CreateNIC(id, l);
            _link ??= l;
            _s.AddProtocolAddress(id, new ProtocolAddress { Protocol = TestNet.TnProto, AddressWithPrefix = new AddressWithPrefix(Address.AddrFrom4(10, 0, (byte)i, 1), 24) }, default);
        }
        var table = new List<TcpipRoute>();
        for (int i = 0; i < 15; i++)
        {
            table.Add(new TcpipRoute { Destination = new AddressWithPrefix(Address.AddrFrom4(172, 16, (byte)i, 0), 24).Subnet(), Gateway = Address.AddrFrom4(10, 0, 2, 9), NIC = (NICID)2 });
        }
        table.Add(new TcpipRoute { Destination = new AddressWithPrefix(Address.AddrFrom4(0, 0, 0, 0), 0).Subnet(), Gateway = Address.AddrFrom4(10, 0, 3, 9), NIC = (NICID)3 });
        _s.SetRouteTable(table);
        for (int p = 0; p < 64; p++)
        {
            _s.RegisterTransportEndpoint([TestNet.TnProto], TestNet.TtProto, new TransportEndpointID((ushort)(1000 + p), Address.AddrFrom4(10, 0, 1, 1), 0, default), new CountEndpoint(), default, 0);
        }
        _target = new CountEndpoint();
        _id = new TransportEndpointID(80, Address.AddrFrom4(10, 0, 1, 1), 4000, Address.AddrFrom4(192, 168, 1, 5));
        _s.RegisterTransportEndpoint([TestNet.TnProto], TestNet.TtProto, _id, _target, default, 0);

        _frame = new byte[TestNet.TnHdrLen + TestNet.TtHdrLen + 32];
        _frame[0] = 10;
        _frame[2] = 1;
        _frame[3] = 1;
        _frame[4] = 192;
        _frame[5] = 168;
        _frame[6] = 1;
        _frame[7] = 5;
        _frame[8] = (byte)TestNet.TtProto;
        _frame[9] = 64;
        BinaryPrimitives.WriteUInt16BigEndian(_frame.AsSpan(10), 4000);
        BinaryPrimitives.WriteUInt16BigEndian(_frame.AsSpan(12), 80);
        _gatewayDst = Address.AddrFrom4(172, 16, 9, 7);
        _defaultDst = Address.AddrFrom4(8, 8, 8, 8);
    }

    [GlobalCleanup]
    public void Cleanup() => _s.Destroy();

    [Benchmark(Description = "StackDemux/Deliver")]
    public long Deliver()
    {
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(_frame) });
        pkt.NICID = (NICID)1;
        _link.Disp!.DeliverNetworkPacket(TestNet.TnProto, pkt);
        pkt.DecRef();
        return _target.N;
    }

    [Benchmark(Description = "StackDemux/FindTransportEndpoint")]
    public bool FindTransportEndpoint() => _s.FindTransportEndpoint(TestNet.TnProto, TestNet.TtProto, _id, (NICID)1) is not null;

    [Benchmark(Description = "StackRoute/FindRoute/Gateway")]
    public NICID FindRouteGateway()
    {
        _s.FindRoute(0, default, _gatewayDst, TestNet.TnProto, false, out StackRoute? r);
        NICID n = r!.NICID();
        r.Release();
        return n;
    }

    [Benchmark(Description = "StackRoute/FindRoute/Default")]
    public NICID FindRouteDefault()
    {
        _s.FindRoute(0, default, _defaultDst, TestNet.TnProto, false, out StackRoute? r);
        NICID n = r!.NICID();
        r.Release();
        return n;
    }
}
