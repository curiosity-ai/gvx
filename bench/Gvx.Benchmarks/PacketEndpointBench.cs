// C# twin of oracle/bench_packetep_test.go: one inbound frame delivered to a
// raw ETH_P_ALL packet socket, then read.
using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Io;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using Gvx.Tests;
using Gvx.Waiter;
using ChannelEP = Gvx.Tcpip.Link.Channel.Endpoint;
using ChannelLink = Gvx.Tcpip.Link.Channel.Channel;
using EthernetLink = Gvx.Tcpip.Link.Ethernet.Ethernet;
using H = Gvx.Tcpip.Header.Header;
using PacketPkg = Gvx.Tcpip.Transport.Packet.Packet;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class PacketEndpointBench
{
    private sealed class Discard : IWriter
    {
        public Errno Write(ReadOnlySpan<byte> p, out int n)
        {
            n = p.Length;
            return Errno.NOERRNO;
        }
    }

    private readonly Discard _discard = new();
    private ChannelEP _ch = null!;
    private IEndpoint _ep = null!;
    private byte[] _frame = [];

    [GlobalSetup]
    public void Setup()
    {
        Stack s = Stack.New(new Options
        {
            NetworkProtocols = [_ => new TnProtocol(noRes: true)],
            Clock = ManualClock.NewManualClock(),
        });
        var mac1 = new LinkAddress([2, 0, 0, 0, 0, 1]);
        var mac2 = new LinkAddress([2, 0, 0, 0, 0, 2]);
        _ch = ChannelLink.New(4, 1500, mac1);
        if (s.CreateNICWithOptions((NICID)1, EthernetLink.New(_ch), new NICOptions { DeliverLinkPackets = true }) is { } err)
        {
            throw new InvalidOperationException(err.ToString());
        }
        _ep = PacketPkg.NewEndpoint(s, false, H.EthernetProtocolAll, new Queue());
        _frame = new byte[H.EthernetMinimumSize + 64];
        new Ethernet(_frame).Encode(new EthernetFields { SrcAddr = mac2, DstAddr = mac1, Type = TestNet.TnProto });
    }

    [GlobalCleanup]
    public void Cleanup() => _ep.Close();

    [Benchmark]
    public void PacketEndpointReceiveRead()
    {
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(_frame) });
        _ch.InjectInbound(0, pkt);
        pkt.DecRef();
        if (_ep.Read(_discard, default, out _) is { } err)
        {
            throw new InvalidOperationException(err.ToString());
        }
    }
}
