// C# twins of oracle/bench_link_test.go: the per-packet paths of the link
// endpoints (channel, ethernet, loopback, sniffer, fifo).
using BenchmarkDotNet.Attributes;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using ChannelEP = Gvx.Tcpip.Link.Channel.Endpoint;
using ChannelLink = Gvx.Tcpip.Link.Channel.Channel;
using EthernetLink = Gvx.Tcpip.Link.Ethernet.Ethernet;
using FifoLink = Gvx.Tcpip.Link.Qdisc.Fifo.Fifo;
using H = Gvx.Tcpip.Header.Header;
using LoopbackLink = Gvx.Tcpip.Link.Loopback.Loopback;
using SnifferLink = Gvx.Tcpip.Link.Sniffer.Sniffer;

namespace Gvx.Benchmarks;

internal sealed class LinkSink : INetworkDispatcher
{
    public long N;

    public void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt) => N++;

    public void DeliverLinkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
    }
}

internal sealed class LinkDiscard : ILinkWriter
{
    public Error? WritePackets(PacketBufferList pkts, out long n)
    {
        n = pkts.Len();
        return null;
    }
}

[Config(typeof(PortConfig))]
public class LinkBench
{
    private static readonly LinkAddress Mac0 = new([2, 0, 0, 0, 0, 1]);
    private static readonly LinkAddress Mac1 = new([2, 0, 0, 0, 0, 2]);
    private readonly byte[] _payload = new byte[64];
    private byte[] _frame = [];
    private PacketBufferList _list;

    private ChannelEP _chan = null!;
    private ChannelEP _ethLower = null!;
    private ILinkEndpoint _eth = null!;
    private ChannelEP _ethInLower = null!;
    private ILinkEndpoint _loop = null!;
    private ChannelEP _snifferLower = null!;
    private ILinkEndpoint _sniffer = null!;
    private IQueueingDiscipline _fifo = null!;
    private uint _oldLogPackets;

    [GlobalSetup]
    public void Setup()
    {
        _chan = ChannelLink.New(4, 1500, Mac0);

        _ethInLower = ChannelLink.New(4, 1500, Mac0);
        ILinkEndpoint ethIn = EthernetLink.New(_ethInLower);
        ethIn.Attach(new LinkSink());
        _frame = new byte[H.EthernetMinimumSize + 64];
        new Ethernet(_frame).Encode(new EthernetFields { SrcAddr = Mac1, DstAddr = Mac0, Type = H.IPv4ProtocolNumber });

        _ethLower = ChannelLink.New(4, 1500, Mac0);
        _eth = EthernetLink.New(_ethLower);

        _loop = LoopbackLink.New();
        _loop.Attach(new LinkSink());

        _snifferLower = ChannelLink.New(4, 1500, Mac0);
        _sniffer = SnifferLink.New(_snifferLower);
        _oldLogPackets = Interlocked.Exchange(ref SnifferLink.LogPackets, 0);

        _fifo = FifoLink.New(new LinkDiscard(), 1, 1000);
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        Interlocked.Exchange(ref SnifferLink.LogPackets, _oldLogPackets);
        _fifo.Close();
    }

    private PacketBuffer NewPkt()
    {
        PacketBuffer p = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = 32, Payload = Gvx.Buffer.MakeWithData(_payload) });
        p.NetworkProtocolNumber = H.IPv4ProtocolNumber;
        p.EgressRoute.LocalLinkAddress = Mac0;
        p.EgressRoute.RemoteLinkAddress = Mac1;
        return p;
    }

    private void Write(ILinkWriter e, ILinkEndpoint? addHeader)
    {
        PacketBuffer p = NewPkt();
        addHeader?.AddHeader(p);
        _list.PushBack(p);
        e.WritePackets(_list, out _);
        _list.Reset();
    }

    [Benchmark]
    public void LinkChannelWriteRead()
    {
        Write(_chan, null);
        _chan.Read()!.DecRef();
    }

    [Benchmark]
    public void LinkEthernetDeliver()
    {
        PacketBuffer p = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(_frame) });
        _ethInLower.InjectInbound(0, p);
        p.DecRef();
    }

    [Benchmark]
    public void LinkEthernetWrite()
    {
        Write(_eth, _eth);
        _ethLower.Read()!.DecRef();
    }

    [Benchmark]
    public void LinkLoopbackWrite() => Write(_loop, null);

    [Benchmark]
    public void LinkSnifferWrite()
    {
        Write(_sniffer, null);
        _snifferLower.Read()!.DecRef();
    }

    [Benchmark]
    public void LinkFifoWrite()
    {
        PacketBuffer p = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(_payload) });
        _fifo.WritePacket(p);
        p.DecRef();
    }
}
