// C# twins of oracle/bench_bridge_test.go: one frame through a bridge port to
// a learned port (unicast) or to every other port (flood).
using BenchmarkDotNet.Attributes;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using ChannelEP = Gvx.Tcpip.Link.Channel.Endpoint;
using ChannelLink = Gvx.Tcpip.Link.Channel.Channel;
using EthernetLink = Gvx.Tcpip.Link.Ethernet.Ethernet;
using H = Gvx.Tcpip.Header.Header;
using StackT = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Benchmarks;

/// <summary>A bridge with three ports; host 1 sits behind port 1 (brgBench).</summary>
public sealed class BridgeBenchWorld
{
    public static readonly LinkAddress[] Macs =
    [
        new([2, 0, 0, 0, 2, 0]), new([2, 0, 0, 0, 2, 1]), new([2, 0, 0, 0, 2, 2]), new([2, 0, 0, 0, 2, 3]),
        new([2, 0, 0, 0, 0, 1]), new([2, 0, 0, 0, 1, 0]), new([2, 0, 0, 0, 1, 1]), new([2, 0, 0, 0, 1, 2]),
    ];

    public readonly ChannelEP[] Links = new ChannelEP[3];
    public readonly byte[] Unicast;
    public readonly byte[] Flood;

    public BridgeBenchWorld()
    {
        StackT s = StackT.New(new Options());
        BridgeEndpoint br = BridgeEndpoint.NewBridgeEndpoint(1500);
        br.SetLinkAddress(Macs[4]);
        Check(s.CreateNIC((NICID)1, br));
        for (int i = 0; i < Links.Length; i++)
        {
            var id = (NICID)(10 + i);
            Links[i] = ChannelLink.New(64, 1500, Macs[5 + i]);
            Check(s.CreateNIC(id, EthernetLink.New(Links[i])));
            Check(s.SetNICCoordinator(id, (NICID)1));
        }
        Unicast = Frame(Macs[0], Macs[1]);
        Flood = Frame(Macs[0], Macs[3]);
        Inject(1, Frame(Macs[1], Macs[0]));
        foreach (ChannelEP l in Links)
        {
            l.Drain();
        }
    }

    private static void Check(Error? e)
    {
        if (e is not null)
        {
            throw new InvalidOperationException(e.ToString());
        }
    }

    private static byte[] Frame(LinkAddress src, LinkAddress dst)
    {
        var f = new byte[H.EthernetMinimumSize + 64];
        new Ethernet(f).Encode(new EthernetFields { SrcAddr = src, DstAddr = dst, Type = H.IPv4ProtocolNumber });
        return f;
    }

    public void Inject(int port, byte[] frame)
    {
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(frame) });
        Links[port].InjectInbound(0, pkt);
        pkt.DecRef();
    }
}

[Config(typeof(PortConfig))]
public class BridgeBench
{
    private BridgeBenchWorld _w = null!;

    [GlobalSetup]
    public void Setup() => _w = new BridgeBenchWorld();

    [Benchmark]
    public void BridgeForwardUnicast()
    {
        _w.Inject(0, _w.Unicast);
        _w.Links[1].Read()!.DecRef();
    }

    [Benchmark]
    public void BridgeForwardFlood()
    {
        _w.Inject(0, _w.Flood);
        _w.Links[1].Read()!.DecRef();
        _w.Links[2].Read()!.DecRef();
    }
}
