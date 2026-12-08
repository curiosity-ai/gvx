// C# twins of oracle/bench_iptables_test.go. The world, table text, and
// packet builder come from tests/Gvx.Tests/IPTablesTestNet.cs, linked into
// this project.
using BenchmarkDotNet.Attributes;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using Gvx.Tests;
using H = Gvx.Tcpip.Header.Header;

namespace Gvx.Benchmarks;

internal sealed class GroSink : INetworkDispatcher
{
    public long N;

    public void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt) => N++;

    public void DeliverLinkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
    }
}

[Config(typeof(PortConfig))]
public class IptablesBench
{
    private IptTest.BenchSetup _accept = null!;
    private IptTest.BenchSetup _nat = null!;
    private ConnTrack _ct = null!;
    private PacketBuffer _lookupPkt = null!;
    private readonly List<PacketBuffer> _lookupPkts = [];
    private byte[][] _segs = [];
    private GRO _gro = null!;
    private GroSink _sink = null!;

    [GlobalSetup]
    public void Setup()
    {
        _accept = IptTest.BenchSetup.AcceptAll();
        _nat = IptTest.BenchSetup.Nat();

        _ct = ConnTrack.NewConnTrack(ManualClock.NewManualClock(), new GoRandConnTrackRNG(new Gvx.MathRand.GoRand(new IptTest.SplitMix(9))), 1);
        for (int i = 0; i < 1024; i++)
        {
            (byte[] p, int nhl, int thl) = IptTest.BuildV4(H.UDPProtocolNumber, IptTest.V4Remotes[i % 5], IptTest.V4Locals[i % 2], (ushort)(1000 + i), 53, default, 0, 0, 16);
            PacketBuffer pkt = IptTest.MakePacket(p, false, nhl, thl);
            _ct.GetConnAndUpdatePkt(pkt, false);
            _lookupPkts.Add(pkt);
        }
        _lookupPkt = _lookupPkts[517];

        _segs = new byte[64][];
        for (int i = 0; i < 64; i++)
        {
            (byte[] b, _, _) = IptTest.BuildV4(H.TCPProtocolNumber, IptTest.V4Remotes[0], IptTest.V4Locals[0], 40000, 80, H.TCPFlagAck, (uint)(1000 + (i * 1448)), 5, 1448);
            _segs[i] = b;
        }
        _sink = new GroSink();
        _gro = new GRO();
        _gro.Init(true);
        _gro.Dispatcher = _sink;
    }

    [Benchmark]
    public bool IptablesAcceptAll() => _accept.RunIn();

    [Benchmark]
    public bool IptablesNAT() => _nat.RunFwd();

    [Benchmark]
    public bool IptablesConntrackLookup()
    {
        _ct.GetConnAndUpdatePkt(_lookupPkt, false);
        return _lookupPkt.IsConnTrackConfigured();
    }

    [Benchmark]
    public long IptablesGROEnqueue()
    {
        foreach (byte[] s in _segs)
        {
            PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(s) });
            pkt.NetworkProtocolNumber = H.IPv4ProtocolNumber;
            pkt.RXChecksumValidated = true;
            _gro.Enqueue(pkt);
            pkt.DecRef();
        }
        _gro.Flush();
        return _sink.N;
    }
}
