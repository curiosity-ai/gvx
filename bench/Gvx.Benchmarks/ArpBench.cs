// C# twins of oracle/bench_arp_test.go: ARP reply handling and route lookup
// through policy rules.
using BenchmarkDotNet.Attributes;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using Gvx.Tests;
using ArpPkg = Gvx.Tcpip.Network.Arp.Arp;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class ArpBench
{
    private Stack _s = null!;
    private ChanLink _link = null!;
    private byte[] _frame = [];
    private StackCoreBench _core = null!;
    private Address _dst;

    [GlobalSetup]
    public void Setup()
    {
        _s = Stack.New(new Options
        {
            NetworkProtocols = [ArpPkg.NewProtocol, _ => new TnProtocol(Header.IPv4ProtocolNumber, noRes: true)],
            Clock = ManualClock.NewManualClock(),
            RandSource = new SplitMix(7),
            SecureRNG = new MemoryStream(new byte[64]),
        });
        _link = new ChanLink(new LinkAddress([2, 0, 0, 0, 0, 1]), LinkEndpointCapabilities.CapabilityResolutionRequired);
        _s.CreateNIC((NICID)1, _link);
        _s.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = Header.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(Address.AddrFrom4(10, 0, 0, 1), 24) }, default);
        _frame = new byte[Header.ARPSize];
        var h = new ARP(_frame);
        h.SetIPv4OverEthernet();
        h.SetOp(ARPOp.ARPReply);
        new byte[] { 2, 0, 0, 0, 0, 0xa }.CopyTo(h.HardwareAddressSender());
        new byte[] { 10, 0, 0, 2 }.CopyTo(h.ProtocolAddressSender());
        new byte[] { 2, 0, 0, 0, 0, 1 }.CopyTo(h.HardwareAddressTarget());
        new byte[] { 10, 0, 0, 1 }.CopyTo(h.ProtocolAddressTarget());

        _core = new StackCoreBench();
        _core.Setup();
        for (int i = 0; i < 3; i++)
        {
            _core.S.AddRule(TestNet.TnProto, new PolicyRule
            {
                Priority = (uint)(100 * (i + 1)),
                Action = RuleAction.RuleActionToTable,
                Table = (uint)(100 + i),
                SuppressPrefixLen = -1,
                MarkMask = 0xff,
                Mark = (uint)(i + 1),
            }, default);
        }
        _dst = Address.AddrFrom4(172, 16, 9, 7);
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _s.Destroy();
        _core.Cleanup();
    }

    [Benchmark(Description = "ArpHandle/Reply")]
    public void Reply()
    {
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(_frame) });
        _link.Disp!.DeliverNetworkPacket(ArpPkg.ProtocolNumber, pkt);
        pkt.DecRef();
    }

    [Benchmark(Description = "StackLookupRoute/Rules")]
    public NICID LookupRules()
    {
        _core.S.LookupRoute(default, 0, default, _dst, TestNet.TnProto, out TcpipRoute? rt);
        return rt!.NIC;
    }
}
