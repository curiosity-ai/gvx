// C# twin of oracle/bench_tbf_test.go: the tbf qdisc write path.
using BenchmarkDotNet.Attributes;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using ChannelEP = Gvx.Tcpip.Link.Channel.Endpoint;
using ChannelLink = Gvx.Tcpip.Link.Channel.Channel;
using TbfLink = Gvx.Tcpip.Link.Qdisc.Tbf.Tbf;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class TbfBench
{
    /// <summary>A channel endpoint whose writes go nowhere.</summary>
    private sealed class DiscardLower(ChannelEP c) : ILinkEndpoint
    {
        public Error? WritePackets(PacketBufferList pkts, out long n)
        {
            n = pkts.Len();
            return null;
        }

        public uint MTU() => c.MTU();

        public void SetMTU(uint mtu) => c.SetMTU(mtu);

        public ushort MaxHeaderLength() => c.MaxHeaderLength();

        public LinkAddress LinkAddress() => c.LinkAddress();

        public void SetLinkAddress(LinkAddress addr) => c.SetLinkAddress(addr);

        public LinkEndpointCapabilities Capabilities() => c.Capabilities();

        public void Attach(INetworkDispatcher? dispatcher) => c.Attach(dispatcher);

        public bool IsAttached() => c.IsAttached();

        public void Wait() => c.Wait();

        public Gvx.Tcpip.Header.ARPHardwareType ARPHardwareType() => c.ARPHardwareType();

        public void AddHeader(PacketBuffer pkt) => c.AddHeader(pkt);

        public bool ParseHeader(PacketBuffer pkt) => c.ParseHeader(pkt);

        public void Close() => c.Close();

        public void SetOnCloseAction(Action? action) => c.SetOnCloseAction(action);
    }

    private readonly byte[] _payload = new byte[64];
    private IQueueingDiscipline _tbf = null!;

    [GlobalSetup]
    public void Setup() => _tbf = TbfLink.New(new DiscardLower(ChannelLink.New(4, 1500, default)), StdClock.NewStdClock(), 1UL << 40, 1 << 20, 1000);

    [GlobalCleanup]
    public void Cleanup() => _tbf.Close();

    [Benchmark]
    public void TbfWrite()
    {
        PacketBuffer p = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(_payload) });
        _tbf.WritePacket(p);
        p.DecRef();
    }
}
