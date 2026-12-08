// C# twin of oracle/bench_wgtun_test.go: the wgtun device read and write paths.
using BenchmarkDotNet.Attributes;
using Gvx.Tcpip.Link.Wgtun;
using Gvx.Tcpip.Stack;
using ChannelEP = Gvx.Tcpip.Link.Channel.Endpoint;
using ChannelLink = Gvx.Tcpip.Link.Channel.Channel;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class WgtunBench
{
    private readonly byte[] _payload = new byte[64];
    private readonly Memory<byte>[] _bufs = [new byte[1500]];
    private readonly int[] _sizes = new int[1];
    private readonly ReadOnlyMemory<byte>[] _wbufs;
    private ChannelEP _ep = null!;
    private Device _d = null!;
    private PacketBufferList _l;

    public WgtunBench()
    {
        byte[] ip4 = new byte[60];
        ip4[0] = 0x45;
        _wbufs = [ip4];
    }

    [GlobalSetup]
    public void Setup()
    {
        _ep = ChannelLink.New(Wgtun.DefaultQueueSize, 1420, default);
        _ep.Attach(new LinkSink());
        _d = Wgtun.New(_ep, "wg0");
    }

    [GlobalCleanup]
    public void Cleanup() => _d.Close();

    [Benchmark]
    public void WgtunReadWrite()
    {
        _l.PushBack(PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(_payload) }));
        _ep.WritePackets(_l, out _);
        _l.Reset();
        if (_d.Read(_bufs, _sizes, 0, out _) is { } re)
        {
            throw re;
        }
        if (_d.Write(_wbufs, 0, out _) is { } we)
        {
            throw we;
        }
    }
}
