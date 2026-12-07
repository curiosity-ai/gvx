// C# twins of oracle/bench_stack_test.go.
using BenchmarkDotNet.Attributes;
using Gvx.Tcpip.Stack;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class StackBench
{
    private readonly byte[] _frame = new byte[14 + 20 + 20 + 64];

    [Benchmark(Description = "StackPacket/ConsumeClone")]
    public int ConsumeClone()
    {
        PacketBuffer pk = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(_frame) });
        pk.LinkHeader().Consume(14, out _);
        pk.NetworkHeader().Consume(20, out _);
        pk.TransportHeader().Consume(20, out _);
        PacketBuffer c = pk.Clone();
        int n = c.Data().Size() + pk.HeaderSize();
        c.DecRef();
        pk.DecRef();
        return n;
    }

    [Benchmark(Description = "StackPacket/PushOutbound")]
    public int PushOutbound()
    {
        PacketBuffer pk = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = 54, Payload = Gvx.Buffer.MakeWithData(_frame.AsSpan(0, 64)) });
        pk.TransportHeader().Push(20).Clear();
        pk.NetworkHeader().Push(20).Clear();
        pk.LinkHeader().Push(14).Clear();
        int n = pk.Size();
        pk.DecRef();
        return n;
    }

    [Benchmark(Description = "StackPacket/DataTrimFront")]
    public int DataTrimFront()
    {
        PacketBuffer pk = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(_frame) });
        pk.NetworkHeader().Consume(20, out _);
        pk.Data().TrimFront(30);
        int n = pk.Data().Size();
        pk.DecRef();
        return n;
    }
}
