using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.UniqueId;
using IEndpoint = Gvx.Sentry.Socket.Unix.Transport.IEndpoint;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_unixtransport_test.go. Each op runs 1024 times per
// invocation, as in Go.

[Config(typeof(PortConfig))]
public class UnixTransportBench
{
    private const int Ops = 1024;

    private sealed class Ids : IProvider
    {
        private ulong _next;

        public ulong UniqueID() => ++_next;
    }

    private sealed class Pair(long stype, int size)
    {
        public readonly IContext Ctx = Context.Background();
        public IEndpoint B = null!;
        public readonly ReadOnlyMemory<byte>[] Send = [new byte[size]];
        public readonly Memory<byte>[] Recv = [new byte[size]];
        private readonly Memory<byte> _buf = new byte[size];

        public Pair Init()
        {
            (IEndpoint a, IEndpoint b) = Transport.NewPair(Ctx, new SockType(stype), new Ids());
            _a = a;
            B = b;
            return this;
        }

        private IEndpoint _a = null!;

        public void Run()
        {
            for (int i = 0; i < Ops; i++)
            {
                _a.SendMsg(Ctx, Send, default, null, out _, out _);
                // Go builds a new [][]byte per receive; the port reuses the array.
                Recv[0] = _buf;
                B.RecvMsg(Ctx, Recv, default, out _, out _);
            }
        }
    }

    private readonly Pair _seq = new Pair(Linux.SOCK_SEQPACKET, 64).Init();
    private readonly Pair _stream = new Pair(Linux.SOCK_STREAM, 4096).Init();
    private readonly Pair _dgram = new Pair(Linux.SOCK_DGRAM, 512).Init();

    [Benchmark(Description = "UnixTransport/SeqpacketSendRecv64")]
    public void SeqpacketSendRecv64() => _seq.Run();

    [Benchmark(Description = "UnixTransport/StreamSendRecv4096")]
    public void StreamSendRecv4096() => _stream.Run();

    [Benchmark(Description = "UnixTransport/DgramSendRecv512")]
    public void DgramSendRecv512() => _dgram.Run();
}
