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

    private sealed class Host
    {
        public readonly IContext Ctx = Context.Background();
        public readonly IEndpoint Ep;
        public readonly int Peer;
        public readonly ReadOnlyMemory<byte>[] Send = [new byte[64]];
        public readonly Memory<byte>[] Recv = [new byte[64]];
        private readonly byte[] _buf = new byte[64];

        public Host()
        {
            const int SOCK_CLOEXEC = 0x80000;
            Interop.Posix.Socketpair(1, (int)Linux.SOCK_SEQPACKET | SOCK_CLOEXEC, 0, out int fd, out Peer);
            Interop.UnixSocket.SetNonblock(Peer);
            var q = new Gvx.Waiter.Queue();
            SCMSender.NewSCMSender(fd, q, ByteString.FromString("/bench"), out SCMSender? scme);
            scme!.Init();
            Ep = Transport.NewExternal(new SockType(Linux.SOCK_SEQPACKET), new Ids(), q, scme, scme);
        }

        public void Run()
        {
            for (int i = 0; i < Ops; i++)
            {
                Ep.SendMsg(Ctx, Send, default, null, out _, out _);
                Interop.Posix.Read(Peer, _buf);
                Interop.Posix.Write(Peer, _buf);
                Ep.RecvMsg(Ctx, Recv, default, out _, out _);
            }
        }
    }

    private readonly Host _host = new();

    [Benchmark(Description = "UnixTransport/HostSeqpacketSendRecv64")]
    public void HostSeqpacketSendRecv64() => _host.Run();
}
