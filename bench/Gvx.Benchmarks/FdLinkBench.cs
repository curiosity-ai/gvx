// C# twins of oracle/bench_fdlink_test.go: the sharedmem queues and the
// fdbased dispatch and write paths over a socketpair.
using System.Runtime.InteropServices;
using BenchmarkDotNet.Attributes;
using Gvx.Tcpip.Link.Sharedmem.Queue;
using PipeRx = Gvx.Tcpip.Link.Sharedmem.Pipe.Rx;
using PipeTx = Gvx.Tcpip.Link.Sharedmem.Pipe.Tx;
using Q = Gvx.Tcpip.Link.Sharedmem.Queue.Queue;
using QueueRx = Gvx.Tcpip.Link.Sharedmem.Queue.Rx;
using QueueTx = Gvx.Tcpip.Link.Sharedmem.Queue.Tx;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class FdLinkBench
{
    private readonly byte[] _txb = GC.AllocateArray<byte>(4096, pinned: true);
    private readonly byte[] _rxb = GC.AllocateArray<byte>(4096, pinned: true);
    private readonly byte[] _shared = GC.AllocateArray<byte>(8, pinned: true);
    private QueueTx _qtx;
    private QueueRx _qrx;
    private PipeRx _peerRx;
    private PipeTx _peerTx;
    private TxBuffer _b1 = null!;
    private readonly RxBuffer[] _post = [new RxBuffer { Offset = 0, Size = 2048, ID = 7 }];
    private readonly List<RxBuffer> _out = new(4);
    private ulong _i;

    private static nint Addr(byte[] b) => Marshal.UnsafeAddrOfPinnedArrayElement(b, 0);

    [GlobalSetup(Target = nameof(FdlQueueTxRoundTrip))]
    public void SetupTx()
    {
        _qtx.Init(Addr(_txb), _txb.Length, Addr(_rxb), _rxb.Length, Addr(_shared));
        _peerRx.Init(Addr(_txb), _txb.Length);
        _peerTx.Init(Addr(_rxb), _rxb.Length);
        _b1 = new TxBuffer { Offset = 0, Size = 2048, Next = new TxBuffer { Offset = 4096, Size = 2048 } };
    }

    [GlobalSetup(Target = nameof(FdlQueueRxRoundTrip))]
    public void SetupRx()
    {
        _qrx.Init(Addr(_txb), _txb.Length, Addr(_rxb), _rxb.Length, Addr(_shared));
        _peerRx.Init(Addr(_txb), _txb.Length);
        _peerTx.Init(Addr(_rxb), _rxb.Length);
    }

    [Benchmark]
    public void FdlQueueTxRoundTrip()
    {
        if (!_qtx.Enqueue(_i++, 3000, 2, _b1))
        {
            throw new InvalidOperationException("enqueue");
        }
        _peerRx.TryPull(out Span<byte> p);
        ulong id = Q.DecodeTxPacketHeader(p).ID;
        _peerRx.Flush();
        _peerTx.TryPush(8, out Span<byte> c);
        Q.EncodeTxCompletion(c, id);
        _peerTx.Flush();
        if (!_qtx.CompletedPacket(out _))
        {
            throw new InvalidOperationException("completion");
        }
    }

    [Benchmark]
    public void FdlQueueRxRoundTrip()
    {
        if (!_qrx.PostBuffers(_post))
        {
            throw new InvalidOperationException("post");
        }
        _peerRx.TryPull(out Span<byte> p);
        RxBuffer rb = Q.DecodeRxBufferHeader(p);
        _peerRx.Flush();
        _peerTx.TryPush(Q.RxCompletionSize(1), out Span<byte> c);
        Q.EncodeRxCompletion(c, 1500, 0);
        rb.Size = 1500;
        Q.EncodeRxCompletionBuffer(c, 0, rb);
        _peerTx.Flush();
        _out.Clear();
        if (_qrx.Dequeue(_out) != 1500)
        {
            throw new InvalidOperationException("dequeue");
        }
    }
}
