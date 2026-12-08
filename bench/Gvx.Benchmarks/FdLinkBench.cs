// C# twins of oracle/bench_fdlink_test.go: the sharedmem queues and the
// fdbased dispatch and write paths over a socketpair.
using System.Runtime.InteropServices;
using BenchmarkDotNet.Attributes;
using Gvx.Interop;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Link.Fdbased;
using Gvx.Tcpip.Link.Sharedmem.Queue;
using Gvx.Tcpip.Stack;
using FdOptions = Gvx.Tcpip.Link.Fdbased.Options;
using H = Gvx.Tcpip.Header.Header;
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

    private const int DispatchOps = 4096;
    private static readonly LinkAddress Mac0 = new([2, 0, 0, 0, 0, 1]);
    private static readonly LinkAddress Mac1 = new([2, 0, 0, 0, 0, 2]);
    private readonly byte[] _payload = new byte[64];
    private readonly byte[] _readBuf = new byte[2048];
    private byte[] _frame = [];
    private ILinkEndpoint _ep = null!;
    private int _epFd;
    private int _peer;
    private PacketBufferList _list;
    private readonly FdlSink _sink = new();

    private sealed class FdlSink : INetworkDispatcher
    {
        public long N;

        public void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt) => Interlocked.Increment(ref N);

        public void DeliverLinkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
        {
        }
    }

    private void SetupEndpoint(PacketDispatchMode mode)
    {
        if (Posix.Socketpair(1, 5, 0, out _epFd, out _peer) != 0)
        {
            throw new InvalidOperationException("socketpair");
        }
        _ep = Fdbased.New(new FdOptions
        {
            FDs = [_epFd],
            MTU = 1500,
            EthernetHeader = true,
            Address = Mac0,
            PacketDispatchMode = mode,
            ProcessorsPerChannel = 1,
        });
        _frame = new byte[H.EthernetMinimumSize + 64];
        new Ethernet(_frame).Encode(new EthernetFields { SrcAddr = Mac1, DstAddr = Mac0, Type = H.IPv4ProtocolNumber });
    }

    [GlobalSetup(Target = nameof(FdlFdbasedWrite))]
    public void SetupWrite() => SetupEndpoint(PacketDispatchMode.RecvMMsg);

    [GlobalSetup(Target = nameof(FdlFdbasedDispatchReadv))]
    public void SetupReadv()
    {
        SetupEndpoint(PacketDispatchMode.Readv);
        _ep.Attach(_sink);
    }

    [GlobalSetup(Target = nameof(FdlFdbasedDispatchRecvMMsg))]
    public void SetupRecvMMsg()
    {
        SetupEndpoint(PacketDispatchMode.RecvMMsg);
        _ep.Attach(_sink);
    }

    [GlobalCleanup(Targets = [nameof(FdlFdbasedWrite), nameof(FdlFdbasedDispatchReadv), nameof(FdlFdbasedDispatchRecvMMsg)])]
    public void CleanupEndpoint()
    {
        _ep.Attach(null);
        _ep.Close();
        Posix.Close(_epFd);
        Posix.Close(_peer);
    }

    [Benchmark]
    public void FdlFdbasedWrite()
    {
        PacketBuffer p = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = 32, Payload = Gvx.Buffer.MakeWithData(_payload) });
        p.NetworkProtocolNumber = H.IPv4ProtocolNumber;
        p.EgressRoute.LocalLinkAddress = Mac0;
        p.EgressRoute.RemoteLinkAddress = Mac1;
        _ep.AddHeader(p);
        _list.PushBack(p);
        _ep.WritePackets(_list, out _);
        _list.Reset();
        if (Posix.Read(_peer, _readBuf) < 0)
        {
            throw new InvalidOperationException("read");
        }
    }

    private void Dispatch()
    {
        long target = Interlocked.Read(ref _sink.N) + DispatchOps;
        for (int i = 0; i < DispatchOps; i++)
        {
            if (Posix.Write(_peer, _frame) < 0)
            {
                throw new InvalidOperationException("write");
            }
        }
        while (Interlocked.Read(ref _sink.N) < target)
        {
            Thread.Yield();
        }
    }

    [Benchmark(OperationsPerInvoke = DispatchOps)]
    public void FdlFdbasedDispatchReadv() => Dispatch();

    [Benchmark(OperationsPerInvoke = DispatchOps)]
    public void FdlFdbasedDispatchRecvMMsg() => Dispatch();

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
