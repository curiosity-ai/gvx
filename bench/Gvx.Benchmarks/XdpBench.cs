// C# twins of oracle/bench_xdp_test.go: the pkg/xdp rings over pinned
// memory, and the AF_XDP link endpoint write path over a real socket.
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using BenchmarkDotNet.Attributes;
using Gvx.Interop;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using Gvx.Xdp;
using LinkXdp = Gvx.Tcpip.Link.Xdp;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class XdpBench
{
    private const uint N = 64;
    private const uint Mask = N - 1;
    private readonly byte[] _fr = GC.AllocateArray<byte>(64 + (int)N * 8, pinned: true);
    private readonly byte[] _rx = GC.AllocateArray<byte>(64 + (int)N * 16, pinned: true);
    private readonly byte[] _umem = GC.AllocateArray<byte>(128 * 2048, pinned: true);
    private ControlBlock _cb = null!;

    private static nint A(byte[] b) => Marshal.UnsafeAddrOfPinnedArrayElement(b, 0);

    [GlobalSetup(Target = nameof(XdpRxRoundTrip))]
    public void Setup()
    {
        var off = new XDPRingOffset { Producer = 0, Consumer = 4, Flags = 8, Desc = 64 };
        _cb = new ControlBlock { UMEM = new Umem(A(_umem), (ulong)_umem.Length, 0, 128, 2048) };
        _cb.Fill.Init(A(_fr), (ulong)_fr.Length, off, N);
        _cb.RX.Init(A(_rx), (ulong)_rx.Length, off, N);
    }

    [Benchmark]
    public void XdpRxRoundTrip()
    {
        ControlBlock cb = _cb;
        cb.UMEM.Lock();
        cb.Fill.FillAll(cb.UMEM);
        cb.UMEM.Unlock();
        Span<byte> fr = _fr;
        Span<byte> rx = _rx;
        uint fc = BinaryPrimitives.ReadUInt32LittleEndian(fr[4..]);
        ulong addr = BinaryPrimitives.ReadUInt64LittleEndian(fr[(64 + (int)(fc & Mask) * 8)..]);
        BinaryPrimitives.WriteUInt32LittleEndian(fr[4..], fc + 1);
        uint rp = BinaryPrimitives.ReadUInt32LittleEndian(rx);
        Span<byte> d0 = rx[(64 + (int)(rp & Mask) * 16)..];
        BinaryPrimitives.WriteUInt64LittleEndian(d0, addr);
        BinaryPrimitives.WriteUInt32LittleEndian(d0[8..], 60);
        BinaryPrimitives.WriteUInt32LittleEndian(d0[12..], 0);
        BinaryPrimitives.WriteUInt32LittleEndian(rx, rp + 1);
        uint n = cb.RX.Peek(out uint idx);
        cb.UMEM.Lock();
        for (uint j = 0; j < n; j++)
        {
            XDPDesc d = cb.RX.Get(idx + j);
            _ = cb.UMEM.Get(d);
            cb.UMEM.FreeFrame(d.Addr);
        }
        cb.UMEM.Unlock();
        cb.RX.Release(n);
    }

    private int _fd = -1;
    private LinkXdp.Endpoint? _ep;
    private PacketBufferList _list;
    private nint _txCons;
    private nint _txRing;
    private nint _crProd;
    private nint _crRing;
    private uint _mask;

    [GlobalSetup(Target = nameof(XdpLinkWrite))]
    public void SetupLink()
    {
        _fd = Posix.Socket(XdpConsts.AF_XDP, 3, 0);
        if (_fd < 0)
        {
            throw new InvalidOperationException($"AF_XDP socket: errno {-_fd}");
        }
        var mac0 = new LinkAddress([2, 0, 0, 0, 0, 1]);
        _ep = (LinkXdp.Endpoint)LinkXdp.Xdp.New(new LinkXdp.Options { FD = _fd, Address = mac0 });
        ControlBlock cb = _ep.Control;
        _txCons = cb.TX._r.Consumer;
        _txRing = cb.TX._r.Ring;
        _crProd = cb.Completion._r.Producer;
        _crRing = cb.Completion._r.Ring;
        _mask = cb.TX._mask;
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = 32, Payload = Gvx.Buffer.MakeWithData(new byte[64]) });
        pkt.NetworkProtocolNumber = (NetworkProtocolNumber)0x0800;
        pkt.EgressRoute.LocalLinkAddress = mac0;
        pkt.EgressRoute.RemoteLinkAddress = new LinkAddress([2, 0, 0, 0, 0, 2]);
        _ep.AddHeader(pkt);
        _list.PushBack(pkt);
    }

    [GlobalCleanup(Target = nameof(XdpLinkWrite))]
    public void CleanupLink()
    {
        _list.Reset();
        _ep?.Close();
        Posix.Close(_fd);
    }

    [Benchmark]
    public void XdpLinkWrite()
    {
        _ep!.WritePackets(_list, out _);
        ref uint tcons = ref HostMemory.Ref<uint>(_txCons);
        uint tc = tcons;
        ulong addr = HostMemory.Ref<ulong>(_txRing + (nint)((tc & _mask) * 16));
        tcons = tc + 1;
        ref uint cprod = ref HostMemory.Ref<uint>(_crProd);
        uint cp = cprod;
        HostMemory.Ref<ulong>(_crRing + (nint)((cp & _mask) * 8)) = addr;
        cprod = cp + 1;
    }
}
