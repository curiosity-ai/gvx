// C# twins of oracle/bench_xdp_test.go: the pkg/xdp rings over pinned memory.
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using BenchmarkDotNet.Attributes;
using Gvx.Xdp;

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

    [GlobalSetup]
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
}
