using BenchmarkDotNet.Attributes;
using Gvx.Tests;
using Gvx.Usermem;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_overlay_test.go. Both sides drive an overlay of two
// tmpfs layers through the script interpreter's state.

[Config(typeof(PortConfig))]
public class OverlayBench
{
    private OverlayBenchState _st = null!;
    private IOSequence _seq;

    [GlobalSetup]
    public void Setup()
    {
        _st = new OverlayBenchState();
        // A 64-byte-aligned window of a pinned array, as TmpfsBench uses, so
        // both sides copy alignment-equivalent buffers.
        byte[] buf = GC.AllocateArray<byte>(8192, pinned: true);
        ulong addr = (ulong)System.Runtime.InteropServices.Marshal.UnsafeAddrOfPinnedArrayElement(buf, 0);
        ulong off = (64 - (addr & 63)) & 63;
        _seq = new IOSequence(new BytesIO(buf), AddrRangeSeq.Of(new AddrRange(new Addr(off), new Addr(off + 4096))), default);
    }

    [GlobalCleanup]
    public void Cleanup() => _st.Dispose();

    [Benchmark(Description = "Overlay/Lookup2Layers")]
    public void Lookup2Layers() => _st.Lookup();

    [Benchmark(Description = "Overlay/ReadLower4K")]
    public void ReadLower4K() => _st.Read4K(_seq);
}
