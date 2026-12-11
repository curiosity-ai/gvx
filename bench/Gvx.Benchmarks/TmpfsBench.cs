using BenchmarkDotNet.Attributes;
using Gvx.Tests;
using Gvx.Usermem;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_tmpfs_test.go. Both sides drive tmpfs through the
// script interpreter's state over a memfd-backed MemoryFile.

[Config(typeof(PortConfig))]
public class TmpfsBench
{
    private TmpfsBenchState _st = null!;
    private IOSequence _seq;

    [GlobalSetup]
    public void Setup()
    {
        _st = new TmpfsBenchState();
        _seq = AlignedSeq();
        _st.Write4K(_seq);
    }

    // Go allocates a 4 KiB buffer from a page-aligned size class, and copy
    // speed depends on destination alignment. Use a 64-byte-aligned window
    // of a pinned array so both sides copy alignment-equivalent buffers.
    private static IOSequence AlignedSeq()
    {
        byte[] buf = GC.AllocateArray<byte>(8192, pinned: true);
        ulong addr = (ulong)System.Runtime.InteropServices.Marshal.UnsafeAddrOfPinnedArrayElement(buf, 0);
        ulong off = (64 - (addr & 63)) & 63;
        return new IOSequence(new BytesIO(buf), AddrRangeSeq.Of(new AddrRange(new Addr(off), new Addr(off + 4096))), default);
    }

    [GlobalCleanup]
    public void Cleanup() => _st.Dispose();

    [Benchmark(Description = "Tmpfs/Write4K")]
    public void Write4K() => _st.Write4K(_seq);

    [Benchmark(Description = "Tmpfs/Read4K")]
    public void Read4K() => _st.Read4K(_seq);

    [Benchmark(Description = "Tmpfs/Lookup")]
    public void Lookup() => _st.Lookup();
}
