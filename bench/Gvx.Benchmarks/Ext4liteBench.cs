using BenchmarkDotNet.Attributes;
using Gvx.Tests;
using Gvx.Usermem;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_ext4lite_test.go. Both sides mount a fresh volume in
// a host file through the script interpreter's state.

[Config(typeof(PortConfig))]
public class Ext4liteBench
{
    private Ext4liteBenchState _st = null!;
    private IOSequence _seq;

    [GlobalSetup]
    public void Setup()
    {
        _st = new Ext4liteBenchState();
        // A 64-byte-aligned window of a pinned array, as TmpfsBench uses, so
        // both sides copy alignment-equivalent buffers.
        byte[] buf = GC.AllocateArray<byte>(8192, pinned: true);
        ulong addr = (ulong)System.Runtime.InteropServices.Marshal.UnsafeAddrOfPinnedArrayElement(buf, 0);
        ulong off = (64 - (addr & 63)) & 63;
        _seq = new IOSequence(new BytesIO(buf), AddrRangeSeq.Of(new AddrRange(new Addr(off), new Addr(off + 4096))), default);
    }

    [GlobalCleanup]
    public void Cleanup() => _st.Dispose();

    [Benchmark(Description = "Ext4lite/Read4K")]
    public void Read4K() => _st.Read4K(_seq);

    [Benchmark(Description = "Ext4lite/Write4K")]
    public void Write4K() => _st.Write4K(_seq);

    [Benchmark(Description = "Ext4lite/Lookup")]
    public void Lookup() => _st.Lookup();
}
