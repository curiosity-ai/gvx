using BenchmarkDotNet.Attributes;
using Gvx.Tests;
using Gvx.Usermem;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_goferclient_test.go. Both sides mount the gofer
// client over a lisafs connection to the memfs fixture through the golden
// interpreter's state. The 4 KiB buffer is page-aligned, as Go's allocator
// aligns make([]byte, 4096).

[Config(typeof(PortConfig))]
public class GoferClientBench
{
    private GoferClientBenchState _st = null!;
    private IOSequence _seq;

    [GlobalSetup]
    public void Setup()
    {
        _st = new GoferClientBenchState();
        byte[] buf = GC.AllocateArray<byte>(8192, pinned: true);
        ulong addr = (ulong)System.Runtime.InteropServices.Marshal.UnsafeAddrOfPinnedArrayElement(buf, 0);
        ulong off = (4096 - (addr & 4095)) & 4095;
        _seq = new IOSequence(new BytesIO(buf), AddrRangeSeq.Of(new AddrRange(new Addr(off), new Addr(off + 4096))), default);
    }

    [GlobalCleanup]
    public void Cleanup() => _st.Dispose();

    [Benchmark(Description = "GoferClient/ReadCached4K")]
    public void ReadCached4K() => _st.Read4K(_seq);

    [Benchmark(Description = "GoferClient/WriteCached4K")]
    public void WriteCached4K() => _st.Write4K(_seq);

    [Benchmark(Description = "GoferClient/StatCached")]
    public void StatCached() => _st.Stat();

    [Benchmark(Description = "GoferClient/OpenClose")]
    public void OpenClose() => _st.OpenClose();
}

// Twins of BenchmarkGoferDirectfs in oracle/bench_goferclient_test.go. Both
// sides mount the gofer client in directfs mode over a host tree with
// remote revalidation, so a stat revalidates with statx(2) on the host and
// an open reopens the control FD through /proc/self/fd.
[Config(typeof(PortConfig))]
public class GoferDirectfsBench
{
    private GoferClientBenchState _st = null!;

    [GlobalSetup]
    public void Setup() => _st = new GoferClientBenchState(GoferClientBenchState.DirectfsSetup, "/h/hfile", "/h");

    [GlobalCleanup]
    public void Cleanup() => _st.Dispose();

    [Benchmark(Description = "GoferDirectfs/StatRevalidate")]
    public void StatRevalidate() => _st.Stat();

    [Benchmark(Description = "GoferDirectfs/OpenClose")]
    public void OpenClose() => _st.OpenClose();
}
