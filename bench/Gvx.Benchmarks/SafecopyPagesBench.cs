// Twin of BenchmarkSafecopyPages (oracle/bench_safecopy_test.go): pkg/safecopy
// copies between page-aligned anonymous mappings. With GVX_SAFECOPY_DISABLE=1
// the same benchmarks measure the managed copies that run where
// Gvx.Interop.SafecopyHost is not installed.

using BenchmarkDotNet.Attributes;
using Gvx.Interop;
using SC = Gvx.Safecopy.Safecopy;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class SafecopyPagesBench
{
    private const int Max = 64 << 10;
    private nint _src;
    private nint _dst;

    [GlobalSetup]
    public void Setup()
    {
        const int protRead = 1, protWrite = 2, mapPrivate = 2, mapAnonymous = 0x20;
        _src = (nint)Posix.Mmap(0, Max, protRead | protWrite, mapPrivate | mapAnonymous, -1, 0);
        _dst = (nint)Posix.Mmap(0, Max, protRead | protWrite, mapPrivate | mapAnonymous, -1, 0);
        Span<byte> s = HostMemory.Span(_src, Max);
        for (int i = 0; i < Max; i++)
        {
            s[i] = (byte)i;
        }
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        Posix.Munmap(_src, Max);
        Posix.Munmap(_dst, Max);
    }

    [Benchmark(Description = "SafecopyPages/CopyIn/4K")]
    public int CopyIn4K() => CopyIn(4 << 10);

    [Benchmark(Description = "SafecopyPages/CopyIn/64K")]
    public int CopyIn64K() => CopyIn(64 << 10);

    [Benchmark(Description = "SafecopyPages/CopyOut/4K")]
    public int CopyOut4K() => CopyOut(4 << 10);

    [Benchmark(Description = "SafecopyPages/CopyOut/64K")]
    public int CopyOut64K() => CopyOut(64 << 10);

    [Benchmark(Description = "SafecopyPages/Copy/4K")]
    public ulong Copy4K() => Copy(4 << 10);

    [Benchmark(Description = "SafecopyPages/Copy/64K")]
    public ulong Copy64K() => Copy(64 << 10);

    [Benchmark(Description = "SafecopyPages/ZeroOut/4K")]
    public ulong ZeroOut4K() => ZeroOut(4 << 10);

    [Benchmark(Description = "SafecopyPages/ZeroOut/64K")]
    public ulong ZeroOut64K() => ZeroOut(64 << 10);

    private int CopyIn(int n)
    {
        SC.CopyIn(HostMemory.Span(_dst, n), _src, out int done);
        return done;
    }

    private int CopyOut(int n)
    {
        SC.CopyOut(_dst, HostMemory.Span(_src, n), out int done);
        return done;
    }

    private ulong Copy(int n)
    {
        SC.Copy(_dst, _src, (ulong)n, out ulong done);
        return done;
    }

    private ulong ZeroOut(int n)
    {
        SC.ZeroOut(_dst, (ulong)n, out ulong done);
        return done;
    }
}
