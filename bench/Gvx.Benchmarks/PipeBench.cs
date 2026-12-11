using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Pipe;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using PipeT = Gvx.Sentry.Kernel.Pipe.Pipe;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_pipe_test.go. Each invocation moves 512 bytes 1024
// times, as in Go.

[Config(typeof(PortConfig))]
public class PipeBench
{
    private SysvIpcBench.BenchCtx _ctx = null!;
    private VirtualDentry _vd;
    private FileDescription _ra = null!, _wa = null!, _rc = null!, _wc = null!;
    private IOSequence _src, _dst;

    [GlobalSetup]
    public void Setup()
    {
        _ctx = SysvIpcBench.BenchCtx.New();
        var vfsObj = new VirtualFilesystem();
        if (vfsObj.Init(_ctx) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("vfs");
        }
        _vd = vfsObj.NewAnonVirtualDentry("pipe");
        if (new VFSPipe(false, PipeT.DefaultPipeSize).ReaderWriterPair(_ctx, _vd.Mount, _vd.Dentry, 0, out FileDescription? ra, out FileDescription? wa) != Errno.NOERRNO ||
            new VFSPipe(false, PipeT.DefaultPipeSize).ReaderWriterPair(_ctx, _vd.Mount, _vd.Dentry, 0, out FileDescription? rc, out FileDescription? wc) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("pipe");
        }
        (_ra, _wa, _rc, _wc) = (ra!, wa!, rc!, wc!);
        _src = IOSequence.OfBytes(new byte[512]);
        _dst = IOSequence.OfBytes(new byte[512]);
    }

    [Benchmark(Description = "Pipe/WriteRead512")]
    public void WriteRead512()
    {
        for (int i = 0; i < 1024; i++)
        {
            if (_wa.Write(_ctx, _src, default, out _) != Errno.NOERRNO || _ra.Read(_ctx, _dst, default, out _) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("io");
            }
        }
    }

    [Benchmark(Description = "Pipe/Splice512")]
    public void Splice512()
    {
        var ra = (VFSPipeFD)_ra.Impl();
        var wc = (VFSPipeFD)_wc.Impl();
        for (int i = 0; i < 1024; i++)
        {
            if (_wa.Write(_ctx, _src, default, out _) != Errno.NOERRNO ||
                PipeT.Splice(_ctx, wc, ra, 512, out _) != Errno.NOERRNO ||
                _rc.Read(_ctx, _dst, default, out _) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("splice");
            }
        }
    }
}
