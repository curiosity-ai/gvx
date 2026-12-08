using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Pipefs;
using Gvx.Sentry.Vfs;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Benchmarks;

// Twin of oracle/bench_pipefs_test.go. Each invocation creates a connected
// pipe pair, as pipe(2) does, and closes both ends.

[Config(typeof(PortConfig))]
public class PipefsBench
{
    private SysvIpcBench.BenchCtx _ctx = null!;
    private Mount _mnt = null!;

    [GlobalSetup]
    public void Setup()
    {
        _ctx = SysvIpcBench.BenchCtx.New();
        var vfsObj = new VirtualFilesystem();
        if (vfsObj.Init(_ctx) != Errno.NOERRNO || Pipefs.NewFilesystem(vfsObj, out VfsFilesystem? fs) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("pipefs");
        }
        _mnt = vfsObj.NewDisconnectedMount(fs!, null, default);
        fs!.DecRef(_ctx);
    }

    [Benchmark(Description = "Pipefs/NewPipe")]
    public void NewPipe()
    {
        if (Pipefs.NewConnectedPipeFDs(_ctx, _mnt, 0, out FileDescription? r, out FileDescription? w) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("pipe");
        }
        r!.DecRef(_ctx);
        w!.DecRef(_ctx);
    }
}
