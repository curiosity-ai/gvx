using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Mqfs;
using Gvx.Sentry.Kernel.Mq;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using MqAccess = Gvx.Sentry.Kernel.Mq.AccessType;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_mqfs_test.go.

[Config(typeof(PortConfig))]
public class MqfsBench
{
    private SysvIpcBench.BenchCtx _ctx = null!;
    private Registry _reg = null!;
    private FileDescription _fd = null!;
    private IOSequence _dst;

    [GlobalSetup]
    public void Setup()
    {
        _ctx = SysvIpcBench.BenchCtx.New();
        var vfsObj = new VirtualFilesystem();
        if (vfsObj.Init(_ctx) != Errno.NOERRNO ||
            RegistryImpl.NewRegistryImpl(_ctx, vfsObj, _ctx.Creds, out RegistryImpl? impl) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("mqfs");
        }
        _reg = new Registry(_ctx.Creds.UserNamespace, impl!);
        if (_reg.FindOrCreate(_ctx, new OpenOpts { Name = "q", Access = MqAccess.ReadWrite, Create = true }, new FileMode(0x1A4), null, out FileDescription? fd) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("create");
        }
        fd!.DecRef(_ctx);
        if (_reg.FindOrCreate(_ctx, new OpenOpts { Name = "q", Access = MqAccess.ReadOnly }, default, null, out fd) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("open");
        }
        _fd = fd!;
        _dst = IOSequence.OfBytes(new byte[128]);
    }

    [Benchmark(Description = "Mqfs/OpenExisting")]
    public void OpenExisting()
    {
        if (_reg.FindOrCreate(_ctx, new OpenOpts { Name = "q", Access = MqAccess.ReadOnly }, default, null, out FileDescription? fd) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("open");
        }
        fd!.DecRef(_ctx);
    }

    [Benchmark(Description = "Mqfs/ReadStatus")]
    public void ReadStatus()
    {
        if (_fd.PRead(_ctx, _dst, 0, default, out _) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("read");
        }
    }
}
