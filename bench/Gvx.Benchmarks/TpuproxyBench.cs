// C# twin of oracle/bench_tpuproxy_test.go: a host VFIO_DEVICE_GET_IRQ_INFO
// ioctl with a parameter pointer on /dev/null, which fails with ENOTTY.
using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Devices.Tpuproxy;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class TpuproxyBench
{
    private int _fd;
    private VFIOIrqInfo _info;

    [GlobalSetup]
    public void Setup()
    {
        _fd = Posix.Open("/dev/null\0"u8, Linux.O_RDONLY | Linux.O_CLOEXEC, 0);
        if (_fd < 0)
        {
            throw new InvalidOperationException("open /dev/null failed");
        }
        _info = new VFIOIrqInfo { Argsz = 16, Index = 2 };
    }

    [GlobalCleanup]
    public void Cleanup() => Posix.Close(_fd);

    [Benchmark(Description = "TpuproxyIoctlInvokePtrArg")]
    public Errno IoctlInvokePtrArg()
    {
        Errno err = Util.IOCTLInvokePtrArg(_fd, Linux.VFIO_DEVICE_GET_IRQ_INFO, ref _info, out _);
        return err == Errno.ENOTTY ? err : throw new InvalidOperationException(err.ToString());
    }
}
