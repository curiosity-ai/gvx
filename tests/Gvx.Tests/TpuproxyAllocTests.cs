// Allocation tests of tpuproxy's host ioctl helpers (Go tpuproxy/util):
// parameters go through the pinned per-thread HostArena, so a host ioctl
// allocates nothing.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Devices.Tpuproxy;

namespace Gvx.Tests;

public sealed class TpuproxyAllocTests
{
    [Fact]
    public void IoctlInvokesDoNotAllocate()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        int fd = Posix.Open("/dev/null\0"u8, Linux.O_RDONLY | Linux.O_CLOEXEC, 0);
        Assert.True(fd >= 0);
        try
        {
            int fails = 0;
            long bytes = Alloc.Min(() =>
            {
                Span<byte> buf = stackalloc byte[32];
                for (int i = 0; i < 1000; i++)
                {
                    var info = new VFIOIrqInfo { Argsz = 16, Index = 2 };
                    if (Util.IOCTLInvokePtrArg(fd, Linux.VFIO_DEVICE_GET_IRQ_INFO, ref info, out _) != Errno.ENOTTY)
                    {
                        fails++;
                    }
                    if (Util.IOCTLInvokePtrArg(fd, Linux.VFIO_DEVICE_GET_INFO, buf, out _) != Errno.ENOTTY)
                    {
                        fails++;
                    }
                    if (Util.IOCTLInvoke(fd, Linux.VFIO_CHECK_EXTENSION, 3, out _) != Errno.ENOTTY)
                    {
                        fails++;
                    }
                }
            });
            Assert.Equal(0, fails);
            Assert.Equal(0, bytes);
        }
        finally
        {
            Posix.Close(fd);
        }
    }
}
