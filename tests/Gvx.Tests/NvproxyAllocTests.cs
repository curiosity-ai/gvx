// Allocation tests of nvproxy's host invocation paths: parameters and the
// buffers they point to go through the pinned per-thread HostArena, so a
// host ioctl allocates nothing.

using Gvx.Abi.Nvgpu;
using Gvx.Errors;
using Gvx.Sentry.Devices;
using Gvx.Sentry.Devices.Nvproxy;
using Gvx.Sentry.Devices.Nvproxy.Nvconf;
using NvgpuPkg = Gvx.Abi.Nvgpu.Nvgpu;
using NvproxyPkg = Gvx.Sentry.Devices.Nvproxy.Nvproxy;

namespace Gvx.Tests;

[Collection(KernelFixtureCollection.Name)]
public sealed class NvproxyAllocTests
{
    // A host whose calls succeed and do nothing.
    private sealed class NullHost : IDeviceProxyHost
    {
        public long Calls;

        public long Ioctl(int fd, ulong cmd, ulong arg)
        {
            Calls++;
            return 0;
        }

        public int Openat(string path, int flags) => -2;

        public int Close(int fd) => 0;

        public long Mmap(ulong addr, ulong length, int prot, int flags, int fd, long offset) => -22;

        public long Munmap(ulong addr, ulong length) => 0;

        public long Mremap(ulong oldAddr, ulong oldSize, ulong newSize, int flags, ulong newAddr) => -22;

        public long Madvise(ulong addr, ulong length, int advice) => 0;

        public long Pread(int fd, ulong buf, ulong count, long offset) => 0;

        public long Pwrite(int fd, ulong buf, ulong count, long offset) => 0;

        public int Eventfd(uint initval, int flags) => -22;
    }

    private struct State
    {
        public FrontendIoctlState Fi;
        public UvmIoctlState Ui;
    }

    [Fact]
    public void HostInvokesDoNotAllocate()
    {
        IDeviceProxyHost old = DeviceProxyHost.Current;
        var host = new NullHost();
        DeviceProxyHost.Current = host;
        try
        {
            var nvp = new NvidiaProxy { CapsEnabled = DriverCaps.CapCompute | DriverCaps.CapUtility };
            var fd = new FrontendFD(new FrontendDevice(nvp, 0)) { HostFD = 1000 };
            var st = new State
            {
                Fi = new FrontendIoctlState { Fd = fd, Nr = NvgpuPkg.NV_ESC_RM_CONTROL, IoctlParamsSize = NvgpuPkg.SizeofNVOS54Parameters },
                Ui = new UvmIoctlState { Nvp = nvp, HostFD = 1001, Cmd = NvgpuPkg.UVM_PAGEABLE_MEM_ACCESS },
            };
            long bytes = Alloc.Min(() =>
            {
                for (int i = 0; i < 1000; i++)
                {
                    var p = new NVOS54_PARAMETERS { Cmd = 0x2080dead, ParamsSize = 64 };
                    HostArena a = HostArena.Get();
                    int mark = a.Mark;
                    a.Alloc(64, out ulong ctrl);
                    p.Params = ctrl;
                    NvproxyPkg.FrontendIoctlInvoke(ref st.Fi, ref p, out _);
                    a.Reset(mark);
                    var u = new UVM_PAGEABLE_MEM_ACCESS_PARAMS();
                    NvproxyPkg.UvmIoctlInvoke(ref st.Ui, ref u, out _);
                }
            });
            Assert.Equal(0, bytes);
            Assert.True(host.Calls >= 2000);
        }
        finally
        {
            DeviceProxyHost.Current = old;
        }
    }

    [Fact]
    public void HostArenaKeepsAddressesAndResets()
    {
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        Span<byte> s1 = a.Alloc(10, out ulong a1);
        Span<byte> s2 = a.Alloc(100_000, out ulong a2);
        Span<byte> s3 = a.Alloc(8, out ulong a3);
        Assert.Equal(0UL, a1 % 8);
        Assert.Equal(0UL, a3 % 8);
        Assert.NotEqual(a1, a2);
        s1.Fill(1);
        s2.Fill(2);
        s3.Fill(3);
        Assert.Equal(1, Gvx.Interop.HostMemory.Span((nint)a1, 10)[9]);
        Assert.Equal(2, Gvx.Interop.HostMemory.Span((nint)a2, 100_000)[99_999]);
        a.Reset(mark);
        Assert.Equal(mark, a.Mark);
        Span<byte> s4 = a.Alloc(10, out ulong a4);
        Assert.Equal(a1, a4);
        Assert.True(s4.IndexOfAnyExcept((byte)0) < 0);
        a.Reset(mark);
    }
}
