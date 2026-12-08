// Port of pkg/sentry/devices/tpuproxy/seccomp_filter.go. The rest of the
// TPU device proxy is not ported yet.

using Gvx.Abi;
using Gvx.Seccomp;
using GasketAbi = Gvx.Abi.Gasket.Gasket;
using SeccompPkg = Gvx.Seccomp.Seccomp;
using Sysno = Gvx.Host.Sysno;

namespace Gvx.Sentry.Devices.Tpuproxy;

/// <summary>Package-level declarations of pkg/sentry/devices/tpuproxy.</summary>
public static class Tpuproxy
{
    // x/sys/unix values for the host architecture.
    private const ulong O_CREAT = 0x40;
    private static readonly ulong s_oNofollow = Gvx.Abi.Arch.IsArm64 ? 0x8000UL : 0x20000UL;

    /// <summary>The syscalls the TPU proxy makes to the host (Go: Filters).</summary>
    public static SyscallRules Filters() => new(new Dictionary<ulong, ISyscallRule>
    {
        [(ulong)Sysno.Openat] = new PerArg(
            // All paths that we openat() are absolute, so we pass a dirfd of
            // -1 (which is invalid for relative paths, but ignored for
            // absolute paths) to hedge against bugs involving AT_FDCWD or
            // real dirfds.
            new EqualTo(ulong.MaxValue),
            new AnyValue(),
            SeccompPkg.MaskedEqual(O_CREAT | s_oNofollow, s_oNofollow),
            new AnyValue()),
        [(ulong)Sysno.Getdents64] = new MatchAll(),
        [(ulong)Sysno.Eventfd2] = new Or(
            new PerArg(new AnyValue(), new EqualTo((ulong)Linux.EFD_NONBLOCK)),
            new PerArg(new AnyValue(), new EqualTo((ulong)(Linux.EFD_NONBLOCK | Linux.EFD_SEMAPHORE)))),
        [(ulong)Sysno.Mremap] = new PerArg(
            new AnyValue(),
            new EqualTo(0), /* old_size */
            new AnyValue(),
            new EqualTo((ulong)(Linux.MREMAP_MAYMOVE | Linux.MREMAP_FIXED)),
            new AnyValue(),
            new EqualTo(0)),
        [(ulong)Sysno.Mmap] = new PerArg(
            new AnyValue(),
            new AnyValue(),
            new EqualTo((ulong)(Linux.PROT_READ | Linux.PROT_WRITE)),
            new EqualTo((ulong)(Linux.MAP_SHARED | Linux.MAP_LOCKED)),
            new NonNegativeFD()),
        [(ulong)Sysno.Munmap] = new MatchAll(),
        [(ulong)Sysno.Pread64] = new MatchAll(),
        [(ulong)Sysno.Pwrite64] = new MatchAll(),
        [(ulong)Sysno.Ioctl] = new Or(
            Ioctl(Linux.VFIO_CHECK_EXTENSION),
            Ioctl(Linux.VFIO_DEVICE_GET_INFO),
            Ioctl(Linux.VFIO_DEVICE_GET_REGION_INFO),
            Ioctl(Linux.VFIO_DEVICE_GET_IRQ_INFO),
            Ioctl(Linux.VFIO_DEVICE_SET_IRQS),
            Ioctl(Linux.VFIO_GROUP_GET_DEVICE_FD),
            Ioctl(Linux.VFIO_GROUP_SET_CONTAINER),
            Ioctl(Linux.VFIO_GROUP_UNSET_CONTAINER),
            Ioctl(Linux.VFIO_IOMMU_MAP_DMA),
            Ioctl(Linux.VFIO_IOMMU_UNMAP_DMA),
            Ioctl(Linux.VFIO_SET_IOMMU),
            Ioctl(Linux.VFIO_DEVICE_RESET),
            Ioctl(GasketAbi.GASKET_IOCTL_RESET),
            Ioctl(GasketAbi.GASKET_IOCTL_MAP_BUFFER),
            Ioctl(GasketAbi.GASKET_IOCTL_UNMAP_BUFFER),
            Ioctl(GasketAbi.GASKET_IOCTL_CLEAR_INTERRUPT_COUNTS),
            Ioctl(GasketAbi.GASKET_IOCTL_REGISTER_INTERRUPT),
            Ioctl(GasketAbi.GASKET_IOCTL_UNREGISTER_INTERRUPT)),
    });

    private static PerArg Ioctl(uint cmd) => new(new NonNegativeFD(), new EqualTo(cmd));
}
