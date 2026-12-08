// Port of pkg/sentry/devices/rdmaproxy/seccomp_filter.go. The rest of the
// RDMA device proxy is not ported yet.

using Gvx.Abi;
using Gvx.Seccomp;
using IbAbi = Gvx.Abi.Ib.Ib;
using SeccompPkg = Gvx.Seccomp.Seccomp;
using Sysno = Gvx.Host.Sysno;

namespace Gvx.Sentry.Devices.Rdmaproxy;

/// <summary>Package-level declarations of pkg/sentry/devices/rdmaproxy.</summary>
public static class Rdmaproxy
{
    // x/sys/unix values for the host architecture.
    private const ulong O_CREAT = 0x40;
    private static readonly ulong s_oNofollow = Gvx.Abi.Arch.IsArm64 ? 0x8000UL : 0x20000UL;

    /// <summary>The syscalls the RDMA proxy makes to the host (Go: Filters).</summary>
    public static SyscallRules Filters() => new(new Dictionary<ulong, ISyscallRule>
    {
        [(ulong)Sysno.Ioctl] = new PerArg(
            new NonNegativeFD(),
            new EqualTo(IbAbi.RDMAVerbsIoctl)),
        [(ulong)Sysno.Mremap] = new PerArg(
            new AnyValue(),
            new EqualTo(0), // old_size
            new AnyValue(),
            new EqualTo((ulong)(Linux.MREMAP_MAYMOVE | Linux.MREMAP_FIXED)),
            new AnyValue(),
            new EqualTo(0)),
        // The RDMA sysfs surface reads per-port dynamic state from host sysfs
        // at access time via openat(-1, <absolute path>, O_RDONLY|O_NOFOLLOW).
        // dirfd is -1 (paths are absolute) and O_CREAT is forbidden, matching
        // tpuproxy.
        [(ulong)Sysno.Openat] = new PerArg(
            new EqualTo(ulong.MaxValue),
            new AnyValue(),
            SeccompPkg.MaskedEqual(O_CREAT | s_oNofollow, s_oNofollow),
            new AnyValue()),
    });
}
