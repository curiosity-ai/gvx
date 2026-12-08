// Port of pkg/sentry/platform/kvm/filters.go, filters_amd64.go, and
// filters_arm64.go, with the ioctl numbers of kvm_const.go. The KVM engine
// is not ported; runsc/boot/filter precompiles its seccomp rules.

using Gvx.Abi;
using Gvx.Seccomp;
using Gvx.Sentry.Platform;
using Sysno = Gvx.Host.Sysno;

namespace Gvx.Sentry.Platform.Kvm;

/// <summary>The seccomp information of the KVM platform (Go: (*KVM).SeccompInfo).</summary>
public static class KvmSeccomp
{
    // kvm_const.go.
    private const ulong KVM_RUN = 0xae80, KVM_NMI = 0xae9a, KVM_INTERRUPT = 0x4004ae86;
    private const ulong KVM_SET_USER_MEMORY_REGION = 0x4020ae46, KVM_IOEVENTFD = 0x4040ae79;
    private const ulong KVM_SET_REGS = 0x4090ae82, KVM_GET_REGS = 0x8090ae81;
    private const ulong KVM_GET_VCPU_EVENTS = 0x8040ae9f, KVM_SET_VCPU_EVENTS = 0x4040aea0;

    // Go: _SYS_KVM_RETURN_TO_HOST, the syscall number a vCPU uses to return to the host.
    private const ulong SysKvmReturnToHost = ulong.MaxValue;

    // x/sys/unix and machine_arm64_unsafe.go values.
    private const ulong PR_PAC_SET_ENABLED_KEYS = 0x3c;
    private const ulong AddressPACKeys = 0x1 | 0x2 | 0x4 | 0x8;

    /// <summary>The seccomp information (Go: (*KVM)(nil).SeccompInfo()).</summary>
    public static ISeccompInfo SeccompInfo() => new StaticSeccompInfo
    {
        PlatformName = "kvm",
        Filters = ArchSyscallFilters().Merge(new SyscallRules(new Dictionary<ulong, ISyscallRule>
        {
            [(ulong)Sysno.Ioctl] = new Or(
                new PerArg(new NonNegativeFD(), new EqualTo(KVM_RUN)),
                new PerArg(new NonNegativeFD(), new EqualTo(KVM_SET_USER_MEMORY_REGION)),
                new PerArg(new NonNegativeFD(), new EqualTo(KVM_IOEVENTFD)),
                new PerArg(new NonNegativeFD(), new EqualTo(KVM_GET_REGS)),
                new PerArg(new NonNegativeFD(), new EqualTo(KVM_SET_REGS))),
            [(ulong)Sysno.Membarrier] = new PerArg(
                new EqualTo((ulong)Linux.MEMBARRIER_CMD_PRIVATE_EXPEDITED),
                new EqualTo(0)),
            [(ulong)Sysno.Mmap] = new MatchAll(),
            [(ulong)Sysno.RtSigsuspend] = new MatchAll(),
            [(ulong)Sysno.RtSigtimedwait] = new MatchAll(),
            [SysKvmReturnToHost] = new MatchAll(),
        })),
        HotSyscalls = HottestSyscalls(),
    };

    /// <summary>The seccomp information to precompile (Go: PrecompiledSeccompInfo).</summary>
    public static ISeccompInfo[] PrecompiledSeccompInfo() => [SeccompInfo()];

    private static SyscallRules ArchSyscallFilters()
    {
        if (Gvx.Abi.Arch.IsArm64)
        {
            return new SyscallRules(new Dictionary<ulong, ISyscallRule>
            {
                [(ulong)Sysno.Ioctl] = new PerArg(new NonNegativeFD(), new EqualTo(KVM_SET_VCPU_EVENTS)),
                // PR_PAC_SET_ENABLED_KEYS disables host pointer
                // authentication on each vCPU host thread.
                [(ulong)Sysno.Prctl] = new PerArg(
                    new EqualTo(PR_PAC_SET_ENABLED_KEYS),
                    new EqualTo(AddressPACKeys),
                    new EqualTo(0),
                    new EqualTo(0),
                    new EqualTo(0)),
            });
        }
        return new SyscallRules(new Dictionary<ulong, ISyscallRule>
        {
            [(ulong)Sysno.ArchPrctl] = new Or(
                new PerArg(new EqualTo((ulong)Linux.ARCH_GET_FS)),
                new PerArg(new EqualTo((ulong)Linux.ARCH_GET_GS))),
            [(ulong)Sysno.Ioctl] = new Or(
                new PerArg(new NonNegativeFD(), new EqualTo(KVM_INTERRUPT)),
                new PerArg(new NonNegativeFD(), new EqualTo(KVM_NMI)),
                new PerArg(new NonNegativeFD(), new EqualTo(KVM_GET_REGS)),
                new PerArg(new NonNegativeFD(), new EqualTo(KVM_GET_VCPU_EVENTS)),
                new PerArg(new NonNegativeFD(), new EqualTo(KVM_SET_VCPU_EVENTS))),
        });
    }

    private static ulong[]? HottestSyscalls() => Gvx.Abi.Arch.IsArm64
        ? null
        : [(ulong)Sysno.Futex, (ulong)Sysno.Ioctl, (ulong)Sysno.RtSigreturn];
}
