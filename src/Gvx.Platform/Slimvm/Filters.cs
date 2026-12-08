// Port of pkg/sentry/platform/slimvm/filters_amd64.go. The SlimVM engine is
// not ported; runsc/boot/filter precompiles its seccomp rules on amd64.

using Gvx.Abi;
using Gvx.Seccomp;
using Gvx.Sentry.Platform;
using Sysno = Gvx.Host.Sysno;

namespace Gvx.Sentry.Platform.Slimvm;

/// <summary>The seccomp information of the SlimVM platform (Go: (*SlimVM).SeccompInfo).</summary>
public static class SlimvmSeccomp
{
    // Go: redpillSyscall (bluepill.go).
    private const ulong RedpillSyscall = ulong.MaxValue;

    /// <summary>The seccomp information (Go: (*SlimVM)(nil).SeccompInfo()).</summary>
    public static ISeccompInfo SeccompInfo() => new StaticSeccompInfo
    {
        PlatformName = "slimvm",
        Filters = new SyscallRules(new Dictionary<ulong, ISyscallRule>
        {
            [(ulong)Sysno.ArchPrctl] = new MatchAll(),
            [(ulong)Sysno.Futex] = new MatchAll(),
            [(ulong)Sysno.Ioctl] = new MatchAll(),
            [(ulong)Sysno.Membarrier] = new PerArg(
                new EqualTo((ulong)Linux.MEMBARRIER_CMD_PRIVATE_EXPEDITED),
                new EqualTo(0)),
            [(ulong)Sysno.Mmap] = new MatchAll(),
            [(ulong)Sysno.RtSigsuspend] = new MatchAll(),
            [RedpillSyscall] = new MatchAll(),
        }),
        HotSyscalls = [(ulong)Sysno.Futex, (ulong)Sysno.Mmap],
    };

    /// <summary>The seccomp information to precompile (Go: PrecompiledSeccompInfo).</summary>
    public static ISeccompInfo[] PrecompiledSeccompInfo() => [SeccompInfo()];
}
