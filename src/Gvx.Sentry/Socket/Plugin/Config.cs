// Port of pkg/sentry/socket/plugin/config.go. The plugin network stack is
// not ported yet.

using Gvx.Seccomp;
using Sysno = Gvx.Host.Sysno;

namespace Gvx.Sentry.Socket.Plugin;

/// <summary>Package-level declarations of pkg/sentry/socket/plugin.</summary>
public static class Plugin
{
    private const ulong MAP_SHARED = 0x1, MAP_FIXED = 0x10, MAP_ANONYMOUS = 0x20;

    /// <summary>The syscalls of the plugin network stack (Go: SeccompFilters).</summary>
    public static SyscallRules SeccompFilters() => new(new Dictionary<ulong, ISyscallRule>
    {
        [(ulong)Sysno.Mmap] = new PerArg(
            // allow alloc_seg in DPDK
            new AnyValue(),
            new AnyValue(),
            new AnyValue(),
            new EqualTo(MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED)),
    });
}
