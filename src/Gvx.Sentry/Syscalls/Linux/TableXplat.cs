// Port of pkg/sentry/syscalls/linux/table_xplat.go and the init function of
// linux64.go. Go registers the tables in package init; the port registers
// them when boot code calls Register.

using Gvx.Sentry.Kernel;
using SyscallsPkg = Gvx.Sentry.Syscalls.Syscalls;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    private const ulong Amd64Sysinfo = 99;
    private const ulong Amd64Syslog = 103;
    private const ulong Amd64InotifyAddWatch = 254;
    private const ulong Amd64Fallocate = 285;

    private const ulong Arm64InotifyAddWatch = 27;
    private const ulong Arm64Fallocate = 47;
    private const ulong Arm64Syslog = 116;
    private const ulong Arm64Sysinfo = 179;

    private static readonly Lock s_registerMu = new();
    private static bool s_bound;
    private static bool s_registered;

    private static void ReplaceSyscallFn(ulong amd64No, ulong arm64No, SyscallFn fn)
    {
        AMD64.Table[amd64No].Fn = fn;
        ARM64.Table[arm64No].Fn = fn;
    }

    /// <summary>
    /// Binds the gvx handlers into AMD64 and ARM64 and builds their lookup
    /// arrays (Go: the init function of table_xplat.go). Idempotent.
    /// </summary>
    public static void Bind()
    {
        lock (s_registerMu)
        {
            if (s_bound)
            {
                return;
            }
            AMD64.Table[Amd64Syslog] = SyscallsPkg.Supported("syslog", SyslogXplat);
            ARM64.Table[Arm64Syslog] = SyscallsPkg.Supported("syslog", SyslogXplat);
            ReplaceSyscallFn(Amd64Sysinfo, Arm64Sysinfo, SysinfoXplat);
            ReplaceSyscallFn(Amd64InotifyAddWatch, Arm64InotifyAddWatch, InotifyAddWatchXplat);
            ReplaceSyscallFn(Amd64Fallocate, Arm64Fallocate, FallocateXplat);
            AMD64.Init();
            ARM64.Init();
            s_bound = true;
        }
    }

    /// <summary>Binds and registers both tables with the kernel (Go: package init). Idempotent.</summary>
    public static void Register()
    {
        Bind();
        lock (s_registerMu)
        {
            if (s_registered)
            {
                return;
            }
            SyscallTable.Register(AMD64);
            SyscallTable.Register(ARM64);
            s_registered = true;
        }
    }
}
