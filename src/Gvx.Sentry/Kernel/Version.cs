// Port of pkg/sentry/kernel/version/version.go.

namespace Gvx.Sentry.Kernel;

/// <summary>The Linux version the sandbox reports (Go: package version).</summary>
public static class Version
{
    public const string LinuxSysname = "Linux";
    public const string LinuxVersion = "#1 SMP Sun Jan 10 15:06:54 PST 2016";
    private const string DefaultRelease = "4.19.0-gvisor";
    private const string RdmaRelease = "5.15.0-gvisor";

    private static string s_release = DefaultRelease;

    /// <summary>The uname release string.</summary>
    public static string LinuxRelease() => Volatile.Read(ref s_release);

    /// <summary>Reports the newer release that RDMA userspace requires.</summary>
    public static void UseRDMARelease() => Volatile.Write(ref s_release, RdmaRelease);
}
