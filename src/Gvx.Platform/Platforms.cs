// Port of pkg/sentry/platform/platforms: platforms.go, platforms_amd64.go,
// platforms_darwin.go, platforms_hvf_darwin.go, and platforms_windows.go. Go
// registers the engines of the host OS through blank imports, whose package
// init functions call platform.Register. .NET has no package init, so the
// Sentry calls Register once at startup.
//
// Linux imports kvm, ptrace, and systrap (and slimvm on amd64,
// platforms_amd64.go). The port registers ptrace and systrap only: the kvm
// and slimvm engines run the Sentry in guest ring 0, which .NET cannot do,
// so they are not ported (docs/port/divergences.md).

using Gvx.Sentry.Platform.Hvf;
using Gvx.Sentry.Platform.Ptrace;
using Gvx.Sentry.Platform.Systrap;
using Gvx.Sentry.Platform.Whpx;

namespace Gvx.Sentry.Platform;

/// <summary>Registers the platform engines of the host OS (Go: package platforms).</summary>
public static class Platforms
{
    /// <summary>The registration names that Register adds on this host.</summary>
    public static string[] Names()
    {
        if (OperatingSystem.IsWindows())
        {
            return [Whpx.Whpx.PlatformName];
        }
        if (OperatingSystem.IsMacOS())
        {
            return [Hvf.Hvf.PlatformName];
        }
        if (OperatingSystem.IsLinux() || OperatingSystem.IsAndroid())
        {
            return [PTrace.Name, SystrapPlatform.Name];
        }
        return [];
    }

    /// <summary>Registers every engine of the host OS. Idempotent.</summary>
    public static void Register()
    {
        if (OperatingSystem.IsWindows())
        {
            Whpx.Whpx.Register();
        }
        else if (OperatingSystem.IsMacOS())
        {
            Hvf.Hvf.Register();
        }
        else if (OperatingSystem.IsLinux() || OperatingSystem.IsAndroid())
        {
            PTrace.Register();
            SystrapPlatform.Register();
        }
    }
}
