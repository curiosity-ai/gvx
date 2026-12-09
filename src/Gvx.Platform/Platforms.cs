// Port of pkg/sentry/platform/platforms: platforms.go, platforms_amd64.go,
// platforms_darwin.go, platforms_hvf_darwin.go, and platforms_windows.go. Go
// registers the engines of the host OS through blank imports, whose package
// init functions call platform.Register. .NET has no package init, so the
// Sentry calls Register once at startup.
//
// Linux imports kvm, ptrace, and systrap (and slimvm on amd64,
// platforms_amd64.go). The kvm port covers amd64 only, so arm64 hosts
// register ptrace and systrap.

using System.Runtime.InteropServices;
using Gvx.Sentry.Platform.Hvf;
using Gvx.Sentry.Platform.Kvm;
using Gvx.Sentry.Platform.Ptrace;
using Gvx.Sentry.Platform.Slimvm;
using Gvx.Sentry.Platform.Systrap;
using Gvx.Sentry.Platform.Whpx;

namespace Gvx.Sentry.Platform;

/// <summary>Registers the platform engines of the host OS (Go: package platforms).</summary>
public static class Platforms
{
    private static bool HostAmd64 => RuntimeInformation.ProcessArchitecture == Architecture.X64;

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
            return HostAmd64 ? [PTrace.Name, SystrapPlatform.Name, Kvm.Kvm.PlatformName, Slimvm.Slimvm.PlatformName] : [PTrace.Name, SystrapPlatform.Name];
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
            if (HostAmd64)
            {
                Kvm.Kvm.Register();
                Slimvm.Slimvm.Register();
            }
        }
    }
}
