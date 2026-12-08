// Port of pkg/sentry/platform/platformdesc (platformdesc.go and
// platformdesc_amd64.go): the static facts about each platform that runsc
// needs before it builds the platform.

using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Fd;
using LinuxAbi = Gvx.Abi.Linux;

namespace Gvx.Sentry.Platform.Platformdesc;

/// <summary>What a platform needs from the host (Go: platformdesc.Requirements).</summary>
/// <param name="RequiresCapSysPtrace">The platform needs CAP_SYS_PTRACE.</param>
/// <param name="FrequentHostThreadWakeups">The platform wakes host threads often, so the sandbox benefits from more of them.</param>
public readonly record struct Requirements(bool RequiresCapSysPtrace, bool FrequentHostThreadWakeups);

/// <summary>A platform description (Go: platformdesc.Desc).</summary>
/// <param name="Device">The default device file the platform opens, or "".</param>
/// <param name="Requirements">What the platform needs from the host.</param>
public readonly record struct Desc(string Device, Requirements Requirements)
{
    /// <summary>
    /// Opens the platform device, at devicePath or else the default. Returns
    /// null for platforms without a device. Throws with Go's message.
    /// </summary>
    public FD? OpenDevice(string devicePath)
    {
        if (Device.Length == 0)
        {
            return null;
        }
        if (devicePath.Length == 0)
        {
            devicePath = Device;
        }
        Errno err = FD.Open(devicePath, LinuxAbi.O_RDWR | LinuxAbi.O_CLOEXEC, 0, out FD? f);
        if (err != Errno.NOERRNO)
        {
            throw new IOException($"error opening {devicePath}: {err.SyscallMessage()}");
        }
        return f;
    }
}

/// <summary>Package-level functions of platformdesc.</summary>
public static class Platformdesc
{
    private static readonly Dictionary<string, Desc> s_descs = Build();

    private static Dictionary<string, Desc> Build()
    {
        var d = new Dictionary<string, Desc>(StringComparer.Ordinal)
        {
            ["kvm"] = new Desc("/dev/kvm", default),
            ["ptrace"] = new Desc("", new Requirements(RequiresCapSysPtrace: true, FrequentHostThreadWakeups: false)),
            ["systrap"] = new Desc("", new Requirements(RequiresCapSysPtrace: true, FrequentHostThreadWakeups: true)),
        };
        // platformdesc_amd64.go.
        if (RuntimeInformation.ProcessArchitecture == Architecture.X64)
        {
            d["slimvm"] = new Desc("/dev/slimvm", default);
        }
        return d;
    }

    /// <summary>Returns the names of the platforms, sorted.</summary>
    public static List<string> List()
    {
        List<string> available = [.. s_descs.Keys];
        available.Sort(StringComparer.Ordinal);
        return available;
    }

    /// <summary>Returns the description of the named platform. Throws for unknown names.</summary>
    public static Desc Lookup(string name) =>
        s_descs.TryGetValue(name, out Desc d) ? d : throw new KeyNotFoundException($"unknown platform: {name}");
}
