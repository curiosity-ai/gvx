// Port of runsc/autoplatform (autoplatform.go and platform_list.go):
// resolves --platform=auto to the first usable platform.

using System.Text;
using Gvx.Errors;
using Gvx.Sentry.Platform.Platformdesc;
using Gvx.Specs;
using LinuxAbi = Gvx.Abi.Linux;

namespace Gvx.Runsc.Autoplatform;

/// <summary>Host facts that rule platforms out (Go: hostEnv).</summary>
/// <param name="InVM">The host is a virtual machine, so KVM would be nested.</param>
/// <param name="HasNvidiaGPU">The sandbox uses NVIDIA GPUs.</param>
public readonly record struct HostEnv(bool InVM, bool HasNvidiaGPU)
{
    public override string ToString() => $"in VM: {(InVM ? "true" : "false")}, NVIDIA GPU: {(HasNvidiaGPU ? "true" : "false")}";
}

/// <summary>A candidate platform (Go: autoPlatform).</summary>
/// <param name="Name">The platform name.</param>
/// <param name="Device">The device file to probe, or "".</param>
/// <param name="SkipInVM">Skip the platform inside a VM.</param>
/// <param name="SkipForNvidiaGPU">Skip the platform for NVIDIA GPU workloads.</param>
public readonly record struct AutoPlatform(string Name, string Device = "", bool SkipInVM = false, bool SkipForNvidiaGPU = false);

/// <summary>Package-level functions of runsc/autoplatform.</summary>
public static class Autoplatform
{
    /// <summary>The candidates in order of preference (Go: autoPlatforms).</summary>
    public static readonly AutoPlatform[] AutoPlatforms =
    [
        new("kvm", Device: "/dev/kvm", SkipInVM: true, SkipForNvidiaGPU: true),
        new("systrap"),
    ];

    /// <summary>
    /// Replaces --platform=auto in conf with the first usable platform and its
    /// device. Other platform values are left alone. Throws when no platform fits.
    /// </summary>
    public static void Resolve(Config conf, Spec? spec)
    {
        if (conf.Platform != Config.PlatformAuto)
        {
            return;
        }
        HostEnv env = DetectHostEnv(conf, spec);
        (string name, string device, List<string> skipped) = ChoosePlatform(env, conf.PlatformDeviceFor, ProbePlatform);
        if (name.Length == 0)
        {
            throw new RunscException($"--platform={Config.PlatformAuto} found no usable platform ({env}): {string.Join("; ", skipped)}");
        }
        Log.Infof($"--platform={Config.PlatformAuto} chose {GoText.Quote(name)} with device {GoText.Quote(device)} ({env}, skipped: {GoText.List(skipped)})");
        conf.Platform = name;
        conf.PlatformDevicePath = device;
    }

    private static HostEnv DetectHostEnv(Config conf, Spec? spec) => new(InVM(), UsesNvidiaGPU(spec, conf));

    /// <summary>Reports whether the sandbox uses NVIDIA GPUs.</summary>
    public static bool UsesNvidiaGPU(Spec? spec, Config conf) =>
        conf.NVProxy || (spec is not null && Specutils.Specutils.NVProxyEnabled(spec, conf));

    /// <summary>
    /// Returns the first candidate that env allows and probe accepts, with
    /// its device, and why each earlier candidate was skipped. deviceFor
    /// overrides the device of a candidate that has one.
    /// </summary>
    public static (string Name, string Device, List<string> Skipped) ChoosePlatform(HostEnv env, Func<string, string> deviceFor, Func<AutoPlatform, Exception?> probe)
    {
        var skipped = new List<string>();
        foreach (AutoPlatform candidate in AutoPlatforms)
        {
            AutoPlatform p = candidate;
            if (deviceFor(p.Name) is { Length: > 0 } d && p.Device.Length != 0)
            {
                p = p with { Device = d };
            }
            string? err;
            if (p.SkipInVM && env.InVM)
            {
                err = "inside a VM";
            }
            else if (p.SkipForNvidiaGPU && env.HasNvidiaGPU)
            {
                err = "NVIDIA GPU workload";
            }
            else
            {
                err = probe(p)?.Message;
            }
            if (err is not null)
            {
                skipped.Add($"{p.Name}: {err}");
                continue;
            }
            return (p.Name, p.Device, skipped);
        }
        return ("", "", skipped);
    }

    /// <summary>Checks that the platform is built in and its device opens read-write. Returns the error, or null.</summary>
    public static Exception? ProbePlatform(AutoPlatform p)
    {
        try
        {
            Platformdesc.Lookup(p.Name);
        }
        catch (KeyNotFoundException e)
        {
            return e;
        }
        if (p.Device.Length == 0)
        {
            return null;
        }
        try
        {
            int fd = GoOs.Open(p.Device, LinuxAbi.O_RDWR, 0);
            Interop.Posix.Close(fd);
        }
        catch (GoPathError e)
        {
            return e;
        }
        return null;
    }

    private static bool InVM()
    {
        try
        {
            if (HypervisorFlagSet(Encoding.UTF8.GetString(GoOs.ReadFile("/proc/cpuinfo"))))
            {
                return true;
            }
        }
        catch (GoPathError)
        {
        }
        try
        {
            return SmbiosVMBitSet(GoOs.ReadFile("/sys/firmware/dmi/tables/DMI"));
        }
        catch (GoPathError)
        {
            return false;
        }
    }

    /// <summary>Reports whether the first "flags" line of /proc/cpuinfo lists "hypervisor" (x86).</summary>
    public static bool HypervisorFlagSet(string cpuinfo)
    {
        foreach (string line in cpuinfo.Split('\n'))
        {
            if (line.StartsWith("flags", StringComparison.Ordinal))
            {
                return line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Contains("hypervisor");
            }
        }
        return false;
    }

    /// <summary>
    /// Reports whether the SMBIOS BIOS Information structure sets the
    /// "virtual machine" bit (byte 0x13, bit 4), which arm64 VMs report.
    /// </summary>
    public static bool SmbiosVMBitSet(ReadOnlySpan<byte> table)
    {
        const byte BiosInfoType = 0;
        const int Ext2Offset = 0x13;
        const byte VmBit = 1 << 4;
        while (table.Length >= 4)
        {
            byte typ = table[0];
            int size = table[1];
            if (size < 4 || size > table.Length)
            {
                return false;
            }
            if (typ == BiosInfoType)
            {
                return size > Ext2Offset && (table[Ext2Offset] & VmBit) != 0;
            }
            // The formatted area is followed by strings that end with two NULs.
            int n = table[size..].IndexOf((ReadOnlySpan<byte>)[0, 0]);
            if (n < 0)
            {
                return false;
            }
            table = table[(size + n + 2)..];
        }
        return false;
    }
}
