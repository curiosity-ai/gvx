// Port of pkg/sentry/devices/nvproxy/handlers.go and the driverABI types of
// version.go.

using Gvx.Abi.Nvgpu;
using Gvx.Errors;
using Gvx.Sentry.Devices.Nvproxy.Nvconf;

namespace Gvx.Sentry.Devices.Nvproxy;

/// <summary>A frontend ioctl handler function.</summary>
internal delegate Errno FrontendIoctlFn(ref FrontendIoctlState fi, out ulong n);

/// <summary>An NV_ESC_RM_CONTROL command handler function.</summary>
internal delegate Errno ControlCmdFn(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS ioctlParams, out ulong n);

/// <summary>An NV_ESC_RM_ALLOC class handler function.</summary>
internal delegate Errno AllocationClassFn(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS ioctlParams, bool isNVOS64, out ulong n);

/// <summary>A UVM ioctl handler function.</summary>
internal delegate Errno UvmIoctlFn(ref UvmIoctlState ui, out ulong n);

/// <summary>Handler errors (Go: errHandler values).</summary>
internal static class HandlerErrors
{
    public const string Undefined = "handler is undefined";
    public const string MissingCapability = "missing capability";

    /// <summary>
    /// Returns the Go name of a handler function: the method name with a
    /// lowercase first letter, plus "[...]" for generic instantiations, as
    /// runtime.FuncForPC names them.
    /// </summary>
    public static string GoName(Delegate d)
    {
        string name = d.Method.Name;
        name = char.ToLowerInvariant(name[0]) + name[1..];
        return d.Method.IsGenericMethod ? name + "[...]" : name;
    }

    /// <summary>The type argument of a generic handler, or null.</summary>
    public static string? TypeArg(Delegate d) => d.Method.IsGenericMethod ? d.Method.GetGenericArguments()[0].Name : null;
}

/// <summary>A frontend ioctl handler and the capabilities that enable it (Go: frontendIoctlHandler).</summary>
internal readonly struct FrontendIoctlHandler(FrontendIoctlFn? handler, DriverCaps capSet)
{
    public readonly FrontendIoctlFn? Handler = handler;
    public readonly DriverCaps CapSet = capSet;

    public Errno Handle(ref FrontendIoctlState fi, out ulong n)
    {
        n = 0;
        if (Handler is null)
        {
            fi.HandlerErr = HandlerErrors.Undefined;
            return Errno.EINVAL;
        }
        if ((CapSet & fi.Fd.Dev.Nvp.CapsEnabled).Value == 0)
        {
            fi.HandlerErr = HandlerErrors.MissingCapability;
            return Errno.EINVAL;
        }
        return Handler(ref fi, out n);
    }
}

/// <summary>A control command handler and its capabilities (Go: controlCmdHandler).</summary>
internal readonly struct ControlCmdHandler(ControlCmdFn? handler, DriverCaps capSet)
{
    public readonly ControlCmdFn? Handler = handler;
    public readonly DriverCaps CapSet = capSet;

    public Errno Handle(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, out ulong n, out string? herr)
    {
        n = 0;
        herr = null;
        if (Handler is null)
        {
            herr = HandlerErrors.Undefined;
            return Errno.EINVAL;
        }
        if ((CapSet & fi.Fd.Dev.Nvp.CapsEnabled).Value == 0)
        {
            herr = HandlerErrors.MissingCapability;
            return Errno.EINVAL;
        }
        return Handler(ref fi, ref p, out n);
    }
}

/// <summary>An allocation class handler and its capabilities (Go: allocationClassHandler).</summary>
internal readonly struct AllocationClassHandler(AllocationClassFn? handler, DriverCaps capSet)
{
    public readonly AllocationClassFn? Handler = handler;
    public readonly DriverCaps CapSet = capSet;

    public Errno Handle(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, out ulong n, out string? herr)
    {
        n = 0;
        herr = null;
        if (Handler is null)
        {
            herr = HandlerErrors.Undefined;
            return Errno.EINVAL;
        }
        if ((CapSet & fi.Fd.Dev.Nvp.CapsEnabled).Value == 0)
        {
            herr = HandlerErrors.MissingCapability;
            return Errno.EINVAL;
        }
        return Handler(ref fi, ref p, isNVOS64, out n);
    }
}

/// <summary>A UVM ioctl handler and its capabilities (Go: uvmIoctlHandler).</summary>
internal readonly struct UvmIoctlHandler(UvmIoctlFn? handler, DriverCaps capSet)
{
    public readonly UvmIoctlFn? Handler = handler;
    public readonly DriverCaps CapSet = capSet;

    public Errno Handle(ref UvmIoctlState ui, out ulong n, out string? herr)
    {
        n = 0;
        herr = null;
        if (Handler is null)
        {
            herr = HandlerErrors.Undefined;
            return Errno.EINVAL;
        }
        if ((CapSet & ui.Nvp.CapsEnabled).Value == 0)
        {
            herr = HandlerErrors.MissingCapability;
            return Errno.EINVAL;
        }
        return Handler(ref ui, out n);
    }
}

/// <summary>
/// The Nvidia kernel driver ABI proxied at a given version (Go: driverABI).
/// Versioning covers frontend ioctls (by IOC_NR), UVM ioctls (by command),
/// NV_ESC_RM_CONTROL commands (except legacy GSS ones), and NV_ESC_RM_ALLOC
/// classes. DriverABIInfo (getInfo) is not ported.
/// </summary>
internal sealed class DriverABI
{
    public Dictionary<uint, FrontendIoctlHandler> FrontendIoctl = [];
    public Dictionary<uint, UvmIoctlHandler> UvmIoctl = [];
    public Dictionary<uint, ControlCmdHandler> ControlCmd = [];
    public Dictionary<ClassID, AllocationClassHandler> AllocationClass = [];
}

/// <summary>NVIDIA .run installer hashes and public availability (Go: Checksums).</summary>
public struct Checksums
{
    public string X86_64;
    public string ARM64;

    /// <summary>Whether the x86_64 installer is missing from NVIDIA's public download locations.</summary>
    public bool NoPublicX86_64Installer;

    /// <summary>Whether the arm64 installer is missing from NVIDIA's public download locations.</summary>
    public bool NoPublicARM64Installer;

    /// <summary>Marks an architecture without an NVIDIA .run installer (Go: ChecksumNoDriver).</summary>
    public const string ChecksumNoDriver = "NO_DRIVER";

    /// <summary>Creates a Checksums (Go: NewChecksums).</summary>
    public static Checksums New(string x86_64, string arm64) => new() { X86_64 = x86_64, ARM64 = arm64 };

    /// <summary>
    /// Reports whether the public installer URL for arch is expected to
    /// return HTTP 404 (Go: PublicInstallerUnavailable). Throws with Go's
    /// error text for an empty hash or an unknown architecture.
    /// </summary>
    public readonly bool PublicInstallerUnavailable(string arch)
    {
        string checksum;
        bool unavailable;
        switch (arch)
        {
            case "amd64":
                (checksum, unavailable) = (X86_64, NoPublicX86_64Installer);
                break;
            case "arm64":
                (checksum, unavailable) = (ARM64, NoPublicARM64Installer);
                break;
            default:
                throw new InvalidOperationException($"unsupported driver architecture {Gvx.GoText.Quote(arch)}");
        }
        if (string.IsNullOrEmpty(checksum))
        {
            throw new InvalidOperationException($"empty NVIDIA installer checksum for arch {Gvx.GoText.Quote(arch)}");
        }
        return checksum == ChecksumNoDriver || unavailable;
    }

    /// <summary>Returns the installer checksum for the host architecture (Go: Checksum).</summary>
    public readonly string Checksum() => Gvx.Abi.Arch.IsArm64 ? ARM64 ?? "" : X86_64 ?? "";
}

/// <summary>The registry entry of a driver version (Go: driverABIEntry).</summary>
internal readonly record struct DriverABIEntry(Func<DriverABI> Cons, Checksums Checksums, bool Supported);
