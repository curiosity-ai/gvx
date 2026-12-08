// Port of runsc/specutils/nvidia.go.

using System.Text.RegularExpressions;
using Gvx.Sentry.Devices.Nvproxy.Nvconf;
using Gvx.Specs;
using NvgpuConsts = Gvx.Abi.Nvgpu.Nvgpu;

namespace Gvx.Runsc.Specutils;

public static partial class Specutils
{
    private const string NvidiaVisibleDevsEnv = "NVIDIA_VISIBLE_DEVICES";
    private const string NvidiaDriverCapsEnv = "NVIDIA_DRIVER_CAPABILITIES";
    private const string CudaVersionEnv = "CUDA_VERSION";
    private const string RequireCudaEnv = "NVIDIA_REQUIRE_CUDA";

    /// <summary>The annotation that enables nvproxy for a pod.</summary>
    public const string AnnotationNVProxy = "dev.gvisor.internal.nvproxy";

    private enum NvidiaHookKind : byte
    {
        None,
        Legacy,
        CDI,
    }

    /// <summary>Reports whether nvproxy is enabled by the config, the annotation, or the spec.</summary>
    public static bool NVProxyEnabled(Spec spec, Config conf) =>
        conf.NVProxy || AnnotationToBool(spec, AnnotationNVProxy) || GPUFunctionalityRequested(spec, conf);

    /// <summary>Reports whether the container should have GPU access.</summary>
    public static bool GPUFunctionalityRequested(Spec spec, Config conf)
    {
        if (spec.Linux is not null)
        {
            foreach (LinuxDevice dev in spec.Linux.Devices ?? [])
            {
                if (dev.Path == "/dev/nvidiactl")
                {
                    return true;
                }
            }
        }
        return GPUFunctionalityRequestedViaHook(spec, conf);
    }

    /// <summary>Reports whether an NVIDIA hook and NVIDIA_VISIBLE_DEVICES ask for GPU access.</summary>
    public static bool GPUFunctionalityRequestedViaHook(Spec spec, Config conf)
    {
        NvidiaHookKind kind = FindNvidiaHook(spec, conf);
        if (kind == NvidiaHookKind.None)
        {
            return false;
        }
        if (spec.Process is null)
        {
            return false;
        }
        string nvd = NvidiaVisibleDevsEnvVar(spec.Process.Env, kind);
        return nvd.Length != 0 && nvd != "void";
    }

    private static NvidiaHookKind FindNvidiaHook(Spec spec, Config conf)
    {
        if (spec.Hooks is not null)
        {
            foreach (Hook h in spec.Hooks.CreateContainer ?? [])
            {
                if (h.Path.EndsWith("/nvidia-cdi-hook", StringComparison.Ordinal))
                {
                    return NvidiaHookKind.CDI;
                }
            }
            foreach (Hook h in spec.Hooks.Prestart ?? [])
            {
                if (h.Path.EndsWith("/nvidia-container-runtime-hook", StringComparison.Ordinal))
                {
                    return NvidiaHookKind.Legacy;
                }
            }
        }
        return conf.NVProxyDocker ? NvidiaHookKind.Legacy : NvidiaHookKind.None;
    }

    private static string NvidiaVisibleDevsEnvVar(List<string>? envs, NvidiaHookKind kind)
    {
        if (kind != NvidiaHookKind.CDI)
        {
            EnvVar(envs, NvidiaVisibleDevsEnv, out string nvd);
            return nvd;
        }
        // nvidia-container-toolkit's CDI mode appends "void" after the
        // image's value; use the value before it.
        const string Prefix = NvidiaVisibleDevsEnv + "=";
        var nvds = new List<string>(2);
        foreach (string env in envs ?? [])
        {
            if (env.StartsWith(Prefix, StringComparison.Ordinal))
            {
                nvds.Add(env[Prefix.Length..]);
            }
        }
        if (nvds.Count == 0)
        {
            return "";
        }
        if (nvds.Count > 1 && nvds[^1] == "void")
        {
            return nvds[^2];
        }
        return nvds[^1];
    }

    /// <summary>
    /// Parses NVIDIA_VISIBLE_DEVICES: "" for none, "all", or a list of GPU
    /// indexes and UUIDs. Throws with Go's message for a bad entry.
    /// </summary>
    public static string ParseNvidiaVisibleDevices(Spec spec, Config conf)
    {
        string nvd = NvidiaVisibleDevsEnvVar(spec.Process!.Env, FindNvidiaHook(spec, conf));
        if (nvd == "none")
        {
            return "";
        }
        if (nvd == "all")
        {
            return "all";
        }
        foreach (string gpuDev in nvd.Split(','))
        {
            // Skip GPU UUIDs.
            if (gpuDev.StartsWith("GPU-", StringComparison.Ordinal))
            {
                continue;
            }
            if (!GoText.TryParseUint(gpuDev, 10, 32, out _, out string? err))
            {
                throw new RunscException($"invalid {GoText.Quote(gpuDev)} in NVIDIA_VISIBLE_DEVICES {GoText.Quote(nvd)}: {err}");
            }
        }
        return nvd;
    }

    /// <summary>Returns the driver capabilities that --nvproxy-allowed-driver-capabilities allows.</summary>
    public static DriverCaps NVProxyDriverCapsAllowed(Config conf)
    {
        DriverCaps allowed;
        bool hasAll;
        try
        {
            allowed = Nvconf.DriverCapsFromString(conf.NVProxyAllowedDriverCapabilities, out hasAll);
        }
        catch (FormatException e)
        {
            throw new RunscException($"invalid set of allowed NVIDIA driver capabilities {GoText.Quote(conf.NVProxyAllowedDriverCapabilities)}: {e.Message}", e);
        }
        if (hasAll)
        {
            allowed |= DriverCaps.AllContainerDriverCaps;
        }
        if (conf.RDMAProxy)
        {
            allowed |= DriverCaps.CapRDMA;
        }
        return allowed;
    }

    /// <summary>Returns the driver capabilities the container asks for and may have.</summary>
    public static DriverCaps NVProxyDriverCapsFromEnv(Spec spec, Config conf)
    {
        DriverCaps allowed = NVProxyDriverCapsAllowed(conf);
        if (!EnvVar(spec.Process!.Env, NvidiaDriverCapsEnv, out string driverCapsEnvStr))
        {
            // Legacy CUDA images get all allowed capabilities.
            if (IsLegacyCudaImage(spec))
            {
                return allowed;
            }
            return DriverCaps.DefaultDriverCaps & allowed;
        }
        if (driverCapsEnvStr.Length == 0)
        {
            return DriverCaps.DefaultDriverCaps & allowed;
        }
        DriverCaps envDriverCaps;
        bool enableAll;
        try
        {
            envDriverCaps = Nvconf.DriverCapsFromString(driverCapsEnvStr, out enableAll);
        }
        catch (FormatException e)
        {
            throw new RunscException($"invalid set of requested NVIDIA driver capabilities {GoText.Quote(driverCapsEnvStr)}: {e.Message}", e);
        }
        if (enableAll)
        {
            DriverCaps intuitiveCaps = envDriverCaps | allowed;
            if (intuitiveCaps != allowed)
            {
                Log.Warningf($"Container requested NVIDIA driver capabilities {GoText.Quote(driverCapsEnvStr)}; this expands to {intuitiveCaps} which is a larger set than allowed capabilities ({allowed}). The extra capabilities ({new DriverCaps((ushort)(intuitiveCaps.Value & ~allowed.Value))}) will be dropped.");
            }
            return allowed;
        }
        DriverCaps driverCaps = allowed & envDriverCaps;
        if (driverCaps != envDriverCaps)
        {
            throw new RunscException($"disallowed driver capabilities requested: \"{envDriverCaps}\" (allowed \"{driverCaps}\"), update --nvproxy-allowed-driver-capabilities to allow them");
        }
        return envDriverCaps;
    }

    /// <summary>Reports whether the image is a legacy CUDA image: CUDA_VERSION without NVIDIA_REQUIRE_CUDA.</summary>
    public static bool IsLegacyCudaImage(Spec spec)
    {
        EnvVar(spec.Process!.Env, CudaVersionEnv, out string cudaVersion);
        EnvVar(spec.Process.Env, RequireCudaEnv, out string requireCuda);
        return cudaVersion.Length > 0 && requireCuda.Length == 0;
    }

    [GeneratedRegex(@"^nvidia([0-9]+)\z")]
    private static partial Regex NvidiaDeviceRegex();

    // Removes the frontend devices (/dev/nvidia#) that nvproxy owns, which may
    // differ across restore.
    private static (List<LinuxDevice>? O, List<LinuxDevice>? N) RemoveNvproxyFrontendDevices(List<LinuxDevice>? o, List<LinuxDevice>? n)
    {
        static bool ShouldDelete(LinuxDevice dev)
        {
            Match ms = NvidiaDeviceRegex().Match(GoPath.Base(dev.Path));
            if (!ms.Success)
            {
                return false;
            }
            if (!GoText.TryParseUint(ms.Groups[1].Value, 10, 32, out ulong minor, out _))
            {
                return false;
            }
            if (minor > NvgpuConsts.NV_MINOR_DEVICE_NUMBER_REGULAR_MAX)
            {
                return false;
            }
            return dev.Major == NvgpuConsts.NV_MAJOR_DEVICE_NUMBER && dev.Minor == (long)minor;
        }
        static List<LinuxDevice>? Clone(List<LinuxDevice>? l) => l is null ? null : l.Where(d => !ShouldDelete(d)).ToList();
        return (Clone(o), Clone(n));
    }
}
