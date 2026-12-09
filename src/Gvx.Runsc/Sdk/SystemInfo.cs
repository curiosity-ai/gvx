// Port of pkg/gvx/system_info.go and probeKVMInfo of platform_kvm_linux.go.
//
// GoVersion reports the .NET runtime description, since there is no Go
// runtime (docs/port/divergences.md). The kvm platform of pkg/gvx is not
// ported, so its probe never finds a cached engine: it checks the host page
// size, the lockdown state, and whether /dev/kvm opens.

using System.Runtime.InteropServices;
using System.Text.Json.Serialization;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Oci;
using HostlockdownPkg = Gvx.Hostlockdown.Hostlockdown;
using LinuxAbi = Gvx.Abi.Linux;
using TuningValues = Gvx.Tuning.Values;

namespace Gvx.Sdk;

/// <summary>The host, its execution backends, and the local gvx stores (Go: SystemInfo).</summary>
public sealed class SystemInfo
{
    [JsonPropertyName("OS")]
    public string OS { get; set; } = "";

    [JsonPropertyName("Architecture")]
    public string Architecture { get; set; } = "";

    [JsonPropertyName("GoVersion")]
    public string GoVersion { get; set; } = "";

    [JsonPropertyName("NumCPU")]
    public long NumCPU { get; set; }

    [JsonPropertyName("PageSize")]
    public long PageSize { get; set; }

    [JsonPropertyName("DefaultBackend")]
    public string DefaultBackend { get; set; } = "";

    [JsonPropertyName("AvailableBackends")]
    public List<string> AvailableBackends { get; set; } = [];

    [JsonPropertyName("BackendWarnings")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<string>? BackendWarnings { get; set; }

    [JsonPropertyName("HostLockdown")]
    public string HostLockdown { get; set; } = "";

    [JsonPropertyName("LayerCacheDir")]
    public string LayerCacheDir { get; set; } = "";

    [JsonPropertyName("VolumeDir")]
    public string VolumeDir { get; set; } = "";

    [JsonPropertyName("Images")]
    public long Images { get; set; }

    [JsonPropertyName("Volumes")]
    public long Volumes { get; set; }

    [JsonPropertyName("BackendDetails")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Dictionary<string, string>? BackendDetails { get; set; }
}

/// <summary>The options of ProbeSystemInfoWithOptions (Go: SystemInfoOptions).</summary>
public readonly record struct SystemInfoOptions(string CacheDir = "", string VolumeDir = "", TuningValues Tuning = default);

public static partial class GvxSdk
{
    /// <summary>
    /// Inspects the execution backends, the lockdown profile, and the local
    /// image and volume stores without applying the host lockdown (Go:
    /// ProbeSystemInfo).
    /// </summary>
    public static SystemInfo ProbeSystemInfo(string cacheDir, TuningValues tuned) =>
        ProbeSystemInfoWithOptions(new SystemInfoOptions(CacheDir: cacheDir, Tuning: tuned));

    /// <summary>ProbeSystemInfo with an optional VolumeDir (Go: ProbeSystemInfoWithOptions).</summary>
    public static SystemInfo ProbeSystemInfoWithOptions(SystemInfoOptions opts) =>
        ProbeSystemInfoWithOptions(opts, ProbeExecutionBackends);

    internal static SystemInfo ProbeSystemInfoWithOptions(SystemInfoOptions opts, Action<SystemInfo> probeBackends)
    {
        string cacheDir = GoText.TrimSpace(opts.CacheDir ?? "");
        string resolvedCacheDir = cacheDir.Length != 0 ? cacheDir : LayerCache.DefaultCacheDir();
        var store = new VolumeStore(OCICacheDir: cacheDir, VolumeDir: opts.VolumeDir ?? "");
        string volDir = store.Dir();

        var info = new SystemInfo
        {
            OS = HostFiles.Goos,
            Architecture = HostFiles.Goarch,
            GoVersion = RuntimeInformation.FrameworkDescription,
            NumCPU = Environment.ProcessorCount,
            PageSize = Environment.SystemPageSize,
            HostLockdown = HostLockdownProfileName(HostFiles.Goos),
            LayerCacheDir = resolvedCacheDir,
            VolumeDir = volDir,
            AvailableBackends = [],
        };

        probeBackends(info);

        if (HostFiles.TryStat(resolvedCacheDir, out HostStat st) == Errno.NOERRNO && st.IsDir)
        {
            try
            {
                LayerCache cache = NewLayerCacheWithTuning(resolvedCacheDir, opts.Tuning);
                info.Images = cache.DiskUsage().TotalImages;
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
            }
        }
        try
        {
            info.Volumes = store.DiskUsage().Total;
        }
        catch (Exception e) when (e is GvxException or IOException)
        {
        }
        return info;
    }

    /// <summary>The host lockdown profile of goos (Go: hostLockdownProfileName).</summary>
    internal static string HostLockdownProfileName(string goos) => goos switch
    {
        "windows" => "restricted-token+job-object+file-broker",
        "darwin" => "seatbelt",
        "linux" => "landlock+seccomp",
        "android" => "selinux+seccomp",
        _ => "none",
    };

    // The hardware branch of probeExecutionBackends.
    private static void ProbeHardware(SystemInfo info, string goos, string name, Exception? err, Func<Exception?> close)
    {
        if (err is null)
        {
            _ = close();
            info.AvailableBackends.Add(name);
            info.DefaultBackend = name;
            info.BackendDetails![name] = "available";
            return;
        }
        info.BackendDetails![name] = err.Message;
        if (PlatformFailureHint(goos, err) is { Length: > 0 } hint)
        {
            (info.BackendWarnings ??= []).Add(hint);
        }
    }

    // Go: probeExecutionBackends.
    internal static void ProbeExecutionBackends(SystemInfo info)
    {
        info.BackendDetails = [];
        string goos = HostFiles.Goos;
        switch (goos)
        {
            case "windows":
                {
                    Exception? err = Gvx.Sentry.Platform.Whpx.Whpx.NewWithOptions(new Gvx.Sentry.Platform.Whpx.WhpxOptions(), out Gvx.Sentry.Platform.Whpx.WhpxPlatform? p);
                    ProbeHardware(info, goos, PlatformType.WHPX, err, () => p!.Close());
                    try
                    {
                        _ = ProbeStub(CancellationToken.None);
                        info.AvailableBackends.Add(PlatformType.Systrap);
                        info.BackendDetails[PlatformType.Systrap] = "available (usermode-patch)";
                    }
                    catch (GvxException e)
                    {
                        info.BackendDetails[PlatformType.Systrap] = e.Message;
                    }
                    break;
                }
            case "darwin":
                {
                    Exception? err = Gvx.Sentry.Platform.Hvf.Hvf.New(out Gvx.Sentry.Platform.Hvf.HvfPlatform? p);
                    ProbeHardware(info, goos, PlatformType.HVF, err, () => p!.Close());
                    break;
                }
            case "linux":
                {
                    Exception? err = OpenSystrap(out _, out _);
                    if (err is null)
                    {
                        info.AvailableBackends.Add(PlatformType.Systrap);
                        info.DefaultBackend = PlatformType.Systrap;
                        info.BackendDetails[PlatformType.Systrap] = "available";
                    }
                    else
                    {
                        info.BackendDetails[PlatformType.Systrap] = err.Message;
                        if (PlatformFailureHint(goos, err) is { Length: > 0 } hint)
                        {
                            (info.BackendWarnings ??= []).Add(hint);
                        }
                    }
                    (bool kvmAvail, string kvmDetail) = ProbeKVMInfo();
                    if (kvmAvail)
                    {
                        info.AvailableBackends.Add(PlatformType.KVM);
                    }
                    info.BackendDetails[PlatformType.KVM] = kvmDetail;
                    break;
                }
            default:
                info.BackendDetails[PlatformType.Systrap] = $"{GvxErrors.ErrPlatformUnavailable.Message}: systrap needs linux";
                break;
        }
        if (info.DefaultBackend.Length == 0)
        {
            info.DefaultBackend = "unavailable";
        }
        if (info.BackendDetails.Count == 0)
        {
            info.BackendDetails = null;
        }
    }

    // Go: probeKVMInfo before any kvm platform was opened.
    internal static (bool Available, string Detail) ProbeKVMInfo()
    {
        if (Gvx.HostArch.CheckHostPageSize() is { } pageErr)
        {
            return (false, pageErr);
        }
        if (HostlockdownPkg.IsLockedDown())
        {
            return (false, "unavailable after host lockdown");
        }
        int fd = Posix.Open("/dev/kvm\0"u8, LinuxAbi.O_RDWR | LinuxAbi.O_CLOEXEC, 0);
        if (fd < 0)
        {
            return (false, $"open /dev/kvm: {((Errno)(-fd)).HostMessage()}");
        }
        Posix.Close(fd);
        return (true, "available");
    }
}
