// Port of runsc/hostsettings/hostsettings.go: checks and adjusts host kernel
// settings that affect runsc performance, stability, or security.

using System.Globalization;
using System.Text;
using Gvx.Sentry.Hostmm;

namespace Gvx.Runsc.Hostsettings;

/// <summary>A change to make to a host setting (Go: hostsettings.Delta).</summary>
public sealed class Delta
{
    /// <summary>The name of the setting.</summary>
    public string Name { get; init; } = "";

    /// <summary>The value before the change.</summary>
    public string FromValue { get; init; } = "";

    /// <summary>The value after the change.</summary>
    public string ToValue { get; init; } = "";

    /// <summary>Whether runsc fails without the change.</summary>
    public bool Mandatory { get; init; }

    /// <summary>Whether gVisor is slower without the change.</summary>
    public bool Perf { get; init; }

    /// <summary>The purpose of the change.</summary>
    public string Purpose { get; init; } = "";

    /// <summary>Applies the change; throws on failure.</summary>
    public Action Apply { get; init; } = static () => { };

    internal string LogPrefix() => Perf ? "PERF: " : "";
}

/// <summary>Host settings checks (Go: package hostsettings).</summary>
public static class Hostsettings
{
    /// <summary>
    /// A prefix for every settings path. Tests point it at a fixture tree;
    /// it is empty in production.
    /// </summary>
    internal static string Root { get; set; } = "";

    /// <summary>Handles host settings according to conf. Throws when runsc cannot run.</summary>
    public static void Handle(Config conf)
    {
        switch (conf.HostSettings)
        {
            case HostSettingsPolicy.Ignore:
                Log.Infof($"Host settings not checked per config.");
                return;
            case HostSettingsPolicy.Check or HostSettingsPolicy.CheckMandatory:
            {
                (List<Delta> deltas, List<Exception> errs) = Check(conf);
                foreach (Exception err in errs)
                {
                    Log.Warningf($"Checking host settings: error: {err.Message}");
                }
                foreach (Delta delta in deltas)
                {
                    if (delta.Mandatory)
                    {
                        throw new RunscException($"host setting {GoText.Quote(delta.Name)} (currently: {GoText.Quote(delta.FromValue)}) is not supported ({delta.Purpose}); must change it to {GoText.Quote(delta.ToValue)} for runsc to work");
                    }
                    if (conf.HostSettings == HostSettingsPolicy.Check)
                    {
                        Log.Warningf($"{delta.LogPrefix()}Host setting {GoText.Quote(delta.Name)} (currently: {GoText.Quote(delta.FromValue)}) is not optimal ({delta.Purpose}); it is recommended to change it to {GoText.Quote(delta.ToValue)}");
                    }
                }
                return;
            }
            case HostSettingsPolicy.Adjust or HostSettingsPolicy.Enforce:
            {
                (List<Delta> deltas, List<Exception> errs) = Check(conf);
                foreach (Exception err in errs)
                {
                    Log.Warningf($"Host settings: error: {err.Message}");
                }
                foreach (Delta delta in deltas)
                {
                    Log.Warningf($"Host setting {GoText.Quote(delta.Name)} (currently: {GoText.Quote(delta.FromValue)}) is not optimal ({delta.Purpose}); attempting to change it to {GoText.Quote(delta.ToValue)}...");
                    Exception? err = null;
                    try
                    {
                        delta.Apply();
                    }
                    catch (Exception e) when (e is IOException or RunscException or HostmmException)
                    {
                        err = e;
                    }
                    if (err is null)
                    {
                        Log.Warningf($"Host setting {GoText.Quote(delta.Name)} changed from {GoText.Quote(delta.FromValue)} to {GoText.Quote(delta.ToValue)} ({delta.Purpose})");
                        continue;
                    }
                    if (delta.Mandatory)
                    {
                        throw new RunscException($"host setting {GoText.Quote(delta.Name)} (currently: {GoText.Quote(delta.FromValue)}) is not supported ({delta.Purpose}), and trying to change it to {GoText.Quote(delta.ToValue)} failed ({err.Message}); bailing out as this is necessary for runsc to work", err);
                    }
                    if (conf.HostSettings == HostSettingsPolicy.Enforce)
                    {
                        throw new RunscException($"failed to adjust {delta.Name} to {GoText.Quote(delta.ToValue)}: {err.Message}", err);
                    }
                    Log.Warningf($"{delta.LogPrefix()}Host settings: failed to adjust {delta.Name} to {GoText.Quote(delta.ToValue)} ({delta.Purpose}): {err.Message}; continuing anyway.");
                }
                return;
            }
            default:
                throw new RunscException($"invalid host settings policy {((long)conf.HostSettings).ToString(CultureInfo.InvariantCulture)}");
        }
    }

    /// <summary>Warns if cgroup2 is not mounted with nsdelegate. runsc never adds the option itself.</summary>
    public static void ReportCgroupNSDelegate(Config conf, bool nsdelegate)
    {
        const string name = "cgroup2 mount option nsdelegate";
        const string purpose = "nsdelegate makes the cgroup namespaces of the sandbox and gofer a delegation boundary that keeps them in their cgroup and any device restrictions it has";
        if (conf.HostSettings == HostSettingsPolicy.Ignore)
        {
            return;
        }
        if (nsdelegate)
        {
            Log.Infof($"Host setting {GoText.Quote(name)} is optimal");
            return;
        }
        if (conf.HostSettings != HostSettingsPolicy.CheckMandatory)
        {
            Log.Warningf($"SECURITY: Host setting {GoText.Quote(name)} (currently: \"unset\") is not optimal ({purpose}). gVisor does not remount `cgroupfs`, because `nsdelegate` changes cgroup semantics for every container on the host. It is recommended to mount `cgroupfs` with `nsdelegate`.");
        }
    }

    // DeltaFunc returns "" when the current value is optimal, or the value
    // to write, and whether the change is mandatory.
    private delegate (string Value, bool Mandatory) DeltaFunc(Config conf, string current);

    private sealed record PathSetting(string Path, string Purpose, DeltaFunc DeltaOf, bool MightNotExist = false, bool MightLackReadPerm = false, bool Perf = false)
    {
        public Delta? Delta(Config conf)
        {
            string full = Root + Path;
            byte[] currentBytes;
            try
            {
                currentBytes = GoOs.ReadFile(full);
            }
            catch (GoPathError e)
            {
                if (MightNotExist && GoOs.IsNotExist(e))
                {
                    return null;
                }
                if (MightLackReadPerm && GoOs.IsPermission(e))
                {
                    Log.Infof($"Host settings: Cannot check if {GoText.Quote(Path)} is optimal ({Purpose}): {e.Message}; continuing anyway.");
                    return null;
                }
                throw new RunscException($"cannot read {GoText.Quote(Path)}: {e.Message}", e);
            }
            string currentValue = Encoding.UTF8.GetString(currentBytes).Trim();
            Log.Debugf($"Host settings: Current value of {GoText.Quote(Path)}: {GoText.Quote(currentValue)}");
            (string newValue, bool mandatory) = DeltaOf(conf, currentValue);
            if (newValue.Length == 0)
            {
                return null;
            }
            return new Delta
            {
                Name = Path,
                FromValue = currentValue,
                ToValue = newValue,
                Mandatory = mandatory,
                Perf = Perf,
                Purpose = Purpose,
                Apply = () =>
                {
                    try
                    {
                        GoOs.WriteFile(full, Encoding.UTF8.GetBytes(newValue), 0x1a4 /* 0o644 */);
                    }
                    catch (GoPathError e)
                    {
                        throw new RunscException($"cannot write {GoText.Quote(Path)}: {e.Message}", e);
                    }
                    // Double-check that the value has been written properly.
                    Delta? newDelta;
                    try
                    {
                        newDelta = Delta(conf);
                    }
                    catch (Exception e) when (e is RunscException or HostmmException)
                    {
                        throw new RunscException($"cannot re-read {GoText.Quote(Path)} after writing: {e.Message}", e);
                    }
                    if (newDelta is not null)
                    {
                        throw new RunscException($"writing to {GoText.Quote(Path)} did not change the observed value: wrote {GoText.Quote(newValue)} but read back {GoText.Quote(newDelta.FromValue)}");
                    }
                },
            };
        }
    }

    private static long ParseInt(string current)
    {
        if (!GoText.TryAtoi(current.Trim(), out long v, out string? err))
        {
            throw new RunscException($"failed to parse {GoText.Quote(current)} as an integer: {err}");
        }
        return v;
    }

    private static readonly PathSetting[] s_settings =
    [
        new("/sys/kernel/mm/transparent_hugepage/shmem_enabled",
            "turning on transparent hugepages support in shmem increases memory allocation performance",
            static (_, current) =>
            {
                string cur = Hostmm.GetTransparentHugepageEnum(current);
                switch (cur)
                {
                    case "always" or "advise" or "force" or "within_size":
                        return ("", false);
                    case "never":
                        return ("advise", false);
                    case "deny":
                        // A non-default setting: assume the admin wants it.
                        return ("", false);
                    default:
                        // Linux can add new options, so this is not fatal.
                        Log.Warningf($"Unknown value for /sys/kernel/mm/transparent_hugepage/shmem_enabled: {cur}");
                        return ("", false);
                }
            },
            Perf: true),
        new("/sys/kernel/mm/transparent_hugepage/defrag",
            "deferring compaction to kcompactd improves page fault latency when hugepages are not immediately available",
            static (_, current) =>
            {
                string cur = Hostmm.GetTransparentHugepageEnum(current);
                switch (cur)
                {
                    case "always" or "defer" or "never":
                        return ("", false);
                    case "defer+madvise" or "madvise":
                        return ("defer", false);
                    default:
                        Log.Warningf($"Unknown value for /sys/kernel/mm/transparent_hugepage/defrag: {cur}");
                        return ("", false);
                }
            },
            Perf: true),
        new("/proc/sys/vm/max_map_count",
            "increasing max_map_count decreases the likelihood of host VMA exhaustion",
            static (_, current) =>
            {
                const long recommendedMaxMapCount = 4194304;
                long currentVal = ParseInt(current);
                if (currentVal >= recommendedMaxMapCount)
                {
                    return ("", false);
                }
                return (recommendedMaxMapCount.ToString(CultureInfo.InvariantCulture), false);
            }),
        new("/proc/sys/user/max_user_namespaces",
            "runsc requires creating at least 2 new user namespaces and may run into the limit when creating multiple containers",
            static (_, current) =>
            {
                const long recommendedMaxUserNamespaces = 256;
                long currentVal = ParseInt(current);
                if (currentVal >= recommendedMaxUserNamespaces)
                {
                    return ("", false);
                }
                // Below two runsc fails: it needs one for the gofer and one
                // for the sandbox.
                return (recommendedMaxUserNamespaces.ToString(CultureInfo.InvariantCulture), currentVal < 2);
            }),
        new("/proc/sys/kernel/unprivileged_userns_clone",
            "in rootless mode, runsc requires the ability to create new user namespaces without privileges",
            RootlessUserns,
            MightNotExist: true),
        new("/proc/sys/kernel/unprivileged_userns_apparmor_policy",
            "in rootless mode, runsc requires the ability to create new user namespaces without privileges",
            RootlessUserns,
            MightNotExist: true,
            MightLackReadPerm: true),
    ];

    private static (string, bool) RootlessUserns(Config conf, string current)
    {
        if (!conf.Rootless)
        {
            return ("", false);
        }
        if (ParseInt(current) != 0)
        {
            return ("", false);
        }
        return ("1", true);
    }

    /// <summary>Checks the host settings. Returns the deltas to apply and the errors met.</summary>
    internal static (List<Delta> Deltas, List<Exception> Errors) Check(Config conf)
    {
        Log.Debugf($"Checking host settings");
        var deltas = new List<Delta>();
        var errs = new List<Exception>();
        foreach (PathSetting setting in s_settings)
        {
            Log.Debugf($"Checking host setting: {setting.Path}");
            Delta? delta;
            try
            {
                delta = setting.Delta(conf);
            }
            catch (Exception e) when (e is RunscException or HostmmException)
            {
                errs.Add(new RunscException($"failed to check {setting.Path}: {e.Message}", e));
                continue;
            }
            if (delta is not null)
            {
                deltas.Add(delta);
            }
            else
            {
                Log.Infof($"Host setting {GoText.Quote(setting.Path)} is optimal");
            }
        }
        return (deltas, errs);
    }
}
