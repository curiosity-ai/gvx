// Port of the parsers of pkg/gvx/resources.go (ParseMemory, ParseCPUs, and
// guestCPUs), pkg/gvx/command.go (composeCommand, mergeEnv, and
// finalizeEnv), and the pure functions of pkg/gvx/hostmem.go.

using Gvx.Oci;
using TuningValues = Gvx.Tuning.Values;
using TuningKeys = Gvx.Tuning.Tuning;

namespace Gvx.Sdk;

public static partial class GvxSdk
{
    /// <summary>MinMemoryLimit: the smallest memory limit (6 MiB), as in Docker.</summary>
    public const long MinMemoryLimit = 6L << 20;

    /// <summary>The search path of a guest when nothing sets PATH.</summary>
    internal const string DefaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

    /// <summary>
    /// ParseMemory parses a memory size such as "512m", "1.5g", or "4194304".
    /// Units are binary and case-insensitive. Zero means no limit.
    /// </summary>
    public static long ParseMemory(string s)
    {
        const string IC = "gvx: invalid configuration";
        string raw = GoText.TrimSpace(s).ToLowerInvariant();
        if (raw.Length == 0)
        {
            throw GvxErrors.Errorf($"{IC}: empty memory size", GvxErrors.ErrInvalidConfig);
        }
        int split = -1;
        for (int i = 0; i < raw.Length; i++)
        {
            char c = raw[i];
            if ((c < '0' || c > '9') && c != '.')
            {
                split = i;
                break;
            }
        }
        string num = split >= 0 ? raw[..split] : raw;
        string unit = split >= 0 ? raw[split..] : "";
        double mult = unit switch
        {
            "" or "b" => 1,
            "k" or "kb" => 1L << 10,
            "m" or "mb" => 1L << 20,
            "g" or "gb" => 1L << 30,
            "t" or "tb" => 1L << 40,
            _ => throw GvxErrors.Errorf($"{IC}: unknown unit {GoText.Quote(unit)} in memory size {GoText.Quote(s)} (want b, k, m, g, or t)", GvxErrors.ErrInvalidConfig),
        };
        if (!GoText.TryParseFloat(num, out double n, out _) || n < 0 || double.IsNaN(n) || double.IsInfinity(n))
        {
            throw GvxErrors.Errorf($"{IC}: invalid memory size {GoText.Quote(s)}", GvxErrors.ErrInvalidConfig);
        }
        double bytes = n * mult;
        if (bytes >= 9223372036854775807.0)
        {
            throw GvxErrors.Errorf($"{IC}: memory size {GoText.Quote(s)} is too large", GvxErrors.ErrInvalidConfig);
        }
        if (n == 0 && num.AsSpan().IndexOfAny("123456789") < 0)
        {
            return 0;
        }
        long limit = (long)bytes;
        if (limit < MinMemoryLimit)
        {
            throw GvxErrors.Errorf($"{IC}: memory size {GoText.Quote(s)} is below the minimum of 6m", GvxErrors.ErrInvalidConfig);
        }
        return limit;
    }

    /// <summary>ParseCPUs parses a CPU quota such as "1.5" into thousandths of a CPU.</summary>
    public static long ParseCPUs(string s, long hostCPUs)
    {
        const string IC = "gvx: invalid configuration";
        string raw = GoText.TrimSpace(s);
        if (!GoText.TryParseFloat(raw, out double f, out _) || f < 0 || double.IsNaN(f) || double.IsInfinity(f))
        {
            throw GvxErrors.Errorf($"{IC}: invalid CPU quota {GoText.Quote(s)}", GvxErrors.ErrInvalidConfig);
        }
        long millis = GoRoundToInt64(f * 1000);
        if (millis == 0)
        {
            if (f > 0)
            {
                throw GvxErrors.Errorf($"{IC}: CPU quota {GoText.Quote(s)} is below 0.001", GvxErrors.ErrInvalidConfig);
            }
            return 0;
        }
        if (millis > hostCPUs * 1000)
        {
            throw GvxErrors.Errorf($"{IC}: CPU quota {GoText.Quote(s)} exceeds the {hostCPUs} CPUs of the host", GvxErrors.ErrInvalidConfig);
        }
        return millis;
    }

    // int64(math.Round(x)): half away from zero, then Go's float to int64
    // conversion (amd64 gives MinInt64 for out-of-range values).
    private static long GoRoundToInt64(double x)
    {
        double r = Math.Round(x, MidpointRounding.AwayFromZero);
        if (double.IsNaN(r) || r >= 9223372036854775808.0 || r < -9223372036854775808.0)
        {
            return long.MinValue;
        }
        return (long)r;
    }

    /// <summary>guestCPUs: the whole CPUs that the guest sees for a quota, at least one.</summary>
    internal static long GuestCPUs(long quotaMillis, long hostCPUs)
    {
        hostCPUs = Math.Max(1, hostCPUs);
        if (quotaMillis <= 0)
        {
            return hostCPUs;
        }
        return Math.Min(hostCPUs, Math.Max(1, (quotaMillis + 999) / 1000));
    }

    /// <summary>composeCommand: the guest command vector, with Docker rules.</summary>
    internal static List<string> ComposeCommand(RuntimeConfig img, IReadOnlyList<string>? argv, IReadOnlyList<string>? entrypoint, bool entrypointSet, IReadOnlyList<string>? cmdOverride)
    {
        if (argv is { Count: > 0 })
        {
            return [.. argv];
        }
        IReadOnlyList<string>? ep = img.Entrypoint;
        IReadOnlyList<string>? cmd = img.Cmd;
        if (entrypointSet)
        {
            ep = entrypoint;
            cmd = null;
        }
        if (cmdOverride is { Count: > 0 })
        {
            cmd = cmdOverride;
        }
        var outv = new List<string>((ep?.Count ?? 0) + (cmd?.Count ?? 0));
        outv.AddRange(ep ?? []);
        outv.AddRange(cmd ?? []);
        if (outv.Count == 0)
        {
            throw GvxErrors.ErrNoCommand;
        }
        return outv;
    }

    /// <summary>mergeEnv: base with every KEY=VALUE of overrides applied in place or appended.</summary>
    internal static List<string>? MergeEnv(IReadOnlyList<string>? baseEnv, IReadOnlyList<string>? overrides)
    {
        var outv = new List<string>(baseEnv ?? []);
        var index = new Dictionary<string, int>(StringComparer.Ordinal);
        for (int i = 0; i < outv.Count; i++)
        {
            int eq = outv[i].IndexOf('=');
            if (eq >= 0)
            {
                index.TryAdd(outv[i][..eq], i);
            }
        }
        foreach (string kv in overrides ?? [])
        {
            int eq = kv.IndexOf('=');
            if (eq <= 0)
            {
                throw new GvxException($"gvx: invalid environment entry {GoText.Quote(kv)}: want KEY=VALUE");
            }
            string key = kv[..eq];
            if (index.TryGetValue(key, out int at))
            {
                outv[at] = kv;
                continue;
            }
            index[key] = outv.Count;
            outv.Add(kv);
        }
        // append to a nil slice stays nil when nothing is added.
        return outv.Count == 0 ? null : outv;
    }

    /// <summary>finalizeEnv adds PATH, HOME, HOSTNAME, and TERM (for a terminal) when absent.</summary>
    internal static List<string> FinalizeEnv(IReadOnlyList<string> env, string home, string hostname, bool tty)
    {
        var has = new HashSet<string>(StringComparer.Ordinal);
        foreach (string kv in env)
        {
            int eq = kv.IndexOf('=');
            if (eq >= 0)
            {
                has.Add(kv[..eq]);
            }
        }
        var outv = new List<string>(env);
        void Add(string key, string value)
        {
            if (!has.Contains(key) && value.Length != 0)
            {
                outv.Add(key + "=" + value);
            }
        }
        Add("PATH", DefaultPath);
        Add("HOME", home);
        Add("HOSTNAME", hostname);
        if (tty)
        {
            Add("TERM", "xterm");
        }
        return outv;
    }

    /// <summary>reportedMemory: the MemTotal that the guest sees.</summary>
    internal static ulong ReportedMemory(long configured, ulong hostRAM)
    {
        if (configured > 0 && (hostRAM == 0 || (ulong)configured < hostRAM))
        {
            return (ulong)configured;
        }
        return hostRAM;
    }

    /// <summary>effectiveMemoryLimit: the limit the guard enforces and its poll interval (ns).</summary>
    internal static (ulong Limit, long Interval) EffectiveMemoryLimit(long configured, ulong hostRAM, TuningValues t)
    {
        if (configured > 0)
        {
            return ((ulong)configured, t.Duration(TuningKeys.MemoryGuardPollInterval));
        }
        if (hostRAM > 0)
        {
            return (hostRAM, t.Duration(TuningKeys.MemoryGuardHostPollInterval));
        }
        return (0, 0);
    }

    /// <summary>restoreFileLimit: twice the larger limit plus one 1 GiB chunk, or zero.</summary>
    internal static ulong RestoreFileLimit(ulong restoreLimit, ulong savedLimit)
    {
        ulong limit = Math.Max(restoreLimit, savedLimit);
        if (limit == 0)
        {
            return 0;
        }
        return (2 * limit) + (1UL << 30);
    }
}
