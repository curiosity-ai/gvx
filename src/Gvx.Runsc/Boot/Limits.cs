// Port of runsc/boot/limits.go: the default resource limits of the sandbox,
// which take the host's RLIMIT_FSIZE and RLIMIT_NOFILE, and the limit set
// of a container from its spec.

using Gvx.Sentry.Limits;
using Gvx.Specs;
using LimitsPkg = Gvx.Sentry.Limits.Limits;
using LinuxAbi = Gvx.Abi.Linux;
using Gvx.Errors;

namespace Gvx.Runsc.Boot;

/// <summary>The default limit set, read once from the host (Go: defs).</summary>
internal static class BootLimits
{
    private static readonly Lock s_mu = new();
    private static LimitSet? s_set;
    private static Exception? s_err;

    // Go: findName. Go walks a map; each limit type has one name, so the result is the same.
    private static string FindName(LimitType lt)
    {
        foreach (var (k, v) in LimitsPkg.FromLinuxResourceName)
        {
            if (v == lt)
            {
                return k;
            }
        }
        return "unknown";
    }

    /// <summary>Returns the default limit set, reading host limits on first use (Go: defaults.get).</summary>
    public static LimitSet Get()
    {
        lock (s_mu)
        {
            if (s_err is not null)
            {
                throw s_err;
            }
            if (s_set is null)
            {
                try
                {
                    s_set = InitDefaults();
                }
                catch (InvalidOperationException e)
                {
                    s_err = e;
                    throw;
                }
            }
            return s_set;
        }
    }

    // Go: defs.initDefaults.
    private static LimitSet InitDefaults()
    {
        LimitSet ls = LimitsPkg.NewLinuxLimitSet();
        ulong inf = LimitsPkg.Infinity;
        // Set default limits based on what containers get by default, ex:
        // $ docker run --rm debian prlimit
        ls.SetUnchecked(LimitType.AS, new Limit(inf, inf));
        ls.SetUnchecked(LimitType.Core, new Limit(inf, inf));
        ls.SetUnchecked(LimitType.CPU, new Limit(inf, inf));
        ls.SetUnchecked(LimitType.Data, new Limit(inf, inf));
        ls.SetUnchecked(LimitType.FileSize, new Limit(inf, inf));
        ls.SetUnchecked(LimitType.Locks, new Limit(inf, inf));
        ls.SetUnchecked(LimitType.MemoryLocked, new Limit(65536, 65536));
        ls.SetUnchecked(LimitType.MessageQueueBytes, new Limit(819200, 819200));
        ls.SetUnchecked(LimitType.Nice, new Limit(0, 0));
        ls.SetUnchecked(LimitType.NumberOfFiles, new Limit(1048576, 1048576));
        ls.SetUnchecked(LimitType.ProcessCount, new Limit(inf, inf));
        ls.SetUnchecked(LimitType.Rss, new Limit(inf, inf));
        ls.SetUnchecked(LimitType.RealTimePriority, new Limit(0, 0));
        ls.SetUnchecked(LimitType.Rttime, new Limit(inf, inf));
        ls.SetUnchecked(LimitType.SignalsPending, new Limit(0, 0));
        ls.SetUnchecked(LimitType.Stack, new Limit(8388608, inf));

        // Read host limits that directly affect the sandbox and adjust the defaults.
        foreach (int res in (ReadOnlySpan<int>)[LinuxAbi.RLIMIT_FSIZE, LinuxAbi.RLIMIT_NOFILE])
        {
            int r = Gvx.Interop.Posix.Getrlimit(res, out ulong cur, out ulong max);
            if (r < 0)
            {
                throw new InvalidOperationException(Gvx.Host.HostErrno.FromResult(r).Message());
            }
            if (!LimitsPkg.FromLinuxResource.TryGetValue(res, out LimitType lt))
            {
                throw new InvalidOperationException($"unknown rlimit type {res}");
            }
            var hostLimit = new Limit(LimitsPkg.FromLinux(cur), LimitsPkg.FromLinux(max));
            Limit defaultLimit = ls.Get(lt);
            if (hostLimit.Cur != inf && hostLimit.Cur < defaultLimit.Cur)
            {
                Log.Warningf($"Host limit is lower than recommended, resource: {GoText.Quote(FindName(lt))}, host: {hostLimit.Cur}, recommended: {defaultLimit.Cur}");
            }
            if (hostLimit.Cur != defaultLimit.Cur || hostLimit.Max != defaultLimit.Max)
            {
                Log.Infof($"Setting limit from host, resource: {GoText.Quote(FindName(lt))} {{soft: {hostLimit.Cur}, hard: {hostLimit.Max}}}");
                ls.SetUnchecked(lt, hostLimit);
            }
        }
        return ls;
    }

    /// <summary>
    /// Returns a copy of the default limits with the spec's rlimits applied
    /// (Go: createLimitSet). Throws for an unknown resource name.
    /// </summary>
    public static LimitSet CreateLimitSet(Spec spec, bool enableTPUProxy)
    {
        LimitSet ls = Get().GetCopy();
        // Set RLIMIT_MEMLOCK's default value to unlimited when TPUProxy is enabled.
        if (enableTPUProxy)
        {
            ls.SetUnchecked(LimitType.MemoryLocked, new Limit(LimitsPkg.Infinity, LimitsPkg.Infinity));
        }
        foreach (POSIXRlimit rl in spec.Process?.Rlimits ?? [])
        {
            if (!LimitsPkg.FromLinuxResourceName.TryGetValue(rl.Type, out LimitType lt))
            {
                throw new InvalidOperationException($"unknown resource {GoText.Quote(rl.Type)}");
            }
            ls.SetUnchecked(lt, new Limit(rl.Soft, rl.Hard));
        }
        return ls;
    }
}
