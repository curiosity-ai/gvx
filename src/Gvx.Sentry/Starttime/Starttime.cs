// Port of runsc/starttime/starttime.go.

using Gvx.Time;
using System.Globalization;
using Gvx.Timing;
using TimingPkg = Gvx.Timing.Timing;
using TimingTimer = Gvx.Timing.Timer;

namespace Gvx.Runsc.Starttime;

/// <summary>The time the `runsc` command started (Go: package starttime).</summary>
public static class Starttime
{
    // Holds the start time across re-execs (see ReexecEnviron).
    private const string EnvStartTimeKey = "RUNSC_START_TIME_NANOS";

    // Holds the time of the last re-exec.
    private const string EnvReexecTimeKey = "RUNSC_REEXEC_TIME_NANOS";

    private sealed class State
    {
        public GoTime ProcessStart;
        public GoTime GoStartTime;
        public GoTime EnvStartTime;
        public GoTime ReexecTime;
    }

    private static readonly Lock s_mu = new();
    private static State? s_state;
    private static Func<string, string?> s_lookupEnv = Environment.GetEnvironmentVariable;
    private static Func<GoTime> s_now = GoTime.Now;

    /// <summary>Replaces the environment and clock, and forgets the cached start time. For tests.</summary>
    internal static void ResetForTest(Func<string, string?> lookupEnv, Func<GoTime> now)
    {
        lock (s_mu)
        {
            s_lookupEnv = lookupEnv;
            s_now = now;
            s_state = null;
        }
    }

    private static GoTime TimeFromEnv(string key)
    {
        string? s = s_lookupEnv(key);
        if (s is null || !long.TryParse(s, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long nanos))
        {
            return default;
        }
        return GoTime.FromUnix(0, nanos);
    }

    private static State Init()
    {
        lock (s_mu)
        {
            if (s_state is not null)
            {
                return s_state;
            }
            var st = new State
            {
                GoStartTime = s_now(),
                ReexecTime = TimeFromEnv(EnvReexecTimeKey),
                EnvStartTime = TimeFromEnv(EnvStartTimeKey),
            };
            if (st.EnvStartTime.IsZero() && File.Exists("/proc/self/status"))
            {
                // Go: os.Stat("/proc/self/status").ModTime(). .NET reads it
                // with 100 ns resolution.
                long ticks = File.GetLastWriteTimeUtc("/proc/self/status").Ticks - DateTime.UnixEpoch.Ticks;
                st.ProcessStart = GoTime.FromUnix(ticks / TimeSpan.TicksPerSecond, ticks % TimeSpan.TicksPerSecond * 100);
            }
            s_state = st;
            return st;
        }
    }

    /// <summary>
    /// Returns the time `runsc` started: RUNSC_START_TIME_NANOS if set, else
    /// the modification time of /proc/self/status, else the first call's time.
    /// </summary>
    public static GoTime Get()
    {
        State st = Init();
        if (!st.EnvStartTime.IsZero())
        {
            return st.EnvStartTime;
        }
        if (!st.ProcessStart.IsZero())
        {
            return st.ProcessStart;
        }
        return st.GoStartTime;
    }

    /// <summary>The time the process's managed code started (Go: GoStartTime).</summary>
    public static GoTime GoStartTime() => Init().GoStartTime;

    /// <summary>Returns a Timer rooted at the start time, with a "re-exec" midpoint if `runsc` re-exec'd.</summary>
    public static TimingTimer Timer(string name)
    {
        GoTime start = Get();
        Func<GoTime> now;
        lock (s_mu)
        {
            now = s_now;
        }
        TimingTimer timer = TimingPkg.New(name, start, now);
        GoTime reexec = Init().ReexecTime;
        if (!reexec.IsZero())
        {
            timer.ReachedAt("re-exec", reexec);
        }
        return timer;
    }

    private static List<string> WithoutTimeKeys(IEnumerable<string>? env)
    {
        var ret = new List<string>();
        foreach (string e in env ?? [])
        {
            int i = e.IndexOf('=', StringComparison.Ordinal);
            string key = i < 0 ? e : e[..i];
            if (key != EnvStartTimeKey && key != EnvReexecTimeKey)
            {
                ret.Add(e);
            }
        }
        return ret;
    }

    /// <summary>Returns a copy of env for a new `runsc` process that starts now.</summary>
    public static string[] SpawnEnviron(IEnumerable<string>? env)
    {
        List<string> ret = WithoutTimeKeys(env);
        ret.Add(string.Create(CultureInfo.InvariantCulture, $"{EnvStartTimeKey}={Now().UnixNano()}"));
        return [.. ret];
    }

    /// <summary>Returns a copy of env for re-executing `runsc`: it keeps the start time and records the re-exec time.</summary>
    public static string[] ReexecEnviron(IEnumerable<string>? env)
    {
        List<string> ret = WithoutTimeKeys(env);
        ret.Add(string.Create(CultureInfo.InvariantCulture, $"{EnvStartTimeKey}={Get().UnixNano()}"));
        ret.Add(string.Create(CultureInfo.InvariantCulture, $"{EnvReexecTimeKey}={Now().UnixNano()}"));
        return [.. ret];
    }

    private static GoTime Now()
    {
        lock (s_mu)
        {
            return s_now();
        }
    }
}
