// Port of pkg/sentry/control/proc.go. Ps, Processes, ContainerUsage, and
// SignalProcess are ported. Exec and ExecAsync need fsimpl/user
// (ResolveExecutablePath) and the cgroup registry, which are not ported;
// they throw.

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Sentry.Kernel;
using Gvx.Time;
using Gvx.Urpc;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using KTime = Gvx.Sentry.Ktime.Time;
using ThreadGroupT = Gvx.Sentry.Kernel.ThreadGroup;
using UsageCPUStats = Gvx.Sentry.Usage.CPUStats;

namespace Gvx.Sentry.Control;

/// <summary>The arguments of ps (Go: PsArgs).</summary>
public sealed class PsArgs
{
    /// <summary>Whether Ps returns JSON rather than a table.</summary>
    public bool JSON { get; set; }
}

/// <summary>The arguments of SignalProcess (Go: SignalProcessArgs).</summary>
public sealed class SignalProcessArgs
{
    /// <summary>The signal number to send.</summary>
    [System.Text.Json.Serialization.JsonPropertyName("signo")]
    public long Signo { get; set; }

    /// <summary>The process ID, in the root PID namespace, to signal.</summary>
    [System.Text.Json.Serialization.JsonPropertyName("pid")]
    public long PID { get; set; }
}

/// <summary>Task-related control functions (Go: Proc).</summary>
public sealed class Proc
{
    /// <summary>The kernel the processes run in.</summary>
    public KernelT Kernel { get; set; } = null!;

    /// <summary>The zone that start times print in; null means the host's local zone (Go: time.Local).</summary>
    internal static TimeZoneInfo? ZoneOverride { get; set; }

    /// <summary>
    /// Runs a new task and waits for it (Go: Exec). Not ported: process
    /// creation from the control server needs fsimpl/user and the cgroup
    /// registry.
    /// </summary>
    public void Exec(ExecArgs args, UInt32Result waitStatus) =>
        throw new NotSupportedException("control: Proc.Exec is not ported (needs fsimpl/user and the cgroup registry)");

    /// <summary>Runs a new task without waiting for it (Go: ExecAsync). Not ported; see <see cref="Exec"/>.</summary>
    public static ThreadGroupT ExecAsync(Proc proc, ExecArgs args) =>
        throw new NotSupportedException("control: Proc.ExecAsync is not ported (needs fsimpl/user and the cgroup registry)");

    /// <summary>Lists the processes of the kernel as a table or as JSON (Go: Ps).</summary>
    public void Ps(PsArgs args, StringResult output)
    {
        var p = new List<Process>();
        Processes(Kernel, "", p);
        // Go passes a nil slice when there are no processes.
        output.Value = !args.JSON ? Controlapi.Controlapi.ProcessListToTable(p) : Controlapi.Controlapi.ProcessListToJSON(p.Count == 0 ? null : [.. p]);
    }

    /// <summary>
    /// Appends the processes of the container containerID, or of every
    /// container when it is empty, sorted by PID (Go: Processes).
    /// </summary>
    public static void Processes(KernelT k, string containerID, List<Process> output)
    {
        TaskSet ts = k.TaskSet()!;
        KTime now = k.RealtimeClock().Now();
        PIDNamespace pidns = ts.Root;
        int start = output.Count;
        foreach (ThreadGroupT tg in pidns.ThreadGroups())
        {
            ThreadID pid = pidns.IDOfThreadGroup(tg);

            // If tg has already been reaped ignore it.
            if (pid.Value == 0)
            {
                continue;
            }
            KTask leader = tg.Leader()!;
            if (containerID.Length != 0 && containerID != leader.ContainerID())
            {
                continue;
            }

            ThreadID ppid = default;
            if (leader.Parent() is { } p)
            {
                ppid = pidns.IDOfThreadGroup(p.ThreadGroup());
            }
            int pgid = 0;
            if (tg.ProcessGroup() is { } pg)
            {
                pgid = pidns.IDOfProcessGroup(pg).Value;
            }
            List<ThreadID> memberIDs = tg.MemberIDs(pidns);
            var threads = new int[memberIDs.Count];
            for (int i = 0; i < threads.Length; i++)
            {
                threads[i] = memberIDs[i].Value;
            }
            UsageCPUStats stats = tg.CPUStats();
            output.Add(new Process
            {
                UID = leader.Credentials().EffectiveKUID,
                PID = pid.Value,
                PPID = ppid.Value,
                PGID = pgid,
                Threads = threads,
                STime = FormatStartTime(now, leader.StartTime()),
                C = PercentCPU(stats, leader.StartTime(), now),
                Time = new Duration(stats.SysTime).ToString(),
                Cmd = leader.Name(),
                TTY = TtyName(tg.TTY()),
            });
        }
        output.Sort(start, output.Count - start, Comparer<Process>.Create((a, b) => a.PID.CompareTo(b.PID)));
    }

    /// <summary>
    /// Formats startTime relative to now (Go: formatStartTime): HH:MM if
    /// it was today, MonDD (Jan02) if it was this year, else the year.
    /// </summary>
    internal static string FormatStartTime(KTime now, KTime startTime)
    {
        TimeZoneInfo zone = ZoneOverride ?? TimeZoneInfo.Local;
        DateTime n = Local(now, zone);
        DateTime st = Local(startTime, zone);
        if (st.Year != n.Year)
        {
            return st.Year.ToString("0000", CultureInfo.InvariantCulture);
        }
        if (st.DayOfYear != n.DayOfYear)
        {
            return st.ToString("MMMdd", CultureInfo.InvariantCulture);
        }
        return st.ToString("HH:mm", CultureInfo.InvariantCulture);
    }

    private static DateTime Local(KTime t, TimeZoneInfo zone)
    {
        var (sec, nsec) = t.Unix();
        // time.Unix normalizes a negative nanosecond part into the previous
        // second, so round down to whole ticks.
        DateTimeOffset utc = DateTimeOffset.UnixEpoch.AddSeconds(sec).AddTicks(Math.DivRem(nsec, 100, out long rem) - (rem < 0 ? 1 : 0));
        return TimeZoneInfo.ConvertTime(utc, zone).DateTime;
    }

    /// <summary>The CPU use of a thread group since startTime, in percent, capped at 99 (Go: percentCPU).</summary>
    internal static int PercentCPU(UsageCPUStats stats, KTime startTime, KTime now)
    {
        // procps can include child CPU stats; it does not by default, so
        // neither does this.
        long total = stats.UserTime + stats.SysTime;
        long lifetime = now.Sub(startTime);
        if (lifetime <= 0)
        {
            return 0;
        }
        long percent = total * 100 / lifetime;
        // Cap at 99% since procps does the same.
        if (percent > 99)
        {
            percent = 99;
        }
        return (int)percent;
    }

    /// <summary>"pts/N" for a devpts replica, else "?" (Go: ttyName).</summary>
    internal static string TtyName(TTY? tty)
    {
        if (tty is null)
        {
            return "?";
        }
        var (major, minor) = Linux.DecodeDeviceID(tty.DeviceID());
        if (major == Linux.UNIX98_PTY_REPLICA_MAJOR)
        {
            return $"pts/{minor}";
        }
        // The tty has no node in devpts, so it has no name.
        return "?";
    }

    /// <summary>The CPU time of each container, including reaped children (Go: ContainerUsage).</summary>
    public static Dictionary<string, ulong> ContainerUsage(KernelT kr)
    {
        var cusage = new Dictionary<string, ulong>(StringComparer.Ordinal);
        foreach (ThreadGroupT tg in kr.TaskSet()!.Root.ThreadGroups())
        {
            // We want each tg's usage including reaped children.
            string cid = tg.Leader()!.ContainerID();
            UsageCPUStats stats = tg.CPUStats();
            stats.Accumulate(tg.JoinedChildCPUStats());
            cusage[cid] = cusage.GetValueOrDefault(cid) + (ulong)stats.UserTime + (ulong)stats.SysTime;
        }
        return cusage;
    }

    /// <summary>Sends a signal to the process with the given root PID (Go: SignalProcess).</summary>
    public void SignalProcess(SignalProcessArgs args, Empty _)
    {
        ThreadGroupT tg = Kernel.RootPIDNamespace().ThreadGroupWithID(new ThreadID((int)args.PID))
            ?? throw new InvalidOperationException($"no such process with PID {args.PID}");
        var e = Kernel.SendExternalSignalThreadGroup(tg, new SignalInfo { Signo = (int)args.Signo });
        if (e != Errno.NOERRNO)
        {
            throw new ControlException(e.Message(), e);
        }
    }
}

/// <summary>A control handler failure that carries an errno, with Go's error text.</summary>
public sealed class ControlException(string message, Errno errno = Errno.NOERRNO) : Exception(message)
{
    /// <summary>The errno, or NOERRNO.</summary>
    public Errno Errno { get; } = errno;
}
