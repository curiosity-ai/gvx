// Ports of the small kernel accessors that procfs and sysfs use: parts of
// pkg/sentry/kernel/kernel.go (BootID, MaxKeySetSize, HostNamePoller,
// DomainNamePoller, SpecEnvironByName), task_sched.go (Kernel.CPUStats,
// Task.Priority), total_memory_xplat.go (SetReportedMemory,
// ReportedMemory), seccomp.go (SeccompMode), thread_group.go
// (ControllingTTYStat), task_cgroup.go
// (GenerateProcTaskCgroup), cgroup.go (GenerateProcCgroups), context.go
// (ContextCanTrace), ptrace.go (CheckLandlockTaskAccess), and task_files.go
// (GetFileAndFlags).
//
// Stage 1 of the kernel has no seccomp filters, controlling terminals,
// cgroups, Landlock domains, or container environments. These accessors
// return what Go returns when the feature is unused.

using System.Text;
using Gvx.Sentry.Vfs;
using AtomicInt32 = Gvx.AtomicBitops.Int32;
using AuthKey = Gvx.Sentry.Kernel.Auth.Key;
using CPUStats = Gvx.Sentry.Usage.CPUStats;

namespace Gvx.Sentry.Kernel;

public sealed partial class Kernel
{
    private readonly Lock _procfsMu = new();
    private ulong _reportedMemory;
    private bool _hasReportedMemory;
    private string? _bootID;

    /// <summary>The maximum number of keys in a key set (Go: MaxKeySetSize).</summary>
    public AtomicInt32 MaxKeySetSize = new(AuthKey.MaxSetSize);

    /// <summary>Notified when the hostname of any UTS namespace changes (Go: HostNamePoller).</summary>
    public readonly DynamicBytesPoller HostNamePoller = new();

    /// <summary>Notified when the domain name of any UTS namespace changes (Go: DomainNamePoller).</summary>
    public readonly DynamicBytesPoller DomainNamePoller = new();

    /// <summary>
    /// Overrides the total memory that /proc/meminfo reports. Zero removes
    /// the override (Go: SetReportedMemory).
    /// </summary>
    public void SetReportedMemory(ulong total)
    {
        lock (_procfsMu)
        {
            _hasReportedMemory = total != 0;
            _reportedMemory = total;
        }
    }

    /// <summary>The reported total memory, if set (Go: ReportedMemory).</summary>
    public bool ReportedMemory(out ulong total)
    {
        lock (_procfsMu)
        {
            total = _reportedMemory;
            return _hasReportedMemory;
        }
    }

    /// <summary>The boot ID, generated on first use (Go: BootID).</summary>
    public string BootID()
    {
        lock (_procfsMu)
        {
            return _bootID ??= Rand.UUID();
        }
    }

    /// <summary>
    /// The CPU time of all tasks, from the kernel CPU clocks (Go:
    /// Kernel.CPUStats).
    /// </summary>
    public CPUStats CPUStats()
    {
        // The CPU clock ticker advances the user clock before the user+sys
        // clock, so the former can transiently exceed the latter.
        long userNS = _userCPUClock.Load();
        long userSysNS = _userSysCPUClock.Load();
        long sysNS = Math.Max(userSysNS - userNS, 0);
        return new CPUStats { UserTime = userNS, SysTime = sysNS };
    }

    /// <summary>
    /// The environment of the container with the given name (Go:
    /// SpecEnvironByName). Stage 1 records no container environments.
    /// </summary>
    public string[]? SpecEnvironByName(string containerName) => null;

    /// <summary>
    /// Whether cgroupfs v2 was ever mounted (Go:
    /// Cgroup2FS().EverMounted()). Stage 1 has no cgroupfs.
    /// </summary>
    public bool Cgroup2EverMounted() => false;

    /// <summary>
    /// Writes /proc/cgroups (Go: CgroupRegistry.GenerateProcCgroups). Stage 1
    /// registers no controllers, so only the header is written.
    /// </summary>
    public void GenerateProcCgroups(StringBuilder buf) =>
        buf.Append("#subsys_name\thierarchy\tnum_cgroups\tenabled\n");
}

public sealed partial class Task
{
    /// <summary>The scheduling priority, niceness plus 20 (Go: Priority).</summary>
    public long Priority()
    {
        lock (Mu)
        {
            return Niceness() + 20;
        }
    }

    /// <summary>The seccomp mode (Go: SeccompMode). Stage 1 installs no filters.</summary>
    public int SeccompMode() => (int)Gvx.Abi.Linux.SECCOMP_MODE_NONE;

    /// <summary>
    /// Returns the file at fd with an extra reference, and its flags, or null
    /// (Go: GetFileAndFlags).
    /// </summary>
    public FileDescription? GetFileAndFlags(int fd, out FDFlags flags)
    {
        lock (Mu)
        {
            if (FdTable is null)
            {
                flags = default;
                return null;
            }
            return FdTable.Get(fd, out flags);
        }
    }

    /// <summary>
    /// Writes the v1 cgroup lines of /proc/[pid]/cgroup (Go:
    /// GenerateProcTaskCgroup). Stage 1 tasks belong to no cgroups.
    /// </summary>
    public void GenerateProcTaskCgroup(StringBuilder buf)
    {
    }
}

/// <summary>Context helpers of procfs (Go: kernel package functions).</summary>
public static class ProcfsContext
{
    /// <summary>
    /// Whether ctx may trace t, in the sense of Task.CanTrace (Go:
    /// ContextCanTrace).
    /// </summary>
    public static bool ContextCanTrace(IContext ctx, Task t, bool attach) =>
        ctx.Value(ContextID.CtxCanTrace) is Func<Task, bool, bool> f && f(t, attach);

    /// <summary>
    /// Fails with EACCES if a Landlock domain of the caller hides target (Go:
    /// CheckLandlockTaskAccess). Stage 1 has no Landlock domains.
    /// </summary>
    public static Gvx.Errors.Errno CheckLandlockTaskAccess(IContext ctx, Task target) => Gvx.Errors.Errno.NOERRNO;

    /// <summary>
    /// The terminal device number and foreground process group of the
    /// controlling terminal (Go: ControllingTTYStat). Stage 1 has no
    /// terminals, so this is (0, -1).
    /// </summary>
    public static (uint TtyNr, int Tpgid) ControllingTTYStat(this ThreadGroup tg, PIDNamespace pidns) => (0, -1);
}
