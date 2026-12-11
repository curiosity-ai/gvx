// Port of pkg/sentry/control/proc.go: Exec, ExecAsync, Ps, Processes,
// ContainerUsage, and SignalProcess. Go's control.ExecArgs embeds the wire
// type controlapi.ExecArgs; here ExecRequest wraps it with the in-process
// fields.

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Sentry.Fdimport;
using Gvx.Sentry.Fsimpl.Host;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Vfs;
using Gvx.Time;
using Gvx.Urpc;
using FdimportPkg = Gvx.Sentry.Fdimport.Fdimport;
using HostFD = Gvx.Fd.FD;
using HostPkg = Gvx.Sentry.Fsimpl.Host.Host;
using HostTTY = Gvx.Sentry.Fsimpl.Host.TTYFileDescription;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using UserPkg = Gvx.Sentry.Fsimpl.User.User;
using KTask = Gvx.Sentry.Kernel.Task;
using KTime = Gvx.Sentry.Ktime.Time;
using ThreadGroupT = Gvx.Sentry.Kernel.ThreadGroup;
using UsageCPUStats = Gvx.Sentry.Usage.CPUStats;

namespace Gvx.Sentry.Control;

/// <summary>
/// The arguments of ExecAsync (Go: control.ExecArgs): the wire arguments and
/// the fields that only in-process callers set.
/// </summary>
public sealed class ExecRequest
{
    /// <summary>The arguments sent over the control socket (Go: the embedded controlapi.ExecArgs).</summary>
    public ExecArgs Args { get; set; } = new();

    /// <summary>The mount namespace of the process; the init process's if null.</summary>
    public MountNamespace? MountNamespace { get; set; }

    /// <summary>The descriptor table; a new one if null. The caller keeps its reference.</summary>
    public FDTable? FDTable { get; set; }

    /// <summary>The PID namespace; the root namespace if null.</summary>
    public PIDNamespace? PIDNamespace { get; set; }

    /// <summary>The cgroup2 node the process starts in; the root if null.</summary>
    public ICgroup2? InitialCgroupV2 { get; set; }

    /// <summary>The cgroup namespace; the root namespace if null.</summary>
    public CgroupNamespace? CgroupNamespace { get; set; }

    /// <summary>The resource limits; an empty set if null.</summary>
    public LimitSet? Limits { get; set; }

    /// <summary>A seccomp filter to apply to the new process, if any.</summary>
    public SyscallFilter? SeccompFilter { get; set; }
}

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

    /// <summary>Runs a new task and waits for it (Go: Exec).</summary>
    public void Exec(ExecArgs args, UInt32Result waitStatus)
    {
        var (newTG, _, _) = ExecAsyncImpl(new ExecRequest { Args = args });
        // Wait for completion.
        newTG.WaitExited();
        waitStatus.Value = newTG.ExitStatus().Value;
    }

    /// <summary>
    /// Runs a new task without waiting for it (Go: ExecAsync). Returns the
    /// thread group, its ID, and the console TTY file, if any. Throws with
    /// Go's error text.
    /// </summary>
    public static (ThreadGroupT TG, ThreadID TGID, HostTTY? TTY) ExecAsync(Proc proc, ExecRequest args) =>
        proc.ExecAsyncImpl(args);

    private (ThreadGroupT, ThreadID, HostTTY?) ExecAsyncImpl(ExecRequest req)
    {
        ExecArgs args = req.Args;
        var creds = Credentials.NewUserCredentials(args.KUID, args.KGID, args.ExtraKGIDs ?? [], args.Capabilities, Kernel.RootUserNamespace()!);
        PIDNamespace pidns = req.PIDNamespace ?? Kernel.RootPIDNamespace();
        IContext sctx = Kernel.SupervisorContext();
        bool decPidns = false;
        if (args.NewPIDNamespace)
        {
            // The new PID namespace takes a reference on its parent.
            pidns = pidns.NewChild(sctx, Kernel, pidns.UserNamespace());
            decPidns = true;
        }
        try
        {
            return ExecInNamespace(req, args, creds, pidns);
        }
        finally
        {
            if (decPidns)
            {
                pidns.DecRef(sctx);
            }
        }
    }

    private (ThreadGroupT, ThreadID, HostTTY?) ExecInNamespace(ExecRequest req, ExecArgs args, Credentials creds, PIDNamespace pidns)
    {
        var initArgs = new CreateProcessArgs
        {
            Filename = args.Filename,
            Argv = args.Argv ?? [],
            Envv = args.Envv ?? [],
            WorkingDirectory = args.WorkingDirectory,
            MountNamespace = req.MountNamespace,
            Credentials = creds,
            NoNewPrivs = args.NoNewPrivileges,
            Umask = 0x12, // 0022
            Limits = req.Limits ?? new LimitSet(),
            MaxSymlinkTraversals = Linux.MaxSymlinkTraversals,
            UTSNamespace = Kernel.RootUTSNamespace()!,
            IPCNamespace = Kernel.RootIPCNamespace()!,
            ContainerID = args.ContainerID,
            PIDNamespace = pidns,
            InitialCgroupV2 = req.InitialCgroupV2,
            CgroupNamespace = req.CgroupNamespace,
            Origin = TaskOrigin.OriginExec,
        };
        IContext ctx = initArgs.NewContext(Kernel);
        if (initArgs.MountNamespace is null)
        {
            // Set initArgs so that ctx returns the namespace.
            initArgs.MountNamespace = Kernel.GlobalInit()?.Leader()?.MountNamespace();
            if (initArgs.MountNamespace is null)
            {
                throw new ControlException("cannot exec: sandbox has no root mount namespace");
            }
        }
        // initArgs holds a reference on MountNamespace, which CreateProcess donates to the process.
        initArgs.MountNamespace.IncRef();
        bool mntnsRef = true;
        FDTable fdTable;
        bool ownTable = false;
        if (req.FDTable is not null)
        {
            // The reference is borrowed from the caller.
            fdTable = req.FDTable;
        }
        else
        {
            fdTable = Kernel.NewFDTable();
            ownTable = true;
        }
        Dictionary<int, HostFD>? fdMap = null;
        FileDescription? file = null;
        try
        {
            initArgs.FDTable = fdTable;
            fdMap = UnpackFiles(args, out HostFD? execFD);
            if (execFD is not null)
            {
                if (initArgs.Filename.Length != 0)
                {
                    execFD.Close();
                    throw new ControlException("process must either be started from a file or a filename, not both");
                }
                var nerr = HostPkg.NewFD(ctx, Kernel.HostMount()!, (int)execFD.FD, new NewFDOptions
                {
                    Readonly = true,
                    Savable = true,
                    VirtualOwner = true,
                    UID = args.KUID,
                    GID = args.KGID,
                }, out file);
                if (nerr != Errno.NOERRNO)
                {
                    execFD.Close();
                    throw new ControlException(nerr.Message(), nerr);
                }
                execFD.Release();
                initArgs.File = file;
            }
            else
            {
                initArgs.Filename = UserPkg.ResolveExecutablePath(ctx, initArgs);
            }
            var opts = new ImportOptions
            {
                Console = args.StdioIsPty,
                // Exec sessions are not restorable: the caller is not present after a restore.
                Restorable = false,
                UID = args.KUID,
                GID = args.KGID,
                SupportTTYs = args.SupportTTYs,
                ContainerName = "",
            };
            var ierr = FdimportPkg.Import(ctx, fdTable, fdMap, opts, out var ttyFile);
            if (ierr != Errno.NOERRNO)
            {
                throw new ControlException(ierr.Message(), ierr);
            }
            if (ttyFile is not null)
            {
                try
                {
                    ttyFile = FdimportPkg.ExposeConsole(ctx, initArgs.MountNamespace, fdTable, ttyFile);
                }
                catch (Exception e) when (e is VfsException or InvalidOperationException)
                {
                    Log.Warningf($"Console is not exposed in devpts: {e.Message}");
                }
                initArgs.TTY = ttyFile.TTY();
            }
            // Set cgroups to the new exec task if cgroups are mounted.
            var initialCgrps = new Dictionary<Cgroup, byte>();
            if (Kernel.CgroupRegistry() is { } cgroupRegistry)
            {
                foreach (string ctrl in CgroupControllerType.All)
                {
                    if (cgroupRegistry.FindCgroup(ctx, ctrl, "/" + args.ContainerID, out Cgroup cg) is not null)
                    {
                        Log.Warningf($"cgroup mount for controller {ctrl} not found");
                        continue;
                    }
                    initialCgrps[cg] = 0;
                }
            }
            if (initialCgrps.Count > 0)
            {
                initArgs.InitialCgroups = initialCgrps;
            }
            // The mount namespace reference moves to CreateProcess.
            mntnsRef = false;
            string? cerr = Kernel.CreateProcess(initArgs, out ThreadGroupT? tg, out ThreadID tid);
            if (cerr is not null)
            {
                throw new ControlException(cerr);
            }
            if (req.SeccompFilter is { } filter)
            {
                var serr = tg!.Leader()!.AppendSyscallFilter(filter, true);
                if (serr != Errno.NOERRNO)
                {
                    throw new ControlException($"appending seccomp filters: {serr.Message()}", serr);
                }
            }
            // Start the newly created process.
            Kernel.StartProcess(tg!);
            return (tg!, tid, ttyFile);
        }
        finally
        {
            file?.DecRef(ctx);
            if (fdMap is not null)
            {
                foreach (var hostFD in fdMap.Values)
                {
                    hostFD.Close();
                }
            }
            if (ownTable)
            {
                fdTable.DecRef(ctx);
            }
            if (mntnsRef)
            {
                initArgs.MountNamespace.DecRef(ctx);
            }
        }
    }

    // Go: ExecArgs.unpackFiles. Errors carry the "creating fd map" prefix of execAsync.
    private static Dictionary<int, HostFD> UnpackFiles(ExecArgs args, out HostFD? execFD)
    {
        execFD = null;
        var files = args.Files ?? [];
        long[] guestFDs = args.GuestFDs ?? [];
        // If there is one additional file, the last file is used for program execution.
        if (files.Length == guestFDs.Length + 1)
        {
            var e = HostFD.NewFromFile(files[^1], out var f);
            if (e != Errno.NOERRNO)
            {
                throw new ControlException($"creating fd map: duplicating exec file: {e.Message()}", e);
            }
            execFD = f;
        }
        else if (files.Length != guestFDs.Length)
        {
            throw new ControlException("creating fd map: length of payload files does not match length of file descriptor array");
        }
        var fdMap = new Dictionary<int, HostFD>(guestFDs.Length);
        for (int i = 0; i < guestFDs.Length; i++)
        {
            if (guestFDs[i] < 0)
            {
                CloseAll(fdMap, execFD);
                throw new ControlException("creating fd map: guest file descriptors must be 0 or greater");
            }
            var e = HostFD.NewFromFile(files[i], out var hostFD);
            if (e != Errno.NOERRNO)
            {
                CloseAll(fdMap, execFD);
                throw new ControlException($"creating fd map: duplicating payload files: {e.Message()}", e);
            }
            fdMap[(int)guestFDs[i]] = hostFD;
        }
        return fdMap;
    }

    private static void CloseAll(Dictionary<int, HostFD> fdMap, HostFD? execFD)
    {
        foreach (var f in fdMap.Values)
        {
            f.Close();
        }
        execFD?.Close();
    }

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
