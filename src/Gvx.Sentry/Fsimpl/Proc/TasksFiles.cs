// Port of pkg/sentry/fsimpl/proc/tasks_files.go (the system-wide files) and
// diskstats_xplat.go.

using System.Buffers;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Blockdev;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Usage;
using BlockdevPkg = Gvx.Sentry.Blockdev.Blockdev;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KtimeFns = Gvx.Sentry.Ktime.Ktime;
using UsagePkg = Gvx.Sentry.Usage.Usage;
using VersionPkg = Gvx.Sentry.Kernel.Version;

namespace Gvx.Sentry.Fsimpl.Proc;

/// <summary>/proc/stat (Go statData).</summary>
internal sealed class StatData : DynamicInodeSetAttr
{
    // The total number of interrupts is dependent on the CPUs and PCI devices
    // on the system. See arch_probe_nr_irqs. Since we don't report real
    // interrupt stats, just choose an arbitrary value from a representative VM.
    private const int NumInterrupts = 256;

    private static void WriteCPULine(ArrayBufferWriter<byte> buf, ReadOnlySpan<byte> name, ulong user, ulong system, ulong idle)
    {
        // cpuStats.String: user nice system idle ioWait irq softirq steal guest guestNice.
        buf.Write(name);
        ProcText.WriteUint(buf, user);
        buf.Write(" 0 "u8);
        ProcText.WriteUint(buf, system);
        ProcText.WriteByte(buf, (byte)' ');
        ProcText.WriteUint(buf, idle);
        buf.Write(" 0 0 0 0 0 0\n"u8);
    }

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        KernelT k = KernelT.KernelFromContext(ctx)!;

        // gVisor does not track per-CPU usage. Instead, report the
        // kernel-wide aggregate user and system CPU time (maintained by the
        // CPU clock ticker) and approximate idle time from uptime.
        CPUStats cpu = k.CPUStats();
        ulong cores = k.ApplicationCores();
        long uptime = KtimeFns.NowFromContext(ctx).Sub(k.Timekeeper()!.BootTime());

        ulong userTicks = (ulong)Linux.ClockTFromDuration(cpu.UserTime).Value;
        ulong sysTicks = (ulong)Linux.ClockTFromDuration(cpu.SysTime).Value;

        // Idle time is the total available CPU time (one uptime's worth per
        // core) minus the time spent doing work.
        ulong idleTicks = 0;
        ulong total = (ulong)Linux.ClockTFromDuration(uptime).Value * cores;
        if (total > userTicks + sysTicks)
        {
            idleTicks = total - userTicks - sysTicks;
        }

        WriteCPULine(buf, "cpu  "u8, userTicks, sysTicks, idleTicks);

        // gVisor has no per-CPU accounting, so distribute the aggregate stats
        // evenly across the application cores, assigning any remainder to
        // cpu0.
        Span<byte> name = stackalloc byte[24];
        for (ulong c = 0; c < cores; c++)
        {
            ulong user = userTicks / cores;
            ulong system = sysTicks / cores;
            ulong idle = idleTicks / cores;
            if (c == 0)
            {
                user += userTicks % cores;
                system += sysTicks % cores;
                idle += idleTicks % cores;
            }
            "cpu"u8.CopyTo(name);
            c.TryFormat(name[3..], out int w, default, System.Globalization.CultureInfo.InvariantCulture);
            name[3 + w] = (byte)' ';
            WriteCPULine(buf, name[..(4 + w)], user, system, idle);
        }

        // The Kernel doesn't handle real interrupts, so report all zeroes.
        buf.Write("intr 0"u8);
        for (int i = 0; i < NumInterrupts; i++)
        {
            buf.Write(" 0"u8);
        }
        buf.Write("\n"u8);

        // Total number of context switches.
        buf.Write("ctxt 0\n"u8);

        // CLOCK_REALTIME timestamp from boot, in seconds.
        buf.Write("btime "u8);
        ProcText.WriteInt(buf, k.Timekeeper()!.BootTime().Seconds());
        buf.Write("\n"u8);

        // Total number of clones.
        buf.Write("processes 0\n"u8);

        // Number of runnable tasks.
        buf.Write("procs_running "u8);
        ProcText.WriteInt(buf, k.RunningTasks());
        buf.Write("\n"u8);

        // Number of tasks in uninterruptible sleep.
        buf.Write("procs_blocked "u8);
        ProcText.WriteInt(buf, k.BlockedTasks.Load());
        buf.Write("\n"u8);

        // Number of each softirq handled.
        buf.Write("softirq 0"u8);
        for (int i = 0; i < (int)Linux.NumSoftIRQ; i++)
        {
            buf.Write(" 0"u8);
        }
        buf.Write("\n"u8);
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/loadavg (Go loadavgData).</summary>
internal sealed class LoadavgData : DynamicInodeSetAttr
{
    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        KernelT k = KernelT.KernelFromContext(ctx)!;
        PIDNamespace pidns = KernelT.PIDNamespaceFromContext(ctx)!;
        // Column 1-3: CPU and IO utilization of the last 1, 5, and 15 minute
        // periods. Column 4-5: currently running processes and the total
        // number of processes. Column 6: the last process ID used.
        buf.Write("0.00 0.00 0.00 "u8);
        ProcText.WriteInt(buf, k.RunningTasks());
        ProcText.WriteByte(buf, (byte)'/');
        ProcText.WriteInt(buf, k.RootPIDNamespace().NumTasks());
        ProcText.WriteByte(buf, (byte)' ');
        ProcText.WriteInt(buf, pidns.LastTID().Value);
        ProcText.WriteByte(buf, (byte)'\n');
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/meminfo (Go meminfoData).</summary>
internal sealed class MeminfoData : DynamicInodeSetAttr
{
    private static void Line(ArrayBufferWriter<byte> buf, ReadOnlySpan<byte> name, ulong v)
    {
        buf.Write(name);
        ProcText.WriteUintPadded(buf, v, 8);
        buf.Write(" kB\n"u8);
    }

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        KernelT k = KernelT.KernelFromContext(ctx)!;
        var mf = k.MemoryFile()!;
        _ = mf.UpdateUsage(null); // Best effort
        (MemoryStats snapshot, ulong totalUsage) = mf.Accounting().Copy();
        ulong totalSize = UsagePkg.TotalMemory(mf.TotalSize(), totalUsage);
        if (k.ReportedMemory(out ulong reported))
        {
            totalSize = reported;
        }
        ulong anon = snapshot.Anonymous + snapshot.Tmpfs;
        ulong file = snapshot.PageCache + snapshot.Mapped;
        // We don't actually have active/inactive LRUs, so just make up numbers.
        ulong activeFile = file / 2 & ~(HostArch.PageSize - 1);
        ulong inactiveFile = file - activeFile;

        Line(buf, "MemTotal:       "u8, totalSize / 1024);
        ulong memFree = totalSize - totalUsage;
        if (memFree > totalSize)
        {
            // Underflow.
            memFree = 0;
        }
        (ulong dirty, ulong writeback) = UsagePkg.DirtyMemoryAccounting.Copy();
        // We use MemFree as MemAvailable because we don't swap.
        Line(buf, "MemFree:        "u8, memFree / 1024);
        Line(buf, "MemAvailable:   "u8, memFree / 1024);
        buf.Write("Buffers:               0 kB\n"u8); // memory usage by block devices
        Line(buf, "Cached:         "u8, (file + snapshot.Tmpfs) / 1024);
        // Emulate a system with no swap, which disables inactivation of anon pages.
        buf.Write("SwapCache:             0 kB\n"u8);
        Line(buf, "Active:         "u8, (anon + activeFile) / 1024);
        Line(buf, "Inactive:       "u8, inactiveFile / 1024);
        Line(buf, "Active(anon):   "u8, anon / 1024);
        buf.Write("Inactive(anon):        0 kB\n"u8);
        Line(buf, "Active(file):   "u8, activeFile / 1024);
        Line(buf, "Inactive(file): "u8, inactiveFile / 1024);
        buf.Write("Unevictable:           0 kB\n"u8);
        buf.Write("Mlocked:               0 kB\n"u8);
        buf.Write("SwapTotal:             0 kB\n"u8);
        buf.Write("SwapFree:              0 kB\n"u8);
        Line(buf, "Dirty:          "u8, dirty / 1024);
        Line(buf, "Writeback:      "u8, writeback / 1024);
        Line(buf, "AnonPages:      "u8, anon / 1024);
        Line(buf, "Mapped:         "u8, file / 1024); // doesn't count mapped tmpfs, which we don't know
        Line(buf, "Shmem:          "u8, snapshot.Tmpfs / 1024);
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/uptime (Go uptimeData).</summary>
internal sealed class UptimeData : DynamicInodeSetAttr
{
    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        KernelT k = KernelT.KernelFromContext(ctx)!;
        var now = KtimeFns.NowFromContext(ctx);
        // Pretend that we've spent zero time sleeping (second number).
        double seconds = now.Sub(k.Timekeeper()!.BootTime()) / 1e9;
        ProcText.WriteString(buf, GoText.FormatFixed(seconds, 2));
        buf.Write(" 0.00\n"u8);
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/version (Go versionData).</summary>
internal sealed class VersionData : DynamicInodeSetAttr
{
    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        // /proc/version takes the form "SYSNAME version RELEASE
        // (COMPILE_USER@COMPILE_HOST) (COMPILER_VERSION) VERSION"; the build
        // information is omitted.
        ProcText.WriteString(buf, $"{VersionPkg.LinuxSysname} version {VersionPkg.LinuxRelease()} {VersionPkg.LinuxVersion}\n");
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/filesystems (Go filesystemsData).</summary>
internal sealed class FilesystemsData : DynamicInode
{
    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        KernelT k = KernelT.KernelFromContext(ctx)!;
        var sb = new StringBuilder();
        k.VFS().GenerateProcFilesystems(sb);
        ProcText.WriteBuilder(buf, sb);
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/cgroups (Go cgroupsData).</summary>
internal sealed class CgroupsData : DynamicInodeSetAttr
{
    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        var sb = new StringBuilder();
        KernelT.KernelFromContext(ctx)!.GenerateProcCgroups(sb);
        ProcText.WriteBuilder(buf, sb);
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/cmdline (Go cmdLineData).</summary>
internal sealed class CmdLineData : DynamicInodeSetAttr
{
    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        ProcText.WriteString(buf, $"BOOT_IMAGE=/vmlinuz-{VersionPkg.LinuxRelease()} quiet\n");
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/devices (Go devicesData).</summary>
internal sealed class DevicesData : DynamicInodeSetAttr
{
    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        KernelT k = KernelT.KernelFromContext(ctx)!;
        var sb = new StringBuilder();
        Errno err = k.VFS().GenerateProcDevices(sb);
        ProcText.WriteBuilder(buf, sb);
        return err;
    }
}

/// <summary>
/// /proc/sentry-meminfo (Go sentryMeminfoData). Go reports the memory
/// statistics of its runtime; the port reports the closest .NET GC figures.
/// </summary>
internal sealed class SentryMeminfoData : DynamicInodeSetAttr
{
    private static void Line(ArrayBufferWriter<byte> buf, ReadOnlySpan<byte> name, ulong v, bool kb)
    {
        buf.Write(name);
        ProcText.WriteUintPadded(buf, v, 8);
        buf.Write(kb ? " kB\n"u8 : "\n"u8);
    }

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        GCMemoryInfo info = GC.GetGCMemoryInfo();
        ulong alloc = (ulong)GC.GetTotalMemory(false);
        ulong totalAlloc = (ulong)GC.GetTotalAllocatedBytes(false);
        ulong sys = (ulong)info.TotalCommittedBytes;
        ulong heapSys = (ulong)info.HeapSizeBytes;
        // .NET counts no objects; report collections as frees and leave the
        // object counts at zero.
        ulong frees = (ulong)GC.CollectionCount(0);
        Line(buf, "Alloc:          "u8, alloc / 1024, true);
        Line(buf, "TotalAlloc:     "u8, totalAlloc / 1024, true);
        Line(buf, "Sys:            "u8, sys / 1024, true);
        Line(buf, "Mallocs:        "u8, 0, false);
        Line(buf, "Frees:          "u8, frees, false);
        Line(buf, "Live Objects:   "u8, 0, false);
        Line(buf, "HeapAlloc:      "u8, alloc / 1024, true);
        Line(buf, "HeapSys:        "u8, heapSys / 1024, true);
        Line(buf, "HeapObjects:    "u8, 0, false);
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/diskstats (Go diskstatsData).</summary>
internal sealed class DiskstatsData : DynamicInodeSetAttr
{
    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        foreach (Device d in BlockdevPkg.Of(KernelT.KernelFromContext(ctx)!.VFS()).Devices())
        {
            ProcText.WriteUintPadded(buf, d.Major, 4);
            ProcText.WriteByte(buf, (byte)' ');
            ProcText.WriteUintPadded(buf, d.Minor, 7);
            ProcText.WriteByte(buf, (byte)' ');
            ProcText.WriteString(buf, d.Name);
            foreach (ulong v in (d.Stats?.Snapshot() ?? default).Fields())
            {
                ProcText.WriteByte(buf, (byte)' ');
                ProcText.WriteUint(buf, v);
            }
            ProcText.WriteByte(buf, (byte)'\n');
        }
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/partitions (Go partitionsData).</summary>
internal sealed class PartitionsData : DynamicInodeSetAttr
{
    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        buf.Write("major minor  #blocks  name\n\n"u8);
        foreach (Device d in BlockdevPkg.Of(KernelT.KernelFromContext(ctx)!.VFS()).Devices())
        {
            ProcText.WriteUintPadded(buf, d.Major, 4);
            buf.Write("  "u8);
            ProcText.WriteUintPadded(buf, d.Minor, 7);
            ProcText.WriteByte(buf, (byte)' ');
            ProcText.WriteUintPadded(buf, d.Sectors() / (1024 / (ulong)BlockdevPkg.SectorSize), 10);
            ProcText.WriteByte(buf, (byte)' ');
            ProcText.WriteString(buf, d.Name);
            ProcText.WriteByte(buf, (byte)'\n');
        }
        return Errno.NOERRNO;
    }
}
