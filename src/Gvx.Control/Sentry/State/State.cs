// Port of pkg/sentry/state: state.go, state_metadata.go, state_tsc.go, and
// state_unsafe.go. SaveOpts.Save runs the orchestration around the kernel's
// save and calls State.SaveKernel, which runs Kernel.SaveTo.

using System.Buffers.Binary;
using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Platform;
using Gvx.Sentry.State.Stateio;
using Gvx.State.Statefile;
using Gvx.Time;
using HostSysno = Gvx.Host.Sysno;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using StatefilePkg = Gvx.State.Statefile.Statefile;
using TimeKeeping = Gvx.Sentry.Time.TimeKeeping;
using TSCSnapshot = Gvx.Sentry.Time.TSCSnapshot;
using WatchdogT = Gvx.Sentry.Watchdog;

namespace Gvx.Sentry.State;

/// <summary>The arguments of the kernel save that <see cref="SaveOpts.Save"/> hands over (Go: k.SaveTo).</summary>
/// <param name="Kernel">The kernel to save.</param>
/// <param name="Writer">The state file writer, owned by the callee.</param>
/// <param name="Opts">The save options; the callee owns PagesMetadata, PagesFile, and FSSaveOpts.</param>
public readonly record struct KernelSaveArgs(KernelT Kernel, Stream Writer, SaveOpts Opts);

/// <summary>Save-related options (Go: state.SaveOpts).</summary>
public sealed class SaveOpts
{
    /// <summary>The save target.</summary>
    public Stream? Destination { get; set; }

    /// <summary>Where MemoryFile metadata goes if set; otherwise into Destination.</summary>
    public Stream? PagesMetadata { get; set; }

    /// <summary>Where MemoryFile pages go if set; otherwise into Destination.</summary>
    public IAsyncWriter? PagesFile { get; set; }

    /// <summary>Enables the state integrity check.</summary>
    public byte[]? Key { get; set; }

    /// <summary>The save metadata.</summary>
    public Dictionary<string, string>? Metadata { get; set; }

    /// <summary>pgalloc.SaveOpts.ExcludeCommittedZeroPages for the application memory file.</summary>
    public bool AppMFExcludeCommittedZeroPages { get; set; }

    /// <summary>Whether the state file is used for save-resume.</summary>
    public bool Resume { get; set; }

    /// <summary>Whether the state file is used for autosave.</summary>
    public bool Autosave { get; set; }

    /// <summary>The start time of the sandbox; zero when unknown.</summary>
    public GoTime StartTime { get; set; }

    /// <summary>The path of the cuda-checkpoint binary.</summary>
    public string CudaCheckpointPath { get; set; } = "";

    /// <summary>Whether cuda-checkpoint runs sequentially rather than in parallel.</summary>
    public bool CudaCheckpointSequential { get; set; }

    /// <summary>Whether remote file systems refresh metadata during save so restore can validate it.</summary>
    public bool ValidateMetadata { get; set; }

    /// <summary>
    /// Options for a file system checkpoint that splits pages from the full
    /// checkpoint (Go: *kernel.FSSaveOpts). The kernel type is not ported;
    /// Close disposes the value when it is disposable.
    /// </summary>
    public object? FSSaveOpts { get; set; }

    /// <summary>When set, overrides the process-wide state engine for this save.</summary>
    public bool? GraphEngine { get; set; }

    /// <summary>Releases the resources the options own (Go: Close). Returns the joined errors, or null.</summary>
    public Exception? Close()
    {
        var errs = new List<Exception>();
        if (Destination is not null)
        {
            Try(Destination.Dispose, errs);
            Destination = null;
        }
        if (PagesMetadata is not null)
        {
            Try(PagesMetadata.Dispose, errs);
            PagesMetadata = null;
        }
        if (PagesFile is not null)
        {
            Errno e = PagesFile.Close();
            if (e != Errno.NOERRNO)
            {
                errs.Add(new IOException(e.Message()));
            }
            PagesFile = null;
        }
        if (FSSaveOpts is IDisposable d)
        {
            Try(d.Dispose, errs);
        }
        return errs.Count switch
        {
            0 => null,
            1 => errs[0],
            _ => new AggregateException(errs),
        };
    }

    private static void Try(Action a, List<Exception> errs)
    {
        try
        {
            a();
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException or InvalidOperationException)
        {
            errs.Add(e);
        }
    }

    /// <summary>
    /// Saves the system state (Go: Save). Pauses the kernel and stops the
    /// watchdog for the duration, adds the usage and TSC metadata, writes the
    /// state file header, and hands the writer to
    /// <see cref="State.SaveKernel"/>. Returns the save error, or null.
    /// </summary>
    public Exception? Save(KernelT k, WatchdogT? w)
    {
        if (State.CPUTime(out long t) is { } cerr)
        {
            Log.Warningf($"Error getting cpu time: {cerr.Message}");
        }
        Log.Infof($"Before save CPU usage: {new Duration(t)}");

        // Get the current time before save to calculate wall time.
        long wt = 0;
        GoTime curTime = GoTime.Now();
        if (StartTime.IsZero())
        {
            Log.Warningf($"Cannot calculate wall time as start time is not available");
        }
        else
        {
            wt = curTime.Sub(StartTime);
            Log.Infof($"Before save wall time: {new Duration(wt)}");
        }

        Log.Infof($"Sandbox save started, pausing all tasks.");
        k.Pause();
        k.ReceiveTaskStates();
        w?.Stop();
        Exception? err;
        try
        {
            Metadata ??= new Dictionary<string, string>(StringComparer.Ordinal);
            State.SupplementUsage(Metadata, t, wt, State.PreviousMetadata);
            State.AddSaveMetadata(Metadata, k);

            // Open the state file. It owns Destination once it exists.
            Stream? wc = null;
            try
            {
                wc = StatefilePkg.NewWriter(Destination!, Key, Metadata);
                err = null;
            }
            catch (Exception e) when (e is IOException or ArgumentException)
            {
                err = new IOException($"statefile.NewWriter failed: {e.Message}", e);
            }
            if (wc is not null)
            {
                Destination = null;
                err = State.SaveKernel(new KernelSaveArgs(k, wc, this));
                PagesMetadata = null;
                PagesFile = null;
                FSSaveOpts = null;
            }

            State.CPUTime(out long t1);
            Log.Infof($"Save CPU usage: {new Duration(t1 - t)}");
            if (err is null)
            {
                Log.Infof($"Save succeeded: exiting...");
                k.SetSaveSuccess(Autosave);
            }
            else
            {
                Log.Warningf($"Save failed: exiting... {err.Message}");
                k.SetSaveError(err);
            }
            if (Resume)
            {
                k.BeforeResume(k.SupervisorContext());
            }
            else
            {
                // Kill the sandbox.
                k.Kill(Linux.WaitStatusExit(0));
            }
        }
        finally
        {
            w?.Start();
            k.Unpause();
            Log.Infof($"Tasks resumed after save.");
        }
        return err;
    }
}

/// <summary>Package-level declarations of pkg/sentry/state.</summary>
public static class State
{
    /// <summary>The metadata key of the CPU time used across save and restore (Go: GvisorCPUUsageKey).</summary>
    public const string GvisorCPUUsageKey = "gvisor_cpu_usage";

    /// <summary>The metadata key of the wall time across save and restore (Go: GvisorWallTimeKey).</summary>
    public const string GvisorWallTimeKey = "gvisor_wall_time";

    internal const string CpuUsageKey = "cpu_usage";
    internal const string MetadataTimestampKey = "timestamp";
    internal const string MetadataTSCSnapshotCycleKey = "gvisor_tsc_snapshot_cycle";
    internal const string MetadataTSCSnapshotFrequencyKey = "gvisor_tsc_snapshot_frequency";
    internal const string MetadataTSCSnapshotRealtimeNsecKey = "gvisor_tsc_snapshot_realtime_nsec";

    /// <summary>The metadata of the last state file opened by <see cref="NewStatefileReader"/> (Go: previousMetadata).</summary>
    internal static Dictionary<string, string>? PreviousMetadata { get; set; }

    /// <summary>
    /// Saves the kernel into the state file (Go: k.SaveTo); tests replace it.
    /// The default runs Kernel.SaveTo with the options' pages files and
    /// engine; filesystem bundles are not ported.
    /// </summary>
    public static Func<KernelSaveArgs, Exception?> SaveKernel { get; set; } = DefaultSaveKernel;

    private static Exception? DefaultSaveKernel(KernelSaveArgs a)
    {
        Stream? pagesMetadata = a.Opts.PagesMetadata;
        IAsyncWriter? pagesFile = a.Opts.PagesFile;
        if (a.Opts.FSSaveOpts is not null)
        {
            CloseQuietly(a.Writer);
            if (pagesMetadata is not null)
            {
                CloseQuietly(pagesMetadata);
            }
            pagesFile?.Close();
            return new NotSupportedException("kernel.SaveTo with filesystem bundles is not ported");
        }
        try
        {
            // Kernel.SaveTo owns and closes the files even when it throws.
            a.Kernel.SaveTo(a.Kernel.SupervisorContext(), a.Writer, pagesMetadata, pagesFile, a.Opts.AppMFExcludeCommittedZeroPages, a.Opts.Resume, a.Opts.GraphEngine);
            return null;
        }
        catch (Exception e) when (e is Gvx.State.StateException or IOException or InvalidOperationException or NotSupportedException)
        {
            return e;
        }
    }

    private static void CloseQuietly(Stream s)
    {
        try
        {
            s.Dispose();
        }
        catch (IOException)
        {
        }
    }

    /// <summary>The CPU time this process has used, in nanoseconds (Go: CPUTime).</summary>
    public static Exception? CPUTime(out long ns)
    {
        Span<byte> ts = stackalloc byte[16];
        long r = Posix.SyscallPtr2(HostSysno.ClockGettime, (ulong)Linux.CLOCK_PROCESS_CPUTIME_ID, ts, 0);
        if (r < 0)
        {
            ns = 0;
            return new IOException($"failed calling clock_gettime(CLOCK_PROCESS_CPUTIME_ID): errno={-r}");
        }
        ns = (BinaryPrimitives.ReadInt64LittleEndian(ts) * 1_000_000_000) + BinaryPrimitives.ReadInt64LittleEndian(ts[8..]);
        return null;
    }

    /// <summary>
    /// Adds the CPU time t and the wall time wt to m, each including the
    /// totals of previous runs (the metadata block of Go's Save). The wall
    /// time is left out when it is zero.
    /// </summary>
    internal static void SupplementUsage(Dictionary<string, string> m, long t, long wt, IReadOnlyDictionary<string, string>? previous)
    {
        if (previous is not null)
        {
            // Update CPU time and wall time based on the previous runs.
            if (DurationParser.Parse(previous.GetValueOrDefault(GvisorCPUUsageKey, ""), out Duration p) is { } perr)
            {
                Log.Warningf($"Error parsing previous runs' cpu time: {perr.Message}");
            }
            t += p.Nanoseconds();
            if (DurationParser.Parse(previous.GetValueOrDefault(GvisorWallTimeKey, ""), out Duration pw) is { } werr)
            {
                Log.Warningf($"Error parsing previous runs' wall time: {werr.Message}");
            }
            wt += pw.Nanoseconds();
        }
        m[GvisorCPUUsageKey] = new Duration(t).ToString();
        if (wt != 0)
        {
            m[GvisorWallTimeKey] = new Duration(wt).ToString();
        }
    }

    /// <summary>Adds the CPU usage, timestamp, and TSC metadata (Go: addSaveMetadata).</summary>
    internal static void AddSaveMetadata(Dictionary<string, string> m, KernelT k)
    {
        if (CPUTime(out long t) is { } err)
        {
            Log.Warningf($"Error getting cpu time: {err.Message}");
        }
        m[CpuUsageKey] = new Duration(AddPreviousCPUUsage(t, PreviousMetadata)).ToString();
        m[MetadataTimestampKey] = GoTime.Now().GoString();
        AddTSCSaveMetadata(m, k.Timekeeper()?.TSCSnapshot(out TSCSnapshot s) == true ? s : null, k.Platform);
    }

    /// <summary>t plus the "cpu_usage" of the previous run, if any.</summary>
    internal static long AddPreviousCPUUsage(long t, IReadOnlyDictionary<string, string>? previous)
    {
        if (previous is not null)
        {
            if (DurationParser.Parse(previous.GetValueOrDefault(CpuUsageKey, ""), out Duration p) is { } perr)
            {
                Log.Warningf($"Error parsing previous runs' cpu time: {perr.Message}");
            }
            t += p.Nanoseconds();
        }
        return t;
    }

    /// <summary>
    /// Adds the TSC snapshot keys (Go: addTSCSaveMetadata). snapshot is the
    /// timekeeper's snapshot, or null to sample one from the platform.
    /// </summary>
    internal static void AddTSCSaveMetadata(Dictionary<string, string> m, TSCSnapshot? snapshot, IPlatform? platform)
    {
        TSCSnapshot s;
        if (snapshot is { } ts)
        {
            s = ts;
        }
        else if (!SampleTSCSnapshot(platform, out s))
        {
            Log.Warningf($"No TSC snapshot is available, unable to save TSC");
            return;
        }
        m[MetadataTSCSnapshotCycleKey] = s.Cycle.ToString(CultureInfo.InvariantCulture);
        m[MetadataTSCSnapshotFrequencyKey] = s.Frequency.ToString(CultureInfo.InvariantCulture);
        m[MetadataTSCSnapshotRealtimeNsecKey] = s.RealtimeNsec.ToString(CultureInfo.InvariantCulture);
    }

    // Go: sampleTSCSnapshot.
    private static bool SampleTSCSnapshot(IPlatform? platform, out TSCSnapshot snapshot)
    {
        snapshot = default;
        if (platform is not ITSCAdjustablePlatform tap)
        {
            // Without TSC adjustment there is nothing for restore to do with
            // a snapshot.
            return false;
        }
        if (!tap.TSCFrequency(out ulong frequency))
        {
            Log.Warningf($"Platform does not know the TSC frequency, unable to sample the TSC");
            return false;
        }
        if (!TimeKeeping.HostTSCRealtime(out long cycle, out long realtime))
        {
            Log.Warningf($"Unable to sample the host TSC");
            return false;
        }
        // HostTSCRealtime reports the raw host TSC. Shift it into the guest
        // TSC domain that the snapshot is expressed in.
        snapshot = new TSCSnapshot((ulong)cycle + (ulong)TimeKeeping.TSCOffset(), (ulong)realtime, frequency);
        return true;
    }

    /// <summary>
    /// Returns the state file's metadata and a reader for it, which owns
    /// source (Go: NewStatefileReader). Callers that use the data call
    /// Verify on the reader when they stop reading. Throws
    /// <see cref="IOException"/> with Go's message on failure.
    /// </summary>
    public static Stream NewStatefileReader(Stream source, ReadOnlySpan<byte> key, out Dictionary<string, string> metadata)
    {
        Stream r;
        try
        {
            r = StatefilePkg.NewReader(source, key, out metadata);
        }
        catch (IOException e)
        {
            throw new IOException($"statefile.NewReader failed: {e.Message}", e);
        }
        PreviousMetadata = metadata;
        return r;
    }
}
