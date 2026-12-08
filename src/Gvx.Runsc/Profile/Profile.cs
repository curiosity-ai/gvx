// Port of runsc/profile/profile.go: profiling flags, options, and the donation
// of profile files to child processes.

using Gvx.Runsc.Donation;

using Microsoft.Win32.SafeHandles;
using GoDuration = Gvx.Time.Duration;

namespace Gvx.Runsc.Profile;

/// <summary>The kind of profiling to perform (Go: profile.Kind).</summary>
public enum Kind : long
{
    /// <summary>Block profile.</summary>
    Block,

    /// <summary>CPU profile.</summary>
    CPU,

    /// <summary>Heap profile.</summary>
    Heap,

    /// <summary>Mutex profile.</summary>
    Mutex,

    /// <summary>Trace profile.</summary>
    Trace,
}

/// <summary>
/// Describes which profiles to enable and their descriptors. A profile is
/// enabled when its descriptor is at least 0 (Go: profile.FDArgs).
/// </summary>
public sealed class FDArgs
{
    /// <summary>The block profile descriptor.</summary>
    public IntValue BlockFD { get; } = new() { Value = -1 };

    /// <summary>The CPU profile descriptor.</summary>
    public IntValue CPUFD { get; } = new() { Value = -1 };

    /// <summary>The heap profile descriptor.</summary>
    public IntValue HeapFD { get; } = new() { Value = -1 };

    /// <summary>The mutex profile descriptor.</summary>
    public IntValue MutexFD { get; } = new() { Value = -1 };

    /// <summary>The execution trace descriptor.</summary>
    public IntValue TraceFD { get; } = new() { Value = -1 };

    /// <summary>Registers the descriptor flags in f. Each defaults to -1.</summary>
    public void SetFromFlags(FlagSet f)
    {
        f.Var(BlockFD, "profile-block-fd", "file descriptor to write block profile to. -1 disables profiling.");
        f.Var(CPUFD, "profile-cpu-fd", "file descriptor to write CPU profile to. -1 disables profiling.");
        f.Var(HeapFD, "profile-heap-fd", "file descriptor to write heap profile to. -1 disables profiling.");
        f.Var(MutexFD, "profile-mutex-fd", "file descriptor to write mutex profile to. -1 disables profiling.");
        f.Var(TraceFD, "trace-fd", "file descriptor to write Go execution trace to. -1 disables tracing.");
    }
}

/// <summary>Profiling options (Go: profile.Opts).</summary>
public sealed class Opts
{
    /// <summary>Maps each enabled profile kind to its descriptor.</summary>
    public Dictionary<Kind, ulong> FDs { get; init; } = [];

    /// <summary>The interval of forced garbage collections, in nanoseconds. Zero disables them.</summary>
    public long GCInterval { get; init; }

    /// <summary>Reports whether any profile has a nonzero descriptor.</summary>
    public bool Enabled()
    {
        foreach (ulong fd in FDs.Values)
        {
            if (fd != 0)
            {
                return true;
            }
        }
        return false;
    }
}

/// <summary>Profiling helpers (Go: package profile).</summary>
public static class Profile
{
    /// <summary>Builds Opts from fds and a GC interval in nanoseconds.</summary>
    public static Opts MakeOpts(FDArgs fds, long gcInterval)
    {
        var o = new Opts { GCInterval = gcInterval };
        if (fds.BlockFD.Value >= 0)
        {
            o.FDs[Kind.Block] = (ulong)fds.BlockFD.Value;
        }
        if (fds.CPUFD.Value >= 0)
        {
            o.FDs[Kind.CPU] = (ulong)fds.CPUFD.Value;
        }
        if (fds.HeapFD.Value >= 0)
        {
            o.FDs[Kind.Heap] = (ulong)fds.HeapFD.Value;
        }
        if (fds.MutexFD.Value >= 0)
        {
            o.FDs[Kind.Mutex] = (ulong)fds.MutexFD.Value;
        }
        if (fds.TraceFD.Value >= 0)
        {
            o.FDs[Kind.Trace] = (ulong)fds.TraceFD.Value;
        }
        return o;
    }

    /// <summary>
    /// Starts profiling for the kinds in opts and returns a function that
    /// stops it. The .NET runtime has no pprof writer, so each descriptor
    /// receives no data and is closed at stop (see docs/port/divergences.md).
    /// Periodic garbage collection runs as in Go.
    /// </summary>
    public static Action Start(Opts opts)
    {
        var onStop = new List<Action>();
        Timer? gcTimer = null;
        void MaybeEnablePeriodicGC()
        {
            if (opts.GCInterval <= 0 || gcTimer is not null)
            {
                return;
            }
            Log.Infof($"Periodic garbage collection enabled during profiling; will run GC every {new GoDuration(opts.GCInterval)}.");
            TimeSpan period = TimeSpan.FromTicks(Math.Max(1, opts.GCInterval / 100));
            Timer t = new(static _ =>
            {
                Log.Debugf($"Forcing garbage collection per profile options");
                GC.Collect();
            }, null, period, period);
            gcTimer = t;
            onStop.Add(() =>
            {
                // Wait for a running callback, so no GC runs after stop.
                using var done = new ManualResetEvent(false);
                if (t.Dispose(done))
                {
                    done.WaitOne();
                }
            });
        }

        void Enable(Kind kind, string startMsg, string stopMsg, bool gc)
        {
            if (!opts.FDs.TryGetValue(kind, out ulong fd))
            {
                return;
            }
            Log.Infof($"{startMsg}");
            var file = new SafeFileHandle((nint)fd, ownsHandle: true);
            if (gc)
            {
                MaybeEnablePeriodicGC();
            }
            onStop.Add(() =>
            {
                file.Dispose();
                Log.Infof($"{stopMsg}");
            });
        }

        Enable(Kind.Block, "Block profiling enabled", "Block profiling stopped", gc: true);
        Enable(Kind.CPU, "CPU profiling enabled", "CPU profiling stopped", gc: true);
        Enable(Kind.Heap, "Heap profiling enabled", "Heap profiling stopped", gc: false);
        Enable(Kind.Mutex, "Mutex profiling enabled", "Mutex profiling stopped", gc: true);
        Enable(Kind.Trace, "Tracing enabled", "Tracing stopped", gc: false);
        return () =>
        {
            foreach (Action f in onStop)
            {
                f();
            }
        };
    }

    /// <summary>Opens the profile files of conf and donates their descriptors.</summary>
    public static void DonateProfileFDs(Config conf, Agency donations, bool isGofer, ILogFileOpts lfOpts)
    {
        Donate(donations, "profile-block-fd", UpdatePath(conf.ProfileBlock, "block.pprof", isGofer), lfOpts, "donating profile block file");
        Donate(donations, "profile-cpu-fd", UpdatePath(conf.ProfileCPU, "cpu.pprof", isGofer), lfOpts, "donating profile cpu file");
        Donate(donations, "profile-heap-fd", UpdatePath(conf.ProfileHeap, "heap.pprof", isGofer), lfOpts, "donating profile heap file");
        Donate(donations, "profile-mutex-fd", UpdatePath(conf.ProfileMutex, "mutex.pprof", isGofer), lfOpts, "donating profile mutex file");
        Donate(donations, "trace-fd", UpdatePath(conf.TraceFile, "trace", isGofer), lfOpts, "donating trace file");
    }

    private static void Donate(Agency donations, string flag, string path, ILogFileOpts lfOpts, string what)
    {
        try
        {
            donations.DonateLogFile(flag, path, Gvx.Abi.Linux.O_CREAT | Gvx.Abi.Linux.O_WRONLY | Gvx.Abi.Linux.O_TRUNC, lfOpts);
        }
        catch (RunscException e)
        {
            throw new RunscException($"{what}: {e.Message}", e);
        }
    }

    /// <summary>Completes a profile path: a directory gets a file name, and gofer paths get a suffix.</summary>
    public static string UpdatePath(string path, string suffix, bool isGofer)
    {
        if (path.Length == 0)
        {
            return path;
        }
        if (path.EndsWith('/'))
        {
            path += "runsc-profile." + suffix;
        }
        if (isGofer)
        {
            // Gofer profile files get a "gofer" suffix so they do not
            // collide with the sentry profile file.
            path += ".gofer";
            if (!path.Contains("%CID%", StringComparison.Ordinal))
            {
                // The container ID keeps gofers of one sandbox apart.
                path += ".%CID%";
            }
        }
        return path;
    }
}
