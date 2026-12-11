// Port of pkg/sentry/control/usage.go.

using System.Text;
using System.Text.Json.Serialization;
using Gvx.Errors;
using Gvx.Sentry.Control.Controlapi;
using Microsoft.Win32.SafeHandles;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using MemoryFileT = Gvx.Sentry.Pgalloc.MemoryFile;
using UsagePkg = Gvx.Sentry.Usage.Usage;

namespace Gvx.Sentry.Control;

/// <summary>The options of Usage.Reduce (Go: UsageReduceOpts).</summary>
public sealed class UsageReduceOpts
{
    /// <summary>Whether Reduce blocks until the activity it starts completes.</summary>
    [JsonPropertyName("wait")]
    public bool Wait { get; set; }

    /// <summary>Whether Reduce skips the explicit garbage collection.</summary>
    [JsonPropertyName("do_not_gc")]
    public bool DoNotGC { get; set; }
}

/// <summary>The output of Usage.Reduce (Go: UsageReduceOutput).</summary>
public sealed class UsageReduceOutput;

/// <summary>Usage-related control functions (Go: Usage).</summary>
public sealed class Usage
{
    /// <summary>The kernel whose memory is reported.</summary>
    public KernelT Kernel { get; set; } = null!;

    private MemoryFileT MF => Kernel.MemoryFile() ?? throw new InvalidOperationException("kernel has no memory file");

    /// <summary>Returns the files that track the application's memory use (Go: UsageFD). Only version 1 exists.</summary>
    public void UsageFD(MemoryUsageFileOpts opts, MemoryUsageFile output)
    {
        if (opts.Version != 1)
        {
            throw new InvalidOperationException($"unsupported version requested: {opts.Version}");
        }
        long accounting = UsagePkg.MemoryAccounting?.File ?? -1;
        // The handles borrow the descriptors, as Go's *os.File values share them.
        output.Files =
        [
            new SafeFileHandle((nint)accounting, ownsHandle: false),
            new SafeFileHandle((nint)MF.File(), ownsHandle: false),
        ];
    }

    /// <summary>Returns the memory the application uses (Go: Collect).</summary>
    public void Collect(MemoryUsageOpts opts, MemoryUsage output)
    {
        var accounting = UsagePkg.MemoryAccounting ?? throw new InvalidOperationException("usage.MemoryAccounting is not initialized");
        if (opts.Full)
        {
            // Bring everything up to date.
            Check(MF.UpdateUsage(null));
            var (snapshot, total) = accounting.Copy();
            // Pages no scan has seen yet use memory but are in no kind and
            // not in Total; report them as Unknown.
            Check(MF.UnaccountedUsage(out ulong unknown));
            output.Unknown = unknown;
            output.System = snapshot.System;
            output.Anonymous = snapshot.Anonymous;
            output.PageCache = snapshot.PageCache;
            output.Mapped = snapshot.Mapped;
            output.Tmpfs = snapshot.Tmpfs;
            output.Ramdiskfs = snapshot.Ramdiskfs;
            output.Total = total;
        }
        else
        {
            // The accounting is accurate only after UpdateUsage; without it
            // only Mapped is current.
            Check(MF.TotalUsage(out ulong total));
            var (snapshot, _) = accounting.Copy();
            output.Unknown = total;
            output.System = 0;
            output.Anonymous = 0;
            output.PageCache = 0;
            output.Mapped = snapshot.Mapped;
            output.Tmpfs = 0;
            output.Ramdiskfs = 0;
            output.Total = total + snapshot.Mapped;
        }
    }

    /// <summary>Asks the sentry to reduce its memory use (Go: Reduce).</summary>
    public void Reduce(UsageReduceOpts opts, UsageReduceOutput output)
    {
        MemoryFileT mf = MF;
        mf.StartEvictions();
        if (opts.Wait)
        {
            mf.WaitForEvictions();
        }
        if (!opts.DoNotGC)
        {
            GC.Collect();
        }
    }

    /// <summary>Returns the read wait times in nanoseconds as JSON (Go: GetFileIoStats).</summary>
    public void GetFileIoStats(Urpc.Empty _, StringResult output) =>
        output.Value = FileIoStatsJson(Fsmetric.ReadWait.Value(), Fsmetric.GoferReadWait9P.Value());

    // The JSON of Go's anonymous fileIoStats struct; times not under a known
    // gofer prefix go under "/".
    internal static string FileIoStatsJson(ulong readWait, ulong readWait9P) =>
        new StringBuilder()
            .Append("{\"ReadWait\":{\"/\":").Append(readWait)
            .Append("},\"ReadWait9P\":{\"/\":").Append(readWait9P)
            .Append("}}").ToString();

    private static void Check(Errno e)
    {
        if (e != Errno.NOERRNO)
        {
            throw new ControlException(e.Message(), e);
        }
    }
}
