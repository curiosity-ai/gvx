// Port of the package-level parts of pkg/sentry/control/controlapi:
// pprof.go constants and proc.go helpers.

using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using Gvx.Urpc;
using Microsoft.Win32.SafeHandles;

namespace Gvx.Sentry.Control.Controlapi;

/// <summary>Source-generated contracts for the controlapi types, with Go's decoding rules.</summary>
[JsonSourceGenerationOptions(IncludeFields = true, PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(CgroupsReadArgs))]
[JsonSerializable(typeof(CgroupsWriteArgs))]
[JsonSerializable(typeof(CgroupsResults))]
[JsonSerializable(typeof(TarRootfsUpperLayerOpts))]
[JsonSerializable(typeof(LoggingArgs))]
[JsonSerializable(typeof(CPUProfileOpts))]
[JsonSerializable(typeof(HeapProfileOpts))]
[JsonSerializable(typeof(GoroutineProfileOpts))]
[JsonSerializable(typeof(BlockProfileOpts))]
[JsonSerializable(typeof(MutexProfileOpts))]
[JsonSerializable(typeof(TraceProfileOpts))]
[JsonSerializable(typeof(ExecArgs))]
[JsonSerializable(typeof(Process[]))]
[JsonSerializable(typeof(int[]))]
[JsonSerializable(typeof(long[]))]
[JsonSerializable(typeof(string))]
[JsonSerializable(typeof(int))]
[JsonSerializable(typeof(long))]
[JsonSerializable(typeof(Empty))]
[JsonSerializable(typeof(MetricsRegistrationResponse))]
[JsonSerializable(typeof(MetricsExportOpts))]
[JsonSerializable(typeof(MetricsExportData))]
[JsonSerializable(typeof(SaveOpts))]
[JsonSerializable(typeof(MemoryUsageOpts))]
[JsonSerializable(typeof(MemoryUsage))]
[JsonSerializable(typeof(MemoryUsageFileOpts))]
[JsonSerializable(typeof(MemoryUsageFile))]
public sealed partial class ControlapiJson : JsonSerializerContext;

/// <summary>Package-level constants and functions of controlapi.</summary>
public static class Controlapi
{
    /// <summary>The default block profile rate (10%).</summary>
    public const long DefaultBlockProfileRate = 10;

    /// <summary>The default mutex profile fraction (10%).</summary>
    public const long DefaultMutexProfileRate = 10;

    /// <summary>
    /// Builds a payload whose files follow the sorted guest fds of fdMap,
    /// with execFile appended last when set (Go: NewFilePayload).
    /// </summary>
    public static FilePayload NewFilePayload(IReadOnlyDictionary<long, SafeFileHandle> fdMap, SafeFileHandle? execFile)
    {
        long[] guestFDs = [.. fdMap.Keys];
        Array.Sort(guestFDs);
        var files = new List<SafeFileHandle>(guestFDs.Length + 1);
        foreach (long fd in guestFDs)
        {
            files.Add(fdMap[fd]);
        }
        if (execFile is not null)
        {
            files.Add(execFile);
        }
        return new FilePayload { Files = [.. files], GuestFDs = guestFDs };
    }

    /// <summary>
    /// Formats processes as a table (Go: ProcessListToTable):
    /// <c>UID  PID  PPID  PGID  C  TTY  STIME  TIME  CMD</c>, aligned as
    /// text/tabwriter does with minimum width 10 and padding 3.
    /// </summary>
    public static string ProcessListToTable(IReadOnlyList<Process>? pl)
    {
        var tw = new TabWriter(10, 3, (byte)' ');
        tw.Write("UID\tPID\tPPID\tPGID\tC\tTTY\tSTIME\tTIME\tCMD");
        foreach (Process d in pl ?? [])
        {
            tw.Write($"\n{d.UID.Value}\t{d.PID}\t{d.PPID}\t{d.PGID}\t{d.C}\t{d.TTY}\t{d.STime}\t{d.Time}\t{d.Cmd}");
        }
        return tw.Flush();
    }

    /// <summary>Returns pl as indented JSON (Go: ProcessListToJSON); a null list is "null".</summary>
    public static string ProcessListToJSON(Process?[]? pl)
    {
        var scratch = new GoJsonBuffer(1024);
        using (var w = new Utf8JsonWriter(scratch, new JsonWriterOptions
        {
            Indented = true,
            IndentSize = 2,
            NewLine = "\n",
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        }))
        {
            JsonSerializer.Serialize(w, pl, ControlapiJson.Default.ProcessArray);
        }
        var dst = new GoJsonBuffer(scratch.WrittenCount + 64);
        GoJson.Transcode(scratch.WrittenSpan, dst);
        return System.Text.Encoding.UTF8.GetString(dst.WrittenSpan);
    }

    /// <summary>Returns a JSON array of the PIDs in pl, as runc prints them (Go: PrintPIDsJSON).</summary>
    public static string PrintPIDsJSON(IReadOnlyList<Process>? pl)
    {
        var pids = new int[pl?.Count ?? 0];
        for (int i = 0; i < pids.Length; i++)
        {
            pids[i] = pl![i].PID;
        }
        var dst = new GoJsonBuffer(64);
        Urpc.Urpc.WriteValue(dst, pids, ControlapiJson.Default.Int32Array);
        return System.Text.Encoding.UTF8.GetString(dst.WrittenSpan);
    }
}
