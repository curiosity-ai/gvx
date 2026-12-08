// Ports of pkg/sentry/control/controlapi: controlapi.go, cgroups.go, fs.go,
// logging.go, pprof.go, and the types of proc.go. metrics.go (needs
// pkg/prometheus), state.go (needs pkg/sentry/fscheckpoint), and usage.go
// (needs pkg/sentry/usage) wait for those packages.
//
// Member order and JSON names follow the Go structs, so System.Text.Json
// writes the fields in Go's order. Embedded Go structs become base classes;
// JsonPropertyOrder keeps promoted fields where Go puts them.

using System.Text.Json.Serialization;
using Gvx.Sentry.Kernel.Auth;
using UrpcFilePayload = Gvx.Urpc.FilePayload;

namespace Gvx.Sentry.Control.Controlapi;

/// <summary>A control file in a cgroup of the hierarchy with a given controller (Go: CgroupControlFile).</summary>
public sealed class CgroupControlFile
{
    [JsonPropertyName("controller")]
    public string Controller { get; set; } = "";

    [JsonPropertyName("path")]
    public string Path { get; set; } = "";

    [JsonPropertyName("name")]
    public string Name { get; set; } = "";
}

/// <summary>The result of a cgroup operation (Go: CgroupsResult).</summary>
public sealed class CgroupsResult
{
    [JsonPropertyName("value")]
    public string Data { get; set; } = "";

    [JsonPropertyName("is_error")]
    public bool IsError { get; set; }

    /// <summary>Returns the result as an error, or null on success (Go: AsError).</summary>
    public Exception? AsError() => IsError ? new InvalidOperationException(Data) : null;

    /// <summary>Returns the value, or throws the error (Go: Unpack).</summary>
    public string Unpack() => IsError ? throw new InvalidOperationException(Data) : Data;
}

/// <summary>The results of a batch command (Go: CgroupsResults).</summary>
public sealed class CgroupsResults
{
    [JsonPropertyName("results")]
    public CgroupsResult[]? Results { get; set; }
}

/// <summary>Arguments for one read (Go: CgroupsReadArg).</summary>
public sealed class CgroupsReadArg
{
    [JsonPropertyName("file")]
    public CgroupControlFile File { get; set; } = new();
}

/// <summary>Arguments for a batched read (Go: CgroupsReadArgs).</summary>
public sealed class CgroupsReadArgs
{
    [JsonPropertyName("args")]
    public CgroupsReadArg[]? Args { get; set; }
}

/// <summary>Arguments for one write (Go: CgroupsWriteArg).</summary>
public sealed class CgroupsWriteArg
{
    [JsonPropertyName("file")]
    public CgroupControlFile File { get; set; } = new();

    [JsonPropertyName("value")]
    public string Value { get; set; } = "";
}

/// <summary>Arguments for a batched write (Go: CgroupsWriteArgs).</summary>
public sealed class CgroupsWriteArgs
{
    [JsonPropertyName("args")]
    public CgroupsWriteArg[]? Args { get; set; }
}

/// <summary>Options for Fs.TarRootfsUpperLayer (Go: TarRootfsUpperLayerOpts).</summary>
public sealed class TarRootfsUpperLayerOpts : UrpcFilePayload
{
    /// <summary>The container whose rootfs upper layer is serialized.</summary>
    public string ContainerID { get; set; } = "";
}

/// <summary>Arguments for Logging.Change (Go: LoggingArgs).</summary>
public sealed class LoggingArgs
{
    public bool SetLevel { get; set; }

    [JsonConverter(typeof(LogLevelJsonConverter))]
    public LogLevel Level { get; set; }

    public bool SetLogPackets { get; set; }

    public bool LogPackets { get; set; }

    public bool SetStrace { get; set; }

    public bool EnableStrace { get; set; }

    public string[]? StraceAllowlist { get; set; }

    public bool SetEventStrace { get; set; }

    public string[]? StraceEventAllowlist { get; set; }
}

/// <summary>CPU profile options (Go: CPUProfileOpts). Files hold the output destination.</summary>
public sealed class CPUProfileOpts : UrpcFilePayload
{
    /// <summary>Nanoseconds.</summary>
    [JsonPropertyName("duration")]
    public long Duration { get; set; }
}

/// <summary>Heap profile options (Go: HeapProfileOpts).</summary>
public sealed class HeapProfileOpts : UrpcFilePayload
{
    /// <summary>Nanoseconds.</summary>
    [JsonPropertyName("delay")]
    public long Delay { get; set; }
}

/// <summary>Goroutine profile options (Go: GoroutineProfileOpts).</summary>
public sealed class GoroutineProfileOpts : UrpcFilePayload
{
}

/// <summary>Block profile options (Go: BlockProfileOpts).</summary>
public sealed class BlockProfileOpts : UrpcFilePayload
{
    /// <summary>Nanoseconds.</summary>
    [JsonPropertyName("duration")]
    public long Duration { get; set; }

    [JsonPropertyName("rate")]
    public long Rate { get; set; }
}

/// <summary>Mutex profile options (Go: MutexProfileOpts).</summary>
public sealed class MutexProfileOpts : UrpcFilePayload
{
    /// <summary>Nanoseconds.</summary>
    [JsonPropertyName("duration")]
    public long Duration { get; set; }

    [JsonPropertyName("fraction")]
    public long Fraction { get; set; }
}

/// <summary>Trace options (Go: TraceProfileOpts).</summary>
public sealed class TraceProfileOpts : UrpcFilePayload
{
    /// <summary>Nanoseconds.</summary>
    [JsonPropertyName("duration")]
    public long Duration { get; set; }
}

/// <summary>
/// Files for a new process and their guest fds (Go: FilePayload). GuestFDs
/// matches Files one to one; an extra last file is the executable.
/// </summary>
public class FilePayload : UrpcFilePayload
{
    // Go promotes this field into ExecArgs between SupportTTYs and ContainerID.
    [JsonPropertyOrder(12)]
    public long[]? GuestFDs { get; set; }
}

/// <summary>Arguments to exec, as sent over the control socket (Go: ExecArgs).</summary>
public sealed class ExecArgs : FilePayload
{
    /// <summary>The file to load; "" means Argv[0].</summary>
    [JsonPropertyName("filename"), JsonPropertyOrder(1)]
    public string Filename { get; set; } = "";

    [JsonPropertyName("argv"), JsonPropertyOrder(2)]
    public string[]? Argv { get; set; }

    [JsonPropertyName("envv"), JsonPropertyOrder(3)]
    public string[]? Envv { get; set; }

    [JsonPropertyName("wd"), JsonPropertyOrder(4)]
    public string WorkingDirectory { get; set; } = "";

    [JsonPropertyOrder(5), JsonConverter(typeof(KuidJsonConverter))]
    public KUID KUID { get; set; }

    [JsonPropertyOrder(6), JsonConverter(typeof(KgidJsonConverter))]
    public KGID KGID { get; set; }

    [JsonPropertyOrder(7), JsonConverter(typeof(KgidArrayJsonConverter))]
    public KGID[]? ExtraKGIDs { get; set; }

    [JsonPropertyOrder(8)]
    public bool NoNewPrivileges { get; set; }

    [JsonPropertyOrder(9), JsonConverter(typeof(TaskCapabilitiesJsonConverter))]
    public TaskCapabilities? Capabilities { get; set; }

    [JsonPropertyOrder(10)]
    public bool StdioIsPty { get; set; }

    [JsonPropertyOrder(11)]
    public bool SupportTTYs { get; set; }

    [JsonPropertyOrder(13)]
    public string ContainerID { get; set; } = "";

    [JsonPropertyOrder(14)]
    public bool NewPIDNamespace { get; set; }

    /// <summary>The command line: Argv with Filename replacing Argv[0] when set (Go: String).</summary>
    public override string ToString()
    {
        if (Argv is not { Length: > 0 })
        {
            return Filename;
        }
        string[] a = (string[])Argv.Clone();
        if (Filename.Length != 0)
        {
            a[0] = Filename;
        }
        return string.Join(' ', a);
    }
}

/// <summary>A process in a sandbox (Go: Process).</summary>
public sealed class Process
{
    [JsonPropertyName("uid"), JsonConverter(typeof(KuidJsonConverter))]
    public KUID UID { get; set; }

    [JsonPropertyName("pid")]
    public int PID { get; set; }

    [JsonPropertyName("ppid")]
    public int PPID { get; set; }

    [JsonPropertyName("pgid")]
    public int PGID { get; set; }

    [JsonPropertyName("threads")]
    public int[]? Threads { get; set; }

    /// <summary>Processor utilization.</summary>
    [JsonPropertyName("c")]
    public int C { get; set; }

    /// <summary>"pts/N", or "?" without a TTY.</summary>
    [JsonPropertyName("tty")]
    public string TTY { get; set; } = "";

    [JsonPropertyName("stime")]
    public string STime { get; set; } = "";

    [JsonPropertyName("time")]
    public string Time { get; set; } = "";

    /// <summary>Executable short name.</summary>
    [JsonPropertyName("cmd")]
    public string Cmd { get; set; } = "";
}
