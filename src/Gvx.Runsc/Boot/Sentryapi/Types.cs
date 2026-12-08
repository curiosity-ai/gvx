// Ports of the urpc argument types of runsc/boot/sentryapi: controller.go,
// events.go, and network.go. Member order and JSON names follow the Go
// structs, so System.Text.Json writes fields in Go's order. Go embeds
// urpc.FilePayload, which has no JSON fields; the C# types derive from it.

using System.Text.Json.Serialization;
using Gvx.Runsc.Specutils;
using Gvx.Sentry.Seccheck;
using Gvx.Specs;

using UrpcFilePayload = Gvx.Urpc.FilePayload;

namespace Gvx.Runsc.Boot.Sentryapi;

/// <summary>Source-generated contracts for the sentryapi types, with Go's decoding rules.</summary>
/// <remarks>The Empty and scalar contracts serve the urpc calls of runsc/sandbox.</remarks>
[JsonSourceGenerationOptions(IncludeFields = true, PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(CreateArgs))]
[JsonSerializable(typeof(StartArgs))]
[JsonSerializable(typeof(PortForwardOpts))]
[JsonSerializable(typeof(RestoreOpts))]
[JsonSerializable(typeof(RestoreReply))]
[JsonSerializable(typeof(WaitPIDArgs))]
[JsonSerializable(typeof(WaitFSRestoreArgs))]
[JsonSerializable(typeof(SignalArgs))]
[JsonSerializable(typeof(CreateTraceSessionArgs))]
[JsonSerializable(typeof(DrainDentryCacheArgs))]
[JsonSerializable(typeof(MountArgs))]
[JsonSerializable(typeof(FSSaveArgs))]
[JsonSerializable(typeof(Savings))]
[JsonSerializable(typeof(EventOut))]
[JsonSerializable(typeof(CreateLinksAndRoutesArgs))]
[JsonSerializable(typeof(InitPluginStackArgs))]
[JsonSerializable(typeof(PodMountHints))]
[JsonSerializable(typeof(MountHint))]
[JsonSerializable(typeof(FDMapping))]
[JsonSerializable(typeof(Gvx.Urpc.Empty))]
[JsonSerializable(typeof(string))]
[JsonSerializable(typeof(int))]
[JsonSerializable(typeof(uint))]
[JsonSerializable(typeof(long))]
public sealed partial class SentryapiJson : JsonSerializerContext;

/// <summary>Arguments to CreateSubcontainer (Go: CreateArgs).</summary>
public sealed class CreateArgs : UrpcFilePayload
{
    /// <summary>The ID of the container to start.</summary>
    public string CID { get; set; } = "";
}

/// <summary>Arguments to StartSubcontainer (Go: StartArgs).</summary>
public sealed class StartArgs : UrpcFilePayload
{
    /// <summary>The spec of the container to start.</summary>
    [JsonConverter(typeof(SpecJsonConverter))]
    public Spec? Spec { get; set; }

    /// <summary>The runsc configuration of the sandbox.</summary>
    [JsonConverter(typeof(ConfigJsonConverter))]
    public Config? Conf { get; set; }

    /// <summary>The ID of the container to start.</summary>
    public string CID { get; set; } = "";

    /// <summary>The number of gofer filestore FDs donated.</summary>
    public long NumGoferFilestoreFDs { get; set; }

    /// <summary>Whether the dev gofer FD is present.</summary>
    public bool IsDevIoFilePresent { get; set; }

    /// <summary>The gofer mount configurations: rootfs first, then the bind mounts in Spec.Mounts order.</summary>
    public GoferMountConf[]? GoferMountConfs { get; set; }

    /// <summary>Whether the rootfs upper tar file is present.</summary>
    public bool IsRootfsUpperTarFilePresent { get; set; }
}

/// <summary>Options for PortForward (Go: PortForwardOpts).</summary>
public sealed class PortForwardOpts : UrpcFilePayload
{
    /// <summary>The container for the forwarded port.</summary>
    public string ContainerID { get; set; } = "";

    /// <summary>The port to forward.</summary>
    public ushort Port { get; set; }
}

/// <summary>Options for Restore (Go: RestoreOpts).</summary>
public sealed class RestoreOpts : UrpcFilePayload
{
    public bool HavePagesFile { get; set; }

    public bool HaveDeviceFile { get; set; }

    public bool Background { get; set; }

    /// <summary>The first file is a socket to a stateipc.AsyncFileServer.</summary>
    [JsonPropertyName("use_checkpoint_gofer")]
    public bool UseCheckpointGofer { get; set; }

    /// <summary>Restore the filesystem from a split filesystem checkpoint.</summary>
    [JsonPropertyName("split_fsrestore")]
    public bool SplitFSRestore { get; set; }
}

/// <summary>The reply of Restore (Go: RestoreReply).</summary>
public sealed class RestoreReply
{
    /// <summary>Set when the call restored the last container, which starts the kernel.</summary>
    public bool KernelStarted { get; set; }
}

/// <summary>Arguments to WaitPID (Go: WaitPIDArgs).</summary>
public sealed class WaitPIDArgs
{
    /// <summary>The PID in the container's PID namespace.</summary>
    public int PID { get; set; }

    /// <summary>The container ID.</summary>
    public string CID { get; set; } = "";
}

/// <summary>Arguments to WaitFSRestore (Go: WaitFSRestoreArgs).</summary>
public sealed class WaitFSRestoreArgs
{
    public string CID { get; set; } = "";
}

/// <summary>How a signal is delivered (Go: SignalDeliveryMode).</summary>
public enum SignalDeliveryMode : long
{
    /// <summary>To the process with the PID, or the init process for 0.</summary>
    DeliverToProcess,

    /// <summary>To all processes in the container. PID must be 0.</summary>
    DeliverToAllProcesses,

    /// <summary>To the foreground process group of the process's TTY session.</summary>
    DeliverToForegroundProcessGroup,

    /// <summary>To all processes in the process group with the PGID.</summary>
    DeliverToProcessGroup,
}

/// <summary>Methods of SignalDeliveryMode.</summary>
public static class SignalDeliveryModeExtensions
{
    /// <summary>Go: SignalDeliveryMode.String.</summary>
    public static string String(this SignalDeliveryMode s) => s switch
    {
        SignalDeliveryMode.DeliverToProcess => "Process",
        SignalDeliveryMode.DeliverToAllProcesses => "All",
        SignalDeliveryMode.DeliverToForegroundProcessGroup => "Foreground Process Group",
        SignalDeliveryMode.DeliverToProcessGroup => "Process Group",
        _ => $"unknown signal delivery mode: {(long)s}",
    };
}

/// <summary>Arguments to Signal (Go: SignalArgs).</summary>
public sealed class SignalArgs
{
    public string CID { get; set; } = "";

    public int Signo { get; set; }

    /// <summary>The PID relative to the root PID namespace; 0 signals the root container.</summary>
    public int PID { get; set; }

    public SignalDeliveryMode Mode { get; set; }
}

/// <summary>Arguments to CreateTraceSession (Go: CreateTraceSessionArgs).</summary>
public sealed class CreateTraceSessionArgs : UrpcFilePayload
{
    [JsonConverter(typeof(SessionConfigJsonConverter))]
    public SessionConfig Config { get; set; } = new();

    public bool Force { get; set; }

    /// <summary>The index in Config.Sinks of the sink of each endpoint in Files.</summary>
    public long[]? SinkIndexes { get; set; }
}

/// <summary>Arguments to DrainDentryCache (Go: DrainDentryCacheArgs).</summary>
public sealed class DrainDentryCacheArgs
{
    public string ContainerID { get; set; } = "";

    public string Path { get; set; } = "";
}

/// <summary>Arguments to Mount (Go: MountArgs).</summary>
public sealed class MountArgs : UrpcFilePayload
{
    public string ContainerID { get; set; } = "";

    public string Source { get; set; } = "";

    public string Destination { get; set; } = "";

    public string FsType { get; set; } = "";
}

/// <summary>Arguments to FSSave (Go: FSSaveArgs).</summary>
public sealed class FSSaveArgs : UrpcFilePayload
{
    /// <summary>The filesystem checkpoint bundles to save.</summary>
    [JsonPropertyName("paths")]
    public Gvx.Sentry.Fscheckpoint.Bundle[]? Paths { get; set; }

    [JsonPropertyName("exit_after_saving")]
    public bool ExitAfterSaving { get; set; }

    /// <summary>The only file is a socket to a stateipc.AsyncFileServer.</summary>
    [JsonPropertyName("use_checkpoint_gofer")]
    public bool UseCheckpointGofer { get; set; }
}

/// <summary>Time saved at restore, in nanoseconds (Go: Savings).</summary>
public sealed class Savings
{
    public long CPUTimeSaved { get; set; }

    public long WallTimeSaved { get; set; }
}

/// <summary>Statistics of one network interface (Go: NetworkInterface).</summary>
public sealed class NetworkInterface
{
    public string Name { get; set; } = "";

    public ulong RxBytes { get; set; }

    public ulong RxPackets { get; set; }

    public ulong RxErrors { get; set; }

    public ulong RxDropped { get; set; }

    public ulong TxBytes { get; set; }

    public ulong TxPackets { get; set; }

    public ulong TxErrors { get; set; }

    public ulong TxDropped { get; set; }
}

/// <summary>The result of the Event command (Go: EventOut).</summary>
public sealed class EventOut
{
    [JsonPropertyName("event")]
    public Event Event { get; set; } = new();

    /// <summary>The total CPU usage of each container.</summary>
    [JsonPropertyName("containerUsage"), JsonConverter(typeof(SortedUlongMapJsonConverter))]
    public Dictionary<string, ulong>? ContainerUsage { get; set; }
}

/// <summary>runc's event struct (Go: Event).</summary>
public sealed class Event
{
    [JsonPropertyName("type")]
    public string Type { get; set; } = "";

    [JsonPropertyName("id")]
    public string ID { get; set; } = "";

    [JsonPropertyName("data")]
    public Stats Data { get; set; } = new();
}

/// <summary>runc's stats structure (Go: Stats).</summary>
public sealed class Stats
{
    [JsonPropertyName("cpu")]
    public CPU CPU { get; set; } = new();

    [JsonPropertyName("memory")]
    public Memory Memory { get; set; } = new();

    [JsonPropertyName("pids")]
    public Pids Pids { get; set; } = new();

    [JsonPropertyName("network_interfaces")]
    public NetworkInterface?[]? NetworkInterfaces { get; set; }
}

/// <summary>Process statistics (Go: Pids).</summary>
public sealed class Pids
{
    [JsonPropertyName("current"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public ulong Current { get; set; }

    [JsonPropertyName("limit"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public ulong Limit { get; set; }
}

/// <summary>Statistics of one kind of memory (Go: MemoryEntry).</summary>
public sealed class MemoryEntry
{
    [JsonPropertyName("limit")]
    public ulong Limit { get; set; }

    [JsonPropertyName("usage"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public ulong Usage { get; set; }

    [JsonPropertyName("max"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public ulong Max { get; set; }

    [JsonPropertyName("failcnt")]
    public ulong Failcnt { get; set; }
}

/// <summary>Memory statistics (Go: Memory).</summary>
public sealed class Memory
{
    [JsonPropertyName("cache"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public ulong Cache { get; set; }

    // omitempty has no effect on struct values.
    [JsonPropertyName("usage")]
    public MemoryEntry Usage { get; set; } = new();

    [JsonPropertyName("swap")]
    public MemoryEntry Swap { get; set; } = new();

    [JsonPropertyName("kernel")]
    public MemoryEntry Kernel { get; set; } = new();

    [JsonPropertyName("kernelTCP")]
    public MemoryEntry KernelTCP { get; set; } = new();

    [JsonPropertyName("raw"), JsonConverter(typeof(SortedUlongMapJsonConverter)), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Dictionary<string, ulong>? Raw { get; set; }
}

/// <summary>CPU statistics (Go: CPU).</summary>
public sealed class CPU
{
    [JsonPropertyName("usage")]
    public CPUUsage Usage { get; set; } = new();
}

/// <summary>CPU usage (Go: CPUUsage).</summary>
public sealed class CPUUsage
{
    [JsonPropertyName("kernel"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public ulong Kernel { get; set; }

    [JsonPropertyName("user"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public ulong User { get; set; }

    [JsonPropertyName("total"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public ulong Total { get; set; }

    [JsonPropertyName("percpu"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ulong[]? PerCPU { get; set; }
}
