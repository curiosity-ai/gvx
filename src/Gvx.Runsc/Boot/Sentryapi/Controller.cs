// Port of the parts of runsc/boot/sentryapi/controller.go that the host side
// of runsc sends to the sentry's control server: method names and argument
// types. Field names are Go's, since urpc encodes them with encoding/json.

using System.Text.Json.Serialization;
using Gvx.Urpc;

namespace Gvx.Runsc.Boot.Sentryapi;

/// <summary>Control server method names (Go: sentryapi.ContMgr*).</summary>
public static class ContMgr
{
    public const string RootContainerStart = "containerManager.StartRoot";
    public const string Processes = "containerManager.Processes";
    public const string CreateSubcontainer = "containerManager.CreateSubcontainer";
    public const string StartSubcontainer = "containerManager.StartSubcontainer";
    public const string DestroySubcontainer = "containerManager.DestroySubcontainer";
    public const string ExecuteAsync = "containerManager.ExecuteAsync";
    public const string Checkpoint = "containerManager.Checkpoint";
    public const string PortForward = "containerManager.PortForward";
    public const string Restore = "containerManager.Restore";
    public const string RestoreSubcontainer = "containerManager.RestoreSubcontainer";
    public const string Pause = "containerManager.Pause";
    public const string Resume = "containerManager.Resume";
    public const string Wait = "containerManager.Wait";
    public const string WaitPID = "containerManager.WaitPID";
    public const string WaitCheckpoint = "containerManager.WaitCheckpoint";
    public const string WaitRestore = "containerManager.WaitRestore";
    public const string WaitFSCheckpoint = "containerManager.WaitFSCheckpoint";
    public const string WaitFSRestore = "containerManager.WaitFSRestore";
    public const string Signal = "containerManager.Signal";
    public const string CreateTraceSession = "containerManager.CreateTraceSession";
    public const string DeleteTraceSession = "containerManager.DeleteTraceSession";
    public const string ListTraceSessions = "containerManager.ListTraceSessions";
    public const string ProcfsDump = "containerManager.ProcfsDump";
    public const string DrainDentryCache = "containerManager.DrainDentryCache";
    public const string Mount = "containerManager.Mount";
    public const string ContainerRuntimeState = "containerManager.ContainerRuntimeState";
    public const string FSSave = "containerManager.FSSave";
    public const string GetSavings = "containerManager.GetSavings";
    public const string SetNetworkArgs = "containerManager.SetNetworkArgs";
    public const string GetNetworkConfig = "containerManager.GetNetworkConfig";
}

/// <summary>How a signal is delivered (Go: sentryapi.SignalDeliveryMode).</summary>
public enum SignalDeliveryMode
{
    /// <summary>To the process with the given PID, or the init process for 0.</summary>
    DeliverToProcess,

    /// <summary>To every process in the container. PID must be 0.</summary>
    DeliverToAllProcesses,

    /// <summary>To the foreground process group of the PID's terminal session.</summary>
    DeliverToForegroundProcessGroup,

    /// <summary>To the process group with the given PGID.</summary>
    DeliverToProcessGroup,
}

/// <summary>Arguments of containerManager.Signal (Go: sentryapi.SignalArgs).</summary>
public sealed class SignalArgs
{
    public string CID { get; set; } = "";

    public int Signo { get; set; }

    public int PID { get; set; }

    public SignalDeliveryMode Mode { get; set; }
}

/// <summary>Arguments of containerManager.WaitPID (Go: sentryapi.WaitPIDArgs).</summary>
public sealed class WaitPIDArgs
{
    public int PID { get; set; }

    public string CID { get; set; } = "";
}

/// <summary>Arguments of containerManager.WaitFSRestore (Go: sentryapi.WaitFSRestoreArgs).</summary>
public sealed class WaitFSRestoreArgs
{
    public string CID { get; set; } = "";
}

/// <summary>Arguments of containerManager.CreateSubcontainer (Go: sentryapi.CreateArgs).</summary>
public sealed class CreateArgs : FilePayload
{
    public string CID { get; set; } = "";
}

/// <summary>Arguments of containerManager.PortForward (Go: sentryapi.PortForwardOpts).</summary>
public sealed class PortForwardOpts : FilePayload
{
    public string ContainerID { get; set; } = "";

    public ushort Port { get; set; }
}

/// <summary>Source-generated contracts for the controller types.</summary>
[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(SignalArgs))]
[JsonSerializable(typeof(WaitPIDArgs))]
[JsonSerializable(typeof(WaitFSRestoreArgs))]
[JsonSerializable(typeof(CreateArgs))]
[JsonSerializable(typeof(PortForwardOpts))]
[JsonSerializable(typeof(Empty))]
[JsonSerializable(typeof(string))]
[JsonSerializable(typeof(int))]
[JsonSerializable(typeof(uint))]
[JsonSerializable(typeof(long))]
public sealed partial class SentryapiJson : JsonSerializerContext;
