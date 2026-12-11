// Port of pkg/shim/v1/extension/extension.go.
//
// The task API types come from the generated containerd task v3 protos.

using Gvx.Containerd.Runtime.Task.V3.Proto;
using Empty = Google.Protobuf.WellKnownTypes.Empty;
using Gvx.Internal.Gvxshim;
using Gvx.Time;

namespace Gvx.Shim.V1.Extension;

/// <summary>Configuration for a filesystem restore request (Go: FSRestoreConfig).</summary>
public record struct FSRestoreConfig(string ImagePath, bool Direct);

/// <summary>Configuration for a restore request (Go: RestoreConfig).</summary>
public record struct RestoreConfig(string ImagePath, bool Direct, bool Background);

/// <summary>Standard I/O paths of a process (containerd pkg/stdio.Stdio).</summary>
public record struct Stdio(string Stdin, string Stdout, string Stderr, bool Terminal)
{
    /// <summary>Reports whether no stdio is set (Go: Stdio.IsNull).</summary>
    public readonly bool IsNull => Stdin.Length == 0 && Stdout.Length == 0 && Stderr.Length == 0;
}

/// <summary>Console window size (containerd console.WinSize).</summary>
public record struct WinSize(ushort Height, ushort Width, ushort X, ushort Y);

/// <summary>A process inside the container (Go: Process). Methods throw Go's error text.</summary>
public interface IProcess
{
    /// <summary>The id of the process.</summary>
    string ID { get; }

    /// <summary>The pid of the process.</summary>
    long Pid { get; }

    /// <summary>The exit status.</summary>
    long ExitStatus { get; }

    /// <summary>The time the process exited; zero while it runs.</summary>
    GoTime ExitedAt { get; }

    /// <summary>The process stdin, or null.</summary>
    Stream? Stdin { get; }

    /// <summary>I/O information for the container.</summary>
    Stdio Stdio { get; }

    /// <summary>Returns the process status.</summary>
    string Status(ShimContext ctx);

    /// <summary>Blocks until the process has exited.</summary>
    void Wait();

    /// <summary>Resizes the process console.</summary>
    void Resize(WinSize ws);

    /// <summary>Starts execution of the process.</summary>
    void Start(ShimContext ctx);

    /// <summary>Deletes the process and its resources.</summary>
    void Delete(ShimContext ctx);

    /// <summary>Kills the process.</summary>
    void Kill(ShimContext ctx, uint signal, bool all);

    /// <summary>Sets the exit status for the process.</summary>
    void SetExited(long status);

    /// <summary>Restores the container from a snapshot (Go: a *RestoreConfig, so null is allowed).</summary>
    void Restore(ShimContext ctx, RestoreConfig? conf);
}

/// <summary>A request to create a container and restore its filesystem (Go: CreateWithFSRestoreRequest).</summary>
public sealed record CreateWithFSRestoreRequest(CreateTaskRequest Create, FSRestoreConfig Conf);

/// <summary>A request to restore a container (Go: RestoreRequest).</summary>
public sealed record RestoreRequest(StartRequest Start, RestoreConfig Conf);

/// <summary>
/// The containerd task service (Go: task.TTRPCTaskService). Methods throw
/// Go's errors; an RpcException carries a gRPC status.
/// </summary>
public interface ITaskService
{
    StateResponse State(ShimContext ctx, StateRequest req);

    CreateTaskResponse Create(ShimContext ctx, CreateTaskRequest req);

    StartResponse Start(ShimContext ctx, StartRequest req);

    DeleteResponse Delete(ShimContext ctx, DeleteRequest req);

    PidsResponse Pids(ShimContext ctx, PidsRequest req);

    Empty Pause(ShimContext ctx, PauseRequest req);

    Empty Resume(ShimContext ctx, ResumeRequest req);

    Empty Checkpoint(ShimContext ctx, CheckpointTaskRequest req);

    Empty Kill(ShimContext ctx, KillRequest req);

    Empty Exec(ShimContext ctx, ExecProcessRequest req);

    Empty ResizePty(ShimContext ctx, ResizePtyRequest req);

    Empty CloseIO(ShimContext ctx, CloseIORequest req);

    Empty Update(ShimContext ctx, UpdateTaskRequest req);

    WaitResponse Wait(ShimContext ctx, WaitRequest req);

    StatsResponse Stats(ShimContext ctx, StatsRequest req);

    ConnectResponse Connect(ShimContext ctx, ConnectRequest req);

    Empty Shutdown(ShimContext ctx, ShutdownRequest req);
}

/// <summary>The task service plus the shim's extensions (Go: TaskServiceExt).</summary>
public interface ITaskServiceExt : ITaskService
{
    /// <summary>Creates a container and restores its filesystem.</summary>
    CreateTaskResponse CreateWithFSRestore(ShimContext ctx, CreateWithFSRestoreRequest req);

    /// <summary>Restores a container.</summary>
    StartResponse Restore(ShimContext ctx, RestoreRequest req);
}

/// <summary>Extension constructor hook. Returns null when the extension does not handle the request.</summary>
public delegate ITaskServiceExt? ExtensionFactory(ShimContext ctx, ITaskServiceExt next, CreateTaskRequest req);

/// <summary>Package-level registration points (Go: NewExtension, NewPodExtension).</summary>
public static class Extension
{
    /// <summary>
    /// Registers an extension constructor. It may return null to decline the
    /// task request. Throwing fails the task request.
    /// </summary>
    public static ExtensionFactory? NewExtension { get; set; }

    /// <summary>Like <see cref="NewExtension"/>, but used when grouping is enabled.</summary>
    public static ExtensionFactory? NewPodExtension { get; set; }
}

/// <summary>
/// The containerd sandbox service (Go: api.TTRPCSandboxService). Methods
/// throw Go's errors; an RpcException carries a gRPC status.
/// </summary>
public interface ISandboxService
{
    Gvx.Containerd.Runtime.Sandbox.V1.Proto.CreateSandboxResponse CreateSandbox(ShimContext ctx, Gvx.Containerd.Runtime.Sandbox.V1.Proto.CreateSandboxRequest req);

    Gvx.Containerd.Runtime.Sandbox.V1.Proto.StartSandboxResponse StartSandbox(ShimContext ctx, Gvx.Containerd.Runtime.Sandbox.V1.Proto.StartSandboxRequest req);

    Gvx.Containerd.Runtime.Sandbox.V1.Proto.PlatformResponse Platform(ShimContext ctx, Gvx.Containerd.Runtime.Sandbox.V1.Proto.PlatformRequest req);

    Gvx.Containerd.Runtime.Sandbox.V1.Proto.StopSandboxResponse StopSandbox(ShimContext ctx, Gvx.Containerd.Runtime.Sandbox.V1.Proto.StopSandboxRequest req);

    Gvx.Containerd.Runtime.Sandbox.V1.Proto.WaitSandboxResponse WaitSandbox(ShimContext ctx, Gvx.Containerd.Runtime.Sandbox.V1.Proto.WaitSandboxRequest req);

    Gvx.Containerd.Runtime.Sandbox.V1.Proto.SandboxStatusResponse SandboxStatus(ShimContext ctx, Gvx.Containerd.Runtime.Sandbox.V1.Proto.SandboxStatusRequest req);

    Gvx.Containerd.Runtime.Sandbox.V1.Proto.PingResponse PingSandbox(ShimContext ctx, Gvx.Containerd.Runtime.Sandbox.V1.Proto.PingRequest req);

    Gvx.Containerd.Runtime.Sandbox.V1.Proto.ShutdownSandboxResponse ShutdownSandbox(ShimContext ctx, Gvx.Containerd.Runtime.Sandbox.V1.Proto.ShutdownSandboxRequest req);

    Gvx.Containerd.Runtime.Sandbox.V1.Proto.SandboxMetricsResponse SandboxMetrics(ShimContext ctx, Gvx.Containerd.Runtime.Sandbox.V1.Proto.SandboxMetricsRequest req);
}
