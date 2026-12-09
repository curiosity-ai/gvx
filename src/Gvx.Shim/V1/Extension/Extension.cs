// Port of pkg/shim/v1/extension/extension.go.
//
// The Go package builds on containerd's task API (task.CreateTaskRequest,
// task.StartRequest, task.TTRPCTaskService), which the port does not
// generate yet. Requests carry those messages as Google.Protobuf IMessage
// values, and ITaskServiceExt declares only the two methods the extension
// adds. stdio.Stdio and console.WinSize are ported as plain value types.

using Google.Protobuf;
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
/// <param name="Create">The containerd task.CreateTaskRequest.</param>
/// <param name="Conf">The filesystem restore configuration.</param>
public sealed record CreateWithFSRestoreRequest(IMessage? Create, FSRestoreConfig Conf);

/// <summary>A request to restore a container (Go: RestoreRequest).</summary>
/// <param name="Start">The containerd task.StartRequest.</param>
/// <param name="Conf">The restore configuration.</param>
public sealed record RestoreRequest(IMessage? Start, RestoreConfig Conf);

/// <summary>
/// The extra task service methods the shim needs (Go: TaskServiceExt). Go
/// also embeds task.TTRPCTaskService; implementers add those methods once the
/// containerd task API is ported.
/// </summary>
public interface ITaskServiceExt
{
    /// <summary>Creates a container and restores its filesystem. Returns a task.CreateTaskResponse.</summary>
    IMessage CreateWithFSRestore(CancellationToken ct, CreateWithFSRestoreRequest req);

    /// <summary>Restores a container. Returns a task.StartResponse.</summary>
    IMessage Restore(CancellationToken ct, RestoreRequest req);
}

/// <summary>Extension constructor hook. Returns null when the extension does not handle the request.</summary>
public delegate ITaskServiceExt? ExtensionFactory(CancellationToken ct, ITaskServiceExt next, IMessage req);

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
