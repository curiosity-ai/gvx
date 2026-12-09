// Port of pkg/gvx/extension.go: the extension SPI of a Sandbox. Go errors
// become exceptions whose messages are Go's text; a Go json.RawMessage is a
// byte array of JSON.

using Gvx.Sentry.Fsimpl.Sys;
using Gvx.Sentry.Vfs;
using Microsoft.Win32.SafeHandles;
using ShmImporter = Gvx.Shm.Importer;

namespace Gvx.Sdk;

/// <summary>Whether a bound extension supports checkpointing (Go: CheckpointPolicy). The zero value fails closed.</summary>
public enum CheckpointPolicy
{
    /// <summary>Disables Checkpoint and CheckpointStream for the sandbox.</summary>
    CheckpointUnsupported,

    /// <summary>Allows checkpointing when no shared memory was imported.</summary>
    CheckpointSupported,
}

/// <summary>The pre-lockdown grants a bound extension needs (Go: ExtensionLockdown).</summary>
public sealed class ExtensionLockdown
{
    /// <summary>Socketpair descriptors on which the extension receives descriptors through recvmsg(2) on Linux.</summary>
    public List<long>? RecvMsgFDs { get; init; }
}

/// <summary>One pre-lockdown host worker process (Go: HelperSpec).</summary>
public sealed class HelperSpec
{
    /// <summary>The name in logs and status output.</summary>
    public string Name { get; set; } = "";

    /// <summary>The host executable.</summary>
    public string Path { get; set; } = "";

    /// <summary>The arguments after Path.</summary>
    public List<string>? Args { get; set; }

    /// <summary>The environment; null inherits the current one.</summary>
    public List<string>? Env { get; set; }

    /// <summary>The working directory when not empty.</summary>
    public string Dir { get; set; } = "";

    /// <summary>Open files the helper inherits from descriptor 3 on (POSIX hosts).</summary>
    public List<SafeFileHandle>? ExtraFiles { get; set; }

    /// <summary>Standard input; null is the null device.</summary>
    public Stream? Stdin { get; set; }

    /// <summary>Standard output; null is the null device.</summary>
    public Stream? Stdout { get; set; }

    /// <summary>Standard error; null is the null device.</summary>
    public Stream? Stderr { get; set; }
}

/// <summary>The sandbox configuration that IExtension.Validate sees (Go: ValidationEnv).</summary>
public readonly record struct ValidationEnv(string GOOS, string GOARCH, string Platform, string NetworkMode, bool HasCheckpoint, bool IsRestore);

/// <summary>The per-sandbox host resources of IExtension.OpenPreLockdown (Go: PreLockdownEnv).</summary>
public sealed class PreLockdownEnv
{
    /// <summary>"hvf", "whpx", "kvm", or "systrap".</summary>
    public string PlatformName { get; init; } = "";

    /// <summary>The host mapping alignment of shared memory.</summary>
    public ulong HostMappingAlign { get; init; }

    /// <summary>The physical RAM of the host.</summary>
    public ulong HostRAMBytes { get; init; }

    /// <summary>The shared-memory importer of the sandbox.</summary>
    public ShmImporter? SharedMemory { get; init; }

    /// <summary>Starts a helper process before the host lockdown.</summary>
    public Func<CancellationToken, HelperSpec, HelperProcess>? SpawnHelper { get; init; }

    /// <summary>Logs a line at info level, prefixed with the extension name.</summary>
    public Action<string>? Logf { get; init; }
}

/// <summary>The per-kernel access of IBoundExtension.AttachKernel (Go: KernelEnv).</summary>
public sealed class KernelEnv
{
    public VirtualFilesystem? VFS { get; init; }

    public ShmImporter? SharedMemory { get; init; }

    public Action<string>? Logf { get; init; }
}

/// <summary>An optional host-backed sandbox capability (Go: Extension). Implementations are immutable.</summary>
public interface IExtension
{
    /// <summary>The extension name.</summary>
    string Name();

    /// <summary>Checks the sandbox configuration before any host handle opens; throws on failure.</summary>
    void Validate(ValidationEnv env);

    /// <summary>Opens the live resources before the host lockdown; throws on failure.</summary>
    IBoundExtension? OpenPreLockdown(CancellationToken ct, PreLockdownEnv env);
}

/// <summary>The live resources of one extension bound to one Sandbox (Go: BoundExtension).</summary>
public interface IBoundExtension
{
    bool NeedsHelperSpawn();

    ExtensionLockdown LockdownRequirements();

    CheckpointPolicy CheckpointPolicy();

    IReadOnlyList<TopologyAddition>? SysfsTopologies();

    /// <summary>Attaches to a guest kernel before devtmpfs mounts; throws on failure.</summary>
    void AttachKernel(CancellationToken ct, KernelEnv kenv);

    void AbortPending();

    /// <summary>Releases the resources; guestUnmapped reports that the guest no longer maps shared memory.</summary>
    Exception? Close(bool guestUnmapped);

    /// <summary>JSON for the control inspect response, or null to omit it.</summary>
    byte[]? Inspect();

    /// <summary>JSON for the control stats response, or null to omit it.</summary>
    byte[]? Stats();
}

public static partial class GvxSdk
{
    /// <summary>SPIVersion: increments when an exported extension contract changes.</summary>
    public const long SPIVersion = 1;

    /// <summary>ErrCheckpointExtensionUnsupported.</summary>
    public static readonly GvxSentinel ErrCheckpointExtensionUnsupported = new("gvx: active extension or imported shared memory does not support checkpointing");
}
