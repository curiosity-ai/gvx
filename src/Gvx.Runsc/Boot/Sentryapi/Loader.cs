// Port of runsc/boot/sentryapi/loader.go: the parts of the sentry's internal
// API that the host side of runsc uses.

namespace Gvx.Runsc.Boot.Sentryapi;

/// <summary>The runtime state of a container (Go: sentryapi.ContainerRuntimeState).</summary>
public enum ContainerRuntimeState : long
{
    /// <summary>Used in case of error.</summary>
    RuntimeStateInvalid,

    /// <summary>The container is being created and has not started yet.</summary>
    RuntimeStateCreating,

    /// <summary>The container is running.</summary>
    RuntimeStateRunning,

    /// <summary>The container has stopped.</summary>
    RuntimeStateStopped,
}

/// <summary>A mapping from a guest descriptor to a host descriptor (Go: sentryapi.FDMapping).</summary>
public readonly record struct FDMapping(long Guest, long Host);
