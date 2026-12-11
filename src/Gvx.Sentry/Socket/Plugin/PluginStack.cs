// Port of pkg/sentry/socket/plugin/plugin.go: the interfaces between the
// Sentry and a third-party network stack. The stack itself
// (pkg/sentry/socket/plugin/stack) calls a C library through
// pkg/sentry/socket/plugin/cgo and links only with the network_plugins build
// tag, so the port has no implementation (docs/port/divergences.md).

using Gvx.AtomicBitops;
using Gvx.Errors;
using Gvx.Waiter;
using IStack = Gvx.Sentry.Inet.IStack;

namespace Gvx.Sentry.Socket.Plugin;

/// <summary>A third-party network stack (Go: plugin.PluginStack).</summary>
public interface IPluginStack : IStack
{
    /// <summary>Initializes the stack; throws with Go's error text (Go: Init).</summary>
    void Init(InitStackArgs args);
}

/// <summary>The arguments of IPluginStack.Init (Go: plugin.InitStackArgs).</summary>
public sealed class InitStackArgs
{
    /// <summary>The initialization string of the stack.</summary>
    public string InitStr = "";

    /// <summary>Host descriptors for the stack, such as its device fds.</summary>
    public long[] FDs = [];
}

/// <summary>An fd's waiter queue and readiness in a plugin stack (Go: plugin.EventInfo).</summary>
public sealed class EventInfo
{
    /// <summary>The queue to notify.</summary>
    public Queue? Wq;

    /// <summary>The events the queue waits for.</summary>
    public EventMask Mask;

    /// <summary>The events that are ready.</summary>
    public Uint64 Ready;

    /// <summary>Whether a waiter is registered.</summary>
    public bool Waiting;
}

/// <summary>Watches the fds of a plugin stack (Go: plugin.PluginNotifier).</summary>
public interface IPluginNotifier
{
    /// <summary>Starts watching fd (Go: AddFD).</summary>
    GoError? AddFD(uint fd, EventInfo eventinfo);

    /// <summary>Stops watching fd (Go: RemoveFD).</summary>
    void RemoveFD(uint fd);

    /// <summary>Updates the events watched for fd (Go: UpdateFD).</summary>
    GoError? UpdateFD(uint fd);
}

public static partial class Plugin
{
    private static IPluginStack? s_pluginStack;

    /// <summary>Registers the plugin stack; a second call throws (Go: RegisterPluginStack).</summary>
    public static void RegisterPluginStack(IPluginStack stack)
    {
        if (Interlocked.CompareExchange(ref s_pluginStack, stack, null) is not null)
        {
            throw new InvalidOperationException("called RegisterPluginStack more than once");
        }
    }

    /// <summary>The registered plugin stack, or null (Go: GetPluginStack).</summary>
    public static IPluginStack? GetPluginStack() => Volatile.Read(ref s_pluginStack);
}
