// Port of pkg/shim/v1/plugin/plugin_linux.go: registers the runsc task
// service as the shim's ttRPC plugin.

using Gvx.Containerd;

namespace Gvx.Shim.V1.Plugin;

/// <summary>Go: package plugin.</summary>
public static class Plugin
{
    private static int s_registered;

    /// <summary>
    /// Registers the "task" ttRPC plugin, which builds the shim redirector
    /// from the publisher and shutdown plugins (Go: init). Safe to call twice.
    /// </summary>
    public static void Register()
    {
        if (Interlocked.Exchange(ref s_registered, 1) != 0)
        {
            return;
        }
        ShimPlugins.Register("task", (ctx, publisher, sd) => ShimRedirector.New(ctx, publisher, sd));
    }
}
