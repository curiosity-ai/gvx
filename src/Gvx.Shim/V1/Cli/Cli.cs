// Port of shim/v1/cli/cli.go: the command line of containerd-shim-runsc-v1.

using Gvx.Containerd;

namespace Gvx.Shim.V1.Cli;

/// <summary>Go: package cli.</summary>
public static class Cli
{
    /// <summary>The runtime name the shim serves.</summary>
    public const string RuntimeName = "io.containerd.runsc.v1";

    /// <summary>Runs the shim and exits the process (Go: Main).</summary>
    public static void Main()
    {
        Plugin.Plugin.Register();
        ShimRun.Run(ShimManager.NewShimManager(RuntimeName));
    }
}
