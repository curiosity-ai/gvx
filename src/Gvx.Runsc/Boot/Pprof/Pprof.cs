// Port of runsc/boot/pprof/pprof.go.

namespace Gvx.Runsc.Boot.Pprof;

/// <summary>A hook for custom profilers (Go package <c>pprof</c>).</summary>
public static class Pprof
{
    /// <summary>Runs at boot to set up custom profilers. Like Go's stub, it does nothing.</summary>
    public static void Initialize()
    {
    }
}
