// The architecture of the state model. Go builds its stateify code per
// GOARCH: on arm64 the registers, the floating point state, and the CPUID
// feature set save other fields. oracle/stateifycs.go emits both forms, and
// GVX_ARM64 (Gvx.Sentry.csproj, from GvxStateArch=arm64) selects the arm64
// ones at build time. A build saves and restores only on hosts of its
// model's architecture (docs/port/divergences.md).

using Gvx.State;
using ArchKind = Gvx.Sentry.Arch.Arch;

namespace Gvx.Sentry.StateModel;

/// <summary>The architecture of the state model of this build.</summary>
internal static class StateModelArch
{
#if GVX_ARM64
    /// <summary>The model's architecture.</summary>
    internal static readonly ArchKind Model = ArchKind.ARM64;
#else
    /// <summary>The model's architecture.</summary>
    internal static readonly ArchKind Model = ArchKind.AMD64;
#endif

    /// <summary>Throws unless the host runs the model's architecture.</summary>
    internal static void Check()
    {
        if (ArchKind.Host != Model)
        {
            throw MismatchError(ArchKind.Host);
        }
    }

    /// <summary>
    /// The conversion of a context that is not of the model's architecture:
    /// null for no context; otherwise it throws.
    /// </summary>
    internal static T? Mismatch<T>(object? context) where T : class =>
        context is null ? null : throw MismatchError(context is global::Gvx.Sentry.Arch.IArchContext c ? c.Arch() : ArchKind.Host);

    private static StateException MismatchError(ArchKind arch) =>
        new($"the state model of this build is {Name(Model)}, not {Name(arch)}: build Gvx.Sentry with GvxStateArch={(arch == ArchKind.ARM64 ? "arm64" : "amd64")}");

    private static string Name(ArchKind a) => a == ArchKind.ARM64 ? "linux/arm64" : "linux/amd64";
}
