// Port of runsc/gofer/fs/extension/extension.go: registration hooks for
// custom filesystem gofer extensions. The stock fsgofer handles any mount no
// extension claims.

using Gvx.Lisafs;
using Gvx.Seccomp;
using Gvx.Specs;
using RunscFlagSet = Gvx.Runsc.FlagSet;
using SpecMount = Gvx.Specs.Mount;

namespace Gvx.Runsc.Gofer.Fs.Extension;

/// <summary>
/// An alternative lisafs backend (Go: extension.Extension). The first
/// registered extension whose TryHandleMount returns an implementation
/// handles the mount.
/// </summary>
public interface IExtension
{
    /// <summary>Identifies the extension in log messages.</summary>
    string Name();

    /// <summary>
    /// Returns a lisafs connection implementation and options for the
    /// mount, or null if this extension does not handle it. Throwing means
    /// the extension claims the mount but failed to initialize. mount is
    /// null for the root filesystem. All returned connections run on one
    /// shared lisafs server.
    /// </summary>
    IConnectionImpl? TryHandleMount(Spec spec, SpecMount? mount, string mountPath, bool readOnly, out ConnectionOpts opts);

    /// <summary>Additional rules to merge into the stock gofer's seccomp allowlist.</summary>
    SyscallRules SeccompRules();
}

/// <summary>An extension that adds gofer flags (Go: setFlags).</summary>
public interface ISetFlags
{
    void SetFlags(RunscFlagSet f);
}

/// <summary>Inputs available while preparing the gofer (Go: GoferPrepareContext).</summary>
public sealed class GoferPrepareContext
{
    public Spec? Spec;
    public string ContainerID = "";
    public string BundleDir = "";
}

/// <summary>State for gofer re-exec (Go: GoferPrepareResult).</summary>
public sealed class GoferPrepareResult
{
    /// <summary>
    /// Flags applied after setup. File descriptor values must refer to
    /// descriptors with FD_CLOEXEC cleared. Null when empty, as Go's nil map.
    /// </summary>
    public Dictionary<string, string>? FlagOverrides;
}

/// <summary>An extension that prepares gofer state (Go: prepareGofer).</summary>
public interface IPrepareGofer
{
    /// <summary>Prepares state; throws on failure.</summary>
    GoferPrepareResult PrepareGofer(GoferPrepareContext ctx);
}

/// <summary>Package-level functions of runsc/gofer/fs/extension.</summary>
public static class Extension
{
    private static readonly List<IExtension> s_registered = [];

    /// <summary>
    /// Adds e to the extension list (Go: Register). Call it during startup,
    /// before Registered is iterated.
    /// </summary>
    public static void Register(IExtension e) => s_registered.Add(e);

    /// <summary>All registered extensions in registration order (Go: Registered).</summary>
    public static IReadOnlyList<IExtension> Registered() => s_registered;

    /// <summary>Lets registered extensions add gofer flags (Go: SetFlags).</summary>
    public static void SetFlags(RunscFlagSet f)
    {
        foreach (var e in s_registered)
        {
            if (e is ISetFlags setter)
            {
                setter.SetFlags(f);
            }
        }
    }

    /// <summary>
    /// Lets registered extensions prepare state and merges flag overrides
    /// for gofer re-exec (Go: PrepareGofer). An extension's exception
    /// propagates.
    /// </summary>
    public static GoferPrepareResult PrepareGofer(GoferPrepareContext ctx)
    {
        var result = new GoferPrepareResult();
        foreach (var e in s_registered)
        {
            if (e is not IPrepareGofer prepare)
            {
                continue;
            }
            var extensionResult = prepare.PrepareGofer(ctx);
            if (extensionResult.FlagOverrides is null)
            {
                continue;
            }
            foreach (var (key, value) in extensionResult.FlagOverrides)
            {
                result.FlagOverrides ??= [];
                result.FlagOverrides[key] = value;
            }
        }
        return result;
    }

    /// <summary>Clears the registry, for tests.</summary>
    internal static void Reset() => s_registered.Clear();
}
