// The handler surface of pkg/sentry/control/state.go. The save and restore
// functions need the kernel save and throw NotSupportedException with the
// missing piece named.

using Gvx.Sentry.Control.Controlapi;
using KernelT = Gvx.Sentry.Kernel.Kernel;

namespace Gvx.Sentry.Control;

/// <summary>The modes of the save/restore binary (Go: SaveRestoreExecMode).</summary>
public static class SaveRestoreExecMode
{
    public const string Save = "save";
    public const string Restore = "restore";
    public const string Resume = "resume";

    /// <summary>Go: saveRestoreExecEnvVar.</summary>
    internal const string EnvVar = "GVISOR_SAVE_RESTORE_AUTO_EXEC_MODE";
}

/// <summary>The save and restore control functions of state.go. Not ported: they need the kernel save.</summary>
public static class StateControl
{
    /// <summary>Returned when an RPC's file payload does not hold exactly one file (Go: ErrInvalidFiles).</summary>
    public const string ErrInvalidFiles = "exactly one file must be provided";

    /// <summary>Go: Save.</summary>
    public static void Save(KernelT k, Watchdog? w, State.SaveOpts saveOpts, SaveRestoreExecOpts? execOpts) =>
        throw Metrics.Unported("state Save", "kernel.SaveTo and the save/restore exec hooks");

    /// <summary>Go: ConvertToStateSaveOpts.</summary>
    public static State.SaveOpts ConvertToStateSaveOpts(SaveOpts o) =>
        throw Metrics.Unported("ConvertToStateSaveOpts", "checkpoint file and gofer page writers");
}
