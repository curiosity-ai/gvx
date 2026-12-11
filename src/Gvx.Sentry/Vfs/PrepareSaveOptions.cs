// Port of vfs.PrepareSaveOptions (pkg/sentry/vfs/save_restore.go).
//
// Go passes the options to VirtualFilesystem.PrepareSave and to each
// filesystem's PrepareSave as an argument. The port carries them in the
// save's context, which every PrepareSave already takes; a context without
// them gives the zero options, as Go's callers pass.

namespace Gvx.Sentry.Vfs;

/// <summary>The options of a save's filesystem preparation (Go: vfs.PrepareSaveOptions).</summary>
public readonly record struct PrepareSaveOptions
{
    /// <summary>
    /// Asks filesystems backed by remote filesystems to refresh metadata
    /// during the save, in case the restore validates it.
    /// </summary>
    public bool ValidateMetadata { get; init; }

    private static readonly object s_key = new();

    /// <summary>Returns ctx carrying opts; the zero options leave ctx as it is.</summary>
    public static IContext WithContext(IContext ctx, PrepareSaveOptions opts) =>
        opts == default ? ctx : Gvx.Context.WithValue(ctx, s_key, opts);

    /// <summary>Returns the options ctx carries, or the zero options.</summary>
    public static PrepareSaveOptions FromContext(IContext ctx) =>
        ctx.Value(s_key) is PrepareSaveOptions o ? o : default;
}
