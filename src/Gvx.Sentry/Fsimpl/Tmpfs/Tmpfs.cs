// The part of pkg/sentry/fsimpl/tmpfs that other packages name before the
// tmpfs port lands: the filesystem name and the FilesystemOpts fields that
// dev passes. tmpfs itself is not ported; the dev golden test registers a
// stand-in filesystem type under this name.

using Gvx.Sentry.Vfs;

namespace Gvx.Sentry.Fsimpl.Tmpfs;

/// <summary>Package-level constants of tmpfs.</summary>
public static class Tmpfs
{
    /// <summary>The default filesystem name (Go tmpfs.Name).</summary>
    public const string Name = "tmpfs";
}

/// <summary>
/// Options passed to tmpfs through GetFilesystemOptions.InternalData (Go
/// tmpfs.FilesystemOpts). Only the fields that ported callers set exist.
/// </summary>
public sealed class FilesystemOpts
{
    /// <summary>The filesystem type reported in place of tmpfs, if not null.</summary>
    public IFilesystemType? FilesystemType;

    /// <summary>Disables the default size limit.</summary>
    public bool DisableDefaultSizeLimit;
}
