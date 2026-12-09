// Port of the TarSerializer interface of pkg/sentry/vfs/filesystem.go.

using Microsoft.Win32.SafeHandles;

namespace Gvx.Sentry.Vfs;

/// <summary>
/// A filesystem that serializes its writable upper layer to a tar archive,
/// an extension of IFilesystemImpl (Go: TarSerializer).
/// </summary>
public interface ITarSerializer
{
    /// <summary>
    /// Writes the upper layer as a tar archive to outFD (Go: TarUpperLayer).
    /// Throws with Go's error text on failure.
    /// </summary>
    void TarUpperLayer(IContext ctx, SafeFileHandle outFD);
}
