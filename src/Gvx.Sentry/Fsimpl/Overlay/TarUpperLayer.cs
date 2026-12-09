// Port of TarUpperLayer of pkg/sentry/fsimpl/overlay/overlay.go.

using Gvx.Sentry.Vfs;
using Microsoft.Win32.SafeHandles;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Sentry.Fsimpl.Overlay;

internal sealed partial class Filesystem : ITarSerializer
{
    /// <summary>Writes the upper layer as a tar archive through its filesystem (Go: TarUpperLayer).</summary>
    public void TarUpperLayer(IContext ctx, SafeFileHandle outFD)
    {
        // Go dereferences the upper mount; an overlay without one panics.
        VfsFilesystem upperFS = Opts.UpperRoot.Mount!.Filesystem();
        if (upperFS.Impl() is not ITarSerializer ts)
        {
            throw new IOException($"upper layer is of type {GoText.Quote(upperFS.FilesystemType().Name())}, which does not implement vfs.TarSerializer");
        }
        ts.TarUpperLayer(ctx, outFD);
    }
}
