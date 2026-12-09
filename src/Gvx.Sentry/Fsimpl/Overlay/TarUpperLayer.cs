// The TarSerializer side of pkg/sentry/fsimpl/overlay/overlay.go. The tar
// writer of the upper layer is not ported.

using Gvx.Sentry.Vfs;
using Microsoft.Win32.SafeHandles;

namespace Gvx.Sentry.Fsimpl.Overlay;

internal sealed partial class Filesystem : ITarSerializer
{
    /// <summary>Go: TarUpperLayer. Not ported: throws NotSupportedException.</summary>
    public void TarUpperLayer(IContext ctx, SafeFileHandle outFD) =>
        throw new NotSupportedException("overlay: TarUpperLayer is not ported (needs the upper layer tar writer)");
}
