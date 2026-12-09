// The TarSerializer side of pkg/sentry/fsimpl/tmpfs/tar.go. The tar writer
// is not ported (docs/port/divergences.md).

using Gvx.Sentry.Vfs;
using Microsoft.Win32.SafeHandles;

namespace Gvx.Sentry.Fsimpl.Tmpfs;

internal sealed partial class Filesystem : ITarSerializer
{
    /// <summary>Go: TarUpperLayer. Not ported: throws NotSupportedException.</summary>
    public void TarUpperLayer(IContext ctx, SafeFileHandle outFD) =>
        throw new NotSupportedException("tmpfs: TarUpperLayer is not ported (needs the tar writer of tar.go)");
}
