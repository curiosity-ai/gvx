// Port of the package state of pkg/sentry/fsimpl/gofer/directfs_inode.go.
//
// The directfs inode implementation itself is not ported yet; see
// docs/port/divergences.md. Mounts with the directfs option fail with
// EINVAL after the client connects, as Go's do when the server donates no
// host FD for the mount point.

using Gvx.Errors;
using Gvx.Lisafs;

namespace Gvx.Sentry.Fsimpl.Gofer;

public static partial class Gofer
{
    // The host FD of /proc/self/fd, needed by directfs; -1 until set.
    private static int s_procSelfFD = -1;

    internal static int ProcSelfFD => Volatile.Read(ref s_procSelfFD);

    /// <summary>Sets the host FD of /proc/self/fd for directfs (Go SetProcSelfFD).</summary>
    public static void SetProcSelfFD(int fd)
    {
        if (Interlocked.CompareExchange(ref s_procSelfFD, fd, -1) != -1)
        {
            throw new InvalidOperationException("procSelfFD is set more than once");
        }
    }
}

internal sealed partial class Filesystem
{
    /// <summary>Go getDirectfsRootDentry. Not ported; see the file header.</summary>
    internal Errno GetDirectfsRootDentry(IContext ctx, int rootHostFD, ClientFD rootControlFD, out Dentry? root)
    {
        root = null;
        Log.Warningf($"gofer: directfs is not supported by this port");
        if (rootHostFD >= 0)
        {
            Gvx.Interop.Posix.Close(rootHostFD);
        }
        rootControlFD.Close(false);
        return Errno.EINVAL;
    }
}
