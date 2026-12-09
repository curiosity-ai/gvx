// Public host path queries of the hostfs backend (os.Stat, os.Lstat,
// os.SameFile, and filepath.EvalSymlinks on Linux, macOS, and Windows), for
// pkg/gvx code in other assemblies that validates mount sources.

using Gvx.Errors;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>The kind of a host path.</summary>
public enum HostPathKind : byte
{
    /// <summary>A regular file.</summary>
    Regular = 1,

    /// <summary>A directory.</summary>
    Dir,

    /// <summary>A symbolic link (only without following).</summary>
    Symlink,

    /// <summary>Any other file type: a socket, a device, or a FIFO.</summary>
    Other,
}

/// <summary>The identity and kind of a host path.</summary>
public readonly record struct HostPathInfo(HostPathKind Kind, ulong Dev, ulong Ino, uint Perm)
{
    /// <summary>os.SameFile.</summary>
    public bool SameFile(in HostPathInfo other) => Dev == other.Dev && Ino == other.Ino;
}

/// <summary>Host path queries through the backend of the running host.</summary>
public static class HostPathStat
{
    /// <summary>os.Stat (follow) or os.Lstat; returns the Linux errno of a failure.</summary>
    public static Errno Stat(string path, bool follow, out HostPathInfo info)
    {
        info = default;
        Errno e = HostSys.StatPath(HostPaths.CPath(path), follow, out HostInfo hi);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        HostPathKind kind = hi.Kind switch
        {
            HostKind.Regular => HostPathKind.Regular,
            HostKind.Dir => HostPathKind.Dir,
            HostKind.Symlink => HostPathKind.Symlink,
            _ => HostPathKind.Other,
        };
        info = new HostPathInfo(kind, hi.Id.Dev, hi.Id.Ino, hi.Perm);
        return Errno.NOERRNO;
    }

    /// <summary>filepath.EvalSymlinks: false when a component cannot be resolved.</summary>
    public static bool EvalSymlinks(string path, out string resolved) => HostPaths.EvalSymlinks(path, out resolved);
}
