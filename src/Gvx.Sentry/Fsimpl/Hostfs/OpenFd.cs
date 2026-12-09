// Port of pkg/sentry/fsimpl/hostfs/openfd_unix.go: a Workspace over an open
// directory descriptor, such as one received over SCM_RIGHTS.

using Gvx.Errors;

namespace Gvx.Sentry.Fsimpl.Hostfs;

public sealed partial class Workspace
{
    /// <summary>
    /// Builds a Workspace from an open POSIX directory descriptor (Go:
    /// OpenWorkspaceFromDirFD). It always takes ownership of dirFD and closes
    /// it on error. With an empty singleFileName the directory is the
    /// workspace; otherwise dirFD is the parent and singleFileName names a
    /// regular file in it. It returns null on success and Go's error text
    /// otherwise.
    /// </summary>
    public static string? TryOpenWorkspaceFromDirFD(int dirFD, string label, string singleFileName, bool readOnly, out Workspace? ws)
    {
        ws = null;
        if (OperatingSystem.IsWindows())
        {
            return "hostfs: OpenWorkspaceFromDirFD is unsupported on Windows";
        }
        if (dirFD < 0)
        {
            return $"hostfs: invalid directory descriptor {dirFD}";
        }
        if (label.Length == 0)
        {
            label = "attached-bind";
        }
        Errno err = HostRoot.FstatInfo(dirFD, out HostInfo info);
        if (err != Errno.NOERRNO)
        {
            _ = Gvx.Interop.Posix.Close(dirFD);
            return "hostfs: stat attached descriptor: " + GoErrText(err);
        }
        if (info.Kind != HostKind.Dir)
        {
            _ = Gvx.Interop.Posix.Close(dirFD);
            return "hostfs: attached descriptor is not a directory";
        }
        if (singleFileName.Length != 0 && (singleFileName is "." or ".." || singleFileName.AsSpan().IndexOfAny('/', '\0') >= 0))
        {
            _ = Gvx.Interop.Posix.Close(dirFD);
            return $"hostfs: invalid single-file leaf name {GoQuote(singleFileName)}";
        }
        var root = new HostRoot(dirFD, singleFileName);
        if (root.ProbeVolume() is { } perr)
        {
            root.Close();
            return perr;
        }
        if (singleFileName.Length != 0)
        {
            err = root.Lstat(".", out HostInfo finfo);
            if (err != Errno.NOERRNO)
            {
                root.Close();
                return $"hostfs: stat single file {GoQuote(singleFileName)}: hostfs: lstat {GoQuote(singleFileName)}: {GoErrText(err)}";
            }
            if (finfo.Kind != HostKind.Regular)
            {
                root.Close();
                return $"hostfs: single-file target {GoQuote(singleFileName)} is not a regular file";
            }
        }
        return InitWorkspace(label, root, singleFileName, readOnly, new WorkspaceOptions(), out ws);
    }
}
