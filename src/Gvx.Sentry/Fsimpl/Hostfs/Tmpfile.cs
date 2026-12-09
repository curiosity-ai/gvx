// Port of pkg/sentry/fsimpl/hostfs tmpfile.go (the Workspace half) and
// tmpfile_linux.go: open(2) with O_TMPFILE. A linkable file gets a hidden
// "~gvx~tmp.<id>" host name that a link renames; a file that the guest can
// never link is a native unnamed host file.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using static Gvx.Sentry.Fsimpl.Hostfs.HostfsErrors;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>The host state of an unnamed file (Go: tmpFile).</summary>
internal sealed class TmpFile
{
    /// <summary>The directory dentry that holds the host name, or null without one. It holds one reference.</summary>
    public HostfsDentry? Parent;

    /// <summary>The host name inside Parent, or empty without one.</summary>
    public string Leaf = "";

    /// <summary>Reports that the guest may link the file into the namespace.</summary>
    public bool Linkable;

    public bool Named => Leaf.Length != 0;
}

public sealed partial class Workspace
{
    private static long s_tmpSeq;

    // tmpfileUnlinkAtOnce: Linux removes the name of a file that the guest never links at once.
    private static readonly bool TmpfileUnlinkAtOnce = HostSys.Linux;

    // newTmpLeaf.
    private static string NewTmpLeaf() =>
        $"{EphemeralTmpPrefix}{Environment.ProcessId:x}.{WallNow():x}.{Interlocked.Increment(ref s_tmpSeq):x}";

    // tmpPaths: the host path of the file's host name. Callers hold Mu.
    private Errno TmpHostPath(TmpFile t, out string hostPath)
    {
        Errno err = HostPath(t.Parent!.Path(), out string hostDir);
        hostPath = err == Errno.NOERRNO ? HostChild(hostDir, t.Leaf) : "";
        return err;
    }

    /// <summary>createTmp: an unnamed file in parentRel, with its handle, entry, and host name.</summary>
    internal Errno CreateTmp(string parentRel, uint perm, uint uid, uint gid, bool linkable, out HostHandle? h, out Entry e, out string leaf)
    {
        h = null;
        e = default;
        leaf = "";
        Mu.Lock();
        try
        {
            Errno err = CheckWritableLocked(parentRel);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = AcquirePin(parentRel, out DirPin? pin);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                return CreateTmpLocked(pin!, parentRel, perm, uid, gid, linkable, out h, out e, out leaf);
            }
            finally
            {
                ReleasePin(pin!);
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }

    private Errno CreateTmpLocked(DirPin pin, string parentRel, uint perm, uint uid, uint gid, bool linkable, out HostHandle? h, out Entry e, out string leaf)
    {
        h = null;
        e = default;
        leaf = "";
        var attr = new POSIXAttr { Mode = Linux.S_IFREG | (perm & 0xFFF), UID = uid, GID = gid };
        Errno err;
        HostInfo info;
        if (!linkable && Handles is null)
        {
            err = Host.OpenAnonAt(pin.H, out int afd);
            if (err == Errno.NOERRNO)
            {
                if (PermModeValue == PermHost)
                {
                    err = Host.ChmodAt(-1, "", SanitizeHostMode(perm, false), afd);
                    if (err != Errno.NOERRNO)
                    {
                        HostRoot.Ignore(HostRoot.CloseFd(afd));
                        return err;
                    }
                }
                err = HostRoot.FstatInfo(afd, out info);
                if (err != Errno.NOERRNO)
                {
                    HostRoot.Ignore(HostRoot.CloseFd(afd));
                    return err;
                }
                if (PermModeValue == PermHost)
                {
                    attr = new POSIXAttr { Mode = Linux.S_IFREG | DefaultPerm(info), UID = info.Uid, GID = info.Gid };
                }
                h = WrapLocked("", afd, HostRoot.O_RDWR);
                e = new Entry { Attr = attr, Info = info };
                return Errno.NOERRNO;
            }
            // anonUnsupported: any error outside Linux (tmpfile_other.go).
            if (HostSys.Linux && err is not (Errno.EOPNOTSUPP or Errno.EISDIR or Errno.EINVAL))
            {
                return err;
            }
        }
        err = HostPath(parentRel, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        leaf = NewTmpLeaf();
        err = Host.OpenChildAt(pin.H, leaf, HostRoot.O_RDWR | HostRoot.O_CREAT | HostRoot.O_EXCL, 0x180, out int fd, out _);
        if (err != Errno.NOERRNO)
        {
            leaf = "";
            return err;
        }
        if (!linkable && TmpfileUnlinkAtOnce)
        {
            err = Host.UnlinkAt(pin.H, leaf);
            if (err != Errno.NOERRNO)
            {
                HostRoot.Ignore(HostRoot.CloseFd(fd));
                HostRoot.Ignore(Host.UnlinkAt(pin.H, leaf));
                leaf = "";
                return err;
            }
            leaf = "";
            if (PermModeValue == PermHost)
            {
                err = Host.ChmodAt(-1, "", SanitizeHostMode(perm, false), fd);
                if (err != Errno.NOERRNO)
                {
                    HostRoot.Ignore(HostRoot.CloseFd(fd));
                    return err;
                }
            }
        }
        err = HostRoot.FstatInfo(fd, out info);
        if (err != Errno.NOERRNO)
        {
            HostRoot.Ignore(HostRoot.CloseFd(fd));
            if (leaf.Length != 0)
            {
                HostRoot.Ignore(Host.UnlinkAt(pin.H, leaf));
            }
            leaf = "";
            return err;
        }
        if (PermModeValue == PermHost)
        {
            attr = leaf.Length == 0
                ? new POSIXAttr { Mode = Linux.S_IFREG | DefaultPerm(info), UID = info.Uid, GID = info.Gid }
                : new POSIXAttr { Mode = Linux.S_IFREG | SanitizeHostMode(perm, false), UID = info.Uid, GID = info.Gid };
        }
        h = WrapLocked(leaf.Length != 0 ? JoinRelPath(parentRel, leaf) : "", fd, HostRoot.O_RDWR);
        e = new Entry { Attr = attr, Info = info };
        return Errno.NOERRNO;
    }

    /// <summary>openTmp: opens the named temporary file again. A file without a host name cannot.</summary>
    internal Errno OpenTmp(TmpFile t, int flags, out HostHandle? h)
    {
        h = null;
        Mu.RLock();
        try
        {
            if (Closed)
            {
                return ErrClosed;
            }
            if (!t.Named)
            {
                return ErrNotExist;
            }
            Errno err = TmpHostPath(t, out string hostPath);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = Host.Open(hostPath, flags & ~(HostRoot.O_CREAT | HostRoot.O_EXCL), 0, out int fd, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            h = WrapLocked(JoinRelPath(t.Parent!.Path(), t.Leaf), fd, flags);
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <summary>linkTmp: renames the named temporary file to rel and records attr.</summary>
    internal Errno LinkTmp(TmpFile t, string rel, POSIXAttr attr)
    {
        WatchNoteRel(rel);
        Mu.Lock();
        try
        {
            Errno err = CheckWritableLocked(rel);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (rel == ".")
            {
                return ErrIsDir;
            }
            err = CheckParentDirLocked(rel);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = CheckMetaRoom(default);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = TmpHostPath(t, out string oldHost);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = Host.Lstat(oldHost, out HostInfo info);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = CreateTargetLocked(rel, out string leaf);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            string oldDir = t.Parent!.Path();
            err = AcquirePin(oldDir, out DirPin? oldPin);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                err = ParentFreshPinLocked(rel, out DirPin? newPin);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                try
                {
                    if (PermModeValue == PermHost)
                    {
                        err = Host.ChmodAt(oldPin!.H, t.Leaf, SanitizeHostMode(attr.Mode, false), -1);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        err = Host.RenameAt(oldPin.H, t.Leaf, newPin!.H, leaf);
                        if (err != Errno.NOERRNO)
                        {
                            HostRoot.Ignore(Host.ChmodAt(oldPin.H, t.Leaf, 0x180, -1));
                            return err;
                        }
                    }
                    else
                    {
                        err = Host.RenameAt(oldPin!.H, t.Leaf, newPin!.H, leaf);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                    }
                }
                finally
                {
                    ReleasePin(newPin!);
                }
            }
            finally
            {
                ReleasePin(oldPin!);
            }
            Handles?.MoveFile(JoinRelPath(oldDir, t.Leaf), rel);
            PutRec(KeyOf(rel, info), attr, rel);
            (string parent, string name) = SplitParent(rel);
            SetAlt(parent, name, leaf);
            AddDirNameLocked(parent, name, leaf);
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>removeTmp: unlinks the host file of a named temporary file that nobody links.</summary>
    internal void RemoveTmp(TmpFile t)
    {
        Mu.Lock();
        try
        {
            if (Closed)
            {
                return;
            }
            if (TmpHostPath(t, out string hostPath) == Errno.NOERRNO)
            {
                Handles?.Detach(JoinRelPath(t.Parent!.Path(), t.Leaf));
                HostRoot.Ignore(Host.Unlink(hostPath));
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }
}
