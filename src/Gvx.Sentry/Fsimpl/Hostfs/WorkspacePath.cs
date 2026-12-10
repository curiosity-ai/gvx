// Port of the exported path API of pkg/sentry/fsimpl/hostfs Workspace:
// Readlink, Stat, ListEntries, and ReadDirChildren (workspace_lookup.go);
// OpenFile, WriteFile, ReadFile, MkdirAll, Mkdir, Chmod, Chown, and Symlink
// (workspace_open.go); Rename, Unlink, Rmdir, Truncate, and Chtimes
// (workspace_mutate.go). Each method cleans a guest-relative path with
// CleanRelativePath and calls the internal operation. The local rpcfs
// client of pkg/gvx (rpcfs_local.go) serves restored mounts through it.
//
// Open files are host descriptors in the HostRoot layout: the caller closes
// them with CloseFile. Open flags use the host layout of HostRoot.O_* (Go's
// os.O_* values).

using Gvx.Errors;
using static Gvx.Sentry.Fsimpl.Hostfs.HostfsErrors;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>A direct child of a workspace directory (Go: DirChild).</summary>
public struct DirChild
{
    public string Name;
    public POSIXAttr Attr;
    public long Size;
}

public sealed partial class Workspace
{
    /// <summary>os.O_RDONLY in the host layout of OpenFile.</summary>
    public static int OpenReadOnly => HostRoot.O_RDONLY;

    /// <summary>os.O_WRONLY in the host layout of OpenFile.</summary>
    public static int OpenWriteOnly => HostRoot.O_WRONLY;

    /// <summary>os.O_RDWR in the host layout of OpenFile.</summary>
    public static int OpenReadWrite => HostRoot.O_RDWR;

    /// <summary>os.O_CREATE in the host layout of OpenFile.</summary>
    public static int OpenCreate => HostRoot.O_CREAT;

    /// <summary>os.O_EXCL in the host layout of OpenFile.</summary>
    public static int OpenExclusive => HostRoot.O_EXCL;

    /// <summary>os.O_TRUNC in the host layout of OpenFile.</summary>
    public static int OpenTruncate => HostRoot.O_TRUNC;

    /// <summary>Closes a descriptor that OpenFile returned (Go: File.Close).</summary>
    public static Errno CloseFile(int fd) => HostRoot.CloseFd(fd);

    /// <summary>File.ReadAt on a descriptor that OpenFile returned: GoErr.EOF ends the file.</summary>
    public static Errno ReadFileAt(int fd, Span<byte> p, long off, out int n) => HostRoot.ReadAt(fd, p, off, out n);

    /// <summary>File.WriteAt on a descriptor that OpenFile returned.</summary>
    public static Errno WriteFileAt(int fd, ReadOnlySpan<byte> p, long off, out int n) => HostRoot.WriteAt(fd, p, off, out n);

    /// <summary>Returns the target of the symlink at relPath (Go: Readlink).</summary>
    public Errno Readlink(string relPath, out string target)
    {
        target = "";
        Errno err = CleanRelativePath(relPath, out string cleanRel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = Lookup(cleanRel, out Entry e);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!e.IsSymlink())
        {
            return ErrInvalid;
        }
        target = e.Attr.Symlink;
        return Errno.NOERRNO;
    }

    /// <summary>Returns the virtual attributes and host size of relPath (Go: Stat).</summary>
    public Errno Stat(string relPath, out POSIXAttr attr, out long size)
    {
        attr = default;
        size = 0;
        Errno err = CleanRelativePath(relPath, out string cleanRel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = Lookup(cleanRel, out Entry e);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        attr = e.Attr;
        size = e.Info.Size;
        return Errno.NOERRNO;
    }

    /// <summary>Returns every path below the root, sorted (Go: ListEntries).</summary>
    public Errno ListEntries(out List<string> entries)
    {
        MaybeRefreshMeta(true);
        var out_ = new List<string>();
        Errno err = Walk(".", out_);
        if (err != Errno.NOERRNO)
        {
            entries = [];
            return err;
        }
        out_.Sort(StringComparer.Ordinal);
        entries = out_;
        return Errno.NOERRNO;

        Errno Walk(string rel, List<string> acc)
        {
            Errno lerr = ListDir(rel, out List<DirListing> children);
            if (lerr != Errno.NOERRNO)
            {
                return lerr;
            }
            foreach (DirListing c in children)
            {
                string full = JoinRelPath(rel, c.Name);
                acc.Add(full);
                if (c.Kind == HostKind.Dir)
                {
                    lerr = Walk(full, acc);
                    if (lerr != Errno.NOERRNO)
                    {
                        return lerr;
                    }
                }
            }
            return Errno.NOERRNO;
        }
    }

    /// <summary>Returns the sorted direct children of the directory at relPath (Go: ReadDirChildren).</summary>
    public Errno ReadDirChildren(string relPath, out List<DirChild> children)
    {
        children = [];
        MaybeRefreshMeta(true);
        Errno err = CleanRelativePath(relPath, out string cleanRel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = ListDir(cleanRel, out List<DirListing> listing);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var out_ = new List<DirChild>(listing.Count);
        foreach (DirListing c in listing)
        {
            err = Lookup(JoinRelPath(cleanRel, c.Name), out Entry e);
            if (err != Errno.NOERRNO)
            {
                if (IsNotExist(err))
                {
                    continue;
                }
                return err;
            }
            out_.Add(new DirChild { Name = c.Name, Attr = e.Attr, Size = e.Info.Size });
        }
        children = out_;
        return Errno.NOERRNO;
    }

    // Go: hostOpenFlags.
    private static Errno HostOpenFlags(int flags)
    {
        int allowed = HostRoot.O_RDONLY | HostRoot.O_WRONLY | HostRoot.O_RDWR | HostRoot.O_CREAT | HostRoot.O_EXCL | HostRoot.O_TRUNC;
        return (flags & ~allowed) != 0 ? ErrInvalid : Errno.NOERRNO;
    }

    /// <summary>
    /// Opens the regular file at relPath with host open flags, creating it
    /// with mode under OpenCreate (Go: OpenFile). The caller closes fd with
    /// CloseFile.
    /// </summary>
    public Errno OpenFile(string relPath, int flags, uint mode, out int fd)
    {
        fd = -1;
        Errno err = CleanRelativePath(relPath, out string cleanRel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = HostOpenFlags(flags);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        MaybeRefreshMeta(true);
        if ((flags & HostRoot.O_CREAT) != 0)
        {
            err = CreateFile(cleanRel, mode & 0xFFF /* 07777 */, 0, 0, out fd, out _);
            if (err == Errno.NOERRNO || (flags & HostRoot.O_EXCL) != 0 || !IsExist(err))
            {
                return err;
            }
        }
        if (_readOnly && (flags & (HostRoot.O_WRONLY | HostRoot.O_RDWR | HostRoot.O_TRUNC)) != 0)
        {
            return ErrReadOnly;
        }
        return OpenRegular(cleanRel, flags, out fd);
    }

    // Go: openRegular.
    private Errno OpenRegular(string rel, int flags, out int fd)
    {
        fd = -1;
        Mu.RLock();
        try
        {
            Errno err = LookupLocked(rel, out Entry e);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (e.IsDir())
            {
                return ErrIsDir;
            }
            return OpenRegularWithAttrLocked(rel, e, flags, out fd);
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <summary>Writes data to relPath, creating it with mode or replacing its contents and mode (Go: WriteFile).</summary>
    public Errno WriteFile(string relPath, ReadOnlySpan<byte> data, uint mode)
    {
        Errno err = CleanRelativePath(relPath, out string cleanRel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = CreateFile(cleanRel, mode, 0, 0, out int fd, out _);
        bool created = err == Errno.NOERRNO;
        if (IsExist(err))
        {
            if (_readOnly)
            {
                return ErrReadOnly;
            }
            err = OpenRegular(cleanRel, HostRoot.O_WRONLY | HostRoot.O_TRUNC, out fd);
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Errno writeErr = HostRoot.WriteAt(fd, data, 0, out _);
        Errno closeErr = HostRoot.CloseFd(fd);
        if (writeErr != Errno.NOERRNO)
        {
            return writeErr;
        }
        if (closeErr != Errno.NOERRNO)
        {
            return closeErr;
        }
        return created ? Errno.NOERRNO : Chmod(cleanRel, mode);
    }

    /// <summary>Returns the contents of the regular file at relPath (Go: ReadFile).</summary>
    public Errno ReadFile(string relPath, out byte[] data)
    {
        data = [];
        Errno err = OpenFile(relPath, HostRoot.O_RDONLY, 0, out int fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            var buf = new MemoryStream();
            byte[] chunk = new byte[64 << 10];
            long off = 0;
            while (true)
            {
                err = HostRoot.ReadAt(fd, chunk, off, out int n);
                buf.Write(chunk, 0, n);
                off += n;
                if (err == GoErr.EOF)
                {
                    break;
                }
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            data = buf.ToArray();
            return Errno.NOERRNO;
        }
        finally
        {
            _ = HostRoot.CloseFd(fd);
        }
    }

    /// <summary>Creates the directory at relPath and any missing parents (Go: MkdirAll).</summary>
    public Errno MkdirAll(string relPath, uint mode)
    {
        Errno err = CleanRelativePath(relPath, out string cleanRel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (_readOnly)
        {
            return ErrReadOnly;
        }
        if (cleanRel == ".")
        {
            return Errno.NOERRNO;
        }
        string cur = "";
        foreach (string part in cleanRel.Split('/'))
        {
            cur = JoinRelPath(cur, part);
            err = Mkdir(cur, mode, 0, 0);
            if (err != Errno.NOERRNO && !IsExist(err))
            {
                return err;
            }
            if (IsExist(err))
            {
                Errno lerr = Lookup(cur, out Entry e);
                if (lerr != Errno.NOERRNO)
                {
                    return lerr;
                }
                if (!e.IsDir())
                {
                    return ErrNotDir;
                }
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>Creates the directory at relPath (Go: Mkdir).</summary>
    public Errno Mkdir(string relPath, uint mode)
    {
        Errno err = CleanRelativePath(relPath, out string cleanRel);
        return err != Errno.NOERRNO ? err : Mkdir(cleanRel, mode, 0, 0);
    }

    /// <summary>Sets the permission bits of relPath (Go: Chmod).</summary>
    public Errno Chmod(string relPath, uint mode)
    {
        Errno err = CleanRelativePath(relPath, out string cleanRel);
        return err != Errno.NOERRNO ? err : SetAttr(cleanRel, mode & 0xFFF /* 07777 */, null, null);
    }

    /// <summary>Sets the owner of relPath (Go: Chown).</summary>
    public Errno Chown(string relPath, uint uid, uint gid)
    {
        Errno err = CleanRelativePath(relPath, out string cleanRel);
        return err != Errno.NOERRNO ? err : SetAttr(cleanRel, null, uid, gid);
    }

    /// <summary>Creates a symlink at linkRelPath that points to target (Go: Symlink).</summary>
    public Errno Symlink(string target, string linkRelPath)
    {
        Errno err = CleanRelativePath(linkRelPath, out string cleanLink);
        return err != Errno.NOERRNO ? err : Symlink(target, cleanLink, 0, 0);
    }

    /// <summary>Renames oldRel to newRel (Go: Rename).</summary>
    public Errno Rename(string oldRel, string newRel)
    {
        Errno err = CleanRelativePath(oldRel, out string cleanOld);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = CleanRelativePath(newRel, out string cleanNew);
        return err != Errno.NOERRNO ? err : Rename(cleanOld, cleanNew, out _);
    }

    /// <summary>Removes the non-directory at relPath (Go: Unlink).</summary>
    public Errno Unlink(string relPath)
    {
        Errno err = CleanRelativePath(relPath, out string cleanRel);
        return err != Errno.NOERRNO ? err : UnlinkLast(cleanRel, out _);
    }

    /// <summary>Removes the empty directory at relPath (Go: Rmdir).</summary>
    public Errno Rmdir(string relPath)
    {
        Errno err = CleanRelativePath(relPath, out string cleanRel);
        return err != Errno.NOERRNO ? err : RmdirRel(cleanRel);
    }

    /// <summary>Sets the size of the regular file at relPath (Go: Truncate).</summary>
    public Errno Truncate(string relPath, long size)
    {
        Errno err = CleanRelativePath(relPath, out string cleanRel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (_readOnly)
        {
            return ErrReadOnly;
        }
        err = OpenRegular(cleanRel, HostRoot.O_WRONLY, out int fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Errno truncErr = HostRoot.SetFileSize(fd, size);
        Errno closeErr = HostRoot.CloseFd(fd);
        // Go joins both errors; the port reports the first.
        return truncErr != Errno.NOERRNO ? truncErr : closeErr;
    }

    /// <summary>Sets the access and modification times of relPath in nanoseconds; null keeps one (Go: Chtimes).</summary>
    public Errno Chtimes(string relPath, long? atime, long? mtime)
    {
        Errno err = CleanRelativePath(relPath, out string cleanRel);
        return err != Errno.NOERRNO ? err : ChtimesRel(cleanRel, atime, mtime);
    }
}
