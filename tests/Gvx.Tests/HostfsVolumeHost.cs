// Port of the volumeHost fixture of pkg/sentry/fsimpl/hostfs volume_test.go,
// which oracle/golden_hostfsshadow.go copies into the Go shadow. It models
// the name rules of a host volume on top of the Linux backend: a volume that
// folds case, with or without a verified case, and a volume that refuses the
// Windows names. Keep it identical to the Go fixture.

using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Hostfs;
using static Gvx.Sentry.Fsimpl.Hostfs.HostfsErrors;

namespace Gvx.Tests;

internal sealed class HostfsVolumeHost(HostRoot inner, bool fold, bool verified, bool win) : HostRoot(inner.RootFD, inner.Single)
{
    private const string WinForbiddenBytes = "\\/:*?\"<>|";
    private readonly System.Threading.Lock _mu = new();
    private readonly Dictionary<int, string> _dirs = [];

    public override bool CaseInsensitive() => fold;

    public override bool CaseVerified() => verified;

    // checkName: rejects a name that a Windows volume refuses.
    private Errno CheckName(string name)
    {
        if (!win)
        {
            return Errno.NOERRNO;
        }
        bool bad = name.Length == 0 || !System.Text.Unicode.Utf8.IsValid(System.Text.Encoding.Latin1.GetBytes(name)) || NameCodec.IsReservedDeviceName(name);
        for (int i = 0; i < name.Length && !bad; i++)
        {
            bad = name[i] < 0x20 || WinForbiddenBytes.Contains(name[i], StringComparison.Ordinal);
        }
        if (!bad && name[^1] is '.' or ' ')
        {
            bad = true;
        }
        return bad ? ErrInvalidHostName : Errno.NOERRNO;
    }

    // stored: the name under which the host directory dir stores name; exact
    // is false when the stored name differs from name.
    private Errno Stored(string dir, string name, out string stored, out bool exact)
    {
        stored = "";
        exact = false;
        Errno err = CheckName(name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        stored = name;
        exact = true;
        if (!fold)
        {
            return Errno.NOERRNO;
        }
        // The Go fixture reads the directory through hostRoot.readDir, whose
        // errors os.IsNotExist never matches, so every error returns.
        List<HostDirEntry> entries;
        if (dir == ".")
        {
            err = base.ReadDirAt(RootFD, out entries);
        }
        else
        {
            entries = [];
            err = base.OpenDir(dir, out int h);
            if (err == Errno.NOERRNO)
            {
                err = base.ReadDirAt(h, out entries);
                base.CloseDir(h);
            }
        }
        if (err != Errno.NOERRNO)
        {
            stored = "";
            exact = false;
            return err;
        }
        string key = NameCodec.FoldKey(name, false);
        string variant = "";
        foreach (HostDirEntry e in entries)
        {
            if (e.Name == name)
            {
                return Errno.NOERRNO;
            }
            if (variant.Length == 0 && NameCodec.FoldKey(e.Name, false) == key)
            {
                variant = e.Name;
            }
        }
        if (variant.Length != 0)
        {
            stored = variant;
            exact = false;
        }
        return Errno.NOERRNO;
    }

    // resolve: the stored path of rel; exact is false when the last component differs.
    private Errno Resolve(string rel, out string path, out bool exact)
    {
        path = ".";
        exact = true;
        if (rel == ".")
        {
            return Errno.NOERRNO;
        }
        string[] parts = rel.Split('/');
        string cur = ".";
        for (int i = 0; i < parts.Length; i++)
        {
            Errno err = Stored(cur, parts[i], out string s, out bool ex);
            if (err != Errno.NOERRNO)
            {
                path = "";
                exact = false;
                return err;
            }
            cur = Workspace.JoinRelPath(cur, s);
            if (i == parts.Length - 1)
            {
                exact = ex;
            }
        }
        path = cur;
        return Errno.NOERRNO;
    }

    private Errno LookupPath(string rel, out string path)
    {
        Errno err = Resolve(rel, out path, out bool exact);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return verified && !exact ? ErrNameMismatch : Errno.NOERRNO;
    }

    private Errno CreatePath(string rel, out string path)
    {
        Errno err = Resolve(rel, out path, out bool exact);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return exact ? Errno.NOERRNO : ErrExist;
    }

    public override Errno Open(string rel, int flags, uint perm, out int fd, out HostInfo info)
    {
        fd = -1;
        info = default;
        Errno err = (flags & O_CREAT) != 0 ? CreatePath(rel, out string p) : LookupPath(rel, out p);
        return err != Errno.NOERRNO ? err : base.Open(p, flags, perm, out fd, out info);
    }

    public override Errno OpenDir(string rel, out int h)
    {
        h = -1;
        Errno err = LookupPath(rel, out string p);
        return err != Errno.NOERRNO ? err : base.OpenDir(p, out h);
    }

    public override Errno Lstat(string rel, out HostInfo info)
    {
        info = default;
        Errno err = LookupPath(rel, out string p);
        return err != Errno.NOERRNO ? err : base.Lstat(p, out info);
    }

    public override Errno Unlink(string rel)
    {
        Errno err = LookupPath(rel, out string p);
        return err != Errno.NOERRNO ? err : base.Unlink(p);
    }

    public override Errno Readlink(string rel, out string target)
    {
        target = "";
        Errno err = LookupPath(rel, out string p);
        return err != Errno.NOERRNO ? err : base.Readlink(p, out target);
    }

    // dirPath: the stored path of a pinned directory handle.
    private string DirPath(int dir)
    {
        if (dir == RootFD)
        {
            return ".";
        }
        lock (_mu)
        {
            return _dirs.GetValueOrDefault(dir) ?? "";
        }
    }

    // storedIn: resolves a name inside a pinned directory.
    private Errno StoredIn(int dir, string name, bool create, out string basePath, out string stored)
    {
        basePath = DirPath(dir);
        Errno err = Stored(basePath, name, out stored, out bool exact);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!exact && (create || verified))
        {
            return create ? ErrExist : ErrNameMismatch;
        }
        return Errno.NOERRNO;
    }

    public override Errno OpenDirAt(int dir, string name, out int h, out HostInfo info)
    {
        h = 0;
        info = default;
        Errno err = StoredIn(dir, name, false, out string basePath, out string s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = base.OpenDirAt(dir, s, out h, out info);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        lock (_mu)
        {
            _dirs[h] = Workspace.JoinRelPath(basePath, s);
        }
        return Errno.NOERRNO;
    }

    public override Errno CloseDir(int dir)
    {
        lock (_mu)
        {
            _dirs.Remove(dir);
        }
        return base.CloseDir(dir);
    }

    public override Errno LstatAt(int dir, string name, out HostInfo info)
    {
        info = default;
        Errno err = StoredIn(dir, name, false, out _, out string s);
        return err != Errno.NOERRNO ? err : base.LstatAt(dir, s, out info);
    }

    public override Errno OpenChildAt(int dir, string name, int flags, uint perm, out int fd, out HostInfo info)
    {
        fd = -1;
        info = default;
        Errno err = StoredIn(dir, name, (flags & O_CREAT) != 0, out _, out string s);
        return err != Errno.NOERRNO ? err : base.OpenChildAt(dir, s, flags, perm, out fd, out info);
    }

    public override Errno MkdirAt(int dir, string name)
    {
        Errno err = StoredIn(dir, name, true, out _, out string s);
        return err != Errno.NOERRNO ? err : base.MkdirAt(dir, s);
    }

    public override Errno MkdirModeAt(int dir, string name, uint mode)
    {
        Errno err = StoredIn(dir, name, true, out _, out string s);
        return err != Errno.NOERRNO ? err : base.MkdirModeAt(dir, s, mode);
    }

    public override Errno ChmodAt(int dir, string name, uint mode, int fd)
    {
        if (fd >= 0 || name == ".")
        {
            return base.ChmodAt(dir, name, mode, fd);
        }
        Errno err = StoredIn(dir, name, false, out _, out string s);
        return err != Errno.NOERRNO ? err : base.ChmodAt(dir, s, mode, -1);
    }

    public override Errno ChownAt(int dir, string name, int uid, int gid, int fd)
    {
        if (fd >= 0 || name == ".")
        {
            return base.ChownAt(dir, name, uid, gid, fd);
        }
        Errno err = StoredIn(dir, name, false, out _, out string s);
        return err != Errno.NOERRNO ? err : base.ChownAt(dir, s, uid, gid, -1);
    }

    public override Errno UnlinkAt(int dir, string name)
    {
        Errno err = StoredIn(dir, name, false, out _, out string s);
        return err != Errno.NOERRNO ? err : base.UnlinkAt(dir, s);
    }

    public override Errno RmdirAt(int dir, string name)
    {
        Errno err = StoredIn(dir, name, false, out _, out string s);
        return err != Errno.NOERRNO ? err : base.RmdirAt(dir, s);
    }

    public override Errno ChtimesAt(int dir, string name, long? atime, long? mtime)
    {
        Errno err = StoredIn(dir, name, false, out _, out string s);
        return err != Errno.NOERRNO ? err : base.ChtimesAt(dir, s, atime, mtime);
    }

    public override Errno RenameAt(int oldDir, string oldName, int newDir, string newName)
    {
        Errno err = StoredIn(oldDir, oldName, false, out string oldBase, out string oldStored);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        string newBase = DirPath(newDir);
        err = Stored(newBase, newName, out string newStored, out bool exact);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!exact && Workspace.JoinRelPath(newBase, newStored) != Workspace.JoinRelPath(oldBase, oldStored))
        {
            // A rename onto another name that folds to the same name replaces it.
            err = base.UnlinkAt(newDir, newStored);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        // The stored name becomes the requested name.
        return base.RenameAt(oldDir, oldStored, newDir, newName);
    }

    public override Errno LinkAt(int oldDir, string oldName, int newDir, string newName)
    {
        Errno err = StoredIn(oldDir, oldName, false, out _, out string oldStored);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = StoredIn(newDir, newName, true, out _, out string newStored);
        return err != Errno.NOERRNO ? err : base.LinkAt(oldDir, oldStored, newDir, newStored);
    }

    public override Errno SymlinkAt(int dir, string name, string target)
    {
        Errno err = StoredIn(dir, name, true, out _, out string s);
        return err != Errno.NOERRNO ? err : base.SymlinkAt(dir, s, target);
    }

    public override Errno ReadlinkAt(int dir, string name, out string target)
    {
        target = "";
        Errno err = StoredIn(dir, name, false, out _, out string s);
        return err != Errno.NOERRNO ? err : base.ReadlinkAt(dir, s, out target);
    }
}
