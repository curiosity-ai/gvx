// Port of pkg/sentry/fsimpl/hostfs meta_rec.go (records and keys),
// meta_table.go (the in-memory table), and the POSIXAttr and entry types of
// hostfs.go. The on-disk journal (metastore.go) is not ported; see
// docs/port/divergences.md.

using Gvx.Abi;
using HostLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>
/// The virtual POSIX attributes of one host file or virtual symlink (Go:
/// POSIXAttr). Times are Unix nanoseconds. Xattrs is shared like a Go map:
/// a copy of the struct aliases it.
/// </summary>
public struct POSIXAttr
{
    public uint Mode;
    public uint UID;
    public uint GID;

    /// <summary>The link target, one char per byte.</summary>
    public string Symlink;

    public Dictionary<string, byte[]>? Xattrs;
    public long Atime;
    public long Mtime;
    public long Ctime;
    public ulong Rdev;

    public POSIXAttr()
    {
        Symlink = "";
    }
}

/// <summary>The effective state of a workspace path (Go: entry).</summary>
internal struct Entry
{
    public POSIXAttr Attr;
    public HostInfo Info;
    public bool Virtual;
    public RecKey Key;

    public Entry()
    {
        Attr = new POSIXAttr();
    }

    public readonly bool IsDir() => (Attr.Mode & Linux.S_IFMT) == Linux.S_IFDIR;

    public readonly bool IsSymlink() => (Attr.Mode & Linux.S_IFMT) == Linux.S_IFLNK;
}

/// <summary>The kind of a record key (Go: recKind).</summary>
internal enum RecKind : byte
{
    None = 0,
    Inode = 1,
    Name,
    Path,
    PathName,
}

/// <summary>A record key (Go: recKey).</summary>
internal readonly record struct RecKey(RecKind Kind, FileKey Id, string? Path, string? Name)
{
    public bool IsName => Kind is RecKind.Name or RecKind.PathName;

    public bool IsPath => Kind is RecKind.Path or RecKind.PathName;

    public static RecKey OfPath(string path) => new(RecKind.Path, default, path, null);

    public static RecKey OfInode(FileKey id) => new(RecKind.Inode, id, null, null);

    public RecKey Dir() => Kind == RecKind.PathName ? new RecKey(RecKind.Path, default, Path, null) : new RecKey(RecKind.Inode, Id, null, null);

    public RecKey WithName(string name) =>
        Kind == RecKind.Path ? new RecKey(RecKind.PathName, default, Path, name) : new RecKey(RecKind.Name, Id, null, name);
}

/// <summary>One record of .gvx_meta (Go: rec). Records are replaced, never changed in place.</summary>
internal sealed class Rec
{
    public POSIXAttr Attr;
    public string Hint = "";
    public FileKey Parent;
    public string Leaf = "";

    public Rec WithHint(string hint) => new() { Attr = Attr, Hint = hint, Parent = Parent, Leaf = Leaf };

    public Rec WithLoc(string hint, FileKey parent, string leaf) => new() { Attr = Attr, Hint = hint, Parent = parent, Leaf = leaf };

    /// <summary>recOverhead approximates the memory of one record.</summary>
    public const int Overhead = 320;

    public static long Size(RecKey k, Rec r)
    {
        long n = Overhead + (k.Path?.Length ?? 0) + (k.Name?.Length ?? 0) + r.Hint.Length + r.Leaf.Length + r.Attr.Symlink.Length;
        if (r.Attr.Xattrs is { } x)
        {
            foreach (KeyValuePair<string, byte[]> kv in x)
            {
                n += kv.Key.Length + kv.Value.Length + 64;
            }
        }
        return n;
    }
}

/// <summary>The records of .gvx_meta with their indexes (Go: metaTable).</summary>
internal sealed class MetaTable
{
    private readonly HostLock _mu = new();
    private readonly Dictionary<RecKey, Rec> _recs = [];
    private readonly Dictionary<RecKey, HashSet<string>> _kids = [];
    private readonly Dictionary<string, RecKey> _hints = new(StringComparer.Ordinal);
    private readonly Dictionary<(FileKey Parent, string Name), RecKey> _leaves = [];
    private readonly Dictionary<ulong, int> _inos = [];
    private readonly Dictionary<ulong, int> _special = [];
    private int _names;
    private int _pathRecs;
    private long _bytes;

    public Rec? Get(RecKey k)
    {
        lock (_mu)
        {
            return _recs.GetValueOrDefault(k);
        }
    }

    public void Put(RecKey k, Rec r)
    {
        lock (_mu)
        {
            PutLocked(k, r);
        }
    }

    public void Del(RecKey k)
    {
        lock (_mu)
        {
            DelLocked(k);
        }
    }

    private void PutLocked(RecKey k, Rec r)
    {
        if (_recs.TryGetValue(k, out Rec? old))
        {
            UnindexLocked(k, old);
            _bytes -= Rec.Size(k, old);
        }
        _recs[k] = r;
        _bytes += Rec.Size(k, r);
        IndexLocked(k, r);
    }

    private void DelLocked(RecKey k)
    {
        if (!_recs.TryGetValue(k, out Rec? old))
        {
            return;
        }
        UnindexLocked(k, old);
        _bytes -= Rec.Size(k, old);
        _recs.Remove(k);
    }

    private void IndexLocked(RecKey k, Rec r)
    {
        switch (k.Kind)
        {
            case RecKind.Inode:
                Inc(_inos, k.Id.Ino);
                if (Workspace.SpecialFileType(r.Attr.Mode) != 0)
                {
                    Inc(_special, k.Id.Ino);
                }
                if (r.Hint.Length != 0)
                {
                    _hints[r.Hint] = k;
                }
                if (r.Leaf.Length != 0)
                {
                    _leaves[(r.Parent, r.Leaf)] = k;
                }
                break;
            case RecKind.Name:
                Inc(_inos, k.Id.Ino);
                AddKidLocked(k);
                break;
            case RecKind.Path:
                _pathRecs++;
                break;
            case RecKind.PathName:
                _pathRecs++;
                AddKidLocked(k);
                break;
        }
    }

    private void UnindexLocked(RecKey k, Rec r)
    {
        switch (k.Kind)
        {
            case RecKind.Inode:
                Dec(_inos, k.Id.Ino);
                if (Workspace.SpecialFileType(r.Attr.Mode) != 0)
                {
                    Dec(_special, k.Id.Ino);
                }
                if (r.Hint.Length != 0 && _hints.TryGetValue(r.Hint, out RecKey hk) && hk == k)
                {
                    _hints.Remove(r.Hint);
                }
                if (r.Leaf.Length != 0 && _leaves.TryGetValue((r.Parent, r.Leaf), out RecKey lk) && lk == k)
                {
                    _leaves.Remove((r.Parent, r.Leaf));
                }
                break;
            case RecKind.Name:
                Dec(_inos, k.Id.Ino);
                DropKidLocked(k);
                break;
            case RecKind.Path:
                _pathRecs--;
                break;
            case RecKind.PathName:
                _pathRecs--;
                DropKidLocked(k);
                break;
        }
    }

    private static void Inc(Dictionary<ulong, int> m, ulong ino) => m[ino] = m.GetValueOrDefault(ino) + 1;

    private static void Dec(Dictionary<ulong, int> m, ulong ino)
    {
        int n = m.GetValueOrDefault(ino);
        if (n <= 1)
        {
            m.Remove(ino);
            return;
        }
        m[ino] = n - 1;
    }

    private void AddKidLocked(RecKey k)
    {
        RecKey dir = k.Dir();
        if (!_kids.TryGetValue(dir, out HashSet<string>? set))
        {
            set = new HashSet<string>(StringComparer.Ordinal);
            _kids[dir] = set;
        }
        if (set.Add(k.Name!))
        {
            _names++;
        }
    }

    private void DropKidLocked(RecKey k)
    {
        RecKey dir = k.Dir();
        if (!_kids.TryGetValue(dir, out HashSet<string>? set) || !set.Remove(k.Name!))
        {
            return;
        }
        _names--;
        if (set.Count == 0)
        {
            _kids.Remove(dir);
        }
    }

    /// <summary>setLoc: replaces the location fields of the record when it is still from.</summary>
    public void SetLoc(RecKey k, Rec from, string hint, FileKey parent, string leaf)
    {
        lock (_mu)
        {
            if (!ReferenceEquals(_recs.GetValueOrDefault(k), from))
            {
                return;
            }
            PutLocked(k, from.WithLoc(hint, parent, leaf));
        }
    }

    public (RecKey Key, Rec? Rec) ByLeaf(FileKey parent, string name)
    {
        lock (_mu)
        {
            if (!_leaves.TryGetValue((parent, name), out RecKey k))
            {
                return (default, null);
            }
            return (k, _recs.GetValueOrDefault(k));
        }
    }

    public List<string> KidsOf(RecKey dir)
    {
        lock (_mu)
        {
            return _kids.TryGetValue(dir, out HashSet<string>? set) ? [.. set] : [];
        }
    }

    public bool HasPathRecs()
    {
        lock (_mu)
        {
            return _pathRecs > 0;
        }
    }

    public bool HasNames()
    {
        lock (_mu)
        {
            return _names > 0;
        }
    }

    public (RecKey Key, Rec? Rec) ByHint(string path)
    {
        lock (_mu)
        {
            if (!_hints.TryGetValue(path, out RecKey k))
            {
                return (default, null);
            }
            return (k, _recs.GetValueOrDefault(k));
        }
    }

    public bool HasSpecialIno(ulong ino)
    {
        lock (_mu)
        {
            return _special.GetValueOrDefault(ino) > 0;
        }
    }

    public long MemBytes()
    {
        lock (_mu)
        {
            return _bytes;
        }
    }

    public bool Has(RecKey k)
    {
        lock (_mu)
        {
            return _recs.ContainsKey(k);
        }
    }

    public int Count()
    {
        lock (_mu)
        {
            return _recs.Count;
        }
    }

    public List<RecKey> Keys()
    {
        lock (_mu)
        {
            return [.. _recs.Keys];
        }
    }

    /// <summary>moveTree: rebases the path records below oldRel onto newRel.</summary>
    public void MoveTree(string oldRel, string newRel)
    {
        string prefix = oldRel + "/";
        string Rebase(string p) => newRel + (p.StartsWith(oldRel, StringComparison.Ordinal) ? p[oldRel.Length..] : p);
        lock (_mu)
        {
            var moved = new List<RecKey>();
            foreach (RecKey k in _recs.Keys)
            {
                if ((k.Kind == RecKind.Path && k.Path!.StartsWith(prefix, StringComparison.Ordinal)) ||
                    (k.Kind == RecKind.PathName && (k.Path == oldRel || k.Path!.StartsWith(prefix, StringComparison.Ordinal))))
                {
                    moved.Add(k);
                }
            }
            foreach (RecKey k in moved)
            {
                Rec r = _recs[k];
                DelLocked(k);
                RecKey nk = k with { Path = Rebase(k.Path!) };
                if (r.Hint.Length != 0)
                {
                    r = r.WithHint(Rebase(r.Hint));
                }
                PutLocked(nk, r);
            }
        }
    }
}
