// Port of pkg/sentry/fsimpl/hostfs meta_table.go: the in-memory table of
// .gvx_meta records with its indexes and its pending set.

using HostLock = System.Threading.Lock;

using Gvx.Errors;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>
/// The records of .gvx_meta with their indexes (Go: metaTable). Its lock is a
/// leaf. Records are immutable: a change replaces the reference.
/// </summary>
internal sealed class MetaTable
{
    private readonly HostLock _mu = new();
    private readonly Dictionary<RecKey, Rec> _recs = [];
    private readonly Dictionary<RecKey, HashSet<string>> _kids = [];
    private readonly Dictionary<string, RecKey> _hints = new(StringComparer.Ordinal);
    private readonly Dictionary<(FileKey Parent, string Name), RecKey> _leaves = [];
    private readonly Dictionary<ulong, int> _inos = [];
    private readonly Dictionary<ulong, int> _special = [];
    private readonly HashSet<RecKey> _dirty = [];
    private readonly HashSet<RecKey> _repaired = [];
    private int _names;
    private int _pathRecs;
    private long _bytes;
    private long _scans;

    /// <summary>Wakes the background flusher when a record changes (Go: kick). Null until the flusher starts.</summary>
    public Action? Kick;

    /// <summary>The number of operations that visited every record (Go: scans).</summary>
    public long Scans => Interlocked.Read(ref _scans);

    private Dictionary<RecKey, Rec> ScanLocked()
    {
        Interlocked.Increment(ref _scans);
        return _recs;
    }

    public Rec? Get(RecKey k)
    {
        lock (_mu)
        {
            return _recs.GetValueOrDefault(k);
        }
    }

    /// <summary>put: stores r under k and schedules the write.</summary>
    public void Put(RecKey k, Rec r)
    {
        lock (_mu)
        {
            PutLocked(k, r);
            _dirty.Add(k);
        }
        Wake();
    }

    /// <summary>load: stores r under k without a write.</summary>
    public void Load(RecKey k, Rec r)
    {
        lock (_mu)
        {
            PutLocked(k, r);
        }
    }

    /// <summary>del: removes the record under k and schedules the removal.</summary>
    public void Del(RecKey k)
    {
        bool mark;
        lock (_mu)
        {
            bool had = _recs.ContainsKey(k);
            bool pending = _dirty.Contains(k);
            if (had)
            {
                DelLocked(k);
            }
            mark = had || pending;
            if (mark)
            {
                _dirty.Add(k);
            }
        }
        if (mark)
        {
            Wake();
        }
    }

    private void Wake() => Kick?.Invoke();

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

    /// <summary>
    /// setLoc: replaces the location fields of the record when it is still
    /// from. The repair starts no flush; a later flush takes it along.
    /// </summary>
    public void SetLoc(RecKey k, Rec from, string hint, FileKey parent, string leaf)
    {
        lock (_mu)
        {
            if (!ReferenceEquals(_recs.GetValueOrDefault(k), from))
            {
                return;
            }
            PutLocked(k, from.WithLoc(hint, parent, leaf));
            _repaired.Add(k);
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

    /// <summary>hasIno: reports whether any record names the inode number.</summary>
    public bool HasIno(ulong ino)
    {
        lock (_mu)
        {
            return _inos.GetValueOrDefault(ino) > 0;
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

    /// <summary>pending: the number of records that changed since the last flush.</summary>
    public int Pending()
    {
        lock (_mu)
        {
            return _dirty.Count;
        }
    }

    public List<RecKey> Keys()
    {
        lock (_mu)
        {
            return [.. ScanLocked().Keys];
        }
    }

    /// <summary>paths: the guest path of every record that has one.</summary>
    public List<string> Paths()
    {
        lock (_mu)
        {
            var output = new List<string>(_recs.Count);
            foreach (KeyValuePair<RecKey, Rec> kv in ScanLocked())
            {
                RecKey k = kv.Key;
                if (k.Kind == RecKind.Path)
                {
                    output.Add(k.Path!);
                }
                else if (k.Kind == RecKind.PathName)
                {
                    output.Add(Workspace.JoinRelPath(k.Path!, k.Name!));
                }
                else if (kv.Value.Hint.Length != 0)
                {
                    output.Add(kv.Value.Hint);
                }
            }
            return output;
        }
    }

    /// <summary>
    /// takeBatch: hands out the pending changes as journal operations and
    /// resets the pending set. With full set, it hands out every record.
    /// </summary>
    public (List<MetaOp> Ops, List<RecKey> Dirty) TakeBatch(bool full)
    {
        lock (_mu)
        {
            if (_dirty.Count > 0)
            {
                foreach (RecKey k in _repaired)
                {
                    if (_recs.ContainsKey(k))
                    {
                        _dirty.Add(k);
                    }
                }
            }
            _repaired.Clear();
            var dirty = new List<RecKey>(_dirty);
            _dirty.Clear();
            List<MetaOp> ops;
            if (full)
            {
                ops = new List<MetaOp>(_recs.Count);
                foreach (KeyValuePair<RecKey, Rec> kv in ScanLocked())
                {
                    ops.Add(new MetaOp(kv.Key, kv.Value));
                }
                return (ops, dirty);
            }
            ops = new List<MetaOp>(dirty.Count);
            foreach (RecKey k in dirty)
            {
                ops.Add(new MetaOp(k, _recs.GetValueOrDefault(k)));
            }
            return (ops, dirty);
        }
    }

    /// <summary>restore: puts the keys of a failed write back into the pending set.</summary>
    public void Restore(List<RecKey> keys)
    {
        lock (_mu)
        {
            foreach (RecKey k in keys)
            {
                _dirty.Add(k);
            }
        }
    }

    /// <summary>
    /// applyExternal: merges operations that a peer committed, except for keys
    /// with pending local changes. Reports whether a record changed.
    /// </summary>
    public bool ApplyExternal(List<MetaOp> ops)
    {
        if (ops.Count == 0)
        {
            return false;
        }
        lock (_mu)
        {
            bool changed = false;
            foreach (MetaOp op in ops)
            {
                if (_dirty.Contains(op.Key))
                {
                    continue;
                }
                _repaired.Remove(op.Key);
                if (op.R is null)
                {
                    if (_recs.ContainsKey(op.Key))
                    {
                        DelLocked(op.Key);
                        changed = true;
                    }
                    continue;
                }
                PutLocked(op.Key, op.R);
                changed = true;
            }
            return changed;
        }
    }

    /// <summary>
    /// replaceClean: replaces every record without a pending local change by
    /// the records of a full snapshot. Reports whether a record changed.
    /// </summary>
    public bool ReplaceClean(Dictionary<RecKey, Rec>? recs)
    {
        lock (_mu)
        {
            bool changed = false;
            var drop = new List<RecKey>();
            foreach (RecKey k in ScanLocked().Keys)
            {
                if (_dirty.Contains(k))
                {
                    continue;
                }
                if (recs is null || !recs.ContainsKey(k))
                {
                    drop.Add(k);
                }
            }
            foreach (RecKey k in drop)
            {
                _repaired.Remove(k);
                DelLocked(k);
                changed = true;
            }
            if (recs is not null)
            {
                foreach (KeyValuePair<RecKey, Rec> kv in recs)
                {
                    if (_dirty.Contains(kv.Key))
                    {
                        continue;
                    }
                    _repaired.Remove(kv.Key);
                    PutLocked(kv.Key, kv.Value);
                    changed = true;
                }
            }
            return changed;
        }
    }

    /// <summary>moveTree: rebases the path records below oldRel onto newRel.</summary>
    public void MoveTree(string oldRel, string newRel)
    {
        string prefix = oldRel + "/";
        string Rebase(string p) => newRel + (p.StartsWith(oldRel, StringComparison.Ordinal) ? p[oldRel.Length..] : p);
        int count;
        lock (_mu)
        {
            var moved = new List<RecKey>();
            foreach (RecKey k in ScanLocked().Keys)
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
                _dirty.Add(k);
                RecKey nk = k with { Path = Rebase(k.Path!) };
                if (r.Hint.Length != 0)
                {
                    r = r.WithHint(Rebase(r.Hint));
                }
                PutLocked(nk, r);
                _dirty.Add(nk);
            }
            count = moved.Count;
        }
        if (count > 0)
        {
            Wake();
        }
    }

    /// <summary>swapTree: exchanges the path records at or below aRel and bRel.</summary>
    public void SwapTree(string aRel, string bRel)
    {
        string aPrefix = aRel + "/", bPrefix = bRel + "/";
        bool Retarget(string p, out string np)
        {
            if (p == aRel)
            {
                np = bRel;
            }
            else if (p == bRel)
            {
                np = aRel;
            }
            else if (p.StartsWith(aPrefix, StringComparison.Ordinal))
            {
                np = bRel + p[aRel.Length..];
            }
            else if (p.StartsWith(bPrefix, StringComparison.Ordinal))
            {
                np = aRel + p[bRel.Length..];
            }
            else
            {
                np = "";
                return false;
            }
            return true;
        }
        int count;
        lock (_mu)
        {
            var moves = new List<(RecKey From, RecKey To, Rec R)>();
            foreach (KeyValuePair<RecKey, Rec> kv in ScanLocked())
            {
                RecKey k = kv.Key;
                if (!k.IsPath || !Retarget(k.Path!, out string np))
                {
                    continue;
                }
                Rec r = kv.Value;
                if (r.Hint.Length != 0 && Retarget(r.Hint, out string h))
                {
                    r = r.WithHint(h);
                }
                moves.Add((k, k with { Path = np }, r));
            }
            foreach ((RecKey from, _, _) in moves)
            {
                DelLocked(from);
                _dirty.Add(from);
            }
            foreach ((_, RecKey to, Rec r) in moves)
            {
                PutLocked(to, r);
                _dirty.Add(to);
            }
            count = moves.Count;
        }
        if (count > 0)
        {
            Wake();
        }
    }
}
