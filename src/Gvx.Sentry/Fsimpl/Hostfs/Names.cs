// Port of pkg/sentry/fsimpl/hostfs names.go, the name snapshots of
// workspace_lookup.go (exactNameIn, snapshotDir, dirInfo, the directory name
// updates), clutter.go (the Workspace half), and knowsGuestPath and ownsEntry
// of meta_keys.go.
//
// Every Workspace method takes guest paths, and .gvx_meta keys are guest
// paths. The host boundary translates names: each host call receives the
// result of HostPath or HostLeaf. On Linux the codec is inactive and both
// return their argument without a host call or an allocation.

using Gvx.Errors;
using static Gvx.Sentry.Fsimpl.Hostfs.HostfsErrors;
using HostLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>The listing snapshot of one host directory (Go: dirNames).</summary>
internal sealed class DirNames
{
    public HostID Id;
    public long Mtime;

    /// <summary>The time up to which the snapshot is trusted without a stat of the directory.</summary>
    public long Until;
    public HashSet<string> Names = new(StringComparer.Ordinal);

    /// <summary>The secondary indexes; nameMu protects it, and a change of Names resets it.</summary>
    public DirAux? Aux;
}

/// <summary>The secondary indexes of a directory snapshot (Go: dirAux).</summary>
internal sealed class DirAux
{
    /// <summary>The fold key of a stored name to the stored name.</summary>
    public Dictionary<string, string>? Fold;

    /// <summary>The NFC form of a stored non-ASCII name to the stored name.</summary>
    public Dictionary<string, string>? NfcNames;
}

/// <summary>The host call that a locate runs for one stored name (Go: statLeaf).</summary>
internal interface IStatLeaf
{
    Errno Stat(string leaf, out HostInfo info);
}

/// <summary>A statLeaf that runs lstatAt in a pinned directory.</summary>
internal readonly struct LstatAtLeaf(HostRoot host, int dir) : IStatLeaf
{
    public Errno Stat(string leaf, out HostInfo info) => host.LstatAt(dir, leaf, out info);
}

/// <summary>A statLeaf that runs lstat on a host path below a host directory.</summary>
internal readonly struct LstatPathLeaf(HostRoot host, string hostDir) : IStatLeaf
{
    public Errno Stat(string leaf, out HostInfo info) => host.Lstat(Workspace.HostChild(hostDir, leaf), out info);
}

/// <summary>The answer of resolveStored (Go: storedMatch).</summary>
internal struct StoredMatch
{
    public bool Found;
    public string Stored;
    public string Occupant;
    public string Create;
}

public sealed partial class Workspace
{
    /// <summary>maxAltNames bounds the alternate-name table.</summary>
    internal const int MaxAltNames = 1 << 16;

    /// <summary>maxNameCacheDirs bounds the directory snapshots.</summary>
    internal const int MaxNameCacheDirs = 4096;

    // nameMu protects altNames and nameCache. It is the last lock in the
    // order, after pinMu.
    private readonly HostLock _nameMu = new();
    private Dictionary<(string Dir, string Name), string>? _altNames;
    private Dictionary<string, DirNames> _nameCache = new(StringComparer.Ordinal);

    /// <summary>The translation between guest names and host names (Go: codec).</summary>
    internal readonly NameCodec Codec;

    /// <summary>
    /// The stored name of an entry can differ from the plain encoding of its
    /// guest name: the volume folds case or normalizes Unicode (Go: stateful).
    /// </summary>
    internal readonly bool Stateful;

    /// <summary>The host shell files that guest listings hide (Go: clutter).</summary>
    internal readonly ClutterRules Clutter;

    /// <summary>guestName: the guest name of a host entry name; a malformed name comes back unchanged.</summary>
    internal string GuestName(string host) => Codec.ToGuest(host);

    /// <summary>altLeaf: the stored name that differs from form 0 for an entry.</summary>
    internal bool AltLeaf(string dir, string name, out string leaf)
    {
        lock (_nameMu)
        {
            leaf = "";
            return _altNames is not null && _altNames.TryGetValue((dir, name), out leaf!);
        }
    }

    /// <summary>setAlt: records the stored name of an entry; a stored name equal to form 0 needs no record.</summary>
    internal void SetAlt(string dir, string name, string leaf)
    {
        if (!Stateful)
        {
            return;
        }
        Errno err = Codec.LeafForm(name, out string form0);
        lock (_nameMu)
        {
            if (err != Errno.NOERRNO || leaf == form0)
            {
                _altNames?.Remove((dir, name));
                return;
            }
            if (_altNames is null || _altNames.Count >= MaxAltNames)
            {
                _altNames = [];
            }
            _altNames[(dir, name)] = leaf;
        }
    }

    /// <summary>dropAlt: forgets the stored name of one entry.</summary>
    internal void DropAlt(string dir, string name)
    {
        if (!Stateful)
        {
            return;
        }
        lock (_nameMu)
        {
            _altNames?.Remove((dir, name));
        }
    }

    /// <summary>dropAltTree: forgets the stored names of rel and of every entry below it.</summary>
    internal void DropAltTree(string rel)
    {
        if (!Stateful)
        {
            return;
        }
        (string parent, string name) = SplitParent(rel);
        string prefix = rel + "/";
        lock (_nameMu)
        {
            if (_altNames is null)
            {
                return;
            }
            _altNames.Remove((parent, name));
            foreach ((string Dir, string Name) k in _altNames.Keys.ToArray())
            {
                if (k.Dir == rel || k.Dir.StartsWith(prefix, StringComparison.Ordinal))
                {
                    _altNames.Remove(k);
                }
            }
        }
    }

    /// <summary>
    /// moveAltTree: moves the stored names of the entries below oldRel to
    /// newRel. The stored name of oldRel itself dies with the rename.
    /// </summary>
    internal void MoveAltTree(string oldRel, string newRel)
    {
        if (!Stateful)
        {
            return;
        }
        string prefix = oldRel + "/";
        lock (_nameMu)
        {
            if (_altNames is null)
            {
                return;
            }
            var moved = new List<(string Dir, string Name)>();
            foreach ((string Dir, string Name) k in _altNames.Keys)
            {
                if (k.Dir == oldRel || k.Dir.StartsWith(prefix, StringComparison.Ordinal))
                {
                    moved.Add(k);
                }
            }
            // Go inserts while it deletes; a moved key can land on another
            // moved key only when oldRel is a prefix of newRel, which a
            // rename refuses.
            foreach ((string Dir, string Name) k in moved)
            {
                string leaf = _altNames[k];
                _altNames.Remove(k);
                _altNames[(newRel + k.Dir[oldRel.Length..], k.Name)] = leaf;
            }
        }
    }

    /// <summary>The alternate-name table as (directory, guest name, stored name) triples, for tests.</summary>
    internal List<(string Dir, string Name, string Leaf)> AltNamesForTest()
    {
        lock (_nameMu)
        {
            var output = new List<(string, string, string)>();
            if (_altNames is not null)
            {
                foreach (((string dir, string name), string leaf) in _altNames)
                {
                    output.Add((dir, name, leaf));
                }
            }
            return output;
        }
    }

    /// <summary>hostLeaf: the stored name of the guest name below parentRel, or the name for a new entry. No host call.</summary>
    internal Errno HostLeaf(string parentRel, string name, out string leaf)
    {
        if (!Codec.Active)
        {
            leaf = name;
            return Errno.NOERRNO;
        }
        if (Stateful && AltLeaf(parentRel, name, out leaf))
        {
            return Errno.NOERRNO;
        }
        return Codec.LeafForm(name, out leaf);
    }

    /// <summary>
    /// hostPath: the host path of the guest path rel. No host call, and no
    /// allocation when every component is its own host name.
    /// </summary>
    internal Errno HostPath(string rel, out string hostRel)
    {
        hostRel = rel;
        if (!Codec.Active || rel == ".")
        {
            return Errno.NOERRNO;
        }
        System.Text.StringBuilder? output = null;
        for (int start = 0; start < rel.Length;)
        {
            int end = rel.IndexOf('/', start);
            if (end < 0)
            {
                end = rel.Length;
            }
            string parent = start > 0 ? rel[..(start - 1)] : ".";
            string comp = rel[start..end];
            Errno err = HostLeaf(parent, comp, out string leaf);
            if (err != Errno.NOERRNO)
            {
                hostRel = "";
                return err;
            }
            if (output is null && leaf != comp)
            {
                output = new System.Text.StringBuilder(rel.Length + 16);
                output.Append(rel, 0, start);
            }
            if (output is not null)
            {
                output.Append(leaf);
                if (end < rel.Length)
                {
                    output.Append('/');
                }
            }
            start = end + 1;
        }
        if (output is not null)
        {
            hostRel = output.ToString();
        }
        return Errno.NOERRNO;
    }

    /// <summary>hostChild: joins a host directory path and a stored name.</summary>
    internal static string HostChild(string hostDir, string leaf) => JoinRelPath(hostDir, leaf);

    /// <summary>leafOf: the last component of a host path.</summary>
    internal static string LeafOf(string hostPath) => SplitParent(hostPath).Name;

    /// <summary>strings.EqualFold over workspace strings, which hold one char per byte.</summary>
    internal static bool EqualFoldHost(string a, string b)
    {
        byte[] s = System.Text.Encoding.Latin1.GetBytes(a);
        byte[] t = System.Text.Encoding.Latin1.GetBytes(b);
        ReadOnlySpan<byte> x = s, y = t;
        while (!x.IsEmpty && !y.IsEmpty)
        {
            (int xr, int xn) = GoText.DecodeRune(x);
            (int yr, int yn) = GoText.DecodeRune(y);
            if (!GoText.EqualFoldRune(xr, yr))
            {
                return false;
            }
            x = x[xn..];
            y = y[yn..];
        }
        return x.IsEmpty && y.IsEmpty;
    }

    internal static bool IsASCII(string s)
    {
        foreach (char c in s)
        {
            if (c >= 0x80)
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>The NFC form of a Latin-1 workspace string.</summary>
    internal static string NfcString(string s) => HostRoot.FromBytes(FoldTable.Nfc(System.Text.Encoding.Latin1.GetBytes(s)));

    /// <summary>
    /// mayHaveAlt: a missing entry can still exist under another stored name.
    /// .gvx_meta or the alternate-name table knows the name, or the volume
    /// treats Unicode forms alike and the name has non-ASCII bytes.
    /// </summary>
    internal bool MayHaveAlt(string parentRel, string name)
    {
        if (!Stateful)
        {
            return false;
        }
        if (Caps.UnicodeNormalized && !IsASCII(name))
        {
            return true;
        }
        if (KnowsGuestPath(JoinRelPath(parentRel, name)))
        {
            return true;
        }
        return AltLeaf(parentRel, name, out _);
    }

    /// <summary>locateIn through lstatAt in the pinned directory.</summary>
    internal Errno LocateIn(string parentRel, string name, DirPin pin, out HostProbe probe)
    {
        var stat = new LstatAtLeaf(Host, pin.H);
        return LocateIn(parentRel, name, pin, ref stat, out probe);
    }

    /// <summary>
    /// locateIn: finds the host entry of the guest name below parentRel. pin is
    /// the pinned handle of the directory, or null. One host call answers an
    /// unambiguous name; a listing runs only when the answer is ambiguous.
    /// </summary>
    internal Errno LocateIn<TStat>(string parentRel, string name, DirPin? pin, ref TStat stat, out HostProbe probe)
        where TStat : IStatLeaf
    {
        probe = default;
        Errno err = HostLeaf(parentRel, name, out string leaf);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Errno statErr = stat.Stat(leaf, out HostInfo info);
        bool statOK = statErr == Errno.NOERRNO;
        bool collided = false;
        if (statErr == Errno.NOERRNO)
        {
            if (!NeedsExactCheck())
            {
                probe = FoundProbe(parentRel, leaf, info);
                return Errno.NOERRNO;
            }
            err = ExactNameIn(parentRel, leaf, pin, out bool ok);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (ok)
            {
                probe = FoundProbe(parentRel, leaf, info);
                return Errno.NOERRNO;
            }
            collided = true;
            statErr = ErrNameMismatch;
        }
        else if (statErr == ErrNameMismatch)
        {
            collided = true;
        }
        else if (IsNotExist(statErr))
        {
            if (!MayHaveAlt(parentRel, name))
            {
                probe = MissingProbe(leaf, statErr);
                return Errno.NOERRNO;
            }
        }
        else
        {
            return statErr;
        }
        if (!Stateful)
        {
            probe = MissingProbe(leaf, statErr);
            probe.Collided = collided;
            return Errno.NOERRNO;
        }
        err = ResolveStored(parentRel, pin, name, collided, out StoredMatch res);
        if (err != Errno.NOERRNO)
        {
            if (IsNotExist(err))
            {
                // The directory vanished: the entry does not exist.
                probe = MissingProbe(leaf, statErr);
                return Errno.NOERRNO;
            }
            return err;
        }
        if (res.Found)
        {
            if (res.Stored == leaf)
            {
                if (statOK)
                {
                    // A new read of the directory shows the name that the host
                    // call found, so the first listing was stale.
                    probe = FoundProbe(parentRel, leaf, info);
                    return Errno.NOERRNO;
                }
                // The snapshot names the leaf that the host call rejected.
                DropAlt(parentRel, name);
                probe = MissingProbe(leaf, statErr);
                return Errno.NOERRNO;
            }
            err = stat.Stat(res.Stored, out HostInfo sinfo);
            if (err == Errno.NOERRNO)
            {
                SetAlt(parentRel, name, res.Stored);
                probe = FoundProbe(parentRel, res.Stored, sinfo);
                return Errno.NOERRNO;
            }
            if (!IsNotExist(err))
            {
                return err;
            }
            // The entry vanished after the listing.
            DropAlt(parentRel, name);
            probe = MissingProbe(leaf, statErr);
            return Errno.NOERRNO;
        }
        DropAlt(parentRel, name);
        probe = MissingProbe(res.Create, statErr);
        probe.Collided = collided || res.Occupant.Length != 0;
        probe.Occupant = res.Occupant;
        return Errno.NOERRNO;
    }

    private static HostProbe MissingProbe(string create, Errno err) =>
        new() { Create = create, Err = err, Leaf = "", Occupant = "" };

    /// <summary>foundProbe: the probe of an entry that the host holds under leaf.</summary>
    internal HostProbe FoundProbe(string parentRel, string leaf, in HostInfo info)
    {
        var p = new HostProbe { Found = true, Leaf = leaf, Info = info, Occupant = "", Create = "" };
        if (HiddenByName(leaf))
        {
            p.Hidden = true;
        }
        else if (IsClutterLocked(parentRel, leaf, info))
        {
            p.Hidden = true;
            p.Clutter = true;
        }
        return p;
    }

    /// <summary>
    /// locatePathLocked: finds the host entry of rel by a walk from the
    /// workspace root, without a pinned handle. Callers hold Mu.
    /// </summary>
    internal Errno LocatePathLocked(string rel, out HostProbe probe)
    {
        (string parent, string name) = SplitParent(rel);
        Errno err = HostPath(parent, out string hostDir);
        if (err != Errno.NOERRNO)
        {
            probe = default;
            return err;
        }
        var stat = new LstatPathLeaf(Host, hostDir);
        return LocateIn(parent, name, null, ref stat, out probe);
    }

    /// <summary>
    /// resolveStored: finds the stored name of a guest name in the listing of
    /// parentRel, and picks the name for a new entry when none matches. force
    /// marks that the host showed an entry for the name, so a missing match in
    /// a cached listing triggers one new read.
    /// </summary>
    internal Errno ResolveStored(string parentRel, DirPin? pin, string name, bool force, out StoredMatch res)
    {
        res = default;
        Errno err = Codec.Forms(name, out List<string> forms);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        for (int attempt = 0; attempt < 2; attempt++)
        {
            err = SnapshotDir(parentRel, pin, attempt == 1, out DirNames? snap, out bool fresh);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            lock (_nameMu)
            {
                res = MatchSnapshotLocked(snap!, name, forms);
            }
            if (res.Found || fresh || !force)
            {
                break;
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>matchSnapshotLocked: matches a guest name against a snapshot. Callers hold nameMu.</summary>
    internal StoredMatch MatchSnapshotLocked(DirNames snap, string name, List<string> forms)
    {
        foreach (string f in forms)
        {
            if (snap.Names.Contains(f))
            {
                return new StoredMatch { Found = true, Stored = f, Occupant = "", Create = "" };
            }
        }
        DirAux aux = AuxLocked(snap);
        if (Caps.UnicodeNormalized && !IsASCII(name))
        {
            if (aux.NfcNames!.TryGetValue(NfcString(name), out string? stored))
            {
                return new StoredMatch { Found = true, Stored = stored, Occupant = "", Create = "" };
            }
        }
        var res = new StoredMatch { Stored = "", Occupant = "", Create = "" };
        bool normalize = Caps.UnicodeNormalized;
        if (Codec.FoldCase)
        {
            res.Occupant = aux.Fold!.GetValueOrDefault(NameCodec.FoldKey(forms[0], normalize)) ?? "";
        }
        Func<string, bool> exists = Codec.FoldCase
            ? host => aux.Fold!.ContainsKey(NameCodec.FoldKey(host, normalize))
            : snap.Names.Contains;
        if (Codec.ToHost(name, exists, out string create) != Errno.NOERRNO)
        {
            create = "";
        }
        res.Create = create.Length != 0 ? create : forms[0];
        return res;
    }

    /// <summary>auxLocked: the secondary indexes of a snapshot. Callers hold nameMu.</summary>
    private DirAux AuxLocked(DirNames snap)
    {
        if (snap.Aux is not null)
        {
            return snap.Aux;
        }
        var aux = new DirAux();
        if (Codec.FoldCase)
        {
            aux.Fold = new Dictionary<string, string>(snap.Names.Count, StringComparer.Ordinal);
        }
        if (Caps.UnicodeNormalized)
        {
            aux.NfcNames = new Dictionary<string, string>(StringComparer.Ordinal);
        }
        foreach (string n in snap.Names)
        {
            if (aux.Fold is not null)
            {
                aux.Fold[NameCodec.FoldKey(n, Caps.UnicodeNormalized)] = n;
            }
            if (aux.NfcNames is not null && !IsASCII(n) && !n.StartsWith(CodecPrefix, StringComparison.Ordinal))
            {
                aux.NfcNames[NfcString(n)] = n;
            }
        }
        snap.Aux = aux;
        return aux;
    }

    /// <summary>
    /// listName: the guest name of a visible host entry. On a volume that
    /// normalizes Unicode, an unescaped NFD name shows as NFC unless .gvx_meta
    /// records the NFD name as the guest's own. Callers hold Mu.
    /// </summary>
    internal string ListName(string dirRel, string leaf)
    {
        if (!Codec.Active)
        {
            return leaf;
        }
        if (leaf.StartsWith(CodecPrefix, StringComparison.Ordinal))
        {
            return Codec.ToGuest(leaf);
        }
        if (Caps.UnicodeNormalized && !IsASCII(leaf))
        {
            string n = NfcString(leaf);
            if (n != leaf && !KnowsGuestPath(JoinRelPath(dirRel, leaf)))
            {
                return n;
            }
        }
        return leaf;
    }

    /// <summary>
    /// hiddenByName: the name of a host entry alone hides it. The internal
    /// names are hidden on every host; with name translation, so is a codec
    /// name that the codec never writes.
    /// </summary>
    internal bool HiddenByName(string leaf)
    {
        if (IsEphemeralName(leaf))
        {
            return true;
        }
        if (!Codec.Active || !leaf.StartsWith(CodecPrefix, StringComparison.Ordinal))
        {
            return false;
        }
        return !Codec.CanonicalGuest(leaf, out _);
    }

    /// <summary>isHiddenLocked: the guest must not see the host entry leaf of dirRel. Callers hold Mu.</summary>
    internal bool IsHiddenLocked(string dirRel, string leaf, in HostInfo info) =>
        HiddenByName(leaf) || IsClutterLocked(dirRel, leaf, info);

    /// <summary>
    /// exactNameIn: whether the host stores the entry leaf of parent under
    /// exactly that name, for a volume whose backend resolves other cases.
    /// </summary>
    internal Errno ExactNameIn(string parent, string leaf, DirPin? pin, out bool ok)
    {
        ok = true;
        if (!Host.CaseInsensitive())
        {
            return Errno.NOERRNO;
        }
        ok = false;
        for (int attempt = 0; attempt < 2; attempt++)
        {
            Errno err = SnapshotDir(parent, pin, attempt == 1, out DirNames? snap, out bool fresh);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            lock (_nameMu)
            {
                ok = snap!.Names.Contains(leaf);
            }
            if (ok || fresh)
            {
                return Errno.NOERRNO;
            }
            // A cached snapshot may predate an external creation: re-read once.
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// snapshotDir: the listing snapshot of the guest directory parent, valid
    /// for cacheTTL and proven by a stat afterwards. fresh reports a host read.
    /// </summary>
    internal Errno SnapshotDir(string parent, DirPin? pin, bool forceRead, out DirNames? snap, out bool fresh)
    {
        snap = null;
        fresh = false;
        long now = NowNano();
        DirNames? cached;
        lock (_nameMu)
        {
            cached = _nameCache.GetValueOrDefault(parent);
            if (!forceRead && cached is not null && now < cached.Until)
            {
                snap = cached;
                return Errno.NOERRNO;
            }
        }
        Errno err = DirInfo(parent, pin, out HostInfo pinfo);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!forceRead)
        {
            lock (_nameMu)
            {
                cached = _nameCache.GetValueOrDefault(parent);
                if (cached is not null && cached.Id == pinfo.Id && cached.Mtime == pinfo.Mtime)
                {
                    cached.Until = now + CacheTTL;
                    snap = cached;
                    return Errno.NOERRNO;
                }
            }
        }
        List<HostDirEntry> entries;
        if (pin is not null)
        {
            err = Host.ReadDirAt(pin.H, out entries);
        }
        else
        {
            err = HostPath(parent, out string hostDir);
            entries = [];
            if (err == Errno.NOERRNO)
            {
                err = ReadDirPath(hostDir, out entries);
            }
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var s = new DirNames { Id = pinfo.Id, Mtime = pinfo.Mtime, Until = now + CacheTTL };
        foreach (HostDirEntry e in entries)
        {
            s.Names.Add(e.Name);
        }
        lock (_nameMu)
        {
            if (_nameCache.Count >= MaxNameCacheDirs)
            {
                _nameCache = new Dictionary<string, DirNames>(StringComparer.Ordinal);
            }
            _nameCache[parent] = s;
        }
        snap = s;
        fresh = true;
        return Errno.NOERRNO;
    }

    /// <summary>readDir: lists the host directory at a host path.</summary>
    private Errno ReadDirPath(string hostDir, out List<HostDirEntry> entries)
    {
        entries = [];
        Errno err = Host.OpenDir(hostDir, out int h);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return Host.ReadDirAt(h, out entries);
        }
        finally
        {
            HostRoot.Ignore(Host.CloseDir(h));
        }
    }

    /// <summary>dirInfo: the metadata of the guest directory rel, through the pin or a path walk.</summary>
    internal Errno DirInfo(string rel, DirPin? pin, out HostInfo info)
    {
        if (pin is not null)
        {
            return Host.FstatDir(pin.H, out info);
        }
        Errno err = HostPath(rel, out string hostDir);
        if (err != Errno.NOERRNO)
        {
            info = default;
            return err;
        }
        return Host.Lstat(hostDir, out info);
    }

    /// <summary>plainNames: a guest name maps to one host leaf with no state.</summary>
    internal bool PlainNames() => !TracksDirNames();

    /// <summary>needsExactCheck: the backend resolves other cases and leaves the comparison to hostfs.</summary>
    internal bool NeedsExactCheck() => Host.CaseInsensitive() && !Host.CaseVerified();

    /// <summary>tracksDirNames: the snapshots need updates when the guest mutates a directory.</summary>
    internal bool TracksDirNames() => Stateful || NeedsExactCheck();

    /// <summary>addDirNameLocked: the host directory dir now holds hostName for name. Callers hold Mu for writing.</summary>
    internal void AddDirNameLocked(string dir, string name, string hostName) => UpdateDirName(dir, name, hostName, true);

    /// <summary>removeDirNameLocked: the host directory dir no longer holds hostName. Callers hold Mu for writing.</summary>
    internal void RemoveDirNameLocked(string dir, string name, string hostName) => UpdateDirName(dir, name, hostName, false);

    private void UpdateDirName(string dir, string name, string hostName, bool present)
    {
        // The port notes watcher names before the host call (see the
        // watcher divergence), so this only maintains the snapshots.
        if (!TracksDirNames())
        {
            return;
        }
        DirNames? cached;
        lock (_nameMu)
        {
            cached = _nameCache.GetValueOrDefault(dir);
            if (cached is null)
            {
                return;
            }
            if (present)
            {
                cached.Names.Add(hostName);
            }
            else
            {
                cached.Names.Remove(hostName);
            }
            cached.Aux = null;
        }
        // The mutation changed the modification time of the directory. Stamp
        // the snapshot with the new time, or the next stat would reject it.
        DirPin? pin = HoldPin(dir);
        Errno err = DirInfo(dir, pin, out HostInfo info);
        if (pin is not null)
        {
            ReleasePin(pin);
        }
        long now = NowNano();
        lock (_nameMu)
        {
            if (!ReferenceEquals(_nameCache.GetValueOrDefault(dir), cached))
            {
                return;
            }
            if (err != Errno.NOERRNO)
            {
                _nameCache.Remove(dir);
                return;
            }
            cached.Id = info.Id;
            cached.Mtime = info.Mtime;
            cached.Until = now + CacheTTL;
        }
    }

    /// <summary>dropDirNamesLocked: drops the snapshots of rel and below. Callers hold Mu for writing.</summary>
    internal void DropDirNamesLocked(string rel)
    {
        if (!TracksDirNames())
        {
            return;
        }
        string prefix = rel + "/";
        lock (_nameMu)
        {
            foreach (string k in _nameCache.Keys.ToArray())
            {
                if (rel == "." || k == rel || k.StartsWith(prefix, StringComparison.Ordinal))
                {
                    _nameCache.Remove(k);
                }
            }
        }
    }

    /// <summary>
    /// knowsGuestPath: the table holds a record that the guest saw at rel. A
    /// folding or normalizing volume can store the name under another form.
    /// </summary>
    internal bool KnowsGuestPath(string rel) =>
        Meta.Has(RecKey.OfPath(rel)) || Meta.ByHint(rel).Rec is not null;

    /// <summary>ownsEntry: .gvx_meta holds a record for the host entry leaf of dirRel.</summary>
    internal bool OwnsEntry(string dirRel, string leaf, in HostInfo info)
    {
        if (!PathKeys && HasIdentity(info))
        {
            return Meta.Has(KeyOf("", info));
        }
        return KnowsGuestPath(JoinRelPath(dirRel, Codec.ToGuest(leaf)));
    }

    /// <summary>
    /// isClutterLocked: the host entry leaf of dirRel is host clutter that
    /// .gvx_meta does not own. A zero kind decides by name; a directory is
    /// never clutter.
    /// </summary>
    internal bool IsClutterLocked(string dirRel, string leaf, in HostInfo info)
    {
        if (!Clutter.Candidate(leaf))
        {
            return false;
        }
        if (info.Kind != HostKind.None && info.Kind != HostKind.Regular)
        {
            return false;
        }
        if (OwnsEntry(dirRel, leaf, info))
        {
            return false;
        }
        if (info.Kind == HostKind.None)
        {
            return true;
        }
        if (!Clutter.NeedsContent(leaf))
        {
            return true;
        }
        return info.Size <= ClutterRules.AppleDoubleMaxSize && HasAppleDoubleMagic(dirRel, leaf);
    }

    /// <summary>hasAppleDoubleMagic: the first four bytes of leaf in dirRel; a failed read means no clutter.</summary>
    private bool HasAppleDoubleMagic(string dirRel, string leaf)
    {
        if (HostPath(dirRel, out string hostDir) != Errno.NOERRNO)
        {
            return false;
        }
        if (Host.Open(HostChild(hostDir, leaf), HostRoot.O_RDONLY, 0, out int fd, out _) != Errno.NOERRNO)
        {
            return false;
        }
        try
        {
            Span<byte> magic = stackalloc byte[4];
            int got = 0;
            while (got < 4)
            {
                if (HostRoot.ReadAt(fd, magic[got..], got, out int n) != Errno.NOERRNO || n == 0)
                {
                    return false;
                }
                got += n;
            }
            return magic.SequenceEqual(ClutterRules.AppleDoubleMagic);
        }
        finally
        {
            HostRoot.Ignore(HostRoot.CloseFd(fd));
        }
    }

    /// <summary>isHostClutter: takes Mu, so callers must not hold it.</summary>
    internal bool IsHostClutter(string dirRel, string hostName, in HostInfo info)
    {
        Mu.RLock();
        try
        {
            return !Closed && IsHiddenLocked(dirRel, hostName, info);
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <summary>
    /// hostVisibleName: the guest name of the host entry hostName in dirRel, or
    /// false when the guest must not see it. Takes Mu, so callers must not hold it.
    /// </summary>
    internal bool HostVisibleName(string dirRel, string hostName, in HostInfo info, out string guest)
    {
        guest = "";
        Mu.RLock();
        try
        {
            if (Closed || IsHiddenLocked(dirRel, hostName, info))
            {
                return false;
            }
            guest = ListName(dirRel, hostName);
            return true;
        }
        finally
        {
            Mu.RUnlock();
        }
    }
}
