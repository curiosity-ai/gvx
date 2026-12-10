// Port of pkg/sentry/fsimpl/hostfs watcher.go, watcher_diff.go,
// watcher_poll.go, watcher_other.go, watchlimit.go, and watchlimit_unix.go:
// the host watcher, which turns changes that a host process makes into
// inotify events for the guest.
//
// Linux uses the poll backend (macOS the kqueue backend of WatcherDarwin.cs,
// Windows that of WatcherWindows.cs): one thread scans every watched object at a
// fixed interval through the pinned descriptors. A scan reads the state of
// the object and, for a directory, its entries; a diff against the last scan
// gives the events. Guest mutations record the names and states they produce,
// so a scan never repeats an event that the guest already sent.
//
// Lock order: filesystem.mu, then Workspace.mu, then HostWatcher.Mu, then
// WatchEntry.Mu. WatchEntry.ScanMu is the outermost lock of a scan.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Vfs;
using static Gvx.Sentry.Fsimpl.Hostfs.HostfsErrors;
using HostLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>The state of one name that a scan compares (Go: nameStat).</summary>
internal struct NameStat
{
    public HostKind Kind;
    public HostID Id;
    public long Size;
    public long Mtime;
    public long Ctime;
    public uint Nlink;
    public string Guest;
    public bool Hidden;

    public static NameStat Of(in HostInfo info) => new()
    {
        Kind = info.Kind,
        Id = info.Id,
        Size = info.Size,
        Mtime = info.Mtime,
        Ctime = info.Ctime,
        Nlink = info.Nlink,
        Guest = "",
    };

    public readonly bool SameFile(in NameStat o) => Id == o.Id && Kind == o.Kind;

    public readonly bool ContentChanged(in NameStat o) => Mtime != o.Mtime || Size != o.Size;
}

/// <summary>The kind of a change that a diff found (Go: changeKind).</summary>
internal enum ChangeKind : byte
{
    None = 0,
    Create,
    Delete,
    Modify,
    Attrib,
    MovedFrom,
    MovedTo,
}

/// <summary>One change of a directory (Go: watchChange).</summary>
internal struct WatchChange
{
    public string Host;
    public ChangeKind Kind;
    public NameStat Cur;
    public NameStat Old;
    public uint Pair;

    public readonly uint Mask()
    {
        uint m = Kind switch
        {
            ChangeKind.Create => Linux.IN_CREATE,
            ChangeKind.Delete => Linux.IN_DELETE,
            ChangeKind.Modify => Linux.IN_MODIFY,
            ChangeKind.Attrib => Linux.IN_ATTRIB,
            ChangeKind.MovedFrom => Linux.IN_MOVED_FROM,
            ChangeKind.MovedTo => Linux.IN_MOVED_TO,
            _ => 0,
        };
        if (Cur.Kind == HostKind.Dir)
        {
            m |= Linux.IN_ISDIR;
        }
        return m;
    }
}

/// <summary>The diffs of watcher_diff.go.</summary>
internal static class WatchDiff
{
    internal static bool Visible(Dictionary<string, NameStat> s, string name, out NameStat st)
    {
        if (!s.TryGetValue(name, out st) || st.Hidden)
        {
            st = default;
            return false;
        }
        return true;
    }

    /// <summary>diffDir: the changes from old to cur: moves, deletions, creations, then edits.</summary>
    public static List<WatchChange> DiffDir(Dictionary<string, NameStat> old, Dictionary<string, NameStat> cur)
    {
        var names = new List<string>(old.Count + cur.Count);
        names.AddRange(old.Keys);
        foreach (string n in cur.Keys)
        {
            if (!old.ContainsKey(n))
            {
                names.Add(n);
            }
        }
        names.Sort(string.CompareOrdinal);
        var gone = new List<(string Name, NameStat St, bool Replaced)>();
        var came = new List<(string Name, NameStat St, bool Replaced)>();
        var edits = new List<WatchChange>();
        foreach (string n in names)
        {
            bool inOld = Visible(old, n, out NameStat o);
            bool inCur = Visible(cur, n, out NameStat c);
            if (inOld && !inCur)
            {
                gone.Add((n, o, false));
            }
            else if (!inOld && inCur)
            {
                came.Add((n, c, false));
            }
            else if (inOld && inCur && !o.SameFile(c))
            {
                gone.Add((n, o, true));
                came.Add((n, c, true));
            }
            else if (inOld && inCur && DiffEntry(n, o, c, true, out WatchChange ch))
            {
                edits.Add(ch);
            }
        }
        uint[] fromPair = new uint[gone.Count];
        uint[] toPair = new uint[came.Count];
        uint nextPair = 0;
        for (int ai = 0; ai < came.Count; ai++)
        {
            var a = came[ai];
            if (a.St.Id.Ino == 0)
            {
                continue;
            }
            for (int gi = 0; gi < gone.Count; gi++)
            {
                var g = gone[gi];
                if (fromPair[gi] != 0 || g.Name == a.Name || !g.St.SameFile(a.St) || g.St.Size != a.St.Size || g.St.Mtime != a.St.Mtime)
                {
                    continue;
                }
                nextPair++;
                fromPair[gi] = nextPair;
                toPair[ai] = nextPair;
                break;
            }
        }
        var replacedByMove = new HashSet<string>(StringComparer.Ordinal);
        for (int ai = 0; ai < came.Count; ai++)
        {
            if (came[ai].Replaced && toPair[ai] != 0)
            {
                replacedByMove.Add(came[ai].Name);
            }
        }
        var moves = new List<WatchChange>();
        var deletes = new List<WatchChange>();
        var creates = new List<WatchChange>();
        for (int gi = 0; gi < gone.Count; gi++)
        {
            var g = gone[gi];
            if (fromPair[gi] != 0)
            {
                moves.Add(new WatchChange { Host = g.Name, Kind = ChangeKind.MovedFrom, Cur = g.St, Pair = fromPair[gi] });
            }
            else if (!(g.Replaced && replacedByMove.Contains(g.Name)))
            {
                deletes.Add(new WatchChange { Host = g.Name, Kind = ChangeKind.Delete, Cur = g.St });
            }
        }
        for (int ai = 0; ai < came.Count; ai++)
        {
            var a = came[ai];
            if (toPair[ai] != 0)
            {
                moves.Add(new WatchChange { Host = a.Name, Kind = ChangeKind.MovedTo, Cur = a.St, Pair = toPair[ai] });
                continue;
            }
            creates.Add(new WatchChange { Host = a.Name, Kind = ChangeKind.Create, Cur = a.St });
        }
        // sort.SliceStable by pair, a move-from before its move-to.
        List<WatchChange> sortedMoves = [.. moves.Select((m, i) => (m, i))
            .OrderBy(x => x.m.Pair)
            .ThenBy(x => x.m.Kind == ChangeKind.MovedFrom ? 0 : 1)
            .ThenBy(x => x.i)
            .Select(x => x.m)];
        var output = new List<WatchChange>(moves.Count + deletes.Count + creates.Count + edits.Count);
        output.AddRange(sortedMoves);
        output.AddRange(deletes);
        output.AddRange(creates);
        output.AddRange(edits);
        return output;
    }

    /// <summary>diffEntry: a content or attribute change of one name.</summary>
    public static bool DiffEntry(string name, in NameStat old, in NameStat cur, bool child, out WatchChange ch)
    {
        ch = default;
        if (cur.Kind == HostKind.Dir)
        {
            if (cur.Ctime != old.Ctime && cur.Mtime == old.Mtime)
            {
                ch = new WatchChange { Host = name, Kind = ChangeKind.Attrib, Old = old, Cur = cur };
                return true;
            }
            return false;
        }
        if (old.ContentChanged(cur))
        {
            ch = new WatchChange { Host = name, Kind = ChangeKind.Modify, Old = old, Cur = cur };
            return true;
        }
        if (old.Ctime != cur.Ctime)
        {
            if (child && old.Nlink != cur.Nlink)
            {
                return false;
            }
            ch = new WatchChange { Host = name, Kind = ChangeKind.Attrib, Old = old, Cur = cur };
            return true;
        }
        return false;
    }

    /// <summary>diffSelf: whether the watched object is gone, or how it changed.</summary>
    public static (bool Gone, ChangeKind Kind) DiffSelf(in NameStat old, in NameStat cur, bool exists)
    {
        if (!exists || !old.SameFile(cur))
        {
            return (true, ChangeKind.None);
        }
        return DiffEntry("", old, cur, false, out WatchChange ch) ? (false, ch.Kind) : (false, ChangeKind.None);
    }
}

/// <summary>The host state that the last guest mutation of a file produced (Go: guestState).</summary>
internal sealed class GuestState
{
    public long Gen;
    public int Inflight;
    private readonly HostLock _mu = new();
    private bool _valid;
    private long _mtime;
    private long _ctime;
    private long _size;

    public (bool Valid, NameStat St) Snapshot()
    {
        lock (_mu)
        {
            return (_valid, new NameStat { Mtime = _mtime, Ctime = _ctime, Size = _size, Guest = "" });
        }
    }

    public void Record(in HostInfo info)
    {
        lock (_mu)
        {
            _valid = true;
            _mtime = info.Mtime;
            _ctime = info.Ctime;
            _size = info.Size;
        }
    }
}

/// <summary>The budget of watched objects that every workspace of the process shares (Go: processBudget).</summary>
internal static class ProcessWatches
{
    public const int MaxWatchedDentries = 65536;
    public const int MinWatchedDentries = 2048;
    public const int WatchFDReserve = 1024;
    public static long Limit;
    private static long s_held;

    public static bool Acquire()
    {
        long limit = Volatile.Read(ref Limit);
        if (limit == 0)
        {
            limit = MaxWatchedDentries;
        }
        while (true)
        {
            long held = Volatile.Read(ref s_held);
            if (held >= limit)
            {
                return false;
            }
            if (Interlocked.CompareExchange(ref s_held, held + 1, held) == held)
            {
                return true;
            }
        }
    }

    public static void Release(int n) => Interlocked.Add(ref s_held, -n);

    /// <summary>watchLimitFromNofile.</summary>
    public static int LimitFromNofile(ulong soft, int reserved)
    {
        ulong usable = soft - Math.Min(soft, (ulong)reserved);
        return (int)Math.Max(Math.Min(usable, MaxWatchedDentries), MinWatchedDentries);
    }

    /// <summary>hostWatchLimit: the cap from RLIMIT_NOFILE (prlimit64); a failed query gives the smallest cap.</summary>
    public static int HostWatchLimit()
    {
        if (OperatingSystem.IsWindows())
        {
            // watchlimit_windows.go.
            return 32768;
        }
        // watchBackendDescriptors: the kqueue backend of macOS holds up to
        // KqueueMaxRegistrations descriptors besides the pinned handles.
        int reserved = WatchFDReserve + (OperatingSystem.IsMacOS() ? KqBackend.WatchBackendDescriptors : 0);
        return HostSys.NofileSoft(out ulong cur) ? LimitFromNofile(cur, reserved) : MinWatchedDentries;
    }
}

/// <summary>The host watch of one inode (Go: watchEntry).</summary>
internal sealed class WatchEntry(HostWatcher hw, Workspace ws, Inode ino, HostfsDentry d, bool isDir, ulong seq) : IKqWatched
{
    private const int MaxScanAttempts = 4;
    private const int ScanRetryDelayMs = 20;
    private const int MaxListAttempts = 3;

    public readonly HostWatcher Hw = hw;
    public readonly Workspace Ws = ws;
    public readonly Inode Ino = ino;
    public readonly HostfsDentry D = d;
    public readonly bool IsDir = isDir;
    public readonly ulong Seq = seq;
    public volatile bool Dead;

    public readonly HostLock ScanMu = new();
    private DirPin? _pin;

    /// <summary>
    /// suspectGone: set by a backend that lost its handle in a way that means
    /// a removed directory; a scan whose lookup fails then reports the removal.
    /// </summary>
    public volatile bool SuspectGone;

    /// <summary>The backend's state of the entry (Go: backendData). Guarded by the backend.</summary>
    public object? BackendData;

    public readonly HostLock Mu = new();
    public ulong Gen;
    private Dictionary<string, NameStat> _snap = new(StringComparer.Ordinal);
    private NameStat _self;
    public HashSet<string>? Touched;
    public bool SelfTouched;
    private Timer? _retry;

    private string DirPath() => D.Path();

    bool IKqWatched.IsDir => IsDir;

    bool IKqWatched.IsDead => Dead;

    ulong IKqWatched.Seq => Seq;

    int IKqWatched.PinHandle => _pin?.H ?? -1;

    HostID IKqWatched.SelfId => Ino.Identity().Id;

    object? IKqWatched.KqData
    {
        get => BackendData;
        set => BackendData = value;
    }

    // The file part of kqBackend.openSelf: the watched regular file, opened for reading.
    Errno IKqWatched.OpenSelfFile(out int fd)
    {
        fd = -1;
        (string parent, string name, bool ok) = SelfNames();
        if (!ok)
        {
            return ErrInvalid;
        }
        Errno err = Ws.LookupIn(parent, name, out Entry ent);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Ws.Mu.RLock();
        try
        {
            return Ws.OpenRegularWithAttrLocked(Workspace.JoinRelPath(parent, name), ent, HostRoot.O_RDONLY, out fd);
        }
        finally
        {
            Ws.Mu.RUnlock();
        }
    }

    void IKqWatched.ScheduleRetry() => ScheduleRetry();

    // backendOrNil: the backend of the watcher, or null after its shutdown.
    private IWatchBackend? BackendOrNil()
    {
        lock (Hw.Mu)
        {
            return Hw.Backend;
        }
    }

    private (string Parent, string Name, bool Ok) SelfNames()
    {
        HostfsDentry? p = D.Parent;
        return p is null ? ("", "", false) : (p.Path(), D.Name, true);
    }

    /// <summary>
    /// watchedDirectory: the guest path of the directory that the entry
    /// needs, the directory itself or the parent of a file.
    /// </summary>
    public Errno WatchedDirectory(out string rel)
    {
        if (IsDir)
        {
            rel = DirPath();
            return Errno.NOERRNO;
        }
        (string parent, _, bool ok) = SelfNames();
        rel = parent;
        return ok ? Errno.NOERRNO : Errno.EINVAL;
    }

    /// <summary>attach: registers the entry and reads the baseline. Callers hold ScanMu.</summary>
    public Errno Attach(IWatchBackend be)
    {
        // On Windows a pinned handle would block a rename of an ancestor, so
        // the Windows backend holds no pins and the entry pins per scan.
        if (IsDir && be.HoldsPins)
        {
            Errno perr = Ws.AcquirePin(DirPath(), out _pin);
            if (perr != Errno.NOERRNO)
            {
                return perr;
            }
        }
        Errno aerr = be.Add(this);
        if (aerr != Errno.NOERRNO)
        {
            ReleaseLocked();
            return aerr;
        }
        ScanResult res = ScanHost();
        if (res.Err == Errno.NOERRNO && !res.Exists)
        {
            res.Err = ErrNotExist;
        }
        if (res.Err != Errno.NOERRNO)
        {
            be.Remove(this);
            ReleaseLocked();
            return res.Err;
        }
        _snap = res.Snap;
        _self = res.Self;
        be.Synced(this, res.Snap);
        return Errno.NOERRNO;
    }

    /// <summary>release: gives back the pin; never blocks on a scan.</summary>
    public void Release()
    {
        if (ScanMu.TryEnter())
        {
            try
            {
                ReleaseLocked();
            }
            finally
            {
                ScanMu.Exit();
            }
            return;
        }
        ThreadPool.UnsafeQueueUserWorkItem(static e =>
        {
            lock (e.ScanMu)
            {
                e.ReleaseLocked();
            }
        }, this, false);
    }

    public void ReleaseLocked()
    {
        lock (Mu)
        {
            _retry?.Dispose();
            _retry = null;
        }
        if (_pin is not null)
        {
            Ws.ReleasePin(_pin);
            _pin = null;
        }
    }

    private Errno DirHandle(out int h, out DirPin? owned)
    {
        owned = null;
        if (_pin is not null)
        {
            h = _pin.H;
            return Errno.NOERRNO;
        }
        h = -1;
        Errno err = Ws.AcquirePin(DirPath(), out owned);
        if (err == Errno.NOERRNO)
        {
            h = owned!.H;
        }
        return err;
    }

    private struct ScanResult
    {
        public Errno Err;
        public bool Exists;
        public NameStat Self;
        public Dictionary<string, NameStat> Snap;
    }

    /// <summary>statSelf: the state of the watched object through its guest path.</summary>
    public Errno StatSelf(out NameStat st, out bool exists)
    {
        st = default;
        exists = false;
        (string parent, string name, bool hasParent) = SelfNames();
        Errno err;
        Entry ent;
        if (!hasParent)
        {
            if (!Ws.SingleFile())
            {
                exists = true;
                return Errno.NOERRNO;
            }
            err = Ws.LookupPath(".", out ent);
            if (err == Errno.NOERRNO)
            {
                st = NameStat.Of(ent.Info);
                exists = true;
                return err;
            }
            return IsNotExist(err) ? Errno.NOERRNO : err;
        }
        err = Ws.LookupIn(parent, name, out ent);
        if (err == Errno.NOERRNO)
        {
            (_, HostID id) = Ino.Identity();
            if (ent.Virtual || ent.Info.Id != id || ent.Info.Kind != Ino.Kind)
            {
                return Errno.NOERRNO;
            }
            st = NameStat.Of(ent.Info);
            exists = true;
            return Errno.NOERRNO;
        }
        return IsNotExist(err) || err == ErrNotDir || err == Errno.ENOTDIR ? Errno.NOERRNO : err;
    }

    private ScanResult ScanHost()
    {
        var res = new ScanResult { Snap = new Dictionary<string, NameStat>(StringComparer.Ordinal) };
        res.Err = StatSelf(out NameStat st, out bool exists);
        if (res.Err != Errno.NOERRNO && SuspectGone)
        {
            // The backend lost its handle for a reason that means a removed
            // directory, and the lookup fails too. Take that as the removal.
            (st, exists, res.Err) = (default, false, Errno.NOERRNO);
        }
        if (res.Err != Errno.NOERRNO)
        {
            return res;
        }
        res.Exists = exists;
        res.Self = st;
        if (!IsDir || !exists)
        {
            return res;
        }
        string dirRel = DirPath();
        if (dirRel == ".")
        {
            Ws.MaybeRefreshMeta(true);
        }
        res.Err = ReadEntries(out HostInfo dirInfo, out List<string> names, out List<HostInfo> infos);
        if (res.Err != Errno.NOERRNO)
        {
            return res;
        }
        res.Self = NameStat.Of(dirInfo);
        for (int i = 0; i < names.Count; i++)
        {
            NameStat s = NameStat.Of(infos[i]);
            if (_snap.TryGetValue(names[i], out NameStat prev) && prev.SameFile(s) && !prev.ContentChanged(s))
            {
                s.Hidden = prev.Hidden;
                s.Guest = prev.Guest;
            }
            else
            {
                (s.Guest, s.Hidden) = VisibleName(dirRel, names[i], infos[i]);
            }
            res.Snap[names[i]] = s;
        }
        return res;
    }

    private Errno ReadEntries(out HostInfo dirInfo, out List<string> names, out List<HostInfo> infos)
    {
        dirInfo = default;
        names = [];
        infos = [];
        Errno err = DirHandle(out int h, out DirPin? owned);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            for (int attempt = 0; attempt < MaxListAttempts; attempt++)
            {
                err = Ws.Host.FstatDir(h, out dirInfo);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = Ws.Host.ReadDirAt(h, out List<HostDirEntry> listed);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                names = new List<string>(listed.Count);
                infos = new List<HostInfo>(listed.Count);
                bool vanished = false;
                foreach (HostDirEntry e in listed)
                {
                    Errno serr = Ws.Host.LstatAt(h, e.Name, out HostInfo info);
                    if (serr != Errno.NOERRNO)
                    {
                        vanished = vanished || IsNotExist(serr);
                        continue;
                    }
                    names.Add(e.Name);
                    infos.Add(info);
                }
                if (!vanished)
                {
                    break;
                }
            }
            return Errno.NOERRNO;
        }
        finally
        {
            if (owned is not null)
            {
                Ws.ReleasePin(owned);
            }
        }
    }

    // visibleName: the guest name of a host name and whether the guest sees it.
    private (string Guest, bool Hidden) VisibleName(string dirRel, string name, in HostInfo info)
    {
        if (info.Kind == HostKind.Other || (dirRel == "." && Ws.IsReservedPath(name)))
        {
            return (name, true);
        }
        return Ws.HostVisibleName(dirRel, name, info, out string guest) ? (guest, false) : (guest, true);
    }

    /// <summary>rescan: reads the host and sends the events for the changes since the last scan.</summary>
    public void Rescan()
    {
        lock (ScanMu)
        {
            for (int i = 0; i < MaxScanAttempts; i++)
            {
                if (Dead)
                {
                    return;
                }
                ulong gen;
                lock (Mu)
                {
                    gen = Gen;
                }
                ScanResult res = ScanHost();
                if (Commit(gen, res))
                {
                    return;
                }
            }
        }
        ScheduleRetry();
    }

    private void ScheduleRetry()
    {
        lock (Mu)
        {
            if (_retry is not null || Dead)
            {
                return;
            }
            _retry = new Timer(static s =>
            {
                var e = (WatchEntry)s!;
                lock (e.Mu)
                {
                    e._retry?.Dispose();
                    e._retry = null;
                }
                e.Rescan();
            }, this, ScanRetryDelayMs, Timeout.Infinite);
        }
    }

    private enum Verdict
    {
        Emit,
        Suppress,
        Defer,
    }

    private static ChangeKind KindOf(in NameStat o, in NameStat c, bool child) =>
        WatchDiff.DiffEntry("", o, c, child, out WatchChange ch) ? ch.Kind : ChangeKind.None;

    // judgeChange: decides whether a change that a scan found came from the guest.
    private static Verdict JudgeChange(Inode? ino, in NameStat old, in NameStat cur, bool child, Func<(NameStat, bool)> restat, out ChangeKind kind, out NameStat result)
    {
        result = cur;
        kind = ChangeKind.None;
        if (ino is null || cur.Kind != HostKind.Regular)
        {
            kind = KindOf(old, cur, child);
            return Verdict.Emit;
        }
        GuestState g = ino.Guest;
        long gen = Volatile.Read(ref g.Gen);
        if (Volatile.Read(ref g.Inflight) > 0)
        {
            return Verdict.Defer;
        }
        NameStat st = cur;
        (NameStat again, bool ok) = restat();
        if (ok && again.SameFile(cur))
        {
            st = again;
        }
        (bool valid, NameStat gs) = g.Snapshot();
        if (Volatile.Read(ref g.Inflight) > 0 || Volatile.Read(ref g.Gen) != gen)
        {
            return Verdict.Defer;
        }
        result = st;
        ChangeKind k = KindOf(old, st, child);
        if (k == ChangeKind.None)
        {
            return Verdict.Suppress;
        }
        if (!valid)
        {
            kind = k;
            return Verdict.Emit;
        }
        bool sameCtime = gs.Ctime == st.Ctime;
        if (k == ChangeKind.Modify)
        {
            if (gs.Mtime == st.Mtime && gs.Size == st.Size)
            {
                if (sameCtime)
                {
                    return Verdict.Suppress;
                }
                kind = ChangeKind.Attrib;
                return Verdict.Emit;
            }
            kind = ChangeKind.Modify;
            return Verdict.Emit;
        }
        if (sameCtime)
        {
            return Verdict.Suppress;
        }
        kind = ChangeKind.Attrib;
        return Verdict.Emit;
    }

    private readonly record struct HostEvent(Watches Target, string Name, uint Mask, uint Cookie);

    private sealed class Dispatch
    {
        public readonly List<HostEvent> Events = [];
        public readonly List<(string Guest, ChangeKind Kind)> Hints = [];
        public readonly List<Inode> Inval = [];
        public bool SelfEdit;
        public bool Changed;
        public bool Gone;
        public bool Deferred;
    }

    // commit: compares res with the last scan and sends the events. False means a guest mutation invalidated the scan.
    private bool Commit(ulong gen, ScanResult res)
    {
        if (res.Err != Errno.NOERRNO)
        {
            return true;
        }
        HostfsFilesystem fs = Ino.Fs;
        var output = new Dispatch();
        fs.Lock();
        try
        {
            HashSet<string>? touched;
            bool selfTouched;
            lock (Mu)
            {
                if (Gen != gen || Dead)
                {
                    return Dead;
                }
                touched = Touched is null ? null : new HashSet<string>(Touched, StringComparer.Ordinal);
                selfTouched = SelfTouched;
            }
            Review(fs, ref res, touched, selfTouched, output);
            lock (Mu)
            {
                if (touched is not null)
                {
                    Touched?.ExceptWith(touched);
                }
                if (selfTouched)
                {
                    SelfTouched = false;
                }
            }
            CacheHintsLocked(output);
        }
        finally
        {
            fs.Unlock(Context.Background());
        }
        // The backend follows the new names before the guest hears of them, so
        // that a guest that reacts to a creation finds the new file watched.
        if (!output.Gone && IsDir)
        {
            BackendOrNil()?.Synced(this, _snap);
        }
        Apply(output);
        return true;
    }

    private void Review(HostfsFilesystem fs, ref ScanResult res, HashSet<string>? touched, bool selfTouched, Dispatch output)
    {
        (bool gone, ChangeKind selfKind) = WatchDiff.DiffSelf(_self, res.Self, res.Exists);
        if (gone)
        {
            output.Gone = true;
            return;
        }
        if (selfTouched)
        {
            selfKind = ChangeKind.None;
        }
        if (selfKind != ChangeKind.None)
        {
            Verdict v = JudgeChange(Ino, _self, res.Self, false, () =>
            {
                Errno err = StatSelf(out NameStat s, out bool exists);
                return (s, exists && err == Errno.NOERRNO);
            }, out ChangeKind kind, out NameStat st);
            switch (v)
            {
                case Verdict.Defer:
                    output.Deferred = true;
                    res.Self = _self;
                    break;
                case Verdict.Emit:
                {
                    res.Self = st;
                    output.SelfEdit = true;
                    uint mask = Linux.IN_ATTRIB;
                    if (kind == ChangeKind.Modify)
                    {
                        mask = Linux.IN_MODIFY;
                        output.Inval.Add(Ino);
                    }
                    if (IsDir)
                    {
                        mask |= Linux.IN_ISDIR;
                    }
                    output.Events.Add(new HostEvent(Ino.Watches, "", mask, 0));
                    break;
                }
                default:
                    res.Self = st;
                    break;
            }
        }
        _self = res.Self;
        if (!IsDir)
        {
            return;
        }
        Dictionary<string, NameStat> old = _snap;
        if (touched is { Count: > 0 })
        {
            old = AdoptTouched(old, res.Snap, touched);
        }
        Dictionary<string, NameStat> next = res.Snap;
        Dictionary<uint, uint>? cookies = null;
        foreach (WatchChange c in WatchDiff.DiffDir(old, res.Snap))
        {
            WatchChange ch = c;
            uint mask = ch.Mask();
            uint cookie = 0;
            if (ch.Pair != 0)
            {
                cookies ??= [];
                if (!cookies.TryGetValue(ch.Pair, out cookie))
                {
                    cookie = Hw.NextCookie();
                    cookies[ch.Pair] = cookie;
                }
            }
            if (ch.Kind is ChangeKind.Modify or ChangeKind.Attrib)
            {
                Inode? ino = fs.InodeByID(ch.Cur.Id);
                if (ino is not null && ino.Kind != ch.Cur.Kind)
                {
                    ino = null;
                }
                string host = ch.Host;
                Verdict v = JudgeChange(ino, ch.Old, ch.Cur, true, () => StatChild(host), out ChangeKind kind, out NameStat st);
                if (v == Verdict.Defer)
                {
                    next[host] = old[host];
                    output.Deferred = true;
                    continue;
                }
                st.Hidden = ch.Cur.Hidden;
                st.Guest = ch.Cur.Guest;
                next[host] = st;
                if (v == Verdict.Suppress)
                {
                    continue;
                }
                ch.Kind = kind;
                ch.Cur = st;
                mask = ch.Mask();
                if (kind == ChangeKind.Modify && ino is not null)
                {
                    output.Inval.Add(ino);
                }
            }
            output.Changed = true;
            output.Hints.Add((ch.Cur.Guest, ch.Kind));
            output.Events.Add(new HostEvent(Ino.Watches, ch.Cur.Guest, mask, cookie));
        }
        _snap = next;
    }

    // adoptTouched: old with the entries of the touched guest names taken from cur.
    private static Dictionary<string, NameStat> AdoptTouched(Dictionary<string, NameStat> old, Dictionary<string, NameStat> cur, HashSet<string> touched)
    {
        var adj = new Dictionary<string, NameStat>(old, StringComparer.Ordinal);
        void Take(string n, in NameStat st)
        {
            if (!touched.Contains(st.Guest))
            {
                return;
            }
            if (cur.TryGetValue(n, out NameStat c))
            {
                adj[n] = c;
            }
            else
            {
                adj.Remove(n);
            }
        }
        foreach (KeyValuePair<string, NameStat> kv in old)
        {
            Take(kv.Key, kv.Value);
        }
        foreach (KeyValuePair<string, NameStat> kv in cur)
        {
            if (!old.ContainsKey(kv.Key))
            {
                Take(kv.Key, kv.Value);
            }
        }
        return adj;
    }

    private (NameStat, bool) StatChild(string name)
    {
        if (DirHandle(out int h, out DirPin? owned) != Errno.NOERRNO)
        {
            return (default, false);
        }
        try
        {
            return Ws.Host.LstatAt(h, name, out HostInfo info) != Errno.NOERRNO ? (default, false) : (NameStat.Of(info), true);
        }
        finally
        {
            if (owned is not null)
            {
                Ws.ReleasePin(owned);
            }
        }
    }

    // cacheHintsLocked: drops the cached lookups that the changes made stale. Callers hold fs.Mu.
    private void CacheHintsLocked(Dispatch output)
    {
        if (D.Dead || output.Hints.Count == 0)
        {
            return;
        }
        foreach ((string guest, ChangeKind kind) in output.Hints)
        {
            if (kind is ChangeKind.Create or ChangeKind.MovedTo)
            {
                Ino.NegDel(guest);
            }
            if (D.Children?.GetValueOrDefault(guest) is { } c)
            {
                c.Inode.InvalidateMeta();
            }
        }
        Ino.InvalidateMeta();
    }

    // apply: invalidations first, then the notifications.
    private void Apply(Dispatch output)
    {
        foreach (Inode ino in output.Inval)
        {
            ino.InvalidateMeta();
            ino.Data.InvalidateCleanChunks();
        }
        if (output.SelfEdit)
        {
            Ino.InvalidateMeta();
        }
        if (output.Changed)
        {
            Ws.RefreshNameCache(DirPath());
        }
        IContext ctx = Context.Background();
        foreach (HostEvent ev in output.Events)
        {
            ev.Target.Notify(ctx, HostRoot.CName(ev.Name).AsSpan(0, ev.Name.Length), ev.Mask, ev.Cookie, EventType.InodeEvent, false);
        }
        Interlocked.Add(ref Hw.Delivered, output.Events.Count);
        if (output.Gone)
        {
            Ino.InvalidateMeta();
            if (Hw.Remove(this))
            {
                Ino.Watches.HandleDeletion(ctx);
            }
            return;
        }
        if (output.Deferred)
        {
            ScheduleRetry();
        }
    }
}

/// <summary>A source of host change triggers (Go: watchBackend).</summary>
internal interface IWatchBackend
{
    /// <summary>Whether directory entries keep a pinned handle for their lifetime.</summary>
    bool HoldsPins { get; }

    /// <summary>Starts the delivery of triggers for e. The caller holds e.ScanMu.</summary>
    Errno Add(WatchEntry e);

    /// <summary>Stops the delivery for e and releases its backend resources.</summary>
    void Remove(WatchEntry e);

    /// <summary>
    /// Runs after a committed scan of a directory, so the backend can follow
    /// the names of the directory. The caller holds e.ScanMu.
    /// </summary>
    void Synced(WatchEntry e, Dictionary<string, NameStat> snap);

    /// <summary>Stops every thread of the backend, waits for them, and releases every resource.</summary>
    void Close();

    /// <summary>Whether the backend holds no thread and no handle.</summary>
    bool Idle { get; }
}

/// <summary>A backend whose handles block a rename or removal of their directory (Go: quiescer).</summary>
internal interface IWatchQuiescer
{
    /// <summary>Closes every host handle of watched objects at or below rel and schedules their reopening.</summary>
    void Quiesce(string rel);
}

/// <summary>
/// The revalidator (Go: pollBackend): one thread scans every watched object
/// at a fixed interval, and exists only while an object is watched.
/// </summary>
internal sealed class PollBackend(HostWatcher hw) : IWatchBackend
{
    private const int PollDutyFactor = 3;
    private readonly HostLock _mu = new();
    private readonly HashSet<WatchEntry> _entries = [];
    private ManualResetEventSlim? _stop;
    private readonly List<Thread> _threads = [];

    public bool HoldsPins => true;

    /// <summary>noSync: the poll backend does not follow names.</summary>
    public void Synced(WatchEntry e, Dictionary<string, NameStat> snap)
    {
    }

    public bool Idle
    {
        get
        {
            lock (_mu)
            {
                return _entries.Count == 0 && _threads.All(t => !t.IsAlive);
            }
        }
    }

    public Errno Add(WatchEntry e)
    {
        long interval = hw.PollInterval();
        lock (_mu)
        {
            _entries.Add(e);
            if (_stop is null)
            {
                _stop = new ManualResetEventSlim(false);
                ManualResetEventSlim stop = _stop;
                var t = new Thread(() => Run(stop, interval)) { IsBackground = true, Name = "hostfs-watch" };
                _threads.Add(t);
                t.Start();
            }
        }
        return Errno.NOERRNO;
    }

    public void Remove(WatchEntry e)
    {
        lock (_mu)
        {
            _entries.Remove(e);
            if (_entries.Count == 0 && _stop is not null)
            {
                _stop.Set();
                _stop = null;
            }
        }
    }

    private void Run(ManualResetEventSlim stop, long interval)
    {
        long wait = interval;
        while (!stop.Wait(TimeSpan.FromTicks(Math.Max(1, wait / 100))))
        {
            List<WatchEntry> list;
            lock (_mu)
            {
                list = [.. _entries];
            }
            list.Sort((x, y) => x.Seq.CompareTo(y.Seq));
            long start = System.Diagnostics.Stopwatch.GetTimestamp();
            foreach (WatchEntry e in list)
            {
                if (stop.IsSet)
                {
                    return;
                }
                e.Rescan();
            }
            long pass = (long)System.Diagnostics.Stopwatch.GetElapsedTime(start).TotalNanoseconds;
            Interlocked.Increment(ref _passes);
            wait = Math.Max(interval, PollDutyFactor * pass);
        }
    }

    // The number of completed scan passes. Tests wait on it, because a long
    // pass stretches the wait before the next one beyond a fixed sleep.
    private long _passes;

    internal long PassesForTest => Interlocked.Read(ref _passes);

    public void Close()
    {
        List<Thread> threads;
        lock (_mu)
        {
            _stop?.Set();
            _stop = null;
            _entries.Clear();
            threads = [.. _threads];
            _threads.Clear();
        }
        foreach (Thread t in threads)
        {
            if (t != Thread.CurrentThread)
            {
                t.Join();
            }
        }
    }
}

/// <summary>The host watches of one Workspace (Go: hostWatcher).</summary>
internal sealed class HostWatcher
{
    /// <summary>defaultPollInterval: 200 ms.</summary>
    public const long DefaultPollInterval = 200_000_000;
    private const uint CookieBase = 1u << 31;

    public readonly HostLock Mu = new();
    public readonly Dictionary<Inode, WatchEntry> Entries = [];
    public readonly HashSet<WatchEntry> Dirs = [];
    public int Limit;
    public long Interval;
    public IWatchBackend? Backend;
    public bool Closed;
    private ulong _seq;
    public bool Warned;
    public int Budgeted;
    public int Active;
    private uint _cookie;
    public long Delivered;
    public long Rejected;
    private readonly List<Thread> _teardown = [];

    public int LimitLocked() => Limit == 0 ? ProcessWatches.MaxWatchedDentries : Limit;

    public long PollInterval()
    {
        lock (Mu)
        {
            return Interval == 0 ? DefaultPollInterval : Interval;
        }
    }

    public uint NextCookie() => CookieBase | (Interlocked.Increment(ref _cookie) & ~CookieBase);

    public ulong NextSeqLocked() => ++_seq;

    /// <summary>rescanAll: scans every watched object once, in the order of registration.</summary>
    public void RescanAll()
    {
        List<WatchEntry> list;
        lock (Mu)
        {
            list = [.. Entries.Values];
        }
        list.Sort((x, y) => x.Seq.CompareTo(y.Seq));
        foreach (WatchEntry e in list)
        {
            e.Rescan();
        }
    }

    /// <summary>remove: ends the watch of e; reports whether this call ended it.</summary>
    public bool Remove(WatchEntry e)
    {
        IWatchBackend? be;
        IWatchBackend? unused = null;
        lock (Mu)
        {
            if (!Entries.TryGetValue(e.Ino, out WatchEntry? cur) || !ReferenceEquals(cur, e))
            {
                return false;
            }
            Entries.Remove(e.Ino);
            Dirs.Remove(e);
            Budgeted--;
            ProcessWatches.Release(1);
            Volatile.Write(ref Active, Entries.Count);
            be = Backend;
            if (Entries.Count == 0)
            {
                unused = be;
                Backend = null;
            }
        }
        e.Dead = true;
        be?.Remove(e);
        e.Release();
        if (unused is not null)
        {
            var t = new Thread(unused.Close) { IsBackground = true };
            lock (Mu)
            {
                _teardown.Add(t);
            }
            t.Start();
        }
        return true;
    }

    public void WaitTeardown()
    {
        List<Thread> ts;
        lock (Mu)
        {
            ts = [.. _teardown];
            _teardown.Clear();
        }
        foreach (Thread t in ts)
        {
            t.Join();
        }
    }
}

public sealed partial class Workspace
{
    internal readonly HostWatcher Watch = new();

    // OpenWorkspace caches the budget before lockdown, because the Linux filter forbids getrlimit afterwards.
    private void InitWatchLimit()
    {
        long cached = Volatile.Read(ref ProcessWatches.Limit);
        if (cached > 0)
        {
            Watch.Limit = (int)cached;
            return;
        }
        Watch.Limit = ProcessWatches.HostWatchLimit();
        Volatile.Write(ref ProcessWatches.Limit, Watch.Limit);
    }

    /// <summary>WarmWatchLimit: caches the watch budget before lockdown (Go: WarmWatchLimit).</summary>
    public static void WarmWatchLimit()
    {
        if (Volatile.Read(ref ProcessWatches.Limit) <= 0)
        {
            Volatile.Write(ref ProcessWatches.Limit, ProcessWatches.HostWatchLimit());
        }
    }

    /// <summary>refreshNameCache: drops the name snapshot of dir after a scan found a host change.</summary>
    internal void RefreshNameCache(string dir)
    {
        if (!TracksDirNames())
        {
            return;
        }
        lock (_nameMu)
        {
            _nameCache.Remove(dir);
        }
    }

    /// <summary>watchDentry: attaches a host watch to the object of d unless one exists.</summary>
    internal Errno WatchDentry(HostfsDentry d)
    {
        Inode ino = d.Inode;
        if (ino.IsVirtual() || (ino.Kind != HostKind.Dir && ino.Kind != HostKind.Regular))
        {
            return Errno.NOERRNO;
        }
        HostWatcher hw = Watch;
        WatchEntry e;
        IWatchBackend be;
        lock (hw.Mu)
        {
            if (hw.Closed || hw.Entries.ContainsKey(ino))
            {
                return Errno.NOERRNO;
            }
            if (hw.Entries.Count >= hw.LimitLocked())
            {
                hw.Rejected++;
                return Errno.ENOSPC;
            }
            if (hw.Backend is null)
            {
                Errno berr = NewWatchBackend(hw, out IWatchBackend? created);
                if (berr != Errno.NOERRNO)
                {
                    return berr;
                }
                hw.Backend = created;
            }
            be = hw.Backend!;
            if (!ProcessWatches.Acquire())
            {
                hw.Rejected++;
                return Errno.ENOSPC;
            }
            hw.Budgeted++;
            e = new WatchEntry(hw, this, ino, d, ino.Kind == HostKind.Dir, hw.NextSeqLocked());
            hw.Entries[ino] = e;
            if (e.IsDir)
            {
                hw.Dirs.Add(e);
            }
            Volatile.Write(ref hw.Active, hw.Entries.Count);
        }
        Errno err;
        lock (e.ScanMu)
        {
            err = e.Attach(be);
        }
        if (err != Errno.NOERRNO)
        {
            hw.Remove(e);
        }
        return err;
    }

    /// <summary>unwatchDentry: releases the host watch of d when no guest watch remains.</summary>
    internal void UnwatchDentry(HostfsDentry d)
    {
        WatchEntry? e;
        lock (Watch.Mu)
        {
            e = Watch.Entries.GetValueOrDefault(d.Inode);
        }
        if (e is null || d.Inode.Watches.Size() != 0)
        {
            return;
        }
        Watch.Remove(e);
    }

    /// <summary>
    /// watchForget: ends the host watch of an inode that no dentry names. A
    /// removed object reports IN_DELETE_SELF and IN_IGNORED. Callers hold fs.Mu.
    /// </summary>
    internal void WatchForget(Inode ino)
    {
        if (Volatile.Read(ref Watch.Active) == 0)
        {
            return;
        }
        WatchEntry? e;
        lock (Watch.Mu)
        {
            e = Watch.Entries.GetValueOrDefault(ino);
        }
        if (e is null)
        {
            return;
        }
        Errno err = e.StatSelf(out _, out bool exists);
        bool removed = Watch.Remove(e);
        if (removed && err == Errno.NOERRNO && !exists)
        {
            ino.InvalidateMeta();
            ino.Watches.HandleDeletion(Context.Background());
        }
    }

    /// <summary>watchNoteName: a guest mutation changed the name of the directory dir.</summary>
    internal void WatchNoteName(string dir, string name)
    {
        if (Volatile.Read(ref Watch.Active) == 0)
        {
            return;
        }
        lock (Watch.Mu)
        {
            foreach (WatchEntry e in Watch.Dirs)
            {
                if (e.D.Path() != dir)
                {
                    continue;
                }
                lock (e.Mu)
                {
                    e.Gen++;
                    (e.Touched ??= new HashSet<string>(StringComparer.Ordinal)).Add(name);
                }
            }
        }
    }

    /// <summary>watchNoteName of the parent and the name of rel.</summary>
    internal void WatchNoteRel(string rel)
    {
        if (Volatile.Read(ref Watch.Active) == 0 || rel == ".")
        {
            return;
        }
        (string parent, string name) = SplitParent(rel);
        WatchNoteName(parent, name);
    }

    /// <summary>watchNoteInode: a guest mutation changed the link count, the name, or the times of ino.</summary>
    internal void WatchNoteInode(Inode ino)
    {
        if (Volatile.Read(ref Watch.Active) == 0)
        {
            return;
        }
        lock (Watch.Mu)
        {
            if (Watch.Entries.GetValueOrDefault(ino) is { } e)
            {
                lock (e.Mu)
                {
                    e.Gen++;
                    e.SelfTouched = true;
                }
            }
        }
    }

    /// <summary>watchShutdown: ends every host watch and stops the backend.</summary>
    private void WatchShutdown()
    {
        HostWatcher hw = Watch;
        List<WatchEntry> list;
        IWatchBackend? be;
        lock (hw.Mu)
        {
            hw.Closed = true;
            list = [.. hw.Entries.Values];
            hw.Entries.Clear();
            hw.Dirs.Clear();
            ProcessWatches.Release(hw.Budgeted);
            hw.Budgeted = 0;
            Volatile.Write(ref hw.Active, 0);
            be = hw.Backend;
            hw.Backend = null;
        }
        foreach (WatchEntry e in list)
        {
            e.Dead = true;
        }
        be?.Close();
        hw.WaitTeardown();
        foreach (WatchEntry e in list)
        {
            lock (e.ScanMu)
            {
                e.ReleaseLocked();
            }
        }
    }

    /// <summary>
    /// newWatchBackend: the ReadDirectoryChangesW backend on Windows, the
    /// kqueue backend on macOS, and the revalidator elsewhere (watcher_other.go).
    /// </summary>
    private static Errno NewWatchBackend(HostWatcher hw, out IWatchBackend? be)
    {
        if (OperatingSystem.IsWindows())
        {
            Errno err = WinWatchBackend.New(hw, out WinWatchBackend? win);
            be = win;
            return err;
        }
        if (OperatingSystem.IsMacOS())
        {
            Errno err = KqBackend.New(hw, DarwinKqHost.Instance, out KqBackend? kq);
            be = kq;
            return err;
        }
        be = new PollBackend(hw);
        return Errno.NOERRNO;
    }

    /// <summary>
    /// watchQuiesce: releases the host handles that would block a rename or a
    /// removal of the directory rel. Windows refuses to rename a directory
    /// with an open handle below it; Unix backends do not implement it.
    /// </summary>
    internal void WatchQuiesce(string rel)
    {
        if (Volatile.Read(ref Watch.Active) == 0)
        {
            return;
        }
        IWatchBackend? be;
        lock (Watch.Mu)
        {
            be = Watch.Backend;
        }
        (be as IWatchQuiescer)?.Quiesce(rel);
    }

    /// <summary>logWatchRefusal: logs the first watch that gets no host events.</summary>
    internal void LogWatchRefusal(HostfsDentry d, Errno err)
    {
        bool first;
        lock (Watch.Mu)
        {
            first = !Watch.Warned;
            Watch.Warned = true;
        }
        if (first)
        {
            Gvx.Log.Warningf($"hostfs: a guest watch on {d.Path()} gets no events from host changes: {err}");
        }
    }
}
