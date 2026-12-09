// Port of pkg/rungvx/mount_watch.go, mount_watch_unix.go,
// mount_watch_linux.go, mount_watch_darwin.go, and mount_watch_other.go:
// the polling watcher behind rpcfs inotify watches of mount serve.

using Gvx.GvxControl;

namespace Gvx.Rungvx;

/// <summary>hostWatchStat.</summary>
internal readonly record struct HostWatchStat(ulong Dev, ulong Ino, bool IsDir, uint Mode, long Size, long MtimeNs, long CtimeNs)
{
    /// <summary>hostWatchStatFromFileInfo; hosts without inode numbers report the mtime as ctime.</summary>
    public static HostWatchStat From(HostStat fi) =>
        new(fi.Dev, fi.Ino, fi.IsDir, Rungvx.OsModeToLinuxMode("linux", fi), fi.Size, fi.MtimeNs, OperatingSystem.IsWindows() ? fi.MtimeNs : fi.CtimeNs);

    public bool SameFile(HostWatchStat o) => IsDir == o.IsDir && (Ino == 0 || o.Ino == 0 || (Dev == o.Dev && Ino == o.Ino));

    public bool ContentChanged(HostWatchStat o) => Size != o.Size || MtimeNs != o.MtimeNs;

    public bool AttribChanged(HostWatchStat o) => Mode != o.Mode || (CtimeNs != o.CtimeNs && MtimeNs == o.MtimeNs);
}

/// <summary>hostWatchSnapshot.</summary>
internal sealed record HostWatchSnapshot(bool Exists, bool IsDir, HostWatchStat Self, Dictionary<string, HostWatchStat>? Entries);

/// <summary>hostWatchTarget.</summary>
internal sealed class HostWatchTarget(string rel, string hostRel)
{
    public readonly string Rel = rel;
    public readonly string HostRel = hostRel;
    public readonly object ScanMu = new();
    public bool Exists;
    public bool IsDir;
    public HostWatchStat Self;
    public Dictionary<string, HostWatchStat>? Entries;
    public int InFlight;
    public ulong MutGen;
}

/// <summary>rpcfsHostWatcher: polls watched paths and reports inotify-style events.</summary>
internal sealed class RpcfsHostWatcher : IDisposable
{
    /// <summary>defaultRPCFSWatchInterval in nanoseconds.</summary>
    public const long DefaultInterval = 100_000_000;

    /// <summary>defaultRPCFSMaxWatches.</summary>
    public const int DefaultMaxWatches = 4096;

    private const uint CookieBase = 1u << 31;

    private readonly HostRoot _root;
    private readonly bool _singleFile;
    private readonly string _leafName;
    private readonly long _interval;
    private readonly int _maxWatches;
    private readonly Action<RPCFSNotifyEvent>? _onNotify;
    private readonly object _opMu = new();
    private readonly object _mu = new();
    private readonly Dictionary<string, HostWatchTarget> _watches = [];
    private CancellationTokenSource? _stop;
    private Thread? _poller;
    private readonly List<Thread> _pollers = [];
    private bool _closed;
    private uint _cookie;

    public RpcfsHostWatcher(HostRoot root, bool singleFile, string leafName, long interval, int maxWatches, Action<RPCFSNotifyEvent>? onNotify)
    {
        _root = root;
        _singleFile = singleFile;
        _leafName = leafName;
        _interval = interval <= 0 ? DefaultInterval : interval;
        _maxWatches = maxWatches <= 0 ? DefaultMaxWatches : maxWatches;
        _onNotify = onNotify;
    }

    private uint NextCookie() => CookieBase | (Interlocked.Increment(ref _cookie) & ~CookieBase);

    private (string HostRel, int Errno) ResolveHostRel(string rel) =>
        !_singleFile ? (rel, 0) : rel != "." ? ("", LinuxWire.ENOTDIR) : (_leafName, 0);

    private HostWatchSnapshot CaptureSnapshot(string hostRel)
    {
        HostStat fi;
        try
        {
            fi = _root.Lstat(hostRel);
        }
        catch (IOException e) when (IsNotExist(e))
        {
            return new HostWatchSnapshot(false, false, default, null);
        }
        var self = HostWatchStat.From(fi);
        if (_singleFile || !fi.IsDir)
        {
            return new HostWatchSnapshot(true, fi.IsDir, self, null);
        }
        List<string> names;
        try
        {
            names = _root.ReadDirNames(hostRel);
        }
        catch (IOException e) when (IsNotExist(e))
        {
            return new HostWatchSnapshot(false, false, default, null);
        }
        var entries = new Dictionary<string, HostWatchStat>(names.Count);
        foreach (string name in names)
        {
            string childRel = hostRel != "." ? hostRel + "/" + name : name;
            try
            {
                entries[name] = HostWatchStat.From(_root.Lstat(childRel));
            }
            catch (IOException)
            {
            }
        }
        return new HostWatchSnapshot(true, true, self, entries);
    }

    private static bool IsNotExist(IOException e) => HostErrors.HostErrorToLinuxErrno(e) == LinuxWire.ENOENT;

    /// <summary>Add starts watching rel; returns a Linux errno.</summary>
    public int Add(string rel)
    {
        (string hostRel, int errno) = ResolveHostRel(rel);
        if (errno != 0)
        {
            return errno;
        }
        lock (_opMu)
        {
            lock (_mu)
            {
                if (_closed)
                {
                    return LinuxWire.EIO;
                }
                if (_watches.ContainsKey(rel))
                {
                    return 0;
                }
                if (_watches.Count >= _maxWatches)
                {
                    return LinuxWire.ENOSPC;
                }
            }
            HostWatchSnapshot snap;
            try
            {
                snap = CaptureSnapshot(hostRel);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                return HostErrors.HostErrorToLinuxErrno(e);
            }
            if (!snap.Exists)
            {
                return LinuxWire.ENOENT;
            }
            var target = new HostWatchTarget(rel, hostRel) { Exists = true, IsDir = snap.IsDir, Self = snap.Self, Entries = snap.Entries };
            lock (_mu)
            {
                if (_closed)
                {
                    return LinuxWire.EIO;
                }
                if (_watches.ContainsKey(rel))
                {
                    return 0;
                }
                if (_watches.Count >= _maxWatches)
                {
                    return LinuxWire.ENOSPC;
                }
                _watches[rel] = target;
                if (_stop is null)
                {
                    var stop = new CancellationTokenSource();
                    _stop = stop;
                    _poller = new Thread(() => PollLoop(stop.Token)) { IsBackground = true, Name = "rpcfs-watch" };
                    _pollers.Add(_poller);
                    _poller.Start();
                }
            }
            return 0;
        }
    }

    /// <summary>Remove stops watching rel.</summary>
    public void Remove(string rel)
    {
        lock (_opMu)
        {
            lock (_mu)
            {
                _watches.Remove(rel);
                if (_watches.Count == 0 && _stop is not null)
                {
                    _stop.Cancel();
                    _stop = null;
                }
            }
        }
    }

    /// <summary>Close stops the poller and drops every watch.</summary>
    public void Close()
    {
        List<Thread> pollers;
        lock (_mu)
        {
            _closed = true;
            _stop?.Cancel();
            _stop = null;
            _watches.Clear();
            pollers = [.. _pollers];
            _pollers.Clear();
        }
        foreach (Thread t in pollers)
        {
            if (t != Thread.CurrentThread)
            {
                t.Join();
            }
        }
    }

    public void Dispose() => Close();

    /// <summary>affectedWatchPaths.</summary>
    internal static List<string> AffectedWatchPaths(bool singleFile, string[] rels)
    {
        if (singleFile)
        {
            return ["."];
        }
        var seen = new HashSet<string>();
        var outp = new List<string>();
        void Add(string p)
        {
            if (p.Length == 0)
            {
                p = ".";
            }
            if (seen.Add(p))
            {
                outp.Add(p);
            }
        }
        foreach (string r in rels)
        {
            if (r.Length == 0)
            {
                continue;
            }
            Add(r);
            if (r != ".")
            {
                string dir = GoPath.Dir(r);
                Add(dir is "" or "/" ? "." : dir);
            }
        }
        return outp;
    }

    /// <summary>BeginMutation holds off polling of the targets a mutation affects.</summary>
    public List<HostWatchTarget>? BeginMutation(params string[] rels)
    {
        List<string> paths = AffectedWatchPaths(_singleFile, rels);
        lock (_mu)
        {
            if (_closed || _watches.Count == 0)
            {
                return null;
            }
            List<HostWatchTarget>? affected = null;
            foreach (string p in paths)
            {
                if (_watches.TryGetValue(p, out HostWatchTarget? t))
                {
                    t.InFlight++;
                    t.MutGen++;
                    (affected ??= []).Add(t);
                }
            }
            return affected;
        }
    }

    /// <summary>EndMutation re-snapshots the targets so the guest's own change raises no event.</summary>
    public void EndMutation(List<HostWatchTarget>? targets)
    {
        if (targets is null)
        {
            return;
        }
        foreach (HostWatchTarget t in targets)
        {
            lock (t.ScanMu)
            {
                try
                {
                    HostWatchSnapshot snap = CaptureSnapshot(t.HostRel);
                    t.Exists = snap.Exists;
                    t.IsDir = snap.IsDir;
                    t.Self = snap.Self;
                    t.Entries = snap.Entries;
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                }
            }
            lock (_mu)
            {
                if (t.InFlight > 0)
                {
                    t.InFlight--;
                }
                t.MutGen++;
            }
        }
    }

    private void PollLoop(CancellationToken stop)
    {
        long delay = _interval;
        while (true)
        {
            if (stop.WaitHandle.WaitOne(TimeSpan.FromTicks(delay / 100)))
            {
                return;
            }
            long start = System.Diagnostics.Stopwatch.GetTimestamp();
            ScanAll(stop);
            long elapsed = (long)System.Diagnostics.Stopwatch.GetElapsedTime(start).Ticks * 100;
            delay = Math.Max(_interval, elapsed * 2);
        }
    }

    /// <summary>scanAll: one poll of every watch, in Go's map order (here: insertion order).</summary>
    internal void ScanAll(CancellationToken stop)
    {
        List<HostWatchTarget> list;
        lock (_mu)
        {
            list = [.. _watches.Values];
        }
        foreach (HostWatchTarget t in list)
        {
            if (stop.IsCancellationRequested)
            {
                return;
            }
            ScanTarget(t);
        }
    }

    private void ScanTarget(HostWatchTarget t)
    {
        List<RPCFSNotifyEvent> events;
        lock (t.ScanMu)
        {
            ulong genBefore;
            lock (_mu)
            {
                if (_closed || t.InFlight > 0 || !_watches.TryGetValue(t.Rel, out HostWatchTarget? cur) || cur != t)
                {
                    return;
                }
                genBefore = t.MutGen;
            }
            HostWatchSnapshot snap;
            try
            {
                snap = CaptureSnapshot(t.HostRel);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                return;
            }
            lock (_mu)
            {
                if (_closed || t.InFlight > 0 || t.MutGen != genBefore || !_watches.TryGetValue(t.Rel, out HostWatchTarget? cur) || cur != t)
                {
                    return;
                }
            }
            events = DiffTarget(t, snap);
            t.Exists = snap.Exists;
            t.IsDir = snap.IsDir;
            t.Self = snap.Self;
            t.Entries = snap.Entries;
        }
        if (_onNotify is null)
        {
            return;
        }
        foreach (RPCFSNotifyEvent ev in events)
        {
            _onNotify(ev);
        }
    }

    private List<RPCFSNotifyEvent> DiffTarget(HostWatchTarget t, HostWatchSnapshot cur)
    {
        if (!t.Exists)
        {
            return !cur.Exists ? [] : [new RPCFSNotifyEvent { Path = t.Rel, Mask = cur.IsDir ? LinuxWire.InAttrib | LinuxWire.InIsDir : LinuxWire.InModify }];
        }
        if (!cur.Exists)
        {
            return [new RPCFSNotifyEvent { Path = t.Rel, Mask = LinuxWire.InDeleteSelf }];
        }
        if (!t.IsDir)
        {
            if (!t.Self.SameFile(cur.Self) || t.Self.ContentChanged(cur.Self))
            {
                return [new RPCFSNotifyEvent { Path = t.Rel, Mask = LinuxWire.InModify }];
            }
            return t.Self.AttribChanged(cur.Self) ? [new RPCFSNotifyEvent { Path = t.Rel, Mask = LinuxWire.InAttrib }] : [];
        }
        return DiffDir(t.Rel, t.Entries ?? [], cur.Entries ?? []);
    }

    private readonly record struct Moved(string Name, HostWatchStat St, bool Replaced);

    /// <summary>diffDir: deletes, creates, moves (paired by inode), and edits of one directory.</summary>
    internal List<RPCFSNotifyEvent> DiffDir(string rel, Dictionary<string, HostWatchStat> oldEntries, Dictionary<string, HostWatchStat> curEntries)
    {
        var names = new List<string>(oldEntries.Keys);
        foreach (string n in curEntries.Keys)
        {
            if (!oldEntries.ContainsKey(n))
            {
                names.Add(n);
            }
        }
        names.Sort(string.CompareOrdinal);
        var gone = new List<Moved>();
        var came = new List<Moved>();
        var edits = new List<RPCFSNotifyEvent>();
        foreach (string n in names)
        {
            bool inOld = oldEntries.TryGetValue(n, out HostWatchStat o);
            bool inCur = curEntries.TryGetValue(n, out HostWatchStat c);
            if (inOld && !inCur)
            {
                gone.Add(new Moved(n, o, false));
            }
            else if (!inOld && inCur)
            {
                came.Add(new Moved(n, c, false));
            }
            else if (!o.SameFile(c))
            {
                gone.Add(new Moved(n, o, true));
                came.Add(new Moved(n, c, true));
            }
            else if (c.IsDir)
            {
                if (o.AttribChanged(c))
                {
                    edits.Add(new RPCFSNotifyEvent { Path = rel, Name = n, Mask = LinuxWire.InAttrib | LinuxWire.InIsDir });
                }
            }
            else if (o.ContentChanged(c))
            {
                edits.Add(new RPCFSNotifyEvent { Path = rel, Name = n, Mask = LinuxWire.InModify });
            }
            else if (o.AttribChanged(c))
            {
                edits.Add(new RPCFSNotifyEvent { Path = rel, Name = n, Mask = LinuxWire.InAttrib });
            }
        }
        uint[] fromCookie = new uint[gone.Count];
        uint[] toCookie = new uint[came.Count];
        var replacedByMove = new HashSet<string>();
        for (int ai = 0; ai < came.Count; ai++)
        {
            Moved a = came[ai];
            if (a.St.Ino == 0)
            {
                continue;
            }
            for (int gi = 0; gi < gone.Count; gi++)
            {
                Moved g = gone[gi];
                if (fromCookie[gi] != 0 || g.Name == a.Name || !g.St.SameFile(a.St) || g.St.Size != a.St.Size || g.St.MtimeNs != a.St.MtimeNs)
                {
                    continue;
                }
                uint cookie = NextCookie();
                fromCookie[gi] = cookie;
                toCookie[ai] = cookie;
                if (a.Replaced)
                {
                    replacedByMove.Add(a.Name);
                }
                break;
            }
        }
        var outp = new List<RPCFSNotifyEvent>(gone.Count + came.Count + edits.Count);
        for (int gi = 0; gi < gone.Count; gi++)
        {
            if (fromCookie[gi] == 0)
            {
                continue;
            }
            Moved g = gone[gi];
            uint dirBit = g.St.IsDir ? LinuxWire.InIsDir : 0;
            outp.Add(new RPCFSNotifyEvent { Path = rel, Name = g.Name, Mask = LinuxWire.InMovedFrom | dirBit, Cookie = fromCookie[gi] });
            for (int ai = 0; ai < came.Count; ai++)
            {
                if (toCookie[ai] == fromCookie[gi])
                {
                    outp.Add(new RPCFSNotifyEvent { Path = rel, Name = came[ai].Name, Mask = LinuxWire.InMovedTo | dirBit, Cookie = toCookie[ai] });
                    break;
                }
            }
        }
        for (int gi = 0; gi < gone.Count; gi++)
        {
            Moved g = gone[gi];
            if (fromCookie[gi] != 0 || (g.Replaced && replacedByMove.Contains(g.Name)))
            {
                continue;
            }
            outp.Add(new RPCFSNotifyEvent { Path = rel, Name = g.Name, Mask = LinuxWire.InDelete | (g.St.IsDir ? LinuxWire.InIsDir : 0) });
        }
        for (int ai = 0; ai < came.Count; ai++)
        {
            if (toCookie[ai] != 0)
            {
                continue;
            }
            outp.Add(new RPCFSNotifyEvent { Path = rel, Name = came[ai].Name, Mask = LinuxWire.InCreate | (came[ai].St.IsDir ? LinuxWire.InIsDir : 0) });
        }
        outp.AddRange(edits);
        return outp;
    }
}
