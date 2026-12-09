// Port of pkg/sentry/fsimpl/hostfs/watcher_darwin.go: the macOS watcher
// backend. It registers EVFILT_VNODE filters on descriptors that it opens
// with O_EVTONLY below the pinned directory descriptors. It uses no FSEvents:
// that service needs Mach IPC, which the Seatbelt profile of hostlockdown
// denies.
//
// A directory vnode reports NOTE_WRITE when an entry appears, vanishes, or
// moves, and nothing when the content of an entry changes. The backend
// therefore also registers each regular file of a watched directory, so a
// host write to such a file reaches the guest at once. The kqueue tells only
// which entry to scan; the scan finds the names and sends the events.
//
// The registrations are bounded: KqueueMaxChildren for one directory and
// KqueueMaxRegistrations for the workspace. An entry that the bounds leave
// out falls back to the timer of the poll backend, which the thread runs
// through the timeout of kevent.
//
// The host calls go through IKqHost, so tests/golden/hostfskqueue replays the
// bookkeeping on any host with a scripted kernel.

using System.Buffers.Binary;
using System.Diagnostics;
using Gvx.Errors;
using Gvx.Interop;
using HostLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>The kqueue calls of the backend (Go: the internal/xsys/unix calls of watcher_darwin.go).</summary>
internal interface IKqHost
{
    /// <summary>kqueue(2) with close-on-exec set.</summary>
    Errno Kqueue(out int kq);

    /// <summary>kevent(2) once; a negative timeout waits without a bound.</summary>
    Errno Kevent(int kq, ReadOnlySpan<KeventT> changes, Span<KeventT> events, long timeoutNs, out int n);

    /// <summary>openatRetry below a directory descriptor.</summary>
    Errno Openat(int dirfd, string name, int flags, out int fd);

    /// <summary>fstat(2): the raw device, inode, size, and modification time in nanoseconds.</summary>
    Errno Fstat(int fd, out int dev, out ulong ino, out long size, out long mtime);

    /// <summary>Closes a descriptor that the backend opened with Openat.</summary>
    void Close(int fd);

    /// <summary>Closes the descriptor of a watched file (Go: os.File.Close).</summary>
    void CloseFile(int fd);
}

/// <summary>A watched object as the kqueue backend sees it (Go: the fields of watchEntry it reads).</summary>
internal interface IKqWatched
{
    bool IsDir { get; }

    bool IsDead { get; }

    ulong Seq { get; }

    /// <summary>The descriptor of the pinned directory, or -1 without a pin.</summary>
    int PinHandle { get; }

    /// <summary>The identity of the watched object (Go: e.ino.id).</summary>
    HostID SelfId { get; }

    /// <summary>The state of the backend for the entry (Go: backendData).</summary>
    object? KqData { get; set; }

    /// <summary>Opens a watched regular file for reading (Go: selfNames, lookupIn, openRegularWithAttr).</summary>
    Errno OpenSelfFile(out int fd);

    void ScheduleRetry();

    void Rescan();
}

/// <summary>The libSystem calls of the backend.</summary>
[System.Runtime.Versioning.SupportedOSPlatform("macos")]
internal sealed class DarwinKqHost : IKqHost
{
    public static readonly DarwinKqHost Instance = new();

    public Errno Kqueue(out int kq)
    {
        kq = DarwinKqueue.Kqueue();
        if (kq < 0)
        {
            return HostSys.Err(kq);
        }
        // unix.CloseOnExec.
        _ = Posix.Fcntl(kq, DarwinLayout.F_SETFD, DarwinLayout.FD_CLOEXEC);
        return Errno.NOERRNO;
    }

    public Errno Kevent(int kq, ReadOnlySpan<KeventT> changes, Span<KeventT> events, long timeoutNs, out int n)
    {
        int r = DarwinKqueue.Kevent(kq, changes, events, timeoutNs);
        n = Math.Max(r, 0);
        return HostSys.Err(r);
    }

    public Errno Openat(int dirfd, string name, int flags, out int fd)
    {
        byte[] n = HostRoot.CName(name);
        int r;
        do
        {
            r = Posix.Openat(dirfd, n, flags, 0);
        }
        while (r == -(int)Errno.EINTR);
        fd = r;
        return HostSys.Err(r);
    }

    public Errno Fstat(int fd, out int dev, out ulong ino, out long size, out long mtime)
    {
        Span<byte> st = stackalloc byte[DarwinLayout.StatBytes];
        int r = DarwinFs.Fstat(fd, st);
        if (r < 0)
        {
            (dev, ino, size, mtime) = (0, 0, 0, 0);
            return HostSys.Err(r);
        }
        dev = BinaryPrimitives.ReadInt32LittleEndian(st[DarwinLayout.StatDev..]);
        ino = BinaryPrimitives.ReadUInt64LittleEndian(st[DarwinLayout.StatIno..]);
        size = BinaryPrimitives.ReadInt64LittleEndian(st[DarwinLayout.StatSize..]);
        mtime = BinaryPrimitives.ReadInt64LittleEndian(st[DarwinLayout.StatMtim..]) * 1_000_000_000L +
            BinaryPrimitives.ReadInt64LittleEndian(st[(DarwinLayout.StatMtim + 8)..]);
        return Errno.NOERRNO;
    }

    public void Close(int fd) => Posix.Close(fd);

    public void CloseFile(int fd) => Posix.Close(fd);
}

/// <summary>The kqueue backend (Go: kqBackend).</summary>
internal sealed class KqBackend : IWatchBackend
{
    /// <summary>kqueueMaxChildren bounds the file registrations of one directory.</summary>
    public const int KqueueMaxChildren = 256;

    /// <summary>kqueueMaxRegistrations bounds the descriptors that the backend holds.</summary>
    public const int KqueueMaxRegistrations = 4096;

    /// <summary>watchBackendDescriptors: the descriptors besides the pinned handles.</summary>
    public const int WatchBackendDescriptors = KqueueMaxRegistrations;

    /// <summary>vnodeNotes: the vnode changes that wake a scan.</summary>
    public const uint VnodeNotes = DarwinLayout.NOTE_WRITE | DarwinLayout.NOTE_EXTEND | DarwinLayout.NOTE_ATTRIB |
        DarwinLayout.NOTE_DELETE | DarwinLayout.NOTE_RENAME | DarwinLayout.NOTE_LINK | DarwinLayout.NOTE_REVOKE;

    /// <summary>wakeIdent identifies the user event that stops the thread.</summary>
    public const ulong WakeIdent = 1;

    private const int PollDutyFactor = 3;

    /// <summary>One descriptor that the kqueue watches (Go: kqReg).</summary>
    internal sealed class KqReg(int fd, IKqWatched e, bool file, string name, HostID id)
    {
        public readonly int Fd = fd;
        public readonly IKqWatched E = e;

        // File: the descriptor belongs to a watched file opened through the workspace.
        public readonly bool File = file;
        public readonly string Name = name;
        public readonly HostID Id = id;
    }

    /// <summary>The part of the backend that belongs to one entry (Go: kqState).</summary>
    internal sealed class KqState
    {
        public KqReg? Self;
        public readonly Dictionary<string, KqReg> Children = new(StringComparer.Ordinal);
    }

    private readonly IKqHost _host;
    private readonly Func<long> _pollInterval;
    private readonly int _kq;
    private Thread? _thread;

    private readonly HostLock _mu = new();
    private Dictionary<int, KqReg> _regs = [];
    private bool _closed;

    // The entries that the timer must scan, because a bound or a failed open
    // left them without a complete registration.
    private readonly HashSet<IKqWatched> _fallback = [];

    internal KqBackend(IKqHost host, int kq, Func<long> pollInterval)
    {
        _host = host;
        _kq = kq;
        _pollInterval = pollInterval;
    }

    /// <summary>Go: newWatchBackend. Creates the kqueue, registers the wake event, and starts the thread.</summary>
    public static Errno New(HostWatcher hw, IKqHost host, out KqBackend? be)
    {
        be = null;
        Errno err = host.Kqueue(out int kq);
        if (err != Errno.NOERRNO)
        {
            Gvx.Log.Warningf($"hostfs: create kqueue: {err}");
            return err;
        }
        KeventT wake = new() { Ident = WakeIdent, Filter = DarwinLayout.EVFILT_USER, Flags = DarwinLayout.EV_ADD | DarwinLayout.EV_CLEAR };
        err = Kevent(host, kq, [wake], [], -1, out _);
        if (err != Errno.NOERRNO)
        {
            host.Close(kq);
            Gvx.Log.Warningf($"hostfs: register kqueue wake event: {err}");
            return err;
        }
        be = new KqBackend(host, kq, hw.PollInterval);
        be._thread = new Thread(be.Run) { IsBackground = true, Name = "hostfs-kqueue" };
        be._thread.Start();
        return Errno.NOERRNO;
    }

    // kevent calls kevent(2) and repeats it after a signal. A wait for events
    // returns no events after a signal, and the caller decides about a retry.
    private static Errno Kevent(IKqHost host, int kq, ReadOnlySpan<KeventT> changes, Span<KeventT> events, long timeoutNs, out int n)
    {
        while (true)
        {
            Errno err = host.Kevent(kq, changes, events, timeoutNs, out n);
            if (err != Errno.EINTR)
            {
                return err;
            }
            if (events.Length > 0)
            {
                n = 0;
                return Errno.NOERRNO;
            }
        }
    }

    public bool HoldsPins => true;

    // registerLocked adds the vnode filter for the descriptor. The caller holds _mu.
    private Errno RegisterLocked(KqReg r)
    {
        KeventT ev = new()
        {
            Ident = (ulong)r.Fd,
            Filter = DarwinLayout.EVFILT_VNODE,
            Flags = DarwinLayout.EV_ADD | DarwinLayout.EV_CLEAR | DarwinLayout.EV_ENABLE,
            Fflags = VnodeNotes,
        };
        Errno err = Kevent(_host, _kq, [ev], [], -1, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        _regs[r.Fd] = r;
        return Errno.NOERRNO;
    }

    private void CloseReg(KqReg r)
    {
        if (r.File)
        {
            _host.CloseFile(r.Fd);
            return;
        }
        _host.Close(r.Fd);
    }

    public Errno Add(WatchEntry e) => Add((IKqWatched)e);

    internal Errno Add(IKqWatched e)
    {
        var st = new KqState();
        Errno err = OpenSelf(e, out KqReg? reg);
        if (err != Errno.NOERRNO)
        {
            if (e.IsDir)
            {
                return err;
            }
            // A file that the process cannot open for reading gets the timer.
            lock (_mu)
            {
                _fallback.Add(e);
                e.KqData = st;
            }
            Wake();
            return Errno.NOERRNO;
        }
        lock (_mu)
        {
            if (_closed)
            {
                CloseReg(reg!);
                return HostfsErrors.ErrClosed;
            }
            err = RegisterLocked(reg!);
            if (err != Errno.NOERRNO)
            {
                CloseReg(reg!);
                return err;
            }
            st.Self = reg;
            e.KqData = st;
        }
        return Errno.NOERRNO;
    }

    // openSelf opens the descriptor that stands for the watched object.
    private Errno OpenSelf(IKqWatched e, out KqReg? reg)
    {
        reg = null;
        if (e.IsDir)
        {
            Errno err = _host.Openat(e.PinHandle, ".", DarwinLayout.O_EVTONLY | DarwinLayout.O_DIRECTORY | DarwinLayout.O_NOFOLLOW | DarwinLayout.O_CLOEXEC, out int fd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            reg = new KqReg(fd, e, false, "", e.SelfId);
            return Errno.NOERRNO;
        }
        Errno ferr = e.OpenSelfFile(out int ffd);
        if (ferr != Errno.NOERRNO)
        {
            return ferr;
        }
        reg = new KqReg(ffd, e, true, "", e.SelfId);
        return Errno.NOERRNO;
    }

    public void Remove(WatchEntry e) => Remove((IKqWatched)e);

    internal void Remove(IKqWatched e)
    {
        List<KqReg> drop = [];
        lock (_mu)
        {
            _fallback.Remove(e);
            if (e.KqData is KqState st)
            {
                if (st.Self is not null)
                {
                    drop.Add(st.Self);
                }
                drop.AddRange(st.Children.Values);
                e.KqData = null;
            }
            foreach (KqReg r in drop)
            {
                _regs.Remove(r.Fd);
            }
        }
        // Closing a descriptor removes its filters from the kqueue.
        foreach (KqReg r in drop)
        {
            CloseReg(r);
        }
    }

    public void Synced(WatchEntry e, Dictionary<string, NameStat> snap) => Synced((IKqWatched)e, snap);

    /// <summary>
    /// synced follows the regular files of a watched directory. A new file
    /// gets a registration; a vanished or replaced file loses it.
    /// </summary>
    internal void Synced(IKqWatched e, Dictionary<string, NameStat> snap)
    {
        if (!e.IsDir || e.IsDead || e.PinHandle < 0)
        {
            return;
        }
        int pin = e.PinHandle;
        List<KqReg> drop = [];
        bool complete = true, stale = false;
        lock (_mu)
        {
            if (e.KqData is not KqState st || _closed)
            {
                return;
            }
            List<string>? gone = null;
            foreach ((string name, KqReg r) in st.Children)
            {
                if (!WatchDiff.Visible(snap, name, out NameStat cur) || cur.Id != r.Id || cur.Kind != HostKind.Regular)
                {
                    drop.Add(r);
                    (gone ??= []).Add(name);
                    _regs.Remove(r.Fd);
                }
            }
            if (gone is not null)
            {
                foreach (string name in gone)
                {
                    st.Children.Remove(name);
                }
            }
            var names = new List<string>(snap.Count);
            foreach ((string name, NameStat cur) in snap)
            {
                if (cur.Hidden || cur.Kind != HostKind.Regular)
                {
                    continue;
                }
                names.Add(name);
            }
            names.Sort(StringComparer.Ordinal);
            foreach (string name in names)
            {
                if (st.Children.ContainsKey(name))
                {
                    continue;
                }
                if (st.Children.Count >= KqueueMaxChildren || _regs.Count >= KqueueMaxRegistrations)
                {
                    complete = false;
                    break;
                }
                NameStat cur = snap[name];
                Errno err = _host.Openat(pin, name, DarwinLayout.O_EVTONLY | DarwinLayout.O_NOFOLLOW | DarwinLayout.O_CLOEXEC, out int fd);
                if (err != Errno.NOERRNO)
                {
                    complete = false;
                    continue;
                }
                err = _host.Fstat(fd, out int dev, out ulong ino, out long size, out long mtime);
                // Go widens the int32 device of unix.Stat_t with its sign.
                if (err != Errno.NOERRNO || new HostID((ulong)(long)dev, ino) != cur.Id)
                {
                    _host.Close(fd);
                    complete = false;
                    continue;
                }
                var r = new KqReg(fd, e, false, name, cur.Id);
                if (RegisterLocked(r) != Errno.NOERRNO)
                {
                    _host.Close(fd);
                    complete = false;
                    continue;
                }
                st.Children[name] = r;
                // A write between the scan and the registration raised no event.
                if (size != cur.Size || mtime != cur.Mtime)
                {
                    stale = true;
                }
            }
            if (complete)
            {
                _fallback.Remove(e);
            }
            else
            {
                _fallback.Add(e);
            }
        }
        if (stale)
        {
            e.ScheduleRetry();
        }
        if (!complete)
        {
            Wake();
        }
        foreach (KqReg r in drop)
        {
            CloseReg(r);
        }
    }

    // wake interrupts the wait of the thread, so that it reads the fallback set again.
    private void Wake()
    {
        KeventT trigger = new() { Ident = WakeIdent, Filter = DarwinLayout.EVFILT_USER, Fflags = DarwinLayout.NOTE_TRIGGER };
        _ = Kevent(_host, _kq, [trigger], [], -1, out _);
    }

    private void Run()
    {
        var events = new KeventT[64];
        // next is the time of the next scan of the fallback entries. Events do
        // not postpone it, so a busy directory cannot starve the others.
        long next = 0;
        bool haveNext = false;
        long interval = 0;
        while (true)
        {
            bool polling;
            lock (_mu)
            {
                polling = _fallback.Count > 0;
            }
            long timeout = -1;
            if (polling)
            {
                interval = _pollInterval();
                if (!haveNext)
                {
                    next = Stopwatch.GetTimestamp() + NsToTicks(interval);
                    haveNext = true;
                }
                timeout = Math.Max(TicksToNs(next - Stopwatch.GetTimestamp()), 1_000_000);
            }
            else
            {
                haveNext = false;
            }
            Errno err = Kevent(_host, _kq, [], events, timeout, out int n);
            if (err != Errno.NOERRNO)
            {
                // The descriptor is gone: Close ran. Nothing is left to wait for.
                return;
            }
            var due = new HashSet<IKqWatched>();
            bool polled;
            lock (_mu)
            {
                if (_closed)
                {
                    return;
                }
                for (int i = 0; i < n; i++)
                {
                    if (events[i].Filter != DarwinLayout.EVFILT_VNODE)
                    {
                        continue;
                    }
                    if (_regs.TryGetValue((int)events[i].Ident, out KqReg? r))
                    {
                        due.Add(r.E);
                    }
                }
                polled = polling && Stopwatch.GetTimestamp() >= next;
                if (polled)
                {
                    due.UnionWith(_fallback);
                    next = Stopwatch.GetTimestamp() + NsToTicks(interval);
                }
            }
            var list = new List<IKqWatched>(due);
            list.Sort((x, y) => x.Seq.CompareTo(y.Seq));
            long start = Stopwatch.GetTimestamp();
            foreach (IKqWatched e in list)
            {
                lock (_mu)
                {
                    if (_closed)
                    {
                        return;
                    }
                }
                e.Rescan();
            }
            if (polled)
            {
                // The scans of the fallback set take a bounded share of one core.
                long pass = TicksToNs(Stopwatch.GetTimestamp() - start);
                next = Stopwatch.GetTimestamp() + NsToTicks(Math.Max(interval, PollDutyFactor * pass));
            }
        }
    }

    private static long NsToTicks(long ns) => (long)(ns * (Stopwatch.Frequency / 1e9));

    private static long TicksToNs(long ticks) => (long)(ticks * (1e9 / Stopwatch.Frequency));

    public void Close()
    {
        lock (_mu)
        {
            _closed = true;
        }
        Wake();
        if (_thread is not null && _thread != Thread.CurrentThread)
        {
            _thread.Join();
        }
        _host.Close(_kq);
        Dictionary<int, KqReg> regs;
        lock (_mu)
        {
            regs = _regs;
            _regs = [];
            _fallback.Clear();
        }
        foreach (KqReg r in regs.Values)
        {
            CloseReg(r);
        }
    }

    public bool Idle
    {
        get
        {
            lock (_mu)
            {
                return _regs.Count == 0 && _fallback.Count == 0;
            }
        }
    }

    /// <summary>kqueueRegistrations: the descriptors that the backend holds, for tests.</summary>
    internal int KqueueRegistrations()
    {
        lock (_mu)
        {
            return _regs.Count;
        }
    }

    /// <summary>The entries in the fallback set, for tests.</summary>
    internal List<IKqWatched> FallbackForTest()
    {
        lock (_mu)
        {
            return [.. _fallback];
        }
    }
}
