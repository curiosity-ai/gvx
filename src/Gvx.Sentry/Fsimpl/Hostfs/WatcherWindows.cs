// Ports pkg/sentry/fsimpl/hostfs/watcher_windows.go: the Windows watcher
// backend. It posts overlapped ReadDirectoryChangesW calls on handles that
// it opens below the pinned directory handles, collects the completions on
// a completion port of its own, and reads them on one thread.
//
// A completion only tells that something in the directory changed; the scan
// of the entry then reads the directory, so the buffer is never parsed. A
// zero-byte completion means the buffer overflowed, and the scan reads the
// whole directory then too. A watched file is watched through its parent.
//
// NTFS refuses to rename or remove a directory with an open handle below
// it. The workspace calls WatchQuiesce before such an operation; the backend
// closes the handles at and below the directory and reopens them after a
// short delay at the path that the dentry names by then. The scan after the
// reopening reports every change that happened in between.

using System.Runtime.Versioning;
using Gvx.Errors;
using Gvx.Fd;
using Gvx.Interop;
using HostLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>The ReadDirectoryChangesW backend (Go: winBackend).</summary>
[SupportedOSPlatform("windows")]
internal sealed class WinWatchBackend : IWatchBackend, IWatchQuiescer
{
    /// <summary>watchBufferSize: a completion only wakes a scan, so the buffer stays small.</summary>
    private const int WatchBufferSize = 4 * 1024;

    /// <summary>watchFilter: FILE_NAME, DIR_NAME, ATTRIBUTES, SIZE, LAST_WRITE, and CREATION.</summary>
    private const uint WatchFilter = 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x40;

    /// <summary>resumeDelay: 50 ms between closing the handles for a rename and reopening them.</summary>
    private const int ResumeDelayMs = 50;

    /// <summary>maxResumeAttempts bounds the attempts to reopen a handle.</summary>
    private const int MaxResumeAttempts = 40;

    /// <summary>closeWait bounds the wait for the completion thread at shutdown.</summary>
    private static readonly TimeSpan CloseWait = TimeSpan.FromSeconds(5);

    private const int ErrorOperationAborted = 995;
    private const int ErrorAccessDenied = 5;
    private const int ErrorInvalidHandle = 6;

    /// <summary>One directory handle with one outstanding call (Go: winWatch).</summary>
    private sealed class WinWatch
    {
        public nuint Key;
        public required WatchEntry E;
        public nint Handle;
        public required string Rel;

        // Pending: a call is outstanding, so the kernel owns Buf and Ov until its packet arrives.
        public bool Pending;
        public bool Dead;
        public nint Ov;
        public nint Buf;
    }

    // Go: winState, the backendData of an entry.
    private sealed class WinState
    {
        public WinWatch? Watch;
    }

    private readonly HostWatcher _hw;
    private readonly nint _iocp;
    private readonly ManualResetEventSlim _done = new();
    private readonly HostLock _mu = new();
    private nuint _nextKey;
    private readonly Dictionary<nuint, WinWatch> _watches = [];
    private bool _closed;
    private Dictionary<WatchEntry, int> _suspended = [];
    private Timer? _resume;

    private WinWatchBackend(HostWatcher hw, nint iocp)
    {
        _hw = hw;
        _iocp = iocp;
    }

    /// <summary>Go: newWatchBackend. Creates the port and starts the completion thread.</summary>
    public static Errno New(HostWatcher hw, out WinWatchBackend? be)
    {
        be = null;
        int err = Win32Watch.CreatePort(out nint iocp);
        if (err != 0)
        {
            Gvx.Log.Warningf($"hostfs: create completion port: {Win32.ErrorText((uint)err)}");
            return WinHost.Win(err);
        }
        be = new WinWatchBackend(hw, iocp);
        new Thread(be.Run) { IsBackground = true, Name = "hostfs-winwatch" }.Start();
        return Errno.NOERRNO;
    }

    public bool HoldsPins => false;

    /// <summary>noSync: a directory handle covers every name of the directory.</summary>
    public void Synced(WatchEntry e, Dictionary<string, NameStat> snap)
    {
    }

    public bool Idle
    {
        get
        {
            lock (_mu)
            {
                return _watches.Count == 0 && _suspended.Count == 0;
            }
        }
    }

    public Errno Add(WatchEntry e) => Open(e);

    /// <summary>
    /// openWatchHandle: opens the directory that dir names with list access
    /// and without the synchronous I/O flag, so calls on it run overlapped.
    /// The open shares every access and never follows a reparse point.
    /// </summary>
    private static Errno OpenWatchHandle(nint dir, out nint h)
    {
        if (WindowsFileBroker.Active is { } b)
        {
            try
            {
                h = b.OpenWatchHandle(dir);
                return Errno.NOERRNO;
            }
            catch (IOException e)
            {
                h = 0;
                return e is HostHandleException he && he.Errno != Errno.NOERRNO ? he.Errno : Errno.EACCES;
            }
        }
        uint st = Win32Lockdown.NtCreateFile(dir, "", WinHost.FILE_LIST_DIRECTORY | WinHost.SYNCHRONIZE, WinHost.FILE_ATTRIBUTE_NORMAL,
            WinHost.FILE_SHARE_ALL, WinHost.FILE_OPEN, WinHost.FILE_DIRECTORY_FILE | 0x4000 /* FILE_OPEN_FOR_BACKUP_INTENT */ | 0x00200000 /* FILE_OPEN_REPARSE_POINT */,
            out h);
        return st == 0 ? Errno.NOERRNO : WinHost.Nt(st);
    }

    // Go: open. Creates the handle of e and posts the first call.
    private Errno Open(WatchEntry e)
    {
        Errno err = e.WatchedDirectory(out string rel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        nint handle;
        // watchHandleGuard: keep a rename or removal of a directory away while the pinned handle is in use.
        e.Ws.Mu.RLock();
        try
        {
            err = e.Ws.AcquirePin(rel, out DirPin? pin);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = OpenWatchHandle(pin!.H, out handle);
            e.Ws.ReleasePin(pin);
        }
        finally
        {
            e.Ws.Mu.RUnlock();
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var w = new WinWatch { E = e, Handle = handle, Rel = rel, Buf = Win32Watch.Alloc(WatchBufferSize), Ov = Win32Watch.Alloc(Win32Watch.OverlappedSize) };
        lock (_mu)
        {
            if (_closed)
            {
                Free(w);
                return Errno.EBADF;
            }
            w.Key = ++_nextKey;
            int aerr = Win32Watch.Associate(handle, _iocp, w.Key);
            if (aerr != 0)
            {
                Free(w);
                return WinHost.Win(aerr);
            }
            _watches[w.Key] = w;
            int perr = PostLocked(w);
            if (perr != 0)
            {
                _watches.Remove(w.Key);
                Free(w);
                return WinHost.Win(perr);
            }
            e.BackendData = new WinState { Watch = w };
        }
        return Errno.NOERRNO;
    }

    private static void Free(WinWatch w)
    {
        Win32.Close(w.Handle);
        Win32Watch.Free(w.Buf);
        Win32Watch.Free(w.Ov);
    }

    // Go: postLocked. Starts one ReadDirectoryChangesW call on w.
    private static int PostLocked(WinWatch w)
    {
        Win32Watch.ClearOverlapped(w.Ov);
        int err = Win32Watch.ReadDirectoryChanges(w.Handle, w.Buf, WatchBufferSize, WatchFilter, w.Ov);
        if (err == 0)
        {
            w.Pending = true;
        }
        return err;
    }

    // Go: closeWatchLocked. The watch stays in the table while a call is
    // outstanding, because the kernel still writes to its memory until the
    // completion packet arrives.
    private void CloseWatchLocked(WinWatch w)
    {
        if (w.Dead)
        {
            return;
        }
        w.Dead = true;
        if (w.Pending)
        {
            Win32Shim.CancelIoEx(w.Handle, w.Ov);
        }
        Win32.Close(w.Handle);
        if (!w.Pending)
        {
            _watches.Remove(w.Key);
            Win32Watch.Free(w.Buf);
            Win32Watch.Free(w.Ov);
        }
    }

    public void Remove(WatchEntry e)
    {
        lock (_mu)
        {
            _suspended.Remove(e);
            if (e.BackendData is WinState st)
            {
                if (st.Watch is not null)
                {
                    CloseWatchLocked(st.Watch);
                }
                e.BackendData = null;
            }
        }
    }

    /// <summary>Go: quiesce. Closes the handles at and below rel and schedules their reopening.</summary>
    public void Quiesce(string rel)
    {
        lock (_mu)
        {
            if (_closed)
            {
                return;
            }
            foreach (WinWatch w in _watches.Values.ToArray())
            {
                if (w.Dead || !(rel == "." || w.Rel == rel || w.Rel.StartsWith(rel + "/", StringComparison.Ordinal)))
                {
                    continue;
                }
                CloseWatchLocked(w);
                if (w.E.BackendData is WinState st && st.Watch == w)
                {
                    st.Watch = null;
                    _suspended[w.E] = 0;
                }
            }
            ArmResumeLocked();
        }
    }

    private void ArmResumeLocked()
    {
        if (_resume is null && _suspended.Count > 0)
        {
            _resume = new Timer(_ => Reopen(), null, ResumeDelayMs, Timeout.Infinite);
        }
    }

    // Go: reopen. A scan after each reopening reports what changed in the
    // meantime, and it detects a directory that is gone.
    private void Reopen()
    {
        Dictionary<WatchEntry, int> list;
        bool closed;
        lock (_mu)
        {
            _resume?.Dispose();
            _resume = null;
            list = _suspended;
            _suspended = [];
            closed = _closed;
        }
        if (closed)
        {
            return;
        }
        foreach ((WatchEntry e, int tries) in list)
        {
            if (e.Dead)
            {
                continue;
            }
            Errno err = Open(e);
            if (err == Errno.NOERRNO)
            {
                e.Rescan();
            }
            else if (HostfsErrors.IsNotExist(err) || tries >= MaxResumeAttempts)
            {
                // The directory is gone, or it stays unreachable. A scan that
                // cannot stat it reports the removal, so the guest hears IN_DELETE_SELF.
                e.SuspectGone = true;
                e.Rescan();
                e.SuspectGone = false;
            }
            else
            {
                lock (_mu)
                {
                    if (!_closed && !e.Dead)
                    {
                        _suspended[e] = tries + 1;
                        ArmResumeLocked();
                    }
                }
            }
        }
    }

    // Go: run. Reads the completion packets.
    private void Run()
    {
        try
        {
            while (true)
            {
                int err = Win32Watch.Dequeue(_iocp, out uint n, out nuint key, out nint ov);
                if (ov != 0)
                {
                    Complete(key, n, err);
                }
                bool finished;
                lock (_mu)
                {
                    finished = _closed && _watches.Count == 0;
                }
                if (finished || (ov == 0 && err != 0))
                {
                    return;
                }
            }
        }
        finally
        {
            _done.Set();
        }
    }

    // Go: complete. Handles one completion packet.
    private void Complete(nuint key, uint n, int err)
    {
        WinWatch? w;
        int repost;
        lock (_mu)
        {
            if (!_watches.TryGetValue(key, out w))
            {
                return;
            }
            w.Pending = false;
            if (w.Dead || _closed || err == ErrorOperationAborted)
            {
                // The backend closed the handle. This packet ends the lifetime of w.
                _watches.Remove(key);
                if (!w.Dead)
                {
                    w.Dead = true;
                    Win32.Close(w.Handle);
                }
                Win32Watch.Free(w.Buf);
                Win32Watch.Free(w.Ov);
                return;
            }
            // Post the next call before the scan, so that no change falls in the gap.
            repost = PostLocked(w);
        }
        WatchEntry e = w.E;
        if (repost != 0)
        {
            // The handle is unusable, for example because the directory is gone.
            lock (_mu)
            {
                CloseWatchLocked(w);
            }
        }
        // A handle that fails with an access or handle error and cannot be
        // posted again means that the host removed the directory.
        bool lost = repost != 0 && (err is ErrorAccessDenied or ErrorInvalidHandle || repost is ErrorAccessDenied or ErrorInvalidHandle);
        if (lost)
        {
            e.SuspectGone = true;
        }
        e.Rescan();
        if (lost)
        {
            e.SuspectGone = false;
        }
    }

    public void Close()
    {
        int pending;
        lock (_mu)
        {
            _closed = true;
            _resume?.Dispose();
            _resume = null;
            _suspended.Clear();
            foreach (WinWatch w in _watches.Values.ToArray())
            {
                CloseWatchLocked(w);
            }
            pending = _watches.Count;
        }
        if (pending == 0)
        {
            // The thread waits for a packet that no call will produce. Wake it.
            Win32Watch.PostEmpty(_iocp);
        }
        if (_done.Wait(CloseWait))
        {
            Win32.Close(_iocp);
        }
        // Otherwise a call never completed: keep the port and the buffers
        // alive, since the kernel can still write to them.
    }
}
