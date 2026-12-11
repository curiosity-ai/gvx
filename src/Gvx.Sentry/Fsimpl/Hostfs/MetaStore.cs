// Port of pkg/sentry/fsimpl/hostfs metastore.go, meta_lock_unix.go,
// meta_migrate.go, and meta_read.go: the .gvx_meta journal, the
// .gvx_meta.lock coordination between sandboxes, the conversion of older
// tables, and ReadMeta.
//
// The journal is a header ("GVXMETA" and a version byte) followed by frames
// of operations. One flush appends one frame; a compaction writes a snapshot
// to a staging file and renames it over .gvx_meta. .gvx_meta.lock carries a
// little-endian (commitSeq, compactSeq) header that peers read through a
// shared read-only mapping, so an unchanged table costs no system call.

using System.Buffers.Binary;
using Gvx.Interop;
using static Gvx.Sentry.Fsimpl.Hostfs.HostfsErrors;
using HostLock = System.Threading.Lock;

using Gvx.Errors;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>The state of the journal file (Go: metaJournal). flushMu protects it.</summary>
internal sealed class MetaJournal
{
    public int Fd = -1;
    public long Size;
    public int Ops;
    public bool Compact;
    public bool Converted;
    public bool HadFault;
    public int Slack;
    public string TempName = "";
    public bool HasDiskFile;
    public FileKey DiskFID;
    public bool DiskFIDOK;
    public HostID DiskHostID;
    public long DiskMtime;
    public ulong LockCommitSeq;
    public ulong LockCompactSeq;
}

/// <summary>
/// The pre-opened .gvx_meta.lock file with an optional shared mapping of its
/// sequence header (Go: metaLockHandle).
/// </summary>
internal sealed class MetaLockHandle
{
    public const int HeaderBytes = 16;
    private const int LOCK_SH = 1;
    private const int LOCK_EX = 2;
    private const int LOCK_NB = 4;
    private const int LOCK_UN = 8;

    public readonly int Fd;
    private readonly HostLock _mu = new();
    private nint _raw;
    private ulong _rawLen;
    private bool _closed;

    public MetaLockHandle(int fd)
    {
        Fd = fd;
        Map();
    }

    // mapMetaLock: maps the first page read-only and shared once the file covers the header.
    private void Map()
    {
        // Windows reads the header through ReadFile (meta_lock_windows.go maps it with CreateFileMapping).
        if (OperatingSystem.IsWindows() || HostRoot.FstatInfo(Fd, out HostInfo info) != Errno.NOERRNO || info.Size < HeaderBytes)
        {
            return;
        }
        ulong page = (ulong)Math.Max(Environment.SystemPageSize, HeaderBytes);
        const int PROT_READ = 1, MAP_SHARED = 1;
        long addr = Posix.Mmap(0, page, PROT_READ, MAP_SHARED, Fd, 0);
        if (addr < 0)
        {
            return;
        }
        _raw = (nint)addr;
        _rawLen = page;
    }

    /// <summary>tryMap: maps the header once a writer has initialized it.</summary>
    public void TryMap()
    {
        if (Volatile.Read(ref _rawLen) != 0)
        {
            return;
        }
        lock (_mu)
        {
            if (_rawLen == 0 && !_closed)
            {
                Map();
            }
        }
    }

    /// <summary>readSeqs: the sequence header, from the mapping when there is one.</summary>
    public bool ReadSeqs(out ulong commitSeq, out ulong compactSeq)
    {
        commitSeq = compactSeq = 0;
        lock (_mu)
        {
            if (_closed)
            {
                return false;
            }
            if (_rawLen != 0)
            {
                commitSeq = Volatile.Read(ref HostMemory.Ref<ulong>(_raw));
                compactSeq = Volatile.Read(ref HostMemory.Ref<ulong>(_raw + 8));
                return true;
            }
        }
        return ReadSeqsFrom(Fd, out commitSeq, out compactSeq);
    }

    /// <summary>readMetaLockSeqs: the sequence header through pread.</summary>
    public static bool ReadSeqsFrom(int fd, out ulong commitSeq, out ulong compactSeq)
    {
        commitSeq = compactSeq = 0;
        Span<byte> buf = stackalloc byte[HeaderBytes];
        Errno err = HostRoot.ReadAt(fd, buf, 0, out int n);
        if (n == 0 && (err == Errno.NOERRNO || err == GoErr.EOF))
        {
            return true;
        }
        if (n < HeaderBytes)
        {
            return false;
        }
        commitSeq = BinaryPrimitives.ReadUInt64LittleEndian(buf);
        compactSeq = BinaryPrimitives.ReadUInt64LittleEndian(buf[8..]);
        return true;
    }

    /// <summary>writeMetaLockSeqs.</summary>
    public static void WriteSeqs(int fd, ulong commitSeq, ulong compactSeq)
    {
        Span<byte> buf = stackalloc byte[HeaderBytes];
        BinaryPrimitives.WriteUInt64LittleEndian(buf, commitSeq);
        BinaryPrimitives.WriteUInt64LittleEndian(buf[8..], compactSeq);
        HostRoot.Ignore(HostRoot.WriteAt(fd, buf, 0, out _));
    }

    /// <summary>ensureMetaLockInitialized: a writer zeroes the header of a new lock file.</summary>
    public static void EnsureInitialized(int fd)
    {
        if (HostRoot.FstatInfo(fd, out HostInfo info) == Errno.NOERRNO && info.Size >= HeaderBytes)
        {
            return;
        }
        if (LockExclusive(fd) != Errno.NOERRNO)
        {
            return;
        }
        try
        {
            if (HostRoot.FstatInfo(fd, out info) == Errno.NOERRNO && info.Size >= HeaderBytes)
            {
                return;
            }
            HostRoot.Ignore(HostRoot.WriteAt(fd, stackalloc byte[HeaderBytes], 0, out _));
        }
        finally
        {
            Unlock(fd);
        }
    }

    private static Errno Flock(int fd, int op)
    {
        while (true)
        {
            int r = HostSys.Flock(fd, op);
            if (r != -(int)Errno.EINTR)
            {
                return HostRoot.FromResult(r);
            }
        }
    }

    public static Errno LockExclusive(int fd) => Flock(fd, LOCK_EX);

    public static Errno LockShared(int fd) => Flock(fd, LOCK_SH);

    public static Errno Unlock(int fd) => Flock(fd, LOCK_UN);

    /// <summary>tryLockMetaExclusive: false when another handle holds a conflicting lock.</summary>
    public static Errno TryLockExclusive(int fd, out bool locked)
    {
        Errno err = Flock(fd, LOCK_EX | LOCK_NB);
        locked = err == Errno.NOERRNO;
        return err == Errno.EWOULDBLOCK ? Errno.NOERRNO : err;
    }

    public Errno Close()
    {
        nint raw;
        ulong len;
        lock (_mu)
        {
            _closed = true;
            raw = _raw;
            len = _rawLen;
            _raw = 0;
            _rawLen = 0;
        }
        if (len != 0)
        {
            Posix.Munmap(raw, len);
        }
        return HostRoot.CloseFd(Fd);
    }
}

public sealed partial class Workspace
{
    private const int JournalCompactFactor = 2;
    private const int JournalCompactSlack = 1024;
    private const long JournalMaxBytes = 64L << 20;

    /// <summary>defaultCoalesceWindow: 250 ms.</summary>
    internal const long DefaultCoalesceWindow = 250_000_000;

    // flushMu serializes table writes and protects _journal.
    private readonly HostLock _flushMu = new();
    private readonly MetaJournal _journal = new();
    private MetaLockHandle? _metaLock;
    private long _metaEpoch;
    private ulong _lastLockCommit;
    private ulong _lastLockCompact;
    private long _lastMetaCheckNano;
    private volatile bool _closingAtomic;

    // The background flusher (Go: flushLoop with kick, stop, and done).
    private Thread? _flushThread;
    private readonly AutoResetEvent _kick = new(false);
    private readonly ManualResetEventSlim _stop = new(false);
    private long _coalesce;

    /// <summary>beforeMetaRename lets tests stop a compaction before the rename (Go: beforeMetaRename).</summary>
    internal Func<Errno>? BeforeMetaRename;

    /// <summary>appendFault lets tests cut a journal append short (Go: appendFault).</summary>
    internal Func<byte[], (int N, Errno Err)>? AppendFault;

    /// <summary>The epoch of the table; it changes when a peer's commit changes a record.</summary>
    internal long MetaEpoch => Interlocked.Read(ref _metaEpoch);

    private static string NewMetaTempName()
    {
        Span<byte> b = stackalloc byte[8];
        System.Security.Cryptography.RandomNumberGenerator.Fill(b);
        return MetaTempPrefix + Convert.ToHexStringLower(b);
    }

    private FileKey StoredMetaID(FileKey k) => k.Dev == _metaDev ? k with { Dev = 0 } : k;

    private int MetaDirFD => MetaHost.RootFD;

    // openMetaLock.
    private string? OpenMetaLock()
    {
        if (_single.Length != 0)
        {
            return null;
        }
        if (_readOnly)
        {
            Errno err = MetaHost.OpenChildAt(MetaDirFD, MetaLockFileName, HostRoot.O_RDONLY, 0, out int rfd, out _);
            if (err != Errno.NOERRNO)
            {
                return IsNotExist(err) ? null : $"hostfs: open {MetaLockFileName}: {GoErrText(err)}";
            }
            _metaLock = new MetaLockHandle(rfd);
            return null;
        }
        int fd = -1;
        for (int attempt = 0; attempt < 4; attempt++)
        {
            Errno err = MetaHost.OpenChildAt(MetaDirFD, MetaLockFileName, HostRoot.O_RDWR | HostRoot.O_CREAT, 0x180, out fd, out _);
            if (err == Errno.NOERRNO)
            {
                break;
            }
            if (!IsNotExist(err) || attempt == 3)
            {
                return $"hostfs: open {MetaLockFileName}: {GoErrText(err)}";
            }
            Thread.Sleep(1);
        }
        MetaLockHandle.EnsureInitialized(fd);
        _metaLock = new MetaLockHandle(fd);
        return null;
    }

    // tryOpenMetaLockReadOnlyLocked: a read-only workspace attaches the lock file once a writer creates it.
    private MetaLockHandle? TryOpenMetaLockReadOnlyLocked()
    {
        if (_metaLock is { } lh)
        {
            return lh;
        }
        if (_single.Length != 0 || _closingAtomic)
        {
            return null;
        }
        if (MetaHost.OpenChildAt(MetaDirFD, MetaLockFileName, HostRoot.O_RDONLY, 0, out int fd, out _) != Errno.NOERRNO)
        {
            return null;
        }
        lh = new MetaLockHandle(fd);
        Volatile.Write(ref _metaLock, lh);
        return lh;
    }

    private Errno CloseMetaLock()
    {
        MetaLockHandle? lh = Interlocked.Exchange(ref _metaLock, null);
        return lh is null ? Errno.NOERRNO : lh.Close();
    }

    private void RecordMetaDiskState(in HostInfo info)
    {
        MetaJournal j = _journal;
        j.HasDiskFile = true;
        j.DiskHostID = info.Id;
        j.DiskMtime = info.Mtime;
        if (HasIdentity(info))
        {
            j.DiskFID = StoredMetaID(info.Fid);
            j.DiskFIDOK = true;
        }
        else
        {
            j.DiskFID = default;
            j.DiskFIDOK = false;
        }
    }

    private void ClearMetaDiskState()
    {
        MetaJournal j = _journal;
        j.HasDiskFile = false;
        j.DiskFID = default;
        j.DiskFIDOK = false;
        j.DiskHostID = default;
        j.DiskMtime = 0;
    }

    private bool SameMetaFile(in HostInfo info, bool lockUnchanged)
    {
        MetaJournal j = _journal;
        if (!j.HasDiskFile)
        {
            return false;
        }
        if (_metaStableIDs && j.DiskFIDOK && HasIdentity(info))
        {
            return StoredMetaID(info.Fid) == j.DiskFID && info.Id == j.DiskHostID;
        }
        return lockUnchanged && info.Id == j.DiskHostID && info.Mtime == j.DiskMtime;
    }

    private void UpdateLockSeqState(ulong commitSeq, ulong compactSeq)
    {
        _journal.LockCommitSeq = commitSeq;
        _journal.LockCompactSeq = compactSeq;
        Volatile.Write(ref _lastLockCommit, commitSeq);
        Volatile.Write(ref _lastLockCompact, compactSeq);
    }

    /// <summary>Reads a whole host file through its descriptor.</summary>
    private static Errno ReadAll(int fd, out byte[] data)
    {
        var buf = new List<byte>();
        byte[] chunk = new byte[64 * 1024];
        long off = 0;
        while (true)
        {
            Errno err = HostRoot.ReadAt(fd, chunk, off, out int r);
            buf.AddRange(chunk.AsSpan(0, r));
            off += r;
            if (err == GoErr.EOF)
            {
                break;
            }
            if (err != Errno.NOERRNO)
            {
                data = [];
                return err;
            }
        }
        data = [.. buf];
        return Errno.NOERRNO;
    }

    /// <summary>Reads .gvx_meta from the metadata directory. ENOENT and friends come back as errors.</summary>
    private Errno ReadMetaFile(out byte[] raw, out HostInfo info)
    {
        raw = [];
        Errno err = MetaHost.OpenChildAt(MetaDirFD, MetaFileName, HostRoot.O_RDONLY, 0, out int fd, out info);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Errno serr = HostRoot.FstatInfo(fd, out info);
        Errno rerr = ReadAll(fd, out raw);
        Errno cerr = HostRoot.CloseFd(fd);
        return serr != Errno.NOERRNO ? serr : rerr != Errno.NOERRNO ? rerr : cerr;
    }

    // loadMeta: reads .gvx_meta into the table. A torn tail drops out.
    private string? LoadMeta()
    {
        MetaLockHandle? lh = _metaLock;
        if (lh is not null)
        {
            Errno lerr = MetaLockHandle.LockShared(lh.Fd);
            if (lerr != Errno.NOERRNO)
            {
                return $"hostfs: lock {MetaLockFileName}: {GoErrText(lerr)}";
            }
        }
        try
        {
            if (lh is not null && lh.ReadSeqs(out ulong c, out ulong k))
            {
                UpdateLockSeqState(c, k);
            }
            Errno err = ReadMetaFile(out byte[] raw, out HostInfo fInfo);
            if (err != Errno.NOERRNO)
            {
                if (IsNotExist(err))
                {
                    _journal.Compact = true;
                    ClearMetaDiskState();
                    return null;
                }
                return $"hostfs: read {MetaFileName}: {GoErrText(err)}";
            }
            string? perr = MetaCodec.ParseMeta(raw, out MetaImage img);
            if (perr is not null)
            {
                return perr;
            }
            RecordMetaDiskState(fInfo);
            _journal.Size = img.Size;
            _journal.Ops = img.Ops;
            _journal.Compact = raw.Length == 0 || img.Legacy || img.Torn;
            _journal.HadFault = img.Torn;
            (Dictionary<RecKey, Rec> recs, bool converted) = ImportImage(img);
            if (converted)
            {
                _journal.Compact = true;
                _journal.Converted = true;
            }
            foreach (KeyValuePair<RecKey, Rec> kv in recs)
            {
                Meta.Load(kv.Key, kv.Value);
            }
            Volatile.Write(ref _lastMetaCheckNano, NowNano());
            return null;
        }
        finally
        {
            if (lh is not null)
            {
                MetaLockHandle.Unlock(lh.Fd);
            }
        }
    }

    private void StartFlusher()
    {
        Meta.Kick = () => _kick.Set();
        _flushThread = new Thread(FlushLoop) { IsBackground = true, Name = "hostfs-flush" };
        _flushThread.Start();
    }

    // flushLoop: coalesces bursts of mutations into one write.
    private void FlushLoop()
    {
        WaitHandle[] kickOrStop = [_kick, _stop.WaitHandle];
        int window = (int)Math.Max(1, _coalesce / 1_000_000);
        while (true)
        {
            if (WaitHandle.WaitAny(kickOrStop) == 1)
            {
                return;
            }
            if (_stop.Wait(window))
            {
                return;
            }
            HostRoot.Ignore(FlushMetaErr());
        }
    }

    private void StopFlusher()
    {
        if (_flushThread is null)
        {
            return;
        }
        _stop.Set();
        _flushThread.Join();
        _flushThread = null;
    }

    /// <summary>flushMeta as an errno (the background flusher and Close ignore the text).</summary>
    private Errno FlushMetaErr() => FlushMeta() is null ? Errno.NOERRNO : Errno.EIO;

    // flushMeta: makes the changes since the last flush durable.
    /// <summary>The operation count and the compaction flag of the journal, for tests.</summary>
    internal (int Ops, bool Compact) JournalStats()
    {
        lock (_flushMu)
        {
            return (_journal.Ops, _journal.Compact);
        }
    }

    internal string? FlushMeta()
    {
        if (_readOnly || _single.Length != 0 || _ignoreMeta)
        {
            return null;
        }
        lock (_flushMu)
        {
            if (Meta.Pending() == 0)
            {
                return null;
            }
            int lf = -1;
            if (_metaLock is { } lh)
            {
                lf = lh.Fd;
                Errno err = MetaLockHandle.LockExclusive(lf);
                if (err != Errno.NOERRNO)
                {
                    return $"hostfs: lock {MetaLockFileName}: {GoErrText(err)}";
                }
            }
            try
            {
                return FlushMetaLocked(lf);
            }
            finally
            {
                if (lf >= 0)
                {
                    MetaLockHandle.Unlock(lf);
                }
            }
        }
    }

    /// <summary>
    /// withMetaExclusiveLocked: runs fn under flushMu and the exclusive lock
    /// of .gvx_meta.lock. Callers hold Mu for writing.
    /// </summary>
    internal Errno WithMetaExclusiveLocked(Func<int, Errno> fn)
    {
        if (Closed || _closing)
        {
            return ErrClosed;
        }
        lock (_flushMu)
        {
            if (_closingAtomic)
            {
                return ErrClosed;
            }
            int lf = _metaLock?.Fd ?? -1;
            if (!_readOnly && _single.Length == 0 && !_ignoreMeta && lf < 0)
            {
                return ErrClosed;
            }
            if (lf >= 0)
            {
                Errno err = MetaLockHandle.LockExclusive(lf);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            try
            {
                return fn(lf);
            }
            finally
            {
                if (lf >= 0)
                {
                    MetaLockHandle.Unlock(lf);
                }
            }
        }
    }

    /// <summary>withMetaExclusiveOrReuseLocked: reuses the locks a caller already holds.</summary>
    internal Errno WithMetaExclusiveOrReuseLocked(bool haveLock, int lf, Func<int, Errno> fn) =>
        haveLock ? fn(lf) : WithMetaExclusiveLocked(fn);

    /// <summary>syncMetaIfChangedLocked: merges a peer's commit when the sequence header moved.</summary>
    internal Errno SyncMetaIfChangedLocked(int lf)
    {
        if (_single.Length != 0 || _ignoreMeta)
        {
            return Errno.NOERRNO;
        }
        if (lf >= 0 && MetaLockHandle.ReadSeqsFrom(lf, out ulong c, out ulong k) &&
            c == _journal.LockCommitSeq && k == _journal.LockCompactSeq)
        {
            return Errno.NOERRNO;
        }
        string? err = SyncMetaLocked(lf, false, out _, out ulong diskCommit, out ulong diskCompact);
        if (err is null && lf >= 0)
        {
            UpdateLockSeqState(diskCommit, diskCompact);
        }
        return err is null ? Errno.NOERRNO : Errno.EIO;
    }

    /// <summary>flushMetaLocked: persists the pending changes. Callers hold flushMu and the lock on lf.</summary>
    internal string? FlushMetaLocked(int lf)
    {
        if (_readOnly || _single.Length != 0 || _ignoreMeta)
        {
            return null;
        }
        if (Meta.Pending() == 0)
        {
            return null;
        }
        string? syncErr = SyncMetaLocked(lf, true, out bool forceCompact, out ulong diskCommit, out ulong diskCompact);
        if (syncErr is not null)
        {
            return syncErr;
        }
        int pending = Meta.Pending();
        if (pending == 0)
        {
            return null;
        }
        bool full = forceCompact || _journal.Compact || JournalFull(pending);
        (List<MetaOp> ops, List<RecKey> dirty) = Meta.TakeBatch(full);
        bool didCompact = false;
        string? err;
        if (full)
        {
            didCompact = true;
            err = CompactMeta(ops);
        }
        else
        {
            err = AppendMeta(ops, out bool tooLarge);
            if (tooLarge)
            {
                (ops, List<RecKey> more) = Meta.TakeBatch(true);
                dirty.AddRange(more);
                didCompact = true;
                err = CompactMeta(ops);
            }
        }
        if (err is not null)
        {
            _journal.HadFault = true;
            Meta.Restore(dirty);
            return err;
        }
        _journal.Converted = false;
        if (lf >= 0)
        {
            ulong nextCommit = Math.Max(_journal.LockCommitSeq, diskCommit) + 1;
            ulong nextCompact = Math.Max(_journal.LockCompactSeq, diskCompact);
            if (didCompact)
            {
                nextCompact++;
            }
            UpdateLockSeqState(nextCommit, nextCompact);
            MetaLockHandle.WriteSeqs(lf, nextCommit, nextCompact);
        }
        return null;
    }

    private void BumpEpoch() => Interlocked.Increment(ref _metaEpoch);

    // syncMetaLocked: brings the table up to date with the commits of peers.
    private string? SyncMetaLocked(int lf, bool forWrite, out bool forceCompact, out ulong diskCommit, out ulong diskCompact)
    {
        forceCompact = false;
        diskCommit = diskCompact = 0;
        MetaJournal j = _journal;
        bool hasLockSeq = lf >= 0 && MetaLockHandle.ReadSeqsFrom(lf, out diskCommit, out diskCompact);
        Errno statErr = MetaHost.LstatAt(MetaDirFD, MetaFileName, out HostInfo diskInfo);
        if (statErr != Errno.NOERRNO)
        {
            if (IsGone(statErr))
            {
                if (j.HasDiskFile)
                {
                    CloseJournal();
                    ClearMetaDiskState();
                    j.Size = 0;
                    j.Ops = 0;
                    j.Compact = true;
                    if (Meta.ReplaceClean(null))
                    {
                        BumpEpoch();
                    }
                    forceCompact = true;
                }
                return null;
            }
            return $"hostfs: stat {MetaFileName}: {GoErrText(statErr)}";
        }
        bool lockUnchanged = hasLockSeq && diskCommit == j.LockCommitSeq && diskCompact == j.LockCompactSeq;
        bool sameFile = SameMetaFile(diskInfo, lockUnchanged);
        bool compactUnchanged = !hasLockSeq || diskCompact == j.LockCompactSeq;
        if (sameFile && compactUnchanged && diskInfo.Size == j.Size)
        {
            return null;
        }
        if (sameFile && compactUnchanged && diskInfo.Size > j.Size && j.Size >= MetaCodec.JournalHeader && (!forWrite || !j.Compact))
        {
            if (ApplyAppendedTailLocked(diskInfo, out bool torn) == Errno.NOERRNO)
            {
                if (torn && forWrite)
                {
                    j.Compact = true;
                    j.HadFault = true;
                    forceCompact = true;
                }
                return null;
            }
        }
        string? err = ReloadMetaFromDiskLocked(forWrite);
        if (err is not null)
        {
            return err;
        }
        forceCompact = forWrite;
        return null;
    }

    private Errno ApplyAppendedTailLocked(in HostInfo diskInfo, out bool torn)
    {
        torn = false;
        MetaJournal j = _journal;
        long delta = diskInfo.Size - j.Size;
        if (delta <= 0)
        {
            return Errno.NOERRNO;
        }
        Errno err = MetaHost.OpenChildAt(MetaDirFD, MetaFileName, HostRoot.O_RDONLY, 0, out int fd, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        byte[] tail = new byte[delta];
        err = HostRoot.ReadAt(fd, tail, j.Size, out int filled);
        Errno cerr = HostRoot.CloseFd(fd);
        if (err != Errno.NOERRNO && err != GoErr.EOF)
        {
            return err;
        }
        if (cerr != Errno.NOERRNO)
        {
            return cerr;
        }
        var ops = new List<MetaOp>();
        if (!MetaCodec.ParseJournalTail(tail.AsSpan(0, filled), ops, out long consumed, out torn))
        {
            return Errno.EIO;
        }
        foreach (MetaOp op in ops)
        {
            if (op.Key.IsPath != PathKeys)
            {
                return Errno.EIO;
            }
        }
        if (Meta.ApplyExternal(ops))
        {
            BumpEpoch();
        }
        j.Size += consumed;
        j.Ops += ops.Count;
        RecordMetaDiskState(diskInfo);
        return Errno.NOERRNO;
    }

    private string? ReloadMetaFromDiskLocked(bool forWrite)
    {
        MetaJournal j = _journal;
        CloseJournal();
        Errno err = ReadMetaFile(out byte[] raw, out HostInfo fInfo);
        if (err != Errno.NOERRNO)
        {
            if (IsGone(err))
            {
                ClearMetaDiskState();
                j.Size = 0;
                j.Ops = 0;
                j.Compact = true;
                if (Meta.ReplaceClean(null))
                {
                    BumpEpoch();
                }
                return null;
            }
            return $"hostfs: read {MetaFileName}: {GoErrText(err)}";
        }
        string? perr = MetaCodec.ParseMeta(raw, out MetaImage img);
        if (perr is not null)
        {
            return perr;
        }
        (Dictionary<RecKey, Rec> recs, bool converted) = ImportImage(img);
        if (Meta.ReplaceClean(recs))
        {
            BumpEpoch();
        }
        RecordMetaDiskState(fInfo);
        j.Size = img.Size;
        j.Ops = img.Ops;
        j.Compact = raw.Length == 0 || img.Legacy || img.Torn || converted || forWrite;
        if (img.Torn)
        {
            j.HadFault = true;
        }
        return null;
    }

    /// <summary>
    /// maybeRefreshMeta: merges the commits of other sandboxes. With the lock
    /// file open, the unchanged case reads the mapped header only.
    /// </summary>
    internal void MaybeRefreshMeta(bool force)
    {
        if (_single.Length != 0 || _ignoreMeta || _closingAtomic)
        {
            return;
        }
        MetaLockHandle? lh = Volatile.Read(ref _metaLock);
        if (lh is not null)
        {
            if (lh.ReadSeqs(out ulong c, out ulong k) && c == Volatile.Read(ref _lastLockCommit) && k == Volatile.Read(ref _lastLockCompact))
            {
                return;
            }
        }
        else if (!force && NowNano() - Volatile.Read(ref _lastMetaCheckNano) < CacheTTL)
        {
            return;
        }
        RefreshMetaSlow();
    }

    private void RefreshMetaSlow()
    {
        if (_closingAtomic)
        {
            return;
        }
        lock (_flushMu)
        {
            if (_closingAtomic)
            {
                return;
            }
            Volatile.Write(ref _lastMetaCheckNano, NowNano());
            MetaLockHandle? lh = _metaLock;
            if (lh is null && _readOnly)
            {
                lh = TryOpenMetaLockReadOnlyLocked();
            }
            int lf = -1;
            if (lh is not null)
            {
                lh.TryMap();
                lf = lh.Fd;
                if (lh.ReadSeqs(out ulong c, out ulong k) && c == _journal.LockCommitSeq && k == _journal.LockCompactSeq)
                {
                    UpdateLockSeqState(c, k);
                    return;
                }
                if (MetaLockHandle.LockShared(lf) != Errno.NOERRNO)
                {
                    return;
                }
            }
            try
            {
                string? err = SyncMetaLocked(lf, false, out _, out ulong diskCommit, out ulong diskCompact);
                if (err is null && lf >= 0)
                {
                    UpdateLockSeqState(diskCommit, diskCompact);
                }
            }
            finally
            {
                if (lf >= 0)
                {
                    MetaLockHandle.Unlock(lf);
                }
            }
        }
    }

    private bool JournalFull(int n)
    {
        int slack = _journal.Slack > 0 ? _journal.Slack : JournalCompactSlack;
        return _journal.Ops + n > JournalCompactFactor * Meta.Count() + slack || _journal.Size > JournalMaxBytes;
    }

    // appendMeta: writes ops as one frame at the end of the journal and flushes it.
    private string? AppendMeta(List<MetaOp> ops, out bool tooLarge)
    {
        tooLarge = false;
        var payload = new List<byte>();
        foreach (MetaOp op in ops)
        {
            MetaCodec.AppendOp(payload, op);
            if (payload.Count > MetaCodec.MaxFrameBytes)
            {
                tooLarge = true;
                return "hostfs: metadata batch exceeds one frame";
            }
        }
        var frameList = new List<byte>(MetaCodec.FrameHeader + payload.Count);
        MetaCodec.AppendFrame(frameList, payload);
        byte[] frame = [.. frameList];
        MetaJournal j = _journal;
        if (j.Fd < 0)
        {
            Errno oerr = MetaHost.OpenChildAt(MetaDirFD, MetaFileName, HostRoot.O_WRONLY, 0, out int fd, out _);
            if (oerr != Errno.NOERRNO)
            {
                j.Compact = true;
                return $"hostfs: open {MetaFileName} for append: {GoErrText(oerr)}";
            }
            j.Fd = fd;
        }
        Errno fault = Errno.NOERRNO;
        int len = frame.Length;
        if (AppendFault is { } af)
        {
            (int n, fault) = af(frame);
            if (fault != Errno.NOERRNO)
            {
                len = n;
            }
        }
        Errno werr = HostRoot.WriteAt(j.Fd, frame.AsSpan(0, len), j.Size, out _);
        if (werr != Errno.NOERRNO || fault != Errno.NOERRNO)
        {
            j.Compact = true;
            return $"hostfs: append to {MetaFileName}: {GoErrText(werr != Errno.NOERRNO ? werr : fault)}";
        }
        Errno serr = HostRoot.Fsync(j.Fd);
        if (serr != Errno.NOERRNO)
        {
            j.Compact = true;
            return $"hostfs: sync {MetaFileName}: {GoErrText(serr)}";
        }
        j.Size += frame.Length;
        j.Ops += ops.Count;
        if (HostRoot.FstatInfo(j.Fd, out HostInfo info) == Errno.NOERRNO)
        {
            RecordMetaDiskState(info);
        }
        return null;
    }

    // compactMeta: replaces .gvx_meta atomically with a snapshot of ops.
    private string? CompactMeta(List<MetaOp> ops)
    {
        string tempName = _journal.TempName.Length != 0 ? _journal.TempName : MetaTempName;
        int metaDir = MetaDirFD;
        Errno err = MetaHost.OpenChildAt(metaDir, tempName, HostRoot.O_CREAT | HostRoot.O_WRONLY | HostRoot.O_TRUNC, 0x180, out int fd, out _);
        if (err != Errno.NOERRNO)
        {
            return $"hostfs: create {tempName}: {GoErrText(err)}";
        }
        bool renamed = false;
        try
        {
            byte[] snap = MetaCodec.Snapshot(ops);
            Errno werr = HostRoot.WriteAt(fd, snap, 0, out _);
            if (werr != Errno.NOERRNO)
            {
                HostRoot.Ignore(HostRoot.CloseFd(fd));
                return $"hostfs: write {tempName}: {GoErrText(werr)}";
            }
            Errno serr = HostRoot.Fsync(fd);
            if (serr != Errno.NOERRNO)
            {
                HostRoot.Ignore(HostRoot.CloseFd(fd));
                return $"hostfs: sync {tempName}: {GoErrText(serr)}";
            }
            Errno statErr = HostRoot.FstatInfo(fd, out HostInfo fInfo);
            Errno cerr = HostRoot.CloseFd(fd);
            if (cerr != Errno.NOERRNO)
            {
                return $"hostfs: close {tempName}: {GoErrText(cerr)}";
            }
            if (statErr != Errno.NOERRNO)
            {
                return $"hostfs: stat {tempName}: {GoErrText(statErr)}";
            }
            if (BeforeMetaRename is { } hook)
            {
                Errno herr = hook();
                if (herr != Errno.NOERRNO)
                {
                    return GoErrText(herr);
                }
            }
            CloseJournal();
            Errno rerr = MetaHost.RenameAt(metaDir, tempName, metaDir, MetaFileName);
            if (rerr != Errno.NOERRNO)
            {
                return $"hostfs: replace {MetaFileName}: {GoErrText(rerr)}";
            }
            renamed = true;
            fInfo.Size = snap.Length;
            RecordMetaDiskState(fInfo);
            _journal.Size = snap.Length;
            _journal.Ops = ops.Count;
            if (_journal.HadFault)
            {
                SweepStaleMetaTempsLocked();
                _journal.HadFault = false;
            }
            _journal.Compact = true;
            Errno derr = MetaHost.SyncDirAt(metaDir);
            if (derr != Errno.NOERRNO)
            {
                return $"hostfs: sync metadata directory: {GoErrText(derr)}";
            }
            _journal.Compact = false;
            return null;
        }
        finally
        {
            if (!renamed)
            {
                HostRoot.Ignore(MetaHost.UnlinkAt(metaDir, tempName));
            }
        }
    }

    // sweepStaleMetaTempsLocked: unlinks staging files that a crashed process left behind.
    private void SweepStaleMetaTempsLocked()
    {
        int metaDir = MetaDirFD;
        if (MetaHost.ReadDirAt(metaDir, out List<HostDirEntry> entries) != Errno.NOERRNO)
        {
            return;
        }
        foreach (HostDirEntry e in entries)
        {
            if (!IsMetaTempName(e.Name) && !(_externalMeta && IsEphemeralName(e.Name)))
            {
                continue;
            }
            if (MetaHost.LstatAt(metaDir, e.Name, out HostInfo info) != Errno.NOERRNO || info.Kind != HostKind.Regular)
            {
                continue;
            }
            HostRoot.Ignore(MetaHost.UnlinkAt(metaDir, e.Name));
        }
    }

    private Errno CloseJournal()
    {
        int fd = _journal.Fd;
        _journal.Fd = -1;
        return fd < 0 ? Errno.NOERRNO : HostRoot.CloseFd(fd);
    }

    /// <summary>The text of a host error as Go's syscall.Errno prints it.</summary>
    internal static string GoErrText(Errno err) => GoErrno.Text(err);

    // --- meta_migrate.go ---

    /// <summary>importImage: the records of img in the key kind of the volume, and whether they differ from the file.</summary>
    private (Dictionary<RecKey, Rec> Recs, bool Converted) ImportImage(MetaImage img)
    {
        if (img.Paths is not null)
        {
            return (ConvertPaths(img.Paths, false), true);
        }
        Dictionary<RecKey, Rec> recs = img.Recs!;
        bool foreign = false;
        foreach (RecKey k in recs.Keys)
        {
            if (k.IsPath != PathKeys)
            {
                foreign = true;
                break;
            }
        }
        if (!foreign)
        {
            return (recs, false);
        }
        var paths = new Dictionary<string, POSIXAttr>(StringComparer.Ordinal);
        var output = new Dictionary<RecKey, Rec>(recs.Count);
        foreach (KeyValuePair<RecKey, Rec> kv in recs)
        {
            RecKey k = kv.Key;
            Rec r = kv.Value;
            if (k.IsPath == PathKeys)
            {
                output[k] = r;
            }
            else if (k.Kind == RecKind.Path)
            {
                paths[k.Path!] = r.Attr;
            }
            else if (k.Kind == RecKind.PathName)
            {
                paths[JoinRelPath(k.Path!, k.Name!)] = r.Attr;
            }
            else if (r.Hint.Length != 0)
            {
                paths[r.Hint] = r.Attr;
            }
        }
        foreach (KeyValuePair<RecKey, Rec> kv in ConvertPaths(paths, true))
        {
            output[kv.Key] = kv.Value;
        }
        if (output.Count == recs.Count && output.Keys.All(recs.ContainsKey))
        {
            return (recs, false);
        }
        return (output, true);
    }

    // convertPaths: the records for guest paths of an earlier release.
    private Dictionary<RecKey, Rec> ConvertPaths(Dictionary<string, POSIXAttr> paths, bool keepLost)
    {
        var output = new Dictionary<RecKey, Rec>(paths.Count);
        void PathRecord(string p, POSIXAttr a)
        {
            if (a.Symlink.Length != 0)
            {
                (string parent, string name) = SplitParent(p);
                output[new RecKey(RecKind.PathName, default, parent, name)] = new Rec { Attr = a, Hint = p };
                return;
            }
            output[RecKey.OfPath(p)] = new Rec { Attr = a, Hint = p };
        }
        if (PathKeys)
        {
            foreach (KeyValuePair<string, POSIXAttr> kv in paths)
            {
                PathRecord(kv.Key, kv.Value);
            }
            return output;
        }
        var dirs = new Dictionary<string, FileKey>(StringComparer.Ordinal) { ["."] = RootKey.Id };
        Errno DirID(string rel, out FileKey id)
        {
            if (dirs.TryGetValue(rel, out id))
            {
                return Errno.NOERRNO;
            }
            Errno err = StatGuestPath(rel, out HostInfo info);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (info.Kind != HostKind.Dir)
            {
                return ErrNotDir;
            }
            if (!HasIdentity(info))
            {
                return ErrNoIdentity;
            }
            id = StoredID(info.Fid);
            dirs[rel] = id;
            return Errno.NOERRNO;
        }
        bool Keep(Errno err) => !EntryLost(err) || keepLost;
        var sorted = new List<string>(paths.Keys);
        sorted.Sort(string.CompareOrdinal);
        foreach (string p in sorted)
        {
            POSIXAttr a = paths[p];
            if (a.Symlink.Length != 0)
            {
                (string parent, string name) = SplitParent(p);
                Errno derr = DirID(parent, out FileKey id);
                if (derr == Errno.NOERRNO)
                {
                    output[new RecKey(RecKind.Name, id, null, name)] = new Rec { Attr = a, Hint = p };
                }
                else if (derr == ErrNoIdentity || Keep(derr))
                {
                    PathRecord(p, a);
                }
                continue;
            }
            Errno err = StatGuestPath(p, out HostInfo info);
            if (err == Errno.NOERRNO && info.Kind != HostKind.Regular && info.Kind != HostKind.Dir && info.Kind != HostKind.Symlink)
            {
                err = ErrNotDir;
            }
            if (err != Errno.NOERRNO)
            {
                if (Keep(err))
                {
                    PathRecord(p, a);
                }
                continue;
            }
            RecKey k = KeyOf(p, info);
            if (k.IsPath)
            {
                PathRecord(p, a);
                continue;
            }
            if (output.TryGetValue(k, out Rec? old) && old.Attr.Ctime >= a.Ctime)
            {
                continue;
            }
            output[k] = new Rec { Attr = a, Hint = p };
        }
        return output;
    }

    /// <summary>entryLost: the host proves that a path no longer names a file or directory.</summary>
    private static bool EntryLost(Errno err) => IsNotExist(err) || err == ErrNotDir || err == Errno.ENOTDIR;

    // statGuestPath: the host metadata of a guest path by a walk from the root.
    private Errno StatGuestPath(string rel, out HostInfo info)
    {
        Errno err = HostPath(rel, out string hostRel);
        if (err != Errno.NOERRNO)
        {
            info = default;
            return err;
        }
        return Host.Lstat(hostRel, out info);
    }
}

/// <summary>Go's text for the errno values hostfs reports in error messages.</summary>
internal static class GoErrno
{
    public static string Text(Errno err) => err switch
    {
        Errno.ENOENT => "no such file or directory",
        Errno.EACCES => "permission denied",
        Errno.EPERM => "operation not permitted",
        Errno.EEXIST => "file exists",
        Errno.ENOTDIR => "not a directory",
        Errno.EISDIR => "is a directory",
        Errno.ENOSPC => "no space left on device",
        Errno.EROFS => "read-only file system",
        Errno.EIO => "input/output error",
        Errno.EINVAL => "invalid argument",
        Errno.ELOOP => "too many levels of symbolic links",
        HostfsErrors.ErrClosed => "file already closed",
        HostfsErrors.ErrNotExist => "file does not exist",
        _ => "errno " + ((uint)err).ToString(System.Globalization.CultureInfo.InvariantCulture),
    };
}
