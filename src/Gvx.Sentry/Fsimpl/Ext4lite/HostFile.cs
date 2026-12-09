// Port of pkg/sentry/fsimpl/ext4lite/hostfile.go and blockstats.go, and of
// the trackedFile wrapper of volume_api.go.

using Gvx.Sentry.Blockdev;
using BlockdevOp = Gvx.Sentry.Blockdev.Op;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>How a host file grows and shrinks (Go: storageTier). No tier creates a sparse file.</summary>
internal enum StorageTier
{
    /// <summary>Preallocates space: fallocate on Linux, F_PREALLOCATE on macOS.</summary>
    Native = 0,

    /// <summary>Extends the allocation with FileAllocationInfo and SetEndOfFile.</summary>
    Windows = 1,

    /// <summary>Extends the file with ftruncate in steps.</summary>
    Fallback = 2,
}

/// <summary>
/// The single host file that holds a volume (Go: hostFile). Every method
/// works on the open handle and makes no path-based host call. ReadAt
/// zero-fills the bytes beyond the end of the host file and reports success.
/// </summary>
internal interface IHostFile
{
    Ext4Error? ReadAt(Span<byte> p, long off, out int n);

    Ext4Error? WriteAt(ReadOnlySpan<byte> p, long off, out int n);

    /// <summary>Flushes the file data and metadata to stable storage.</summary>
    Ext4Error? Sync();

    Ext4Error? Size(out long size);

    /// <summary>Makes the file at least size bytes long with every new byte allocated. Never shrinks.</summary>
    Ext4Error? EnsureSize(long size);

    /// <summary>Sets the size of the file and releases the removed tail.</summary>
    Ext4Error? Truncate(long size);

    /// <summary>Releases the backing of [off, off+length) without changing the size.</summary>
    Ext4Error? PunchHole(long off, long length);

    /// <summary>Guarantees physical backing for [off, off+length).</summary>
    Ext4Error? EnsureRange(long off, long length);

    Ext4Error? AvailBytes(out ulong avail);

    StorageTier Tier();

    /// <summary>Releases the lock and closes the handle.</summary>
    Ext4Error? Close();
}

/// <summary>The optional punch queries of a host file (Go: the PunchGranularity and PunchDisabled interfaces).</summary>
internal interface IPunchInfo
{
    long PunchGranularity();

    bool PunchDisabled();
}

public static partial class Ext4lite
{
    internal static string TierString(StorageTier t) => t switch
    {
        StorageTier.Native => "native preallocation",
        StorageTier.Windows => "windows dense allocation",
        StorageTier.Fallback => "ftruncate fallback",
        _ => "unknown tier",
    };

    /// <summary>
    /// errVolumeInUse reports that another handle holds the exclusive lock of
    /// the volume file.
    /// </summary>
    internal static readonly Ext4Error ErrVolumeInUseInternal = Ext4Error.New("ext4lite: the volume file is in use by another sandbox");

    internal static long PunchGranularityOf(IHostFile hf) => hf is IPunchInfo p ? p.PunchGranularity() : BlockSize;

    internal static bool IsPunchDisabled(IHostFile hf) => hf is IPunchInfo p ? p.PunchDisabled() : hf.Tier() == StorageTier.Fallback;
}

/// <summary>
/// Counts the host calls on the file of a volume as block device requests
/// (Go: countedFile). One ReadAt or WriteAt call is one request, one Sync is
/// one flush, and a Truncate that shrinks the file is one discard.
/// </summary>
internal sealed class CountedFile(IHostFile hostFile, Stats stats) : IHostFile, IPunchInfo
{
    public IHostFile HostFile { get; } = hostFile;

    public Stats Stats { get; set; } = stats;

    public Ext4Error? ReadAt(Span<byte> p, long off, out int n)
    {
        if (p.Length == 0)
        {
            return HostFile.ReadAt(p, off, out n);
        }
        Request r = Stats.Begin();
        Ext4Error? err = HostFile.ReadAt(p, off, out n);
        Stats.End(BlockdevOp.Read, r, n);
        return err;
    }

    public Ext4Error? WriteAt(ReadOnlySpan<byte> p, long off, out int n)
    {
        if (p.Length == 0)
        {
            return HostFile.WriteAt(p, off, out n);
        }
        Request r = Stats.Begin();
        Ext4Error? err = HostFile.WriteAt(p, off, out n);
        Stats.End(BlockdevOp.Write, r, n);
        return err;
    }

    public Ext4Error? Sync()
    {
        Request r = Stats.Begin();
        Ext4Error? err = HostFile.Sync();
        Stats.End(BlockdevOp.Flush, r, 0);
        return err;
    }

    public Ext4Error? Size(out long size) => HostFile.Size(out size);

    public Ext4Error? EnsureSize(long size) => HostFile.EnsureSize(size);

    public Ext4Error? Truncate(long size)
    {
        Ext4Error? err = HostFile.Size(out long before);
        if (err is not null || size >= before)
        {
            return HostFile.Truncate(size);
        }
        Request r = Stats.Begin();
        err = HostFile.Truncate(size);
        long released = err is null ? before - size : 0;
        Stats.End(BlockdevOp.Discard, r, released);
        return err;
    }

    public Ext4Error? PunchHole(long off, long length)
    {
        if (length <= 0 || Ext4lite.IsPunchDisabled(HostFile))
        {
            return HostFile.PunchHole(off, length);
        }
        Request r = Stats.Begin();
        Ext4Error? err = HostFile.PunchHole(off, length);
        long released = err is null && !Ext4lite.IsPunchDisabled(HostFile) ? length : 0;
        Stats.End(BlockdevOp.Discard, r, released);
        return err;
    }

    public Ext4Error? EnsureRange(long off, long length) => HostFile.EnsureRange(off, length);

    public Ext4Error? AvailBytes(out ulong avail) => HostFile.AvailBytes(out avail);

    public StorageTier Tier() => HostFile.Tier();

    public Ext4Error? Close() => HostFile.Close();

    public long PunchGranularity() => Ext4lite.PunchGranularityOf(HostFile);

    public bool PunchDisabled() => Ext4lite.IsPunchDisabled(HostFile);
}

/// <summary>
/// The host file of a volume (Go: trackedFile). WriteAt marks the blocks that
/// it wrote while a migration tracks the volume, and ReadAt returns the home
/// blocks that a committed transaction could not write yet.
/// </summary>
internal sealed class TrackedFile(IHostFile hostFile, VolumeEngine v) : IHostFile, IPunchInfo
{
    private int _dataDirty;

    public IHostFile HostFile { get; } = hostFile;

    /// <summary>Protects Pending.</summary>
    public readonly System.Threading.Lock Pmu = new();

    /// <summary>The home blocks that a committed transaction could not write yet.</summary>
    public Dictionary<ulong, byte[]>? Pending;

    /// <summary>True while a write of file data waits for a host flush.</summary>
    public bool DataDirty
    {
        get => Volatile.Read(ref _dataDirty) != 0;
        set => Volatile.Write(ref _dataDirty, value ? 1 : 0);
    }

    public long PunchGranularity() => Ext4lite.PunchGranularityOf(HostFile);

    public bool PunchDisabled() => Ext4lite.IsPunchDisabled(HostFile);

    /// <summary>A write of file data.</summary>
    public Ext4Error? WriteAt(ReadOnlySpan<byte> p, long off, out int n)
    {
        DataDirty = true;
        return WriteMeta(p, off, out n);
    }

    /// <summary>Writes metadata: it marks blocks for a migration but is not unsynced file data.</summary>
    public Ext4Error? WriteMeta(ReadOnlySpan<byte> p, long off, out int n)
    {
        Ext4Error? err = HostFile.WriteAt(p, off, out n);
        if (n > 0 && v.MigOn)
        {
            v.Mu.Lock();
            try
            {
                if (v.MigTracking)
                {
                    v.MarkWrittenLocked(off, n);
                }
            }
            finally
            {
                v.Mu.Unlock();
            }
        }
        return err;
    }

    public Ext4Error? Sync()
    {
        DataDirty = false;
        return HostFile.Sync();
    }

    public Ext4Error? ReadAt(Span<byte> p, long off, out int n)
    {
        Ext4Error? err = HostFile.ReadAt(p, off, out n);
        lock (Pmu)
        {
            if (Pending is null || Pending.Count == 0)
            {
                return err;
            }
            foreach (KeyValuePair<ulong, byte[]> kv in Pending)
            {
                long start = (long)kv.Key * Ext4lite.BlockSize;
                long lo = Math.Max(off, start);
                long hi = Math.Min(off + p.Length, start + Ext4lite.BlockSize);
                if (lo < hi)
                {
                    kv.Value.AsSpan((int)(lo - start), (int)(hi - lo)).CopyTo(p[(int)(lo - off)..]);
                }
            }
        }
        return err;
    }

    public bool HasPending()
    {
        lock (Pmu)
        {
            return Pending is not null && Pending.Count > 0;
        }
    }

    public Ext4Error? Size(out long size) => HostFile.Size(out size);

    public Ext4Error? EnsureSize(long size) => HostFile.EnsureSize(size);

    public Ext4Error? Truncate(long size) => HostFile.Truncate(size);

    public Ext4Error? PunchHole(long off, long length) => HostFile.PunchHole(off, length);

    public Ext4Error? EnsureRange(long off, long length) => HostFile.EnsureRange(off, length);

    public Ext4Error? AvailBytes(out ulong avail) => HostFile.AvailBytes(out avail);

    public StorageTier Tier() => HostFile.Tier();

    public Ext4Error? Close() => HostFile.Close();
}

/// <summary>A mutex with a condition variable (Go: sync.Mutex plus sync.NewCond on it).</summary>
internal sealed class CondMutex
{
    public void Lock() => Monitor.Enter(this);

    public void Unlock() => Monitor.Exit(this);

    /// <summary>Releases the mutex, waits for a Broadcast, and locks it again.</summary>
    public void Wait() => Monitor.Wait(this);

    public void Broadcast() => Monitor.PulseAll(this);
}
