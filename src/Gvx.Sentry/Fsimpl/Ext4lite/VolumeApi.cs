// Port of pkg/sentry/fsimpl/ext4lite/volume_api.go and the engine part of
// save_restore.go (volumeIdentity, checkpointForSave, resumeAfterSave).

using Gvx.Errors;
using Gvx.Sentry.Blockdev;
using Microsoft.Win32.SafeHandles;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>A run of contiguous 4 KiB physical blocks of the image (Go: BlockExtent).</summary>
public record struct BlockExtent(ulong Block, ulong Count);

/// <summary>The advisory OS lock state of a volume image file (Go: VolumeLockMode).</summary>
public enum VolumeLockMode : byte
{
    /// <summary>No open handle holds a shared or exclusive lock.</summary>
    None = 0,

    /// <summary>One or more read-only handles hold shared locks.</summary>
    Shared = 1,

    /// <summary>A writable handle holds an exclusive lock.</summary>
    Exclusive = 2,
}

/// <summary>Configures Volume.Open (Go: VolumeOptions).</summary>
public struct VolumeOptions
{
    /// <summary>Opens the image without any write, under a shared OS lock.</summary>
    public bool ReadOnly;

    /// <summary>Preserves the on-disk orphan list for CompleteRestore.</summary>
    public bool DeferOrphanCleanup;

    /// <summary>Caps the image in bytes. Zero preserves the existing limit.</summary>
    public long MaxBytes;
}

/// <summary>
/// The superblock and journal sequence state of a checkpointed volume (Go:
/// volumeIdentity).
/// </summary>
internal record struct VolumeIdentity(
    byte[]? Uuid,
    bool HasJournal,
    uint JournalSeq,
    ushort MntCount,
    uint Wtime,
    ulong BlocksCount,
    ulong FreeBlocks,
    uint FreeInodes,
    uint LastOrphan,
    bool Clean);

/// <summary>
/// An open image in one host file (Go: Volume). The sandbox opens the volume
/// before the host lockdown; after it, the volume needs only reads, writes,
/// and the space calls on the file that is already open.
/// </summary>
public sealed class Volume
{
    private int _mounted;
    private int _liveFS;
    private string? _liveUniqueID;

    // Backs the page-cache chunks of mapped files (Go: chunkMem).
    private readonly Chunkcache.ChunkMemoryHolder _chunkMem = new();

    internal Volume(VolumeEngine v) => V = v;

    /// <summary>Sets the memory that backs the mapped pages of the files of the volume.</summary>
    public void SetChunkMemory(Chunkcache.IChunkMemory? mem) => _chunkMem.Set(mem);

    internal Chunkcache.IChunkMemory? ChunkMemory() => _chunkMem.Get();

    internal VolumeEngine V { get; }

    /// <summary>Writes the mapped pages of the mounted file system. The mount sets it.</summary>
    internal Func<Ext4Error?>? DataSync { get; set; }

    internal bool TryMount() => Interlocked.CompareExchange(ref _mounted, 1, 0) == 0;

    internal void Unmount() => Volatile.Write(ref _mounted, 0);

    internal void SetLive(string? uniqueID, bool live)
    {
        if (uniqueID is not null)
        {
            Volatile.Write(ref _liveUniqueID, uniqueID);
        }
        Volatile.Write(ref _liveFS, live ? 1 : 0);
    }

    /// <summary>The configured byte cap of the volume, or zero when uncapped.</summary>
    public long MaxBytes() => V.HasMaxBytes ? V.MaxBytes : 0;

    /// <summary>Reports whether a mounted or lazy-detached filesystem still holds the volume.</summary>
    public bool IsLiveFilesystem() => Volatile.Read(ref _liveFS) != 0;

    /// <summary>The VFS UniqueID bound to the volume while a filesystem holds it.</summary>
    public bool LiveUniqueID(out string id)
    {
        id = "";
        if (Volatile.Read(ref _liveFS) == 0)
        {
            return false;
        }
        id = Volatile.Read(ref _liveUniqueID) ?? "";
        return true;
    }

    /// <summary>
    /// Takes ownership of f. It formats the file as a new volume when the file
    /// is empty, and mounts the existing image otherwise. On an error it
    /// closes f.
    /// </summary>
    public static Ext4Error? Open(SafeFileHandle f, VolumeOptions opts, out Volume? vol) => Open(f, opts, out vol, null, null);

    /// <summary>
    /// Open with the clock of the volume (Go: volume.now, time.Now by
    /// default) and the clock of its block device counters. Tests that
    /// replay a synctest bubble pass the bubble's clocks.
    /// </summary>
    internal static Ext4Error? Open(SafeFileHandle f, VolumeOptions opts, out Volume? vol, Func<Tstamp>? now, Blockdev.Clock? statsClock)
    {
        vol = null;
        Ext4Error? err = Ext4lite.ValidateMaxBytesErr(opts.MaxBytes);
        if (err is not null)
        {
            f.Dispose();
            return err;
        }
        err = OsHostFile.OpenMode(f, opts.ReadOnly, out IHostFile? hf);
        if (err is not null)
        {
            f.Dispose();
            return err;
        }
        err = Ext4lite.MountHostFile(hf!, opts, out VolumeEngine? v, now, statsClock);
        if (err is not null)
        {
            _ = hf!.Close();
            return err;
        }
        vol = new Volume(v!);
        return null;
    }

    /// <summary>Probes the current OS lock state of path without blocking.</summary>
    public static Ext4Error? ProbeVolumeLock(string path, out VolumeLockMode mode) => OsHostFile.ProbeVolumeLock(path, out mode);

    /// <summary>Reports whether any shared reader or exclusive writer holds a lock on path.</summary>
    public static Ext4Error? ProbeVolumeInUse(string path, out bool inUse)
    {
        Ext4Error? err = OsHostFile.ProbeVolumeLock(path, out VolumeLockMode mode);
        inUse = err is null && mode != VolumeLockMode.None;
        return err;
    }

    /// <summary>Deletes path while preventing concurrent mounts.</summary>
    public static Ext4Error? RemoveVolumeFile(string path) => OsHostFile.RemoveVolumeFile(path);

    /// <summary>
    /// Performs the clean unmount: compacts, flushes, truncates the host file,
    /// punches free space, marks the image clean, and closes the host file.
    /// </summary>
    public Ext4Error? Close() => V.Close();

    /// <summary>Writes every dirty metadata block and flushes the host file.</summary>
    public Ext4Error? Sync() => V.Sync();

    /// <summary>Every allocated block of the volume as runs in ascending order.</summary>
    public List<BlockExtent> AllocatedBlocks()
    {
        V.Mu.Lock();
        try
        {
            return V.AllocatedExtentsLocked();
        }
        finally
        {
            V.Mu.Unlock();
        }
    }

    /// <summary>Starts to record the blocks that a write changes.</summary>
    public void EnableMigrationTracking()
    {
        V.Mu.Lock();
        V.MigTracking = true;
        V.MigOn = true;
        V.Mu.Unlock();
    }

    /// <summary>
    /// Writes every dirty state to the host file and returns the blocks that
    /// changed since the last drain.
    /// </summary>
    public Ext4Error? DrainDirtyBlocks(out List<BlockExtent>? blocks)
    {
        blocks = null;
        V.Mu.Lock();
        bool on = V.MigTracking;
        V.Mu.Unlock();
        if (!on)
        {
            return Ext4lite.ErrMigrationTrackingOff;
        }
        Func<Ext4Error?>? h = DataSync;
        Ext4Error? err;
        if (h is not null)
        {
            err = h();
            if (err is not null)
            {
                return err;
            }
        }
        err = V.Sync();
        if (err is not null)
        {
            return err;
        }
        V.Mu.Lock();
        try
        {
            blocks = V.TakeDirtyExtentsLocked();
            return null;
        }
        finally
        {
            V.Mu.Unlock();
        }
    }

    /// <summary>
    /// Discards free unheld blocks in [start, start+length) whose runs are at
    /// least minlen bytes long, returning the discarded byte count.
    /// </summary>
    public Ext4Error? Trim(ulong start, ulong length, ulong minlen, out ulong trimmed) => V.Trim(start, length, minlen, DataSync, out trimmed);
}

public static partial class Ext4lite
{
    /// <summary>The smallest valid VolumeOptions.MaxBytes value (one 16 MiB group).</summary>
    public const long MinVolumeBytes = GroupBytes;

    /// <summary>The largest valid VolumeOptions.MaxBytes value (64 TiB).</summary>
    public const long MaxVolumeBytes = MaxVolumeBytesConst;

    /// <summary>The error of Volume.Open when another handle holds a conflicting lock.</summary>
    public static Ext4Error ErrVolumeInUse => ErrVolumeInUseInternal;

    /// <summary>An out-of-range or unaligned VolumeOptions.MaxBytes value.</summary>
    public static readonly Ext4Error ErrInvalidVolumeSize = Ext4Error.New("ext4lite: volume size limit must be a multiple of 16 MiB between 16 MiB and 64 TiB");

    /// <summary>An existing or recovered volume exceeds VolumeOptions.MaxBytes.</summary>
    public static readonly Ext4Error ErrVolumeExceedsMaxBytes = Ext4Error.New("ext4lite: volume image exceeds configured size limit");

    /// <summary>The error of DrainDirtyBlocks before EnableMigrationTracking.</summary>
    public static readonly Ext4Error ErrMigrationTrackingOff = Ext4Error.New("ext4lite: migration tracking is off");

    /// <summary>
    /// Validates a volume size limit against the 16 MiB group geometry. Zero
    /// is valid and preserves the 64 TiB maximum.
    /// </summary>
    public static Ext4Error? ValidateMaxBytesErr(long maxBytes)
    {
        if (maxBytes == 0)
        {
            return null;
        }
        if (maxBytes < MinVolumeBytes || maxBytes > MaxVolumeBytes || maxBytes % MinVolumeBytes != 0)
        {
            return Ext4Error.Wrap($"{ErrInvalidVolumeSize.Message}: got {maxBytes} bytes", ErrInvalidVolumeSize);
        }
        return null;
    }

    /// <summary>The Go text of ValidateMaxBytes, or null when the size is valid.</summary>
    public static string? ValidateMaxBytes(long maxBytes) => ValidateMaxBytesErr(maxBytes)?.Message;

    /// <summary>The canonical lock mode name.</summary>
    public static string LockModeString(VolumeLockMode m) => m switch
    {
        VolumeLockMode.None => "none",
        VolumeLockMode.Shared => "shared",
        VolumeLockMode.Exclusive => "exclusive",
        _ => "unknown",
    };

    /// <summary>Formats an empty or half-formatted host file, then mounts it (Go: mountHostFile).</summary>
    internal static Ext4Error? MountHostFile(IHostFile hf, VolumeOptions opts, out VolumeEngine? v, Func<Tstamp>? now = null, Blockdev.Clock? statsClock = null)
    {
        v = null;
        Ext4Error? err = ValidateMaxBytesErr(opts.MaxBytes);
        if (err is not null)
        {
            return err;
        }
        hf = new CountedFile(hf, Stats.NewStats(statsClock));
        err = hf.Size(out long size);
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        if (opts.MaxBytes > 0 && size > opts.MaxBytes)
        {
            return Ext4Error.Wrap($"{ErrVolumeExceedsMaxBytes.Message}: host file has {size} bytes, limit is {opts.MaxBytes} bytes", ErrVolumeExceedsMaxBytes);
        }
        bool freshFormatted = false;
        if (!opts.ReadOnly && !opts.DeferOrphanCleanup)
        {
            bool fresh = size == 0;
            if (!fresh)
            {
                err = UnfinishedFormat(hf, out fresh);
                if (err is not null)
                {
                    return err;
                }
            }
            if (fresh)
            {
                err = FormatVolume(hf, (now ?? VolumeEngine.HostNow)());
                if (err is not null)
                {
                    return err;
                }
                freshFormatted = true;
            }
        }
        return VolumeEngine.Open(hf, new VolumeOpenOptions
        {
            ReadOnly = opts.ReadOnly,
            DeferOrphanCleanup = opts.DeferOrphanCleanup,
            FreshFormatted = freshFormatted,
            MaxBytes = opts.MaxBytes,
            Now = now,
        }, out v);
    }
}

internal sealed partial class VolumeEngine
{
    public VolumeIdentity CaptureIdentity(bool clean)
    {
        Mu.Lock();
        try
        {
            return new VolumeIdentity(
                FsUUID(),
                J is not null,
                J?.Seq ?? 0,
                SbU16(Ext4lite.SbMntCount),
                SbU32(Ext4lite.SbWtime),
                SbU32(Ext4lite.SbBlocksCountLo) | (ulong)SbU32(Ext4lite.SbBlocksCountHi) << 32,
                SbU32(Ext4lite.SbFreeBlocksLo) | (ulong)SbU32(Ext4lite.SbFreeBlocksHi) << 32,
                SbU32(Ext4lite.SbFreeInodes),
                SbU32(Ext4lite.SbLastOrphan),
                clean);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>
    /// Flushes dirty metadata and pending home blocks, closes the journal
    /// session cleanly while keeping open orphans, and returns the identity.
    /// </summary>
    public Ext4Error? CheckpointForSave(out VolumeIdentity id)
    {
        lock (FlushMu)
        {
            id = default;
            if (ReadOnly)
            {
                id = OpenedIdentity;
                return null;
            }
            Mu.Lock();
            bool alreadySaved = SavedForCheckpoint;
            Mu.Unlock();
            if (alreadySaved)
            {
                id = CaptureIdentity(true);
                return null;
            }
            Ext4Error? err = EnsureSessionStartedLocked() ?? FlushLocked() ?? WritePendingHome() ?? SyncData();
            if (err is not null)
            {
                return err;
            }
            Mu.Lock();
            int groups = Groups.Count;
            Mu.Unlock();
            if (Hf.Tier() == StorageTier.Fallback)
            {
                err = Hf.EnsureSize(groups * Ext4lite.GroupBytes);
                if (err is not null)
                {
                    return Ext4Error.HostError(err);
                }
            }
            if (J is not null)
            {
                err = EndSession(true);
            }
            else
            {
                Mu.Lock();
                State |= Ext4lite.StateValid;
                SbDirty = true;
                Mu.Unlock();
                err = WriteSuperblockNow();
            }
            if (err is not null)
            {
                return err;
            }
            Mu.Lock();
            SavedForCheckpoint = true;
            SessionStarted = false;
            Mu.Unlock();
            id = CaptureIdentity(true);
            return null;
        }
    }

    /// <summary>Restarts the writable session when the sandbox resumes after a checkpoint save.</summary>
    public Ext4Error? ResumeAfterSave()
    {
        lock (FlushMu)
        {
            if (ReadOnly)
            {
                return null;
            }
            Mu.Lock();
            bool wasSaved = SavedForCheckpoint;
            SavedForCheckpoint = false;
            Mu.Unlock();
            if (!wasSaved)
            {
                return null;
            }
            Ext4Error? err;
            if (J is not null)
            {
                err = StartSession();
            }
            else
            {
                Mu.Lock();
                State &= unchecked((ushort)~Ext4lite.StateValid);
                SbDirty = true;
                Mu.Unlock();
                err = WriteSuperblockNow();
            }
            if (err is not null)
            {
                return err;
            }
            Mu.Lock();
            SessionStarted = true;
            Mu.Unlock();
            return null;
        }
    }
}
