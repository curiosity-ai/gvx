// Port of pkg/sentry/fsimpl/ext4lite/volume.go.

using Gvx.Errors;
using Gvx.Sentry.Blockdev;
using BlockdevPkg = Gvx.Sentry.Blockdev.Blockdev;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>A time with nanosecond resolution (Go: tstamp).</summary>
internal record struct Tstamp(long Sec, uint Nsec);

/// <summary>Configures VolumeEngine.Open (Go: volumeOptions).</summary>
internal struct VolumeOpenOptions
{
    /// <summary>Opens the volume without any write to the host file.</summary>
    public bool ReadOnly;

    /// <summary>Skips orphan cleanup and session startup until CompleteRestore.</summary>
    public bool DeferOrphanCleanup;

    /// <summary>formatVolume just preallocated the volume densely.</summary>
    public bool FreshFormatted;

    /// <summary>Caps the volume size in bytes. Zero uses maxVolumeBytes.</summary>
    public long MaxBytes;

    /// <summary>Returns the current time. The default is the host clock.</summary>
    public Func<Tstamp>? Now;
}

/// <summary>The result of VolumeEngine.Statfs (Go: statfsInfo).</summary>
internal record struct StatfsInfo(ulong Blocks, ulong Bfree, ulong Files, ulong Ffree);

/// <summary>
/// An open ext4lite image (Go: volume). Every method is safe for concurrent
/// use. The lock order is: node.mu, then volume.mu. FlushMu is only held by
/// flush, which takes node.mu and volume.mu one after the other.
/// </summary>
internal sealed partial class VolumeEngine
{
    public IHostFile Hf = null!;

    /// <summary>Hf as a TrackedFile, or null before openVolume wraps it.</summary>
    public TrackedFile? Tracked;

    /// <summary>Counts the host calls on Hf as block device requests.</summary>
    public Stats? Stats;

    public bool ReadOnly;
    public bool HasMaxBytes;
    public uint MaxGroups;
    public long MaxBytes;
    public Func<Tstamp> Now = HostNow;

    /// <summary>Serializes flushes and the close.</summary>
    public readonly System.Threading.Lock FlushMu = new();

    /// <summary>Makes the snapshot of a flush a cut between guest operations.</summary>
    public readonly OpGate Gate = new();

    /// <summary>The journal, or null when the volume runs without one.</summary>
    public Journal? J;

    public InodeImage JournalInode;
    public bool PendingJournalInode;

    // Protected by Mu.
    public List<ulong> RevokePending = [];
    public HashSet<ulong> Inflight = [];
    public bool AllocSinceSnap;

    // Protected by FlushMu.
    public Dictionary<uint, Node> Orphans = [];
    public uint OrphanHead;
    public bool OrphanChanged;
    public bool DeferredOrphanCleanup;
    public bool SessionStarted;
    public bool SavedForCheckpoint;
    public VolumeIdentity OpenedIdentity;

    private int _assertGate;

    /// <summary>Makes the allocator panic when a caller changes it outside the gate.</summary>
    public bool AssertGate
    {
        get => Volatile.Read(ref _assertGate) != 0;
        set => Volatile.Write(ref _assertGate, value ? 1 : 0);
    }

    /// <summary>Protects the allocator state and the fields below.</summary>
    public readonly CondMutex Mu = new();

    public List<Group> Groups = [];
    public ulong FreeBlocksTotal;
    public ulong FreeInodesTotal;
    public ulong HeldBlocksTotal;
    public ulong HeldInodesTotal;
    public ulong PunchingTotal;
    public long HostBytes;
    public bool SbDirty;
    public bool DescDirty;
    public readonly byte[] Sb = new byte[Ext4lite.SuperSize];
    public ushort State;
    public bool Closed;
    public bool FlushedOnce;
    public bool HasPunchCond;

    /// <summary>Maps each xattr block that several inodes name to its share.</summary>
    public Dictionary<ulong, XattrShare>? XattrShares;

    /// <summary>The repairs that fsckLite queued for the first mount.</summary>
    public List<Func<Ext4Error?>> Fixups = [];

    /// <summary>The number of groups that the superblock on disk records. FlushMu protects it.</summary>
    public int DiskGroups;

    /// <summary>True while fsckLite runs.</summary>
    public bool FsckMode;

    /// <summary>What fsckLite dropped or rebuilt.</summary>
    public List<string> RepairNotes = [];

    /// <summary>True while a live migration records the written blocks. Mu protects it.</summary>
    public bool MigTracking;

    private int _migOn;

    /// <summary>Mirrors MigTracking for TrackedFile.WriteAt.</summary>
    public bool MigOn
    {
        get => Volatile.Read(ref _migOn) != 0;
        set => Volatile.Write(ref _migOn, value ? 1 : 0);
    }

    /// <summary>Protects Nodes and DirtyNodes.</summary>
    public readonly System.Threading.Lock NodeMu = new();

    public Dictionary<uint, Node> Nodes = [];
    public Dictionary<uint, Node> DirtyNodes = [];

    /// <summary>The host clock (Go: time.Now).</summary>
    internal static Tstamp HostNow()
    {
        long ns = (DateTime.UtcNow - DateTime.UnixEpoch).Ticks * 100;
        return new Tstamp(Math.DivRem(ns, 1_000_000_000L, out long rem), (uint)rem);
    }

    /// <summary>The size of the volume in blocks.</summary>
    public ulong BlocksCountLocked() => (ulong)Groups.Count * Ext4lite.BlocksPerGroup;

    /// <summary>The number of block groups.</summary>
    public uint NumGroups()
    {
        Mu.Lock();
        try
        {
            return (uint)Groups.Count;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Binds stats as the block device counter sink of the volume and its countedFile.</summary>
    public void SetStats(Stats? stats)
    {
        if (stats is null)
        {
            return;
        }
        Stats = stats;
        if (Tracked?.HostFile is CountedFile cf)
        {
            cf.Stats = stats;
        }
    }

    public uint SbU32(int off) => Ext4lite.U32(Sb, off);

    public ushort SbU16(int off) => Ext4lite.U16(Sb, off);

    public void SetSbU32(int off, uint x) => Ext4lite.Put32(Sb, off, x);

    public void SetSbU16(int off, ushort x) => Ext4lite.Put16(Sb, off, x);

    /// <summary>Validates the superblock against the ext4lite profile.</summary>
    internal static Ext4Error? CheckSuperblock(ReadOnlySpan<byte> sb, long hostSize, out uint groups)
    {
        groups = 0;
        if (Ext4lite.U16(sb, Ext4lite.SbMagic) != Ext4lite.SuperMagic)
        {
            return Ext4lite.Corrupt($"bad superblock magic {GoText.Hx(Ext4lite.U16(sb, Ext4lite.SbMagic))}");
        }
        (string Name, ulong Got, ulong Want)[] checks =
        [
            ("revision level", Ext4lite.U32(sb, Ext4lite.SbRevLevel), 1),
            ("log block size", Ext4lite.U32(sb, Ext4lite.SbLogBlockSize), 2),
            ("blocks per group", Ext4lite.U32(sb, Ext4lite.SbBlocksPerGroup), Ext4lite.BlocksPerGroup),
            ("clusters per group", Ext4lite.U32(sb, Ext4lite.SbClustersPerGrp), Ext4lite.BlocksPerGroup),
            ("inodes per group", Ext4lite.U32(sb, Ext4lite.SbInodesPerGroup), Ext4lite.InodesPerGroup),
            ("inode size", Ext4lite.U16(sb, Ext4lite.SbInodeSize), Ext4lite.InodeSize),
            ("descriptor size", Ext4lite.U16(sb, Ext4lite.SbDescSize), Ext4lite.DescSize),
            ("first data block", Ext4lite.U32(sb, Ext4lite.SbFirstDataBlock), 0),
            ("first inode", Ext4lite.U32(sb, Ext4lite.SbFirstIno), Ext4lite.FirstIno),
            ("compat features", Ext4lite.U32(sb, Ext4lite.SbFeatureCompat) & ~Ext4lite.CompatHasJournal, Ext4lite.FeatCompat),
            ("incompat features", Ext4lite.U32(sb, Ext4lite.SbFeatureIncompat) & ~Ext4lite.IncompatRecover, Ext4lite.FeatIncompat),
            ("ro_compat features", Ext4lite.U32(sb, Ext4lite.SbFeatureRoCompat), Ext4lite.FeatRoCompat),
            ("first meta_bg", Ext4lite.U32(sb, Ext4lite.SbFirstMetaBG), 0),
            ("reserved gdt blocks", Ext4lite.U16(sb, Ext4lite.SbReservedGDT), 0),
        ];
        foreach ((string name, ulong got, ulong want) in checks)
        {
            if (got != want)
            {
                return Ext4lite.Corrupt($"superblock {name} is {got}, want {want}");
            }
        }
        ulong blocks = Ext4lite.U32(sb, Ext4lite.SbBlocksCountLo) | (ulong)Ext4lite.U32(sb, Ext4lite.SbBlocksCountHi) << 32;
        if (blocks == 0 || blocks % Ext4lite.BlocksPerGroup != 0 || blocks / Ext4lite.BlocksPerGroup > Ext4lite.MaxGroupsConst)
        {
            return Ext4lite.Corrupt($"superblock block count {blocks} is not 1 to {Ext4lite.MaxGroupsConst} groups");
        }
        groups = (uint)(blocks / Ext4lite.BlocksPerGroup);
        ulong wantInodes = (ulong)Math.Min(groups, Ext4lite.MaxInodeGroups) * Ext4lite.InodesPerGroup;
        ulong gotInodes = Ext4lite.U32(sb, Ext4lite.SbInodesCount);
        if (gotInodes != wantInodes)
        {
            return Ext4lite.Corrupt($"superblock inode count {gotInodes}, want {wantInodes}");
        }
        return null;
    }

    private static Ext4Error ExceedsMax(string what) => Ext4Error.Wrap($"{Ext4lite.ErrVolumeExceedsMaxBytes.Message}: {what}", Ext4lite.ErrVolumeExceedsMaxBytes);

    /// <summary>
    /// Mounts the image in hf (Go: openVolume). It checks the superblock and
    /// the descriptors, loads the bitmaps, and runs fsckLite when the last
    /// mount did not end cleanly.
    /// </summary>
    internal static Ext4Error? Open(IHostFile hf, VolumeOpenOptions opts, out VolumeEngine? vol)
    {
        vol = null;
        Ext4Error? err = Ext4lite.ValidateMaxBytesErr(opts.MaxBytes);
        if (err is not null)
        {
            return err;
        }
        uint limitGroups = (uint)Ext4lite.MaxGroupsConst;
        long limitBytes = Ext4lite.MaxVolumeBytesConst;
        if (opts.MaxBytes > 0)
        {
            limitGroups = (uint)(opts.MaxBytes / Ext4lite.GroupBytes);
            limitBytes = opts.MaxBytes;
        }
        if (hf is not CountedFile counted)
        {
            counted = new CountedFile(hf, Stats.NewStats(null));
            hf = counted;
        }
        var v = new VolumeEngine
        {
            Stats = counted.Stats,
            ReadOnly = opts.ReadOnly,
            HasMaxBytes = opts.MaxBytes > 0,
            MaxGroups = limitGroups,
            MaxBytes = limitBytes,
            Now = opts.Now ?? HostNow,
            HasPunchCond = true,
        };
        v.Tracked = new TrackedFile(hf, v);
        v.Hf = v.Tracked;
        err = hf.Size(out long size);
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        if (opts.MaxBytes > 0 && size > opts.MaxBytes)
        {
            return ExceedsMax($"host file has {size} bytes, limit is {opts.MaxBytes} bytes");
        }
        v.HostBytes = size;
        byte[] block0 = new byte[Ext4lite.BlockSize];
        err = hf.ReadAt(block0, 0, out _);
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        block0.AsSpan(Ext4lite.SuperOffset, Ext4lite.SuperSize).CopyTo(v.Sb);
        err = CheckSuperblock(v.Sb, size, out uint groups);
        if (err is not null)
        {
            return err;
        }
        if (groups > v.MaxGroups)
        {
            return ExceedsMax($"superblock has {groups} groups ({(long)groups * Ext4lite.GroupBytes} bytes), limit is {v.MaxBytes} bytes");
        }
        v.State = Ext4lite.U16(v.Sb, Ext4lite.SbState);
        err = v.LoadJournal(out v.J);
        if (err is not null)
        {
            return err;
        }
        bool onDiskClean = (v.State & Ext4lite.StateValid) != 0 && (v.State & Ext4lite.StateError) == 0 && (v.J is null || !v.J.NeedsReplay(v.Sb));
        bool recovered = false;
        if (v.J is not null)
        {
            v.J.Seq = v.J.Super.Sequence;
            if (v.J.NeedsReplay(v.Sb))
            {
                if (opts.ReadOnly)
                {
                    return Ext4lite.Corrupt("the journal holds transactions and a read-only mount cannot replay them");
                }
                err = v.ReplayJournal(v.J);
                if (err is not null)
                {
                    return err;
                }
                recovered = true;
                err = CheckSuperblock(v.Sb, size, out groups);
                if (err is not null)
                {
                    return err;
                }
                if (groups > v.MaxGroups)
                {
                    return ExceedsMax($"recovered superblock has {groups} groups ({(long)groups * Ext4lite.GroupBytes} bytes), limit is {v.MaxBytes} bytes");
                }
                v.State = Ext4lite.U16(v.Sb, Ext4lite.SbState);
                err = v.LoadJournal(out v.J);
                if (err is not null)
                {
                    return err;
                }
                if (v.J is not null)
                {
                    v.J.Seq = v.J.Super.Sequence;
                }
            }
        }
        err = v.LoadGroups(groups, opts.FreshFormatted);
        if (err is not null)
        {
            return err;
        }
        v.DiskGroups = (int)groups;
        if (v.Hf.Tier() != StorageTier.Fallback)
        {
            long want = groups * Ext4lite.GroupBytes;
            if (size < want)
            {
                if (opts.ReadOnly)
                {
                    return Ext4lite.Corrupt($"host file has {size} bytes, the volume needs {want}");
                }
                err = hf.EnsureSize(want);
                if (err is not null)
                {
                    return Ext4Error.HostError(err);
                }
                v.HostBytes = want;
            }
        }
        bool unclean = (v.State & Ext4lite.StateValid) == 0 && !recovered;
        if ((v.State & Ext4lite.StateError) != 0 || unclean)
        {
            err = v.FsckLite();
            if (err is not null)
            {
                return err;
            }
        }
        err = v.GetNode(Ext4lite.RootIno, out Node? root);
        if (err is not null)
        {
            return err;
        }
        if (!root!.IsDir())
        {
            return Ext4lite.Corrupt("root inode is not a directory");
        }
        root.Mu.Lock();
        err = root.LoadDirLocked();
        root.Mu.Unlock();
        if (err is not null)
        {
            return err;
        }
        err = v.RunFixups();
        if (err is not null)
        {
            return err;
        }
        v.OpenedIdentity = v.CaptureIdentity(onDiskClean);
        if (v.ReadOnly)
        {
            vol = v;
            return null;
        }
        if (opts.DeferOrphanCleanup)
        {
            v.DeferredOrphanCleanup = true;
            vol = v;
            return null;
        }
        err = v.EnsureSessionStartedLocked();
        if (err is not null)
        {
            return err;
        }
        err = v.CleanOrphans(out bool cleaned);
        if (err is not null)
        {
            return err;
        }
        if (!onDiskClean)
        {
            err = v.RecoverShrinkLocked();
            if (err is not null)
            {
                return err;
            }
        }
        else if (cleaned)
        {
            err = v.FlushLocked();
            if (err is not null)
            {
                return err;
            }
        }
        vol = v;
        return null;
    }

    /// <summary>
    /// Flushes post-recovery metadata, compacts and truncates empty trailing
    /// groups, and punches remaining free runs after an unclean session.
    /// </summary>
    public Ext4Error? RecoverShrinkLocked()
    {
        Ext4Error? err = FlushLocked();
        if (err is not null)
        {
            return err;
        }
        err = CompactLocked();
        if (err is not null)
        {
            return err;
        }
        Mu.Lock();
        int removed = TrimGroupsLocked();
        Mu.Unlock();
        if (removed > 0)
        {
            err = FlushLocked();
            if (err is not null)
            {
                return err;
            }
            if (J is not null)
            {
                err = ResetLog();
                if (err is not null)
                {
                    return err;
                }
            }
            Mu.Lock();
            long want = Groups.Count * Ext4lite.GroupBytes;
            Mu.Unlock();
            if (Hf.Size(out long size) is null && size > want)
            {
                err = Hf.Truncate(want);
                if (err is not null)
                {
                    return Ext4Error.HostError(err);
                }
                Mu.Lock();
                HostBytes = want;
                Mu.Unlock();
            }
        }
        PunchAllFreeBestEffortLocked(1);
        return null;
    }

    /// <summary>Starts the writable superblock or journal session if it is not yet active.</summary>
    public Ext4Error? EnsureSessionStarted()
    {
        lock (FlushMu)
        {
            return EnsureSessionStartedLocked();
        }
    }

    /// <summary>Starts the writable session. The caller holds FlushMu or owns the volume.</summary>
    public Ext4Error? EnsureSessionStartedLocked()
    {
        if (ReadOnly || SessionStarted)
        {
            return null;
        }
        Ext4Error? err;
        if (J is null && !Ext4lite.DisableJournalUpgrade && !DeferredOrphanCleanup)
        {
            err = CreateJournal(true, out bool ok);
            if (err is not null)
            {
                return err;
            }
            if (ok)
            {
                err = FlushDirectLocked();
                if (err is not null)
                {
                    return err;
                }
            }
        }
        Mu.Lock();
        SetSbU16(Ext4lite.SbMntCount, (ushort)(SbU16(Ext4lite.SbMntCount) + 1));
        Mu.Unlock();
        if (J is not null)
        {
            err = StartSession();
            if (err is not null)
            {
                return err;
            }
        }
        else
        {
            Mu.Lock();
            State &= unchecked((ushort)~Ext4lite.StateValid);
            SbDirty = true;
            Mu.Unlock();
            err = WriteSuperblockNow();
            if (err is not null)
            {
                return err;
            }
        }
        SessionStarted = true;
        SavedForCheckpoint = false;
        return null;
    }

    /// <summary>Reads the group descriptors and the bitmaps.</summary>
    public Ext4Error? LoadGroups(uint n, bool freshFormatted)
    {
        Groups = new List<Group>((int)n);
        byte[] blk = new byte[Ext4lite.BlockSize];
        byte[] bm = new byte[Ext4lite.BlockSize];
        Ext4Error? err;
        for (uint gi = 0; gi < n; gi++)
        {
            if (gi % Ext4lite.DescsPerBlock == 0)
            {
                ulong descBlk = Ext4lite.PrimaryDescBlock(gi / Ext4lite.DescsPerBlock);
                err = Hf.ReadAt(blk, (long)descBlk * Ext4lite.BlockSize, out _);
                if (err is not null)
                {
                    return Ext4Error.HostError(err);
                }
            }
            var g = new Group();
            g.Desc.Decode(blk.AsSpan((int)(gi % Ext4lite.DescsPerBlock * Ext4lite.DescSize)));
            if (g.Desc.BlockBitmap != Ext4lite.BlockBitmapBlock(gi) || g.Desc.InodeBitmap != Ext4lite.InodeBitmapBlock(gi) || g.Desc.InodeTable != Ext4lite.InodeTableStart(gi))
            {
                return Ext4lite.Corrupt($"group {gi} descriptor places its metadata at {g.Desc.BlockBitmap}, {g.Desc.InodeBitmap}, {g.Desc.InodeTable}");
            }
            err = Hf.ReadAt(bm, (long)g.Desc.BlockBitmap * Ext4lite.BlockSize, out _);
            if (err is not null)
            {
                return Ext4Error.HostError(err);
            }
            g.Blocks.Decode(bm);
            err = Hf.ReadAt(bm, (long)g.Desc.InodeBitmap * Ext4lite.BlockSize, out _);
            if (err is not null)
            {
                return Ext4Error.HostError(err);
            }
            g.Inodes.Decode(bm);
            if (gi == 0)
            {
                for (uint i = 0; i < Ext4lite.FirstIno - 1; i++)
                {
                    if (!g.Inodes.Test(i))
                    {
                        g.Inodes.Set(i);
                        g.Dirty = true;
                    }
                }
            }
            if (gi >= Ext4lite.MaxInodeGroups)
            {
                for (uint i = 0; i < Ext4lite.InodesPerGroup; i++)
                {
                    if (!g.Inodes.Test(i))
                    {
                        g.Inodes.Set(i);
                        g.Dirty = true;
                    }
                }
            }
            for (uint b = 0; b < Ext4lite.MetaBlocksOf(gi); b++)
            {
                if (!g.Blocks.Test(b))
                {
                    return Ext4lite.Corrupt($"group {gi} block bitmap frees metadata block {b}");
                }
            }
            if (!ReadOnly && !freshFormatted)
            {
                var p = new GroupBitmap();
                for (int w = 0; w < GroupBitmap.Words; w++)
                {
                    p.W[w] = ~g.Blocks.W[w];
                }
                if (!p.IsZero())
                {
                    g.Punched = p;
                }
            }
            g.Desc.FreeBlocks = Ext4lite.BlocksPerGroup - g.Blocks.Count();
            g.Desc.FreeInodes = Ext4lite.InodesPerGroup - g.Inodes.Count();
            Groups.Add(g);
            FreeBlocksTotal += g.Desc.FreeBlocks;
            FreeInodesTotal += g.Desc.FreeInodes;
        }
        return null;
    }

    /// <summary>
    /// Performs the unmount: compacts the trailing groups, flushes, truncates
    /// the host file, marks the volume clean, and releases the host file. A
    /// second call returns null.
    /// </summary>
    public Ext4Error? Close()
    {
        lock (FlushMu)
        {
            Mu.Lock();
            if (Closed)
            {
                Mu.Unlock();
                return null;
            }
            Closed = true;
            Mu.Broadcast();
            Mu.Unlock();
            AssertGate = false;
            Ext4Error? e1 = null;
            if (!ReadOnly && SessionStarted && !SavedForCheckpoint)
            {
                e1 = ShutdownLocked();
            }
            Ext4Error? e2 = Hf.Close();
            return Ext4Error.Join(e1, e2);
        }
    }

    public bool IsClosed()
    {
        Mu.Lock();
        try
        {
            return Closed;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>
    /// Reports the space of the volume. The free space adds the room that the
    /// volume can still gain by new groups.
    /// </summary>
    public StatfsInfo Statfs()
    {
        Mu.Lock();
        try
        {
            ulong groups = (ulong)Groups.Count;
            ulong meta = 0;
            for (int gi = 0; gi < Groups.Count; gi++)
            {
                meta += Ext4lite.MetaBlocksOf((uint)gi);
            }
            ulong total = groups * Ext4lite.BlocksPerGroup - meta;
            ulong limitGroups = MaxGroups;
            if (limitGroups == 0)
            {
                limitGroups = (ulong)Ext4lite.MaxGroupsConst;
            }
            ulong growBlocks = 0;
            if (groups < limitGroups)
            {
                growBlocks = (limitGroups - groups) * (Ext4lite.BlocksPerGroup - 2 - 2 - Ext4lite.InodeTableBlocks);
                if (Hf.AvailBytes(out ulong avail) is null)
                {
                    growBlocks = Math.Min(growBlocks, avail / Ext4lite.BlockSize);
                }
            }
            ulong inodeLimitGroups = Math.Min(limitGroups, Ext4lite.MaxInodeGroups);
            ulong growInodes = 0;
            if (groups < inodeLimitGroups)
            {
                growInodes = (inodeLimitGroups - groups) * Ext4lite.InodesPerGroup;
                growInodes = Math.Min(growInodes, growBlocks);
            }
            ulong inodeGroups = Math.Min(groups, Ext4lite.MaxInodeGroups);
            return new StatfsInfo(total + growBlocks, FreeBlocksTotal + growBlocks, inodeGroups * Ext4lite.InodesPerGroup + growInodes, FreeInodesTotal + growInodes);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Unused: keeps the BlockdevPkg alias referenced for sector math.</summary>
    internal static long SectorSize => BlockdevPkg.SectorSize;
}

public static partial class Ext4lite
{
    /// <summary>errVolumeClosed reports a use of a volume after close.</summary>
    internal static readonly Ext4Error ErrVolumeClosed = Ext4Error.Wrap($"ext4lite: the volume is closed: {Errno.EIO.Message()}", Ext4Error.Of(Errno.EIO));

    /// <summary>Stops the mount from adding a journal to an old volume. Tests set it.</summary>
    internal static bool DisableJournalUpgrade;
}
