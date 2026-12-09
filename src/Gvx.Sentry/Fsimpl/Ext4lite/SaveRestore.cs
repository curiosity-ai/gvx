// Port of pkg/sentry/fsimpl/ext4lite/save_restore.go: the restore volume
// map, the identity check of a reopened volume, and the PrepareSave,
// BeforeResume, and CompleteRestore steps of the filesystem.
//
// Go's vfs interface returns errors; the C# interfaces return an Errno or
// nothing, so the steps throw a StateException with Go's text where Go
// returns an error that is not a Linux error (docs/port/divergences.md).

using Gvx.Errors;
using Gvx.Sentry.Vfs;
using Gvx.State;
using BlockdevPkg = Gvx.Sentry.Blockdev.Blockdev;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>Pairs a filesystem UniqueID with its pre-opened Volume (Go: RestoreVolumeMount).</summary>
public readonly record struct RestoreVolumeMount(string UniqueID, Volume? Volume);

public static partial class Ext4lite
{
    /// <summary>
    /// The Context.Value key of the map from each filesystem UniqueID to its
    /// pre-opened Volume (Go: CtxRestoreVolumeMap).
    /// </summary>
    public static readonly object CtxRestoreVolumeMap = new RestoreContextKey();

    private sealed class RestoreContextKey
    {
        public override string ToString() => "ext4lite.CtxRestoreVolumeMap";
    }

    /// <summary>Validates mounts and builds the UniqueID-to-Volume map (Go: BuildRestoreVolumeMap).</summary>
    public static Ext4Error? BuildRestoreVolumeMap(IEnumerable<RestoreVolumeMount> mounts, out Dictionary<string, Volume>? volumes)
    {
        volumes = null;
        var map = new Dictionary<string, Volume>();
        foreach (RestoreVolumeMount m in mounts)
        {
            if (m.UniqueID.Length == 0)
            {
                return Ext4Error.New("ext4lite: restore volume mount has empty UniqueID");
            }
            if (m.Volume is null)
            {
                return Ext4Error.New($"ext4lite: restore volume mount {GoText.Quote(m.UniqueID)} has nil Volume");
            }
            if (!map.TryAdd(m.UniqueID, m.Volume))
            {
                return Ext4Error.New($"ext4lite: duplicate restore volume UniqueID {GoText.Quote(m.UniqueID)}");
            }
        }
        volumes = map;
        return null;
    }

    /// <summary>Returns ctx carrying volumes for CompleteRestore (Go: WithRestoreVolumeMap).</summary>
    public static IContext WithRestoreVolumeMap(IContext ctx, IReadOnlyDictionary<string, Volume> volumes) =>
        Context.WithValue(ctx, CtxRestoreVolumeMap, volumes);

    /// <summary>The restore volume map of ctx, or null (Go: RestoreVolumeMapFromContext).</summary>
    public static IReadOnlyDictionary<string, Volume>? RestoreVolumeMapFromContext(IContext ctx) =>
        ctx.Value(CtxRestoreVolumeMap) as IReadOnlyDictionary<string, Volume>;

    /// <summary>Compares the identity of a reopened volume with the saved one (Go: verifyIdentity).</summary>
    internal static string? VerifyIdentity(VolumeIdentity want, VolumeIdentity got)
    {
        byte[] wu = want.Uuid ?? new byte[16];
        byte[] gu = got.Uuid ?? new byte[16];
        if (!wu.AsSpan().SequenceEqual(gu))
        {
            return $"ext4lite: superblock UUID mismatch: got {Convert.ToHexStringLower(gu)}, want {Convert.ToHexStringLower(wu)}";
        }
        if (want.Clean && !got.Clean)
        {
            return "ext4lite: backing volume was modified or left unclean before restore";
        }
        if (got.HasJournal != want.HasJournal || got.JournalSeq != want.JournalSeq)
        {
            return $"ext4lite: journal sequence mismatch: got (journal={B(got.HasJournal)}, seq={got.JournalSeq}), want (journal={B(want.HasJournal)}, seq={want.JournalSeq})";
        }
        if (got.MntCount != want.MntCount || got.Wtime != want.Wtime || got.BlocksCount != want.BlocksCount ||
            got.FreeBlocks != want.FreeBlocks || got.FreeInodes != want.FreeInodes || got.LastOrphan != want.LastOrphan)
        {
            return $"ext4lite: superblock generation mismatch: got (mnt={got.MntCount}, wtime={got.Wtime}, blocks={got.BlocksCount}, freeBlocks={got.FreeBlocks}, freeInodes={got.FreeInodes}, orphan={got.LastOrphan}), " +
                $"want (mnt={want.MntCount}, wtime={want.Wtime}, blocks={want.BlocksCount}, freeBlocks={want.FreeBlocks}, freeInodes={want.FreeInodes}, orphan={want.LastOrphan})";
        }
        return null;

        static string B(bool v) => v ? "true" : "false";
    }
}

internal sealed partial class Ext4Filesystem : IFilesystemImplPrepareSave, IFilesystemImplBeforeResume, IFilesystemImplSaveRestoreExtension
{
    /// <summary>
    /// Writes the dirty chunks of active mappings without consuming the
    /// deferred write-back errors (Go: flushMappedForSave).
    /// </summary>
    private Ext4Error? FlushMappedForSave()
    {
        List<Ext4Inode> list = RegularInodes();
        List<Ext4Error?>? errs = null;
        foreach (Ext4Inode ino in list)
        {
            Ext4Error? err = RetryFlushHeld(() => ino.FlushMapped(0, ulong.MaxValue));
            if (err is not null)
            {
                (errs ??= []).Add(err);
            }
        }
        return Ext4Error.JoinList(errs);
    }

    // The regular inodes of the filesystem in inode order (Go walks its map).
    private List<Ext4Inode> RegularInodes()
    {
        var list = new List<Ext4Inode>();
        Mu.Lock();
        foreach (Ext4Inode ino in Inodes.Values)
        {
            if (ino.IsRegular())
            {
                list.Add(ino);
            }
        }
        Mu.Unlock();
        list.Sort(static (a, b) => a.Ino.CompareTo(b.Ino));
        return list;
    }

    /// <summary>Flushes and checkpoints the volume before a save (Go: PrepareSave).</summary>
    public void PrepareSave(IContext ctx)
    {
        StopFlusher();
        if (!ReadOnly)
        {
            Ext4Error? err = FlushMappedForSave();
            if (err is null)
            {
                err = V!.CheckpointForSave(out VolumeIdentity id);
                if (err is null)
                {
                    SavedIdentity = id;
                }
            }
            if (err is not null)
            {
                throw new StateException(Ext4Error.ToLinuxErr(err).Message());
            }
        }
        else
        {
            SavedIdentity = V!.OpenedIdentity;
        }
        Mu.Lock();
        Saved = true;
        Mu.Unlock();
        foreach (Ext4Inode ino in RegularInodes())
        {
            ino.Data.DropForSave();
        }
    }

    /// <summary>Restarts the writable session after a save (Go: BeforeResume).</summary>
    public void BeforeResume(IContext ctx)
    {
        Mu.Lock();
        Saved = false;
        Mu.Unlock();
        if (V is null || ReadOnly)
        {
            return;
        }
        Ext4Error? err = V.ResumeAfterSave();
        if (err is not null)
        {
            Log.Warningf($"ext4lite: resume volume after save: {err.Message}");
            return;
        }
        StartFlusher();
    }

    /// <summary>Rebinds the restored inodes to a reopened volume (Go: CompleteRestore).</summary>
    public Errno CompleteRestore(IContext ctx)
    {
        string? fail = CompleteRestoreLocked(ctx);
        if (fail is not null)
        {
            throw new StateException($"vfs.CompleteRestore() failed: {fail}");
        }
        return Errno.NOERRNO;
    }

    private string? CompleteRestoreLocked(IContext ctx)
    {
        if (UniqueID.Length == 0)
        {
            return "ext4lite: cannot restore filesystem with empty UniqueID";
        }
        IReadOnlyDictionary<string, Volume>? vmap = Ext4lite.RestoreVolumeMapFromContext(ctx);
        if (vmap is null)
        {
            return "ext4lite: missing CtxRestoreVolumeMap in restore context";
        }
        if (!vmap.TryGetValue(UniqueID, out Volume? vol) || vol is null)
        {
            return $"ext4lite: no pre-opened Volume in CtxRestoreVolumeMap for unique ID {GoText.Quote(UniqueID)}";
        }
        if (vol.V.ReadOnly != ReadOnly)
        {
            return $"ext4lite: restore volume readOnly={(vol.V.ReadOnly ? "true" : "false")} does not match saved filesystem readOnly={(ReadOnly ? "true" : "false")}";
        }
        string? verr = Ext4lite.VerifyIdentity(SavedIdentity, vol.V.OpenedIdentity);
        if (verr is not null)
        {
            return verr;
        }
        if (SavedIdentity.LastOrphan != 0 && !vol.V.DeferredOrphanCleanup)
        {
            return $"ext4lite: restore volume for unique ID {GoText.Quote(UniqueID)} must open with DeferOrphanCleanup=true";
        }
        if (!vol.TryMount())
        {
            return $"ext4lite: restore volume for unique ID {GoText.Quote(UniqueID)} is already mounted";
        }

        Mu.Lock();
        var inodes = new List<Ext4Inode>(Inodes.Values);
        Mu.Unlock();
        inodes.Sort(static (a, b) => a.Ino.CompareTo(b.Ino));

        var bound = new List<Node>(inodes.Count);
        string? Rollback(string err)
        {
            foreach (Node n in bound)
            {
                vol.V.UnrebindNode(n);
            }
            Mu.Lock();
            foreach (Ext4Inode ino in Inodes.Values)
            {
                ino.N = null;
            }
            Mu.Unlock();
            vol.Unmount();
            return err;
        }

        foreach (Ext4Inode ino in inodes)
        {
            Ext4Error? err = vol.V.RebindNode(ino.Ino, out Node? n);
            if (err is not null)
            {
                return Rollback(err.Message);
            }
            bound.Add(n!);
            n!.Mu.RLock();
            ushort kind = (ushort)(n.Mode & Ext4lite.ModeTypeMask);
            n.Mu.RUnlock();
            if (kind != ino.Kind)
            {
                return Rollback($"ext4lite: inode {ino.Ino} mode kind 0x{kind:x} does not match saved kind 0x{ino.Kind:x}");
            }
            ino.N = n;
        }

        if (!ReadOnly)
        {
            Ext4Error? err = vol.V.EnsureSessionStarted() ?? vol.V.CompleteDeferredOrphans();
            if (err is not null)
            {
                return Rollback(err.Message);
            }
        }

        ulong sectors = DevSectors;
        if (sectors == 0)
        {
            sectors = vol.V.Statfs().Blocks * (Ext4lite.BlockSize / BlockdevPkg.SectorSize);
            DevSectors = sectors;
        }
        if (Dev is not null)
        {
            Dev.SetSectors(sectors, Blockdev.SectorsHandlerID.SectorsStatic);
            if (Dev.Stats is not null)
            {
                Dev.Stats.SetClock(null);
                vol.V.SetStats(Dev.Stats);
            }
            else
            {
                Dev.Stats = vol.V.Stats;
            }
        }
        else
        {
            if (!BlockdevPkg.Of(Vfsfs.VirtualFilesystem()).TryAdd(new Blockdev.Options { Stats = vol.V.Stats, SectorsCount = sectors, ReadOnly = vol.V.ReadOnly }, out Blockdev.Device? dev))
            {
                return Rollback("blockdev: no free disk name");
            }
            Dev = dev;
        }

        Vol = vol;
        V = vol.V;
        vol.DataSync = SyncMapped;
        vol.SetLive(UniqueID, true);
        if (!ReadOnly)
        {
            StartFlusher();
        }
        return null;
    }
}
