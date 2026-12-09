// Port of pkg/sentry/fsimpl/ext4lite/mkfs.go.

using System.Security.Cryptography;
using System.Text;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

public static partial class Ext4lite
{
    /// <summary>
    /// Starts block 0 of a file while the first format runs. A file that has
    /// the marker and no superblock is a format that a crash cut short.
    /// </summary>
    internal const string MkfsMarker = "EXT4LITE-MKFS-IN-PROGRESS";

    /// <summary>The random source of the UUID and the hash seed (Go: crypto/rand.Read). Tests pin it.</summary>
    internal static Action<Span<byte>> RandRead = RandomNumberGenerator.Fill;

    /// <summary>A random source for formats on this thread only, ahead of RandRead. Tests pin it.</summary>
    [ThreadStatic]
    internal static Action<Span<byte>>? ThreadRandRead;

    /// <summary>Reports whether hf holds the remains of a format that did not finish.</summary>
    internal static Ext4Error? UnfinishedFormat(IHostFile hf, out bool unfinished)
    {
        unfinished = false;
        byte[] b = new byte[BlockSize];
        Ext4Error? err = hf.ReadAt(b, 0, out _);
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        unfinished = b.AsSpan(0, MkfsMarker.Length).SequenceEqual(Encoding.ASCII.GetBytes(MkfsMarker)) && U16(b, SuperOffset + SbMagic) != SuperMagic;
        return null;
    }

    /// <summary>
    /// Writes an empty volume of one block group into hf. The result has the
    /// root directory and the journal, and it has the valid bit set. The
    /// format is restartable: the marker goes first and the superblock last.
    /// </summary>
    internal static Ext4Error? FormatVolume(IHostFile hf, Tstamp now)
    {
        Ext4Error? err = hf.Truncate(0);
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        byte[] marker = new byte[BlockSize];
        Encoding.ASCII.GetBytes(MkfsMarker).CopyTo(marker, 0);
        err = hf.WriteAt(marker, 0, out _);
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        err = hf.Sync();
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        err = hf.EnsureSize(GroupBytes);
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        err = hf.Size(out long size);
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        var v = new VolumeEngine
        {
            Hf = hf,
            MaxGroups = (uint)MaxGroupsConst,
            MaxBytes = MaxVolumeBytesConst,
            Now = () => now,
            HostBytes = size,
            State = StateValid,
            DiskGroups = 1,
            HasPunchCond = true,
        };
        Group g = Group.New(0);
        for (uint i = 0; i < FirstIno - 1; i++)
        {
            g.Inodes.Set(i);
        }
        g.Desc.FreeInodes = InodesPerGroup - (FirstIno - 1);
        g.Desc.UsedDirs = 1;
        v.Groups = [g];
        v.FreeBlocksTotal = g.Desc.FreeBlocks;
        v.FreeInodesTotal = g.Desc.FreeInodes;
        v.InitSuperLocked(now);
        v.SbDirty = true;
        v.DescDirty = true;
        err = v.CreateJournal(false, out _);
        if (err is not null)
        {
            return err;
        }
        var root = new Node(v, RootIno)
        {
            Mode = (ushort)(ModeDir | 0x1ED /* 0755 */),
            Links = 2,
            Flags = FlagExtents,
            Atime = now,
            Mtime = now,
            Ctime = now,
            Crtime = now,
            Dir = new DirData(),
        };
        v.Nodes[RootIno] = root;
        err = root.InitDir(RootIno);
        if (err is not null)
        {
            return err;
        }
        return v.FlushDirectLocked();
    }
}

internal sealed partial class VolumeEngine
{
    /// <summary>Fills the fixed fields of the superblock.</summary>
    public void InitSuperLocked(Tstamp now)
    {
        Span<byte> sb = Sb;
        sb.Clear();
        uint t = (uint)now.Sec;
        Ext4lite.Put32(sb, Ext4lite.SbLogBlockSize, 2);
        Ext4lite.Put32(sb, Ext4lite.SbLogClusterSize, 2);
        Ext4lite.Put32(sb, Ext4lite.SbBlocksPerGroup, Ext4lite.BlocksPerGroup);
        Ext4lite.Put32(sb, Ext4lite.SbClustersPerGrp, Ext4lite.BlocksPerGroup);
        Ext4lite.Put32(sb, Ext4lite.SbInodesPerGroup, Ext4lite.InodesPerGroup);
        Ext4lite.Put16(sb, Ext4lite.SbMaxMntCount, 0xFFFF);
        Ext4lite.Put16(sb, Ext4lite.SbMagic, Ext4lite.SuperMagic);
        Ext4lite.Put16(sb, Ext4lite.SbErrors, 1);
        Ext4lite.Put32(sb, Ext4lite.SbLastCheck, t);
        Ext4lite.Put32(sb, Ext4lite.SbRevLevel, 1);
        Ext4lite.Put32(sb, Ext4lite.SbFirstIno, Ext4lite.FirstIno);
        Ext4lite.Put16(sb, Ext4lite.SbInodeSize, Ext4lite.InodeSize);
        Ext4lite.Put32(sb, Ext4lite.SbFeatureCompat, Ext4lite.FeatCompat);
        Ext4lite.Put32(sb, Ext4lite.SbFeatureIncompat, Ext4lite.FeatIncompat);
        Ext4lite.Put32(sb, Ext4lite.SbFeatureRoCompat, Ext4lite.FeatRoCompat);
        (Ext4lite.ThreadRandRead ?? Ext4lite.RandRead)(sb.Slice(Ext4lite.SbUUID, 16));
        (Ext4lite.ThreadRandRead ?? Ext4lite.RandRead)(sb.Slice(Ext4lite.SbHashSeed, 16));
        sb[Ext4lite.SbDefHashVersion] = 1;
        Ext4lite.Put16(sb, Ext4lite.SbDescSize, Ext4lite.DescSize);
        Ext4lite.Put32(sb, Ext4lite.SbDefaultMountOpt, 0xC);
        Ext4lite.Put32(sb, Ext4lite.SbMkfsTime, t);
        Ext4lite.Put16(sb, Ext4lite.SbMinExtraIsize, Ext4lite.ExtraIsize);
        Ext4lite.Put16(sb, Ext4lite.SbWantExtraIsize, Ext4lite.ExtraIsize);
        Ext4lite.Put32(sb, Ext4lite.SbFlags, 2);
    }
}
