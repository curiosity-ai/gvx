// Port of pkg/sentry/fsimpl/ext4lite/ondisk.go and geometry.go: the on-disk
// constants, the group descriptor and extent codecs, and the block group
// geometry.

using System.Buffers.Binary;
using System.Runtime.CompilerServices;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>Package-level declarations of pkg/sentry/fsimpl/ext4lite.</summary>
public static partial class Ext4lite
{
    // Geometry of every ext4lite volume. The values follow the GVXIP-002
    // profile of mkfs.ext4 -b 4096 -g 4096 -I 256 -N 4096 per group.
    internal const int BlockSize = 4096;
    internal const int BlockShift = 12;
    internal const uint BlocksPerGroup = 4096;
    internal const uint InodesPerGroup = 4096;
    internal const int InodeSize = 256;
    internal const int DescSize = 64;
    internal const uint DescsPerBlock = BlockSize / DescSize;
    internal const uint InodesPerBlock = BlockSize / InodeSize;
    internal const uint InodeTableBlocks = InodesPerGroup * InodeSize / BlockSize;
    internal const long GroupBytes = BlocksPerGroup * BlockSize;

    /// <summary>The size limit of a volume (64 TiB).</summary>
    internal const long MaxVolumeBytesConst = 64L << 40;

    internal const long MaxGroupsConst = MaxVolumeBytesConst / GroupBytes;

    /// <summary>
    /// The maximum number of block groups that can hold inodes within the
    /// 32-bit s_inodes_count superblock field.
    /// </summary>
    internal const uint MaxInodeGroups = (uint)(((1L << 32) - 1) / InodesPerGroup);

    internal const int SuperOffset = 1024;
    internal const int SuperSize = 1024;
    internal const ushort SuperMagic = 0xEF53;

    internal const uint FirstIno = 11;
    internal const uint RootIno = 2;

    /// <summary>The size of the extra inode fields.</summary>
    internal const int ExtraIsize = 32;
    internal const int IbodyOffset = 128 + ExtraIsize;
    internal const int IbodySize = InodeSize - IbodyOffset;

    /// <summary>Starts the in-inode xattr area and the xattr block.</summary>
    internal const uint XattrMagic = 0xEA020000;

    // Feature flags of the profile.
    internal const uint CompatExtAttr = 0x0008;
    internal const uint IncompatFiletype = 0x0002;
    internal const uint IncompatMetaBG = 0x0010;
    internal const uint IncompatExtents = 0x0040;
    internal const uint Incompat64bit = 0x0080;
    internal const uint IncompatInlineData = 0x8000;
    internal const uint RoCompatSparseSuper = 0x0001;
    internal const uint RoCompatLargeFile = 0x0002;
    internal const uint RoCompatExtraIsize = 0x0040;
    internal const uint FeatCompat = CompatExtAttr;
    internal const uint FeatIncompat = IncompatFiletype | IncompatMetaBG | IncompatExtents | Incompat64bit | IncompatInlineData;
    internal const uint FeatRoCompat = RoCompatSparseSuper | RoCompatLargeFile | RoCompatExtraIsize;

    // Superblock state bits.
    internal const ushort StateValid = 0x0001;
    internal const ushort StateError = 0x0002;

    // Inode flags.
    internal const uint FlagExtents = 0x00080000;
    internal const uint FlagInlineData = 0x10000000;

    // Inode mode bits.
    internal const ushort ModeTypeMask = 0xF000;
    internal const ushort ModeSocket = 0xC000;
    internal const ushort ModeSymlink = 0xA000;
    internal const ushort ModeRegular = 0x8000;
    internal const ushort ModeBlock = 0x6000;
    internal const ushort ModeDir = 0x4000;
    internal const ushort ModeChar = 0x2000;
    internal const ushort ModeFIFO = 0x1000;

    // Directory entry file types.
    internal const byte FtUnknown = 0;
    internal const byte FtRegular = 1;
    internal const byte FtDir = 2;
    internal const byte FtChar = 3;
    internal const byte FtBlock = 4;
    internal const byte FtFIFO = 5;
    internal const byte FtSocket = 6;
    internal const byte FtSymlink = 7;

    // Offsets inside the 1024-byte superblock.
    internal const int SbInodesCount = 0x00;
    internal const int SbBlocksCountLo = 0x04;
    internal const int SbRBlocksCountLo = 0x08;
    internal const int SbFreeBlocksLo = 0x0C;
    internal const int SbFreeInodes = 0x10;
    internal const int SbFirstDataBlock = 0x14;
    internal const int SbLogBlockSize = 0x18;
    internal const int SbLogClusterSize = 0x1C;
    internal const int SbBlocksPerGroup = 0x20;
    internal const int SbClustersPerGrp = 0x24;
    internal const int SbInodesPerGroup = 0x28;
    internal const int SbMtime = 0x2C;
    internal const int SbWtime = 0x30;
    internal const int SbMntCount = 0x34;
    internal const int SbMaxMntCount = 0x36;
    internal const int SbMagic = 0x38;
    internal const int SbState = 0x3A;
    internal const int SbErrors = 0x3C;
    internal const int SbMinorRev = 0x3E;
    internal const int SbLastCheck = 0x40;
    internal const int SbCheckInterval = 0x44;
    internal const int SbCreatorOS = 0x48;
    internal const int SbRevLevel = 0x4C;
    internal const int SbFirstIno = 0x54;
    internal const int SbInodeSize = 0x58;
    internal const int SbBlockGroupNr = 0x5A;
    internal const int SbFeatureCompat = 0x5C;
    internal const int SbFeatureIncompat = 0x60;
    internal const int SbFeatureRoCompat = 0x64;
    internal const int SbUUID = 0x68;
    internal const int SbVolumeName = 0x78;
    internal const int SbReservedGDT = 0xCE;
    internal const int SbHashSeed = 0xEC;
    internal const int SbDefHashVersion = 0xFC;
    internal const int SbDescSize = 0xFE;
    internal const int SbDefaultMountOpt = 0x100;
    internal const int SbFirstMetaBG = 0x104;
    internal const int SbMkfsTime = 0x108;
    internal const int SbBlocksCountHi = 0x150;
    internal const int SbRBlocksCountHi = 0x154;
    internal const int SbFreeBlocksHi = 0x158;
    internal const int SbMinExtraIsize = 0x15C;
    internal const int SbWantExtraIsize = 0x15E;
    internal const int SbFlags = 0x160;

    // Offsets inside a 64-byte group descriptor.
    internal const int GdBlockBitmapLo = 0x00;
    internal const int GdInodeBitmapLo = 0x04;
    internal const int GdInodeTableLo = 0x08;
    internal const int GdFreeBlocksLo = 0x0C;
    internal const int GdFreeInodesLo = 0x0E;
    internal const int GdUsedDirsLo = 0x10;
    internal const int GdFlags = 0x12;
    internal const int GdItableUnusedLo = 0x1C;
    internal const int GdBlockBitmapHi = 0x20;
    internal const int GdInodeBitmapHi = 0x24;
    internal const int GdInodeTableHi = 0x28;
    internal const int GdFreeBlocksHi = 0x2C;
    internal const int GdFreeInodesHi = 0x2E;
    internal const int GdUsedDirsHi = 0x30;

    // Offsets inside a 256-byte inode.
    internal const int InMode = 0x00;
    internal const int InUID = 0x02;
    internal const int InSizeLo = 0x04;
    internal const int InAtime = 0x08;
    internal const int InCtime = 0x0C;
    internal const int InMtime = 0x10;
    internal const int InDtime = 0x14;
    internal const int InGID = 0x18;
    internal const int InLinks = 0x1A;
    internal const int InBlocksLo = 0x1C;
    internal const int InFlags = 0x20;
    internal const int InBlock = 0x28;
    internal const int InGen = 0x64;
    internal const int InFileACLLo = 0x68;
    internal const int InSizeHi = 0x6C;
    internal const int InBlocksHi = 0x74;
    internal const int InFileACLHi = 0x76;
    internal const int InUIDHi = 0x78;
    internal const int InGIDHi = 0x7A;
    internal const int InExtraSize = 0x80;
    internal const int InCtimeEx = 0x84;
    internal const int InMtimeEx = 0x88;
    internal const int InAtimeEx = 0x8C;
    internal const int InCrtime = 0x90;
    internal const int InCrtimeEx = 0x94;

    /// <summary>The size of i_block in bytes.</summary>
    internal const int IBlockSize = 60;

    // Extent tree limits.
    internal const ushort ExtMagic = 0xF30A;
    internal const uint MaxExtentLen = 32768;
    internal const int RootExtents = 4;
    internal const int LeafExtents = (BlockSize - 12) / 12;
    internal const int ExtHeaderSize = 12;
    internal const int ExtEntrySize = 12;
    internal const uint MaxLogicalBlock = uint.MaxValue;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static uint U32(ReadOnlySpan<byte> b, int off) => BinaryPrimitives.ReadUInt32LittleEndian(b[off..]);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static ushort U16(ReadOnlySpan<byte> b, int off) => BinaryPrimitives.ReadUInt16LittleEndian(b[off..]);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static ulong U64(ReadOnlySpan<byte> b, int off) => BinaryPrimitives.ReadUInt64LittleEndian(b[off..]);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void Put32(Span<byte> b, int off, uint v) => BinaryPrimitives.WriteUInt32LittleEndian(b[off..], v);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void Put16(Span<byte> b, int off, ushort v) => BinaryPrimitives.WriteUInt16LittleEndian(b[off..], v);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void Put64(Span<byte> b, int off, ulong v) => BinaryPrimitives.WriteUInt64LittleEndian(b[off..], v);

    internal static void EncodeExtentHeader(Span<byte> b, int entries, int max, int depth)
    {
        Put16(b, 0, ExtMagic);
        Put16(b, 2, (ushort)entries);
        Put16(b, 4, (ushort)max);
        Put16(b, 6, (ushort)depth);
        Put32(b, 8, 0);
    }

    internal static void EncodeExtent(Span<byte> b, Extent e)
    {
        Put32(b, 0, e.Lblk);
        ushort ln = (ushort)e.N;
        if (e.Uninit)
        {
            ln += (ushort)UninitExtentOffset;
        }
        Put16(b, 4, ln);
        Put16(b, 6, (ushort)(e.Pblk >> 32));
        Put32(b, 8, (uint)e.Pblk);
    }

    /// <summary>
    /// Reads an extent entry. An ee_len above maxExtentLen marks an
    /// uninitialized extent whose length is ee_len minus maxExtentLen.
    /// </summary>
    internal static Extent DecodeExtent(ReadOnlySpan<byte> b)
    {
        ushort ln = U16(b, 4);
        var e = new Extent { Lblk = U32(b, 0), Pblk = (ulong)U16(b, 6) << 32 | U32(b, 8) };
        if (ln > MaxExtentLen)
        {
            e.Uninit = true;
            ln -= (ushort)UninitExtentOffset;
        }
        e.N = ln;
        return e;
    }

    internal static void EncodeExtentIdx(Span<byte> b, uint lblk, ulong leaf)
    {
        Put32(b, 0, lblk);
        Put32(b, 4, (uint)leaf);
        Put16(b, 8, (ushort)(leaf >> 32));
        Put16(b, 10, 0);
    }

    internal static (uint Lblk, ulong Leaf) DecodeExtentIdx(ReadOnlySpan<byte> b) =>
        (U32(b, 0), (ulong)U16(b, 8) << 32 | U32(b, 4));

    internal static int RoundUp4(int n) => (n + 3) & ~3;

    // Geometry (geometry.go).

    /// <summary>Reports whether n is a power of base, with the exponent 1 or more.</summary>
    internal static bool IsPowerOf(uint n, uint b)
    {
        while (true)
        {
            if (n < b)
            {
                return false;
            }
            if (n == b)
            {
                return true;
            }
            if (n % b != 0)
            {
                return false;
            }
            n /= b;
        }
    }

    /// <summary>Reports whether group g holds a copy of the superblock.</summary>
    internal static bool HasSuper(uint g)
    {
        if (g <= 1)
        {
            return true;
        }
        if ((g & 1) == 0)
        {
            return false;
        }
        return IsPowerOf(g, 3) || IsPowerOf(g, 5) || IsPowerOf(g, 7);
    }

    /// <summary>Returns 1 when group g holds a superblock copy, and 0 otherwise.</summary>
    internal static ulong SuperBlocksOf(uint g) => HasSuper(g) ? 1UL : 0UL;

    /// <summary>Reports whether group g holds a descriptor block of its meta-group.</summary>
    internal static bool HasMetaDesc(uint g)
    {
        uint rem = g % DescsPerBlock;
        return rem == 0 || rem == 1 || rem == DescsPerBlock - 1;
    }

    /// <summary>The number of blocks at the start of group g that hold a superblock copy and a descriptor block.</summary>
    internal static ulong GroupOverhead(uint g)
    {
        ulong ov = SuperBlocksOf(g);
        if (HasMetaDesc(g))
        {
            ov++;
        }
        return ov;
    }

    /// <summary>The block that holds the primary copy of descriptor block bi.</summary>
    internal static ulong PrimaryDescBlock(uint bi)
    {
        uint bg = bi * DescsPerBlock;
        return GroupStart(bg) + SuperBlocksOf(bg);
    }

    /// <summary>The descriptor block inside group g of a meta-group.</summary>
    internal static ulong MetaDescBlock(uint g) => GroupStart(g) + SuperBlocksOf(g);

    /// <summary>
    /// The number of allocatable inodes in group g. Groups at or above
    /// maxInodeGroups hold data blocks only.
    /// </summary>
    internal static uint InodesOfGroup(uint g) => g >= MaxInodeGroups ? 0 : InodesPerGroup;

    internal static ulong GroupStart(uint g) => (ulong)g * BlocksPerGroup;

    internal static ulong BlockBitmapBlock(uint g) => GroupStart(g) + GroupOverhead(g);

    internal static ulong InodeBitmapBlock(uint g) => BlockBitmapBlock(g) + 1;

    internal static ulong InodeTableStart(uint g) => BlockBitmapBlock(g) + 2;

    /// <summary>The first block of group g that file data can use.</summary>
    internal static ulong DataStartBlock(uint g) => InodeTableStart(g) + InodeTableBlocks;

    /// <summary>The number of descriptor blocks that groups groups need.</summary>
    internal static uint DescBlocks(uint groups) => (groups + DescsPerBlock - 1) / DescsPerBlock;

    /// <summary>Reports whether block b holds the superblock, descriptors, a bitmap, or an inode table.</summary>
    internal static bool IsMetadataBlock(ulong b)
    {
        uint g = (uint)(b / BlocksPerGroup);
        return b % BlocksPerGroup < GroupOverhead(g) + 2 + InodeTableBlocks;
    }

    /// <summary>Reports whether block b can hold file data in a volume of blocksCount blocks.</summary>
    internal static bool IsValidDataBlock(ulong b, ulong blocksCount) => b < blocksCount && !IsMetadataBlock(b);

    /// <summary>The block and byte offset of inode ino in the inode table. ino counts from 1.</summary>
    internal static (ulong Block, int Off) InodeLocation(uint ino)
    {
        uint idx = ino - 1;
        uint g = idx / InodesPerGroup;
        uint within = idx % InodesPerGroup;
        return (InodeTableStart(g) + within / InodesPerBlock, (int)(within % InodesPerBlock) * InodeSize);
    }

    /// <summary>The number of metadata blocks of group idx.</summary>
    internal static uint MetaBlocksOf(uint idx) => (uint)GroupOverhead(idx) + 2 + InodeTableBlocks;
}

/// <summary>The parsed group descriptor of one block group (Go: groupDesc).</summary>
internal struct GroupDesc
{
    public ulong BlockBitmap;
    public ulong InodeBitmap;
    public ulong InodeTable;
    public uint FreeBlocks;
    public uint FreeInodes;
    public uint UsedDirs;

    public readonly void Encode(Span<byte> b)
    {
        b[..Ext4lite.DescSize].Clear();
        Ext4lite.Put32(b, Ext4lite.GdBlockBitmapLo, (uint)BlockBitmap);
        Ext4lite.Put32(b, Ext4lite.GdInodeBitmapLo, (uint)InodeBitmap);
        Ext4lite.Put32(b, Ext4lite.GdInodeTableLo, (uint)InodeTable);
        Ext4lite.Put16(b, Ext4lite.GdFreeBlocksLo, (ushort)FreeBlocks);
        Ext4lite.Put16(b, Ext4lite.GdFreeInodesLo, (ushort)FreeInodes);
        Ext4lite.Put16(b, Ext4lite.GdUsedDirsLo, (ushort)UsedDirs);
        Ext4lite.Put32(b, Ext4lite.GdBlockBitmapHi, (uint)(BlockBitmap >> 32));
        Ext4lite.Put32(b, Ext4lite.GdInodeBitmapHi, (uint)(InodeBitmap >> 32));
        Ext4lite.Put32(b, Ext4lite.GdInodeTableHi, (uint)(InodeTable >> 32));
        Ext4lite.Put16(b, Ext4lite.GdFreeBlocksHi, (ushort)(FreeBlocks >> 16));
        Ext4lite.Put16(b, Ext4lite.GdFreeInodesHi, (ushort)(FreeInodes >> 16));
        Ext4lite.Put16(b, Ext4lite.GdUsedDirsHi, (ushort)(UsedDirs >> 16));
    }

    public void Decode(ReadOnlySpan<byte> b)
    {
        BlockBitmap = Ext4lite.U32(b, Ext4lite.GdBlockBitmapLo) | (ulong)Ext4lite.U32(b, Ext4lite.GdBlockBitmapHi) << 32;
        InodeBitmap = Ext4lite.U32(b, Ext4lite.GdInodeBitmapLo) | (ulong)Ext4lite.U32(b, Ext4lite.GdInodeBitmapHi) << 32;
        InodeTable = Ext4lite.U32(b, Ext4lite.GdInodeTableLo) | (ulong)Ext4lite.U32(b, Ext4lite.GdInodeTableHi) << 32;
        FreeBlocks = Ext4lite.U16(b, Ext4lite.GdFreeBlocksLo) | (uint)Ext4lite.U16(b, Ext4lite.GdFreeBlocksHi) << 16;
        FreeInodes = Ext4lite.U16(b, Ext4lite.GdFreeInodesLo) | (uint)Ext4lite.U16(b, Ext4lite.GdFreeInodesHi) << 16;
        UsedDirs = Ext4lite.U16(b, Ext4lite.GdUsedDirsLo) | (uint)Ext4lite.U16(b, Ext4lite.GdUsedDirsHi) << 16;
    }
}

/// <summary>One run of file blocks. A file block is a logical 4 KiB block (Go: extent).</summary>
internal struct Extent : IEquatable<Extent>
{
    public uint Lblk;

    /// <summary>1 to maxExtentLen, or to maxUninitExtentLen when uninit.</summary>
    public uint N;

    public ulong Pblk;

    /// <summary>Marks an extent whose blocks read as zeros until a write sets them.</summary>
    public bool Uninit;

    public Extent(uint lblk, uint n, ulong pblk, bool uninit = false)
    {
        Lblk = lblk;
        N = n;
        Pblk = pblk;
        Uninit = uninit;
    }

    public readonly uint End() => Lblk + N;

    public readonly ulong Pend() => Pblk + N;

    public readonly ulong Pbn(uint l) => Pblk + (l - Lblk);

    /// <summary>The longest run that e may have, which depends on its kind.</summary>
    public readonly uint MaxLen() => Uninit ? Ext4lite.MaxUninitExtentLen : Ext4lite.MaxExtentLen;

    /// <summary>The part of e that covers the file blocks [lb0, lb1).</summary>
    public readonly Extent Sub(uint lb0, uint lb1) => new(lb0, lb1 - lb0, Pbn(lb0), Uninit);

    public readonly bool Equals(Extent o) => Lblk == o.Lblk && N == o.N && Pblk == o.Pblk && Uninit == o.Uninit;

    public override readonly bool Equals(object? obj) => obj is Extent o && Equals(o);

    public override readonly int GetHashCode() => HashCode.Combine(Lblk, N, Pblk, Uninit);

    public static bool operator ==(Extent a, Extent b) => a.Equals(b);

    public static bool operator !=(Extent a, Extent b) => !a.Equals(b);
}

public static partial class Ext4lite
{
    /// <summary>io.EOF.</summary>
    internal static readonly Ext4Error EOF = Ext4Error.New("EOF");

    /// <summary>The longest symlink target.</summary>
    internal const ulong MaxSymlinkTarget = 4095;

    /// <summary>Go's %#o of a mode.</summary>
    internal static string GoOctal(ushort v) => v == 0 ? "0" : "0" + Convert.ToString(v, 8);
}
