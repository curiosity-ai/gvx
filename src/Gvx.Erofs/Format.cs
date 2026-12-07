// On-disk EROFS structures and constants (pkg/erofs/erofs.go).
//
// The structs mirror the Go layouts field for field. Each is read with
// MemoryMarshal.Read, which equals the Go unsafe pointer cast on the
// little-endian hosts the port supports. ErofsLayoutTests pins every size.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Gvx.Erofs;

/// <summary>EROFS format constants.</summary>
public static class ErofsFormat
{
    public const uint SuperBlockMagicV1 = 0xe0f5e1e2;
    public const ulong SuperBlockOffset = 1024;
    public const int InodeSlotBits = 5;
    public const int MaxNameLen = 255;

    public const int InodeLayoutBit = 0;
    public const int InodeLayoutBits = 1;
    public const int InodeDataLayoutBit = 1;
    public const int InodeDataLayoutBits = 3;

    public const ushort InodeLayoutCompact = 0;
    public const ushort InodeLayoutExtended = 1;

    public const ushort InodeDataLayoutFlatPlain = 0;
    public const ushort InodeDataLayoutFlatCompressionLegacy = 1;
    public const ushort InodeDataLayoutFlatInline = 2;
    public const ushort InodeDataLayoutFlatCompression = 3;
    public const ushort InodeDataLayoutChunkBased = 4;
    public const ushort InodeDataLayoutMax = 5;

    public const uint FeatureCompatSuperBlockChecksum = 0x00000001;
    public const uint FeatureIncompatChunkedFile = 0x4;
    public const uint FeatureIncompatSupported = FeatureIncompatChunkedFile;

    public const int SuperBlockSize = 128;
    public const int InodeCompactSize = 32;
    public const int InodeExtendedSize = 64;
    public const int DirentSize = 12;
    public const int BlockMapEntrySize = 4;
    public const int ChunkIndexSize = 8;

    public const ushort ChunkFormatBlkBits = 0x001f;
    public const ushort ChunkFormatIndexes = 0x0020;
    public const ushort ChunkFormatSupported = ChunkFormatBlkBits | ChunkFormatIndexes;

    /// <summary>Block address that marks an unmapped chunk (a hole).</summary>
    public const uint NullAddr = uint.MaxValue;

    /// <summary>Byte offset of SuperBlock.Checksum within the superblock.</summary>
    public const int SuperBlockChecksumOffset = 4;

    internal const int MaxBlockSizeBits = 16;

    // Extended attributes (xattr_xplat.go).
    public const int XattrIbodyHeaderSize = 12;
    public const int XattrEntryHeaderSize = 4;
    public const int XattrAlign = 4;
    public const byte XattrLongPrefixFlag = 0x80;
    public const int MaxXattrIbodySize = XattrIbodyHeaderSize + XattrAlign * ((1 << 16) - 2);

    public const byte XattrIndexUser = 1;
    public const byte XattrIndexPosixACLAccess = 2;
    public const byte XattrIndexPosixACLDefault = 3;
    public const byte XattrIndexTrusted = 4;
    public const byte XattrIndexLustre = 5;
    public const byte XattrIndexSecurity = 6;

    /// <summary>Returns the inline xattr area size for an inode's xattr count.</summary>
    public static uint XattrIbodySize(ushort icount) =>
        icount == 0 ? 0 : XattrIbodyHeaderSize + XattrAlign * ((uint)icount - 1);

    /// <summary>Inverse of XattrIbodySize.</summary>
    public static ushort XattrIcount(uint ibodySize) =>
        ibodySize == 0 ? (ushort)0 : (ushort)((ibodySize - XattrIbodyHeaderSize) / XattrAlign + 1);

    /// <summary>Returns the aligned on-disk size of one xattr entry.</summary>
    public static int XattrEntrySize(int nameLen, int valueLen) =>
        (XattrEntryHeaderSize + nameLen + valueLen + XattrAlign - 1) & ~(XattrAlign - 1);

    /// <summary>Returns the name prefix for a short xattr index, or an empty span if it has none.</summary>
    public static ReadOnlySpan<byte> XattrPrefix(byte index) => index switch
    {
        XattrIndexUser => "user."u8,
        XattrIndexPosixACLAccess => "system.posix_acl_access"u8,
        XattrIndexPosixACLDefault => "system.posix_acl_default"u8,
        XattrIndexTrusted => "trusted."u8,
        XattrIndexSecurity => "security."u8,
        _ => default,
    };
}

[InlineArray(16)]
public struct Bytes16
{
    private byte _e0;
}

[InlineArray(38)]
public struct Bytes38
{
    private byte _e0;
}

/// <summary>The EROFS superblock (struct erofs_super_block).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public struct SuperBlock
{
    public uint Magic;
    public uint Checksum;
    public uint FeatureCompat;
    public byte BlockSizeBits;
    public byte ExtSlots;
    public ushort RootNid;
    public ulong Inodes;
    public ulong BuildTime;
    public uint BuildTimeNsec;
    public uint Blocks;
    public uint MetaBlockAddr;
    public uint XattrBlockAddr;
    public Bytes16 UUID;
    public Bytes16 VolumeName;
    public uint FeatureIncompat;
    public ushort Union1;
    public ushort ExtraDevices;
    public ushort DevTableSlotOff;
    public Bytes38 Reserved;

    public readonly uint BlockSize() => 1u << BlockSizeBits;

    public readonly ulong BlockAddrToOffset(uint addr) => (ulong)addr << BlockSizeBits;

    public readonly ulong MetaOffset() => BlockAddrToOffset(MetaBlockAddr);

    public readonly ulong NidToOffset(ulong nid) => MetaOffset() + (nid << ErofsFormat.InodeSlotBits);
}

/// <summary>32-byte compact inode (struct erofs_inode_compact).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public struct InodeCompact
{
    public ushort Format;
    public ushort XattrCount;
    public ushort Mode;
    public ushort Nlink;
    public uint Size;
    public uint Reserved;
    public uint RawBlockAddr;
    public uint Ino;
    public ushort UID;
    public ushort GID;
    public uint Reserved2;
}

/// <summary>64-byte extended inode (struct erofs_inode_extended).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public struct InodeExtended
{
    public ushort Format;
    public ushort XattrCount;
    public ushort Mode;
    public ushort Reserved;
    public ulong Size;
    public uint RawBlockAddr;
    public uint Ino;
    public uint UID;
    public uint GID;
    public ulong Mtime;
    public uint MtimeNsec;
    public uint Nlink;
    public Bytes16 Reserved2;
}

/// <summary>12-byte directory entry (struct erofs_dirent).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public struct Dirent
{
    public uint NidLow;
    public uint NidHigh;
    public ushort NameOff;
    public byte FileType;
    public byte Reserved;

    public readonly ulong Nid() => ((ulong)NidHigh << 32) | NidLow;
}

/// <summary>8-byte chunk index entry (struct erofs_inode_chunk_index).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public struct ChunkIndex
{
    public ushort StartBlkHi;
    public ushort DeviceID;
    public uint StartBlkLo;
}

/// <summary>A run of file data (erofs.Extent).</summary>
public readonly record struct Extent(ulong Off, ulong Length, ulong ImageOff, bool Mapped, bool Inline);

/// <summary>Raised when an image cannot be opened. Message matches the Go error text.</summary>
public sealed class ErofsFormatException(string message) : Exception(message);
