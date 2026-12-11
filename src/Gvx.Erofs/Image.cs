// Port of the Image half of pkg/erofs/erofs.go.

using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Interop;
using Microsoft.Win32.SafeHandles;

namespace Gvx.Erofs;

/// <summary>
/// A read-only EROFS image (erofs.Image). Every accessor validates offsets
/// against the image size, so a corrupt image yields EFAULT or EUCLEAN rather
/// than an out-of-range read.
/// </summary>
public sealed class Image : IDisposable
{
    private readonly MappedRegion _region;
    // Inline copy of the region's pointer and length; reset before unmapping.
    private RegionView _bytes;
    private readonly SafeFileHandle? _src;
    private SuperBlock _sb;

    private Image(MappedRegion bytes, SafeFileHandle? src)
    {
        _region = bytes;
        _bytes = bytes.View;
        _src = src;
    }

    /// <summary>
    /// Maps src and validates the superblock. Takes ownership of src on
    /// success. Throws ErofsFormatException with the Go error text on failure.
    /// </summary>
    public static Image Open(SafeFileHandle src)
    {
        var region = MappedRegion.MapFile(src);
        return Init(new Image(region, src), region);
    }

    /// <summary>Opens an image held in memory. The array is pinned for the image lifetime.</summary>
    public static Image FromBytes(byte[] data)
    {
        var region = MappedRegion.FromArray(data);
        return Init(new Image(region, null), region);
    }

    private static Image Init(Image img, MappedRegion region)
    {
        try
        {
            img.InitSuperBlock();
            return img;
        }
        catch
        {
            region.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        _bytes = default;
        _region.Dispose();
        _src?.Dispose();
    }

    public SuperBlock SuperBlock => _sb;

    internal ref readonly SuperBlock Sb => ref _sb;

    public uint BlockSize() => _sb.BlockSize();

    public uint Blocks() => _sb.Blocks;

    public ulong RootNid() => _sb.RootNid;

    /// <summary>Total image size in bytes.</summary>
    public ulong Size => _bytes.Length;

    /// <summary>The host file backing the image, or null for in-memory images.</summary>
    public SafeFileHandle? File => _src;

    private void InitSuperBlock()
    {
        if (BytesAt(ErofsFormat.SuperBlockOffset, (ulong)ErofsFormat.SuperBlockSize, out var raw) != Errno.NOERRNO)
        {
            Log.Warningf($"Failed to deserialize erofs.SuperBlock from 0x{ErofsFormat.SuperBlockOffset:x}.");
            throw new ErofsFormatException("image size is too small");
        }
        _sb = MemoryMarshal.Read<SuperBlock>(raw);
        if (_sb.Magic != ErofsFormat.SuperBlockMagicV1)
        {
            throw new ErofsFormatException($"unknown magic: 0x{_sb.Magic:x}");
        }
        if (_sb.BlockSizeBits < HostArch.PageShift || _sb.BlockSizeBits > ErofsFormat.MaxBlockSizeBits)
        {
            throw new ErofsFormatException($"unsupported block size bits: {_sb.BlockSizeBits}");
        }
        VerifyChecksum(raw);
        uint unsupported = _sb.FeatureIncompat & ~ErofsFormat.FeatureIncompatSupported;
        if (unsupported != 0)
        {
            throw new ErofsFormatException($"unsupported incompatible features detected: 0x{unsupported:x}");
        }
    }

    private void VerifyChecksum(ReadOnlySpan<byte> raw)
    {
        if ((_sb.FeatureCompat & ErofsFormat.FeatureCompatSuperBlockChecksum) == 0)
        {
            return;
        }
        // The checksum covers the superblock with its checksum field zeroed,
        // then the rest of the first block. It is the raw CRC32C register
        // seeded with ~0 and stored without a final inversion.
        Span<byte> sb = stackalloc byte[ErofsFormat.SuperBlockSize];
        raw.CopyTo(sb);
        sb.Slice(ErofsFormat.SuperBlockChecksumOffset, 4).Clear();
        uint crc = Crc32C(uint.MaxValue, sb);
        ulong off = ErofsFormat.SuperBlockOffset + ErofsFormat.SuperBlockSize;
        if (BytesAt(off, BlockSize() - off, out var rest) != Errno.NOERRNO)
        {
            throw new ErofsFormatException("image size is too small");
        }
        crc = Crc32C(crc, rest);
        if (crc != _sb.Checksum)
        {
            throw new ErofsFormatException($"invalid checksum: 0x{crc:x}, expected: 0x{_sb.Checksum:x}");
        }
    }

    /// <summary>Updates a raw CRC32C register; uses the SSE4.2 or ARMv8 CRC instructions when present.</summary>
    internal static uint Crc32C(uint crc, ReadOnlySpan<byte> data)
    {
        while (data.Length >= 8)
        {
            crc = BitOperations.Crc32C(crc, BinaryPrimitives.ReadUInt64LittleEndian(data));
            data = data[8..];
        }
        foreach (byte b in data)
        {
            crc = BitOperations.Crc32C(crc, b);
        }
        return crc;
    }

    /// <summary>Reports whether [off, off+n) lies within the image (Go checkRange).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal bool CheckRange(ulong off, ulong n)
    {
        ulong size = _bytes.Length;
        ulong end = off + n;
        return off < size && off <= end && end <= size;
    }

    /// <summary>
    /// Returns the image bytes [off, off+n) without copying, or EFAULT.
    /// Divergence: a range longer than int.MaxValue also yields EFAULT, since
    /// a span cannot hold it; callers read large extents in pieces.
    /// </summary>
    public Errno BytesAt(ulong off, ulong n, out ReadOnlySpan<byte> bytes)
    {
        if (!CheckRange(off, n) || n > int.MaxValue)
        {
            bytes = default;
            return Cold.InvalidRange(off, n, _bytes.Length);
        }
        bytes = _bytes.SpanUnchecked(off, (int)n);
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Returns the stable address of image byte off after the range check of
    /// BytesAt, for callers that hand the bytes to code that takes raw
    /// blocks. The address is valid until the image is disposed.
    /// </summary>
    public Errno AddressAt(ulong off, ulong n, out nint addr)
    {
        if (!CheckRange(off, n) || n > int.MaxValue)
        {
            addr = 0;
            return Cold.InvalidRange(off, n, _bytes.Length);
        }
        addr = _bytes.AddressUnchecked(off);
        return Errno.NOERRNO;
    }

    /// <summary>The host descriptor of the image file (Go Image.FD), or -1 for in-memory images.</summary>
    public long FD() => _src is null ? -1 : (long)_src.DangerousGetHandle();

    private static bool CheckInodeAlignment(ulong off) => (off & ((1UL << ErofsFormat.InodeSlotBits) - 1)) == 0;

    /// <summary>Reads a T at off after checking alignment mask and range.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private Errno ReadAt<T>(ulong off, ulong alignMask, out T value) where T : unmanaged
    {
        ulong size = (ulong)Unsafe.SizeOf<T>();
        if ((off & alignMask) != 0 || !CheckRange(off, size))
        {
            value = default;
            return Errno.EFAULT;
        }
        value = MemoryMarshal.Read<T>(_bytes.SpanUnchecked(off, (int)size));
        return Errno.NOERRNO;
    }

    internal Errno DirentAt(ulong off, out Dirent d) => ReadAt(off, 3, out d);

    internal Errno ReadUInt32At(ulong off, out uint v) => ReadAt(off, 0, out v);

    internal Errno ReadChunkIndexAt(ulong off, out ChunkIndex v) => ReadAt(off, 0, out v);

    /// <summary>Reads and decodes the inode with the given nid.</summary>
    public Errno Inode(ulong nid, out Inode inode)
    {
        Unsafe.SkipInit(out inode);
        ulong off = _sb.NidToOffset(nid);
        const ulong slotMask = (1UL << ErofsFormat.InodeSlotBits) - 1;
        if (ReadAt(off, slotMask, out ushort format) != Errno.NOERRNO)
        {
            inode = default;
            return Errno.EFAULT;
        }

        inode = new Inode(this, nid, format);
        ref Inode ino = ref inode;
        uint rawBlockAddr;
        uint xattrIsize;
        ulong inodeSize;
        ushort layout = ino.Layout();
        switch (layout)
        {
            case ErofsFormat.InodeLayoutCompact:
            {
                if (ReadAt(off, slotMask, out InodeCompact c) != Errno.NOERRNO)
                {
                    return Errno.EFAULT;
                }
                xattrIsize = ErofsFormat.XattrIbodySize(c.XattrCount);
                rawBlockAddr = c.RawBlockAddr;
                inodeSize = ErofsFormat.InodeCompactSize;
                ino._size = c.Size;
                ino._nlink = c.Nlink;
                ino._mode = c.Mode;
                ino._uid = c.UID;
                ino._gid = c.GID;
                ino._mtime = _sb.BuildTime;
                ino._mtimeNsec = _sb.BuildTimeNsec;
                break;
            }
            case ErofsFormat.InodeLayoutExtended:
            {
                if (ReadAt(off, slotMask, out InodeExtended e) != Errno.NOERRNO)
                {
                    return Errno.EFAULT;
                }
                xattrIsize = ErofsFormat.XattrIbodySize(e.XattrCount);
                rawBlockAddr = e.RawBlockAddr;
                inodeSize = ErofsFormat.InodeExtendedSize;
                ino._size = e.Size;
                ino._nlink = e.Nlink;
                ino._mode = e.Mode;
                ino._uid = e.UID;
                ino._gid = e.GID;
                ino._mtime = e.Mtime;
                ino._mtimeNsec = e.MtimeNsec;
                break;
            }
            default:
                return Cold.Warn(Errno.EOPNOTSUPP, "Unsupported layout 0x{0:x} at inode (nid={1})", (ulong)layout, (ulong)nid);
        }

        ulong blockSize = BlockSize();
        ino._blocks = (ino._size + (blockSize - 1)) / blockSize;
        ino._xattrOff = off + inodeSize;
        ino._xattrIsize = xattrIsize;
        ulong inodeEnd = ino._xattrOff + xattrIsize;

        switch (ino._mode & Abi.Linux.S_IFMT)
        {
            case Abi.Linux.S_IFCHR or Abi.Linux.S_IFBLK or Abi.Linux.S_IFIFO or Abi.Linux.S_IFSOCK:
                ino._rdev = rawBlockAddr;
                break;
        }

        ushort dataLayout = ino.DataLayout();
        switch (dataLayout)
        {
            case ErofsFormat.InodeDataLayoutFlatInline:
            {
                ulong tailSize = ino._size & (blockSize - 1);
                if (tailSize == 0 || (inodeEnd & (blockSize - 1)) + tailSize > blockSize)
                {
                    return Cold.Warn(Errno.EUCLEAN, "Inline data not found or cross block boundary at inode (nid={0})", (ulong)nid);
                }
                ino._idataOff = inodeEnd;
                ino._dataOff = _sb.BlockAddrToOffset(rawBlockAddr);
                break;
            }
            case ErofsFormat.InodeDataLayoutFlatPlain:
                ino._dataOff = _sb.BlockAddrToOffset(rawBlockAddr);
                break;
            case ErofsFormat.InodeDataLayoutChunkBased:
            {
                Errno err = ino.InitChunks(inodeEnd, (ushort)rawBlockAddr);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                break;
            }
            default:
                return Cold.Warn(Errno.EOPNOTSUPP, "Unsupported data layout 0x{0:x} at inode (nid={1})", (ulong)dataLayout, (ulong)nid);
        }
        return Errno.NOERRNO;
    }
}
