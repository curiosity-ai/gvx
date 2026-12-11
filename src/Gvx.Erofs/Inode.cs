// Port of the Inode half of pkg/erofs/erofs.go and pkg/erofs/xattr_xplat.go.

using System.Buffers.Binary;
using Gvx.Errors;
using static Gvx.Abi.Linux;

namespace Gvx.Erofs;

/// <summary>Callback for <see cref="Inode.IterDirents{TVisitor}"/>. A non-zero Errno stops iteration and is returned.</summary>
public interface IDirentVisitor
{
    Errno Visit(ReadOnlySpan<byte> name, byte type, ulong nid);
}

/// <summary>
/// Callback for <see cref="Inode.IterXattrs{TVisitor}"/>. The full name is
/// prefix followed by suffix. Return true to stop.
/// </summary>
public interface IXattrVisitor
{
    bool Visit(ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> suffix, ReadOnlySpan<byte> value);
}

/// <summary>
/// A decoded inode (erofs.Inode). A value type that borrows its Image; it is
/// valid until the image is disposed.
/// </summary>
public struct Inode
{
    private readonly Image _image;
    private readonly ulong _nid;
    private readonly ushort _format;

    internal ulong _dataOff;
    internal ulong _idataOff;
    internal ulong _blocks;
    internal ushort _chunkFormat;
    internal ushort _mode;
    internal ulong _size;
    internal ulong _mtime;
    internal uint _mtimeNsec;
    internal uint _uid;
    internal uint _gid;
    internal uint _nlink;
    internal ulong _xattrOff;
    internal uint _xattrIsize;
    internal uint _rdev;

    internal Inode(Image image, ulong nid, ushort format)
    {
        _image = image;
        _nid = nid;
        _format = format;
    }

    internal static ushort BitRange(ushort value, int bit, int bits) => (ushort)((value >> bit) & ((1 << bits) - 1));

    public readonly ushort Layout() => BitRange(_format, ErofsFormat.InodeLayoutBit, ErofsFormat.InodeLayoutBits);

    public readonly ushort DataLayout() => BitRange(_format, ErofsFormat.InodeDataLayoutBit, ErofsFormat.InodeDataLayoutBits);

    public readonly bool IsRegular() => (_mode & S_IFMT) == S_IFREG;

    public readonly bool IsDir() => (_mode & S_IFMT) == S_IFDIR;

    public readonly bool IsCharDev() => (_mode & S_IFMT) == S_IFCHR;

    public readonly bool IsBlockDev() => (_mode & S_IFMT) == S_IFBLK;

    public readonly bool IsFIFO() => (_mode & S_IFMT) == S_IFIFO;

    public readonly bool IsSocket() => (_mode & S_IFMT) == S_IFSOCK;

    public readonly bool IsSymlink() => (_mode & S_IFMT) == S_IFLNK;

    public readonly ulong Nid() => _nid;

    /// <summary>The fields of the decoded inode that a checkpoint saves (Go: the stateify fields of Inode).</summary>
    public readonly InodeFields Fields() => new(_dataOff, _idataOff, _blocks, _format, _chunkFormat, _mode, _nid, _size, _mtime, _mtimeNsec, _uid, _gid, _nlink, _xattrOff, _xattrIsize, _rdev);

    public readonly ulong Size() => _size;

    public readonly uint Nlink() => _nlink;

    public readonly ulong Mtime() => _mtime;

    public readonly uint MtimeNsec() => _mtimeNsec;

    public readonly ushort Mode() => _mode;

    public readonly uint UID() => _uid;

    public readonly uint GID() => _gid;

    /// <summary>Returns the device numbers of a character or block device, else (0, 0).</summary>
    public readonly (uint Major, uint Minor) Rdev()
    {
        if (!IsCharDev() && !IsBlockDev())
        {
            return (0, 0);
        }
        var (maj, min) = DecodeDeviceID(_rdev);
        return (maj, min);
    }

    // Data mapping.

    /// <summary>Returns the extent containing file offset off.</summary>
    public readonly Errno MapBlocks(ulong off, out Extent extent)
    {
        extent = default;
        Extent e;
        ushort dataLayout = DataLayout();
        switch (dataLayout)
        {
            case ErofsFormat.InodeDataLayoutFlatPlain:
            {
                ulong blockMask = (ulong)_image.BlockSize() - 1;
                e = new Extent(0, (_size + blockMask) & ~blockMask, _dataOff, true, false);
                if (e.Length < _size)
                {
                    return Errno.EUCLEAN;
                }
                break;
            }
            case ErofsFormat.InodeDataLayoutFlatInline:
            {
                ulong tailOff = _size & ~((ulong)_image.BlockSize() - 1);
                e = off < tailOff
                    ? new Extent(0, tailOff, _dataOff, true, false)
                    : new Extent(tailOff, _size - tailOff, _idataOff, true, true);
                break;
            }
            case ErofsFormat.InodeDataLayoutChunkBased:
            {
                Errno err = MapChunks(off, out e);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                break;
            }
            default:
                return Cold.Warn(Errno.EOPNOTSUPP, "Unsupported data layout 0x{0:x} at inode (nid={1})", (ulong)dataLayout, (ulong)_nid);
        }
        if (e.Mapped && !_image.CheckRange(e.ImageOff, e.Length))
        {
            return Cold.Warn(Errno.EUCLEAN, "Invalid extent (off: 0x{0:x}, length: 0x{1:x}) at inode (nid={2})", (ulong)e.ImageOff, (ulong)e.Length, (ulong)_nid);
        }
        extent = e;
        return Errno.NOERRNO;
    }

    internal Errno InitChunks(ulong off, ushort format)
    {
        if (!IsRegular() || (format & ~ErofsFormat.ChunkFormatSupported) != 0)
        {
            return Cold.Warn(Errno.EOPNOTSUPP, "Unsupported chunk format 0x{0:x} at inode (nid={1})", (ulong)format, (ulong)_nid);
        }
        if (_size > long.MaxValue)
        {
            return Cold.Warn(Errno.EUCLEAN, "Invalid file size 0x{0:x} at inode (nid={1})", (ulong)_size, (ulong)_nid);
        }
        _chunkFormat = format;
        ulong unit = ChunkEntrySize();
        _dataOff = (off + unit - 1) & ~(unit - 1);
        return Errno.NOERRNO;
    }

    private readonly int ChunkBits() => _image.Sb.BlockSizeBits + (_chunkFormat & ErofsFormat.ChunkFormatBlkBits);

    private readonly ulong ChunkEntrySize() =>
        (_chunkFormat & ErofsFormat.ChunkFormatIndexes) != 0 ? (ulong)ErofsFormat.ChunkIndexSize : ErofsFormat.BlockMapEntrySize;

    private readonly Errno ChunkBlockAddr(ulong off, out uint addr)
    {
        addr = 0;
        if (!_image.CheckRange(off, ChunkEntrySize()))
        {
            return Cold.Warn(Errno.EUCLEAN, "Chunk map out of range at inode (nid={0})", (ulong)_nid);
        }
        if ((_chunkFormat & ErofsFormat.ChunkFormatIndexes) != 0)
        {
            Errno err = _image.ReadChunkIndexAt(off, out ChunkIndex ci);
            addr = ci.StartBlkLo;
            return err;
        }
        return _image.ReadUInt32At(off, out addr);
    }

    private readonly Errno MapChunks(ulong off, out Extent extent)
    {
        extent = default;
        int bits = ChunkBits();
        ulong unit = ChunkEntrySize();
        ulong blockMask = (ulong)_image.BlockSize() - 1;
        ulong first = off >> bits;
        ulong pos = _dataOff + first * unit;
        ulong end = Math.Min((pos + blockMask + 1) & ~blockMask, _dataOff + (((_size - 1) >> bits) + 1) * unit);
        Errno err = ChunkBlockAddr(pos, out uint addr);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        int shift = _chunkFormat & ErofsFormat.ChunkFormatBlkBits;
        ulong n = 1;
        for (; pos + n * unit < end; n++)
        {
            err = ChunkBlockAddr(pos + n * unit, out uint next);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ulong want = addr != ErofsFormat.NullAddr ? addr + (n << shift) : ErofsFormat.NullAddr;
            if (next != want)
            {
                break;
            }
        }
        ulong eOff = first << bits;
        ulong eLen = n << bits;
        ulong rest = _size - eOff;
        if (rest < eLen)
        {
            eLen = (rest + blockMask) & ~blockMask;
        }
        extent = addr != ErofsFormat.NullAddr
            ? new Extent(eOff, eLen, _image.Sb.BlockAddrToOffset(addr), true, false)
            : new Extent(eOff, eLen, 0, false, false);
        return Errno.NOERRNO;
    }

    // Directories.

    private readonly struct BlockData(ulong @base, uint size)
    {
        public readonly ulong Base = @base;
        public readonly uint Size = size;

        public bool Valid => Base > 0;
    }

    private readonly BlockData GetBlockDataInfo(ulong blockIdx)
    {
        uint blockSize = _image.BlockSize();
        bool lastBlock = blockIdx == _blocks - 1;
        ulong @base = _idataOff;
        if (!lastBlock || @base == 0)
        {
            @base = _dataOff + blockIdx * blockSize;
        }
        uint size = blockSize;
        if (lastBlock)
        {
            uint tail = (uint)_size & (blockSize - 1);
            if (tail != 0)
            {
                size = tail;
            }
        }
        return new BlockData(@base, size);
    }

    /// <summary>
    /// Returns the name of the dirent at doff. Divergence (hardening): Go reads
    /// the following dirent with an unchecked pointer; the port range-checks it
    /// and returns EFAULT on a corrupt image.
    /// </summary>
    private readonly Errno GetDirentName(ulong doff, scoped in Dirent d, BlockData block, bool lastDirent, out ReadOnlySpan<byte> name)
    {
        name = default;
        uint nameEnd = block.Size;
        if (!lastDirent)
        {
            Errno err = _image.DirentAt(doff + ErofsFormat.DirentSize, out Dirent next);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            nameEnd = next.NameOff;
        }
        if (d.NameOff >= nameEnd || nameEnd > block.Size)
        {
            return CorruptDirent();
        }
        Errno e = _image.BytesAt(block.Base + d.NameOff, nameEnd - (uint)d.NameOff, out name);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        if (lastDirent)
        {
            int nul = name.IndexOf((byte)0);
            if (nul >= 0)
            {
                name = name[..nul];
            }
        }
        if (name.Length == 0 || name.Length > ErofsFormat.MaxNameLen)
        {
            name = default;
            return CorruptDirent();
        }
        return Errno.NOERRNO;
    }

    private readonly Errno CorruptDirent()
    {
        return Cold.Warn(Errno.EUCLEAN, "Corrupted dirent at inode (nid={0})", (ulong)_nid);
    }

    private readonly Errno GetDirent0(BlockData block, out Dirent d0)
    {
        Errno err = _image.DirentAt(block.Base, out d0);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (d0.NameOff < ErofsFormat.DirentSize || d0.NameOff >= block.Size)
        {
            return Cold.Warn(Errno.EUCLEAN, "Invalid nameOff0 {0} at inode (nid={1})", (ulong)d0.NameOff, (ulong)_nid);
        }
        return Errno.NOERRNO;
    }

    /// <summary>Looks up a child by name with two binary searches (blocks, then dirents).</summary>
    public readonly Errno Lookup(ReadOnlySpan<byte> name, out ulong nid)
    {
        nid = 0;
        if (!IsDir())
        {
            return Errno.ENOTDIR;
        }
        BlockData target = default;
        int targetNumDirents = 0;
        long bLeft = 0, bRight = (long)_blocks - 1;
        while (bLeft <= bRight)
        {
            ulong mid = (ulong)(bLeft + bRight) >> 1;
            BlockData block = GetBlockDataInfo(mid);
            Errno err = GetDirent0(block, out Dirent d0);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            int numDirents = d0.NameOff / ErofsFormat.DirentSize;
            err = GetDirentName(block.Base, d0, block, numDirents == 1, out var d0Name);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            int cmp = name.SequenceCompareTo(d0Name);
            if (cmp == 0)
            {
                nid = d0.Nid();
                return Errno.NOERRNO;
            }
            if (cmp > 0)
            {
                target = block;
                targetNumDirents = numDirents;
                bLeft = (long)mid + 1;
            }
            else
            {
                bRight = (long)mid - 1;
            }
        }
        if (!target.Valid)
        {
            return Errno.ENOENT;
        }
        int dLeft = 1, dRight = targetNumDirents - 1;
        while (dLeft <= dRight)
        {
            int mid = (dLeft + dRight) >> 1;
            ulong doff = target.Base + (ulong)mid * ErofsFormat.DirentSize;
            Errno err = _image.DirentAt(doff, out Dirent d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = GetDirentName(doff, d, target, mid == targetNumDirents - 1, out var dName);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            int cmp = name.SequenceCompareTo(dName);
            if (cmp == 0)
            {
                nid = d.Nid();
                return Errno.NOERRNO;
            }
            if (cmp > 0)
            {
                dLeft = mid + 1;
            }
            else
            {
                dRight = mid - 1;
            }
        }
        return Errno.ENOENT;
    }

    /// <summary>
    /// Calls visitor for every dirent in on-disk order, including "." and "..".
    /// Names are borrowed spans into the image: no allocation per entry.
    /// </summary>
    public readonly Errno IterDirents<TVisitor>(ref TVisitor visitor) where TVisitor : IDirentVisitor, allows ref struct
    {
        if (!IsDir())
        {
            return Errno.ENOTDIR;
        }
        for (ulong blockIdx = 0; blockIdx < _blocks; blockIdx++)
        {
            BlockData block = GetBlockDataInfo(blockIdx);
            Errno err = GetDirent0(block, out Dirent d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ulong doff = block.Base;
            int numDirents = d.NameOff / ErofsFormat.DirentSize;
            while (true)
            {
                err = GetDirentName(doff, d, block, numDirents == 1, out var name);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = visitor.Visit(name, d.FileType, d.Nid());
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (--numDirents == 0)
                {
                    break;
                }
                doff += ErofsFormat.DirentSize;
                err = _image.DirentAt(doff, out d);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
        }
        return Errno.NOERRNO;
    }

    // Symlinks.

    /// <summary>Returns the symlink target bytes without copying.</summary>
    public readonly Errno Readlink(out ReadOnlySpan<byte> target)
    {
        target = default;
        if (!IsSymlink())
        {
            return Errno.EINVAL;
        }
        ulong off = _dataOff;
        ulong size = _size;
        if (_idataOff != 0)
        {
            if (_blocks > 1)
            {
                return Cold.Warn(Errno.EUCLEAN, "Inline data cross block boundary at inode (nid={0})", (ulong)_nid);
            }
            off = _idataOff;
        }
        else
        {
            size = Math.Min(size, HostArch.PageSize - 1);
        }
        return _image.BytesAt(off, size, out target);
    }

    // Extended attributes.

    /// <summary>Calls visitor for each inline and shared xattr with a known prefix.</summary>
    public readonly Errno IterXattrs<TVisitor>(ref TVisitor visitor) where TVisitor : IXattrVisitor, allows ref struct
    {
        if (_xattrIsize == 0)
        {
            return Errno.NOERRNO;
        }
        if (_xattrIsize < ErofsFormat.XattrIbodyHeaderSize ||
            _image.BytesAt(_xattrOff, _xattrIsize, out var ibody) != Errno.NOERRNO)
        {
            return CorruptXattr();
        }
        uint sharedCount = ibody[4];
        uint pos = ErofsFormat.XattrIbodyHeaderSize;
        if (pos + sharedCount * ErofsFormat.XattrAlign > _xattrIsize)
        {
            return CorruptXattr();
        }
        ref readonly SuperBlock sb = ref _image.Sb;
        for (uint n = 0; n < sharedCount; n++)
        {
            uint id = BinaryPrimitives.ReadUInt32LittleEndian(ibody[(int)(pos + n * ErofsFormat.XattrAlign)..]);
            ulong off = sb.BlockAddrToOffset(sb.XattrBlockAddr) + (ulong)id * ErofsFormat.XattrAlign;
            if (XattrEntryAt(off, out byte index, out var name, out var value) != Errno.NOERRNO)
            {
                return CorruptXattr();
            }
            if (Visit(ref visitor, index, name, value))
            {
                return Errno.NOERRNO;
            }
        }
        pos += sharedCount * ErofsFormat.XattrAlign;
        while (pos < _xattrIsize)
        {
            if (!ParseXattrEntry(ibody[(int)pos..], out byte index, out var name, out var value, out uint size))
            {
                return CorruptXattr();
            }
            pos += size;
            if ((index & ErofsFormat.XattrLongPrefixFlag) != 0)
            {
                return Errno.EOPNOTSUPP;
            }
            if (Visit(ref visitor, index, name, value))
            {
                return Errno.NOERRNO;
            }
        }
        return Errno.NOERRNO;
    }

    private static bool Visit<TVisitor>(ref TVisitor visitor, byte index, ReadOnlySpan<byte> name, ReadOnlySpan<byte> value)
        where TVisitor : IXattrVisitor, allows ref struct
    {
        if (index == 0)
        {
            return visitor.Visit(default, name, value);
        }
        ReadOnlySpan<byte> prefix = ErofsFormat.XattrPrefix(index);
        // Unknown prefixes are skipped, as Go's fullName reports !ok.
        return !prefix.IsEmpty && visitor.Visit(prefix, name, value);
    }

    private readonly Errno CorruptXattr()
    {
        return Cold.Warn(Errno.EUCLEAN, "Corrupted xattr area at inode (nid={0})", (ulong)_nid);
    }

    private static bool ParseXattrEntry(ReadOnlySpan<byte> b, out byte index, out ReadOnlySpan<byte> name, out ReadOnlySpan<byte> value, out uint size)
    {
        index = 0;
        name = value = default;
        size = 0;
        if (b.Length < ErofsFormat.XattrEntryHeaderSize)
        {
            return false;
        }
        int nameLen = b[0];
        int valueLen = BinaryPrimitives.ReadUInt16LittleEndian(b[2..]);
        int end = ErofsFormat.XattrEntryHeaderSize + nameLen + valueLen;
        if (end > b.Length)
        {
            return false;
        }
        index = b[1];
        name = b.Slice(ErofsFormat.XattrEntryHeaderSize, nameLen);
        value = b[(ErofsFormat.XattrEntryHeaderSize + nameLen)..end];
        size = (uint)ErofsFormat.XattrEntrySize(nameLen, valueLen);
        return true;
    }

    private readonly Errno XattrEntryAt(ulong off, out byte index, out ReadOnlySpan<byte> name, out ReadOnlySpan<byte> value)
    {
        index = 0;
        name = value = default;
        Errno err = _image.BytesAt(off, ErofsFormat.XattrEntryHeaderSize, out var hdr);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ulong total = (ulong)ErofsFormat.XattrEntryHeaderSize + hdr[0] + BinaryPrimitives.ReadUInt16LittleEndian(hdr[2..]);
        err = _image.BytesAt(off, total, out var b);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return ParseXattrEntry(b, out index, out name, out value, out _) ? Errno.NOERRNO : Errno.EUCLEAN;
    }

    /// <summary>Returns every xattr name. Allocates the list and names.</summary>
    public readonly Errno ListXattrs(out List<ByteString> names)
    {
        var v = new ListVisitor { Names = [] };
        names = v.Names;
        Errno err = IterXattrs(ref v);
        if (err != Errno.NOERRNO)
        {
            names = [];
        }
        return err;
    }

    private struct ListVisitor : IXattrVisitor
    {
        public List<ByteString> Names;

        public readonly bool Visit(ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> suffix, ReadOnlySpan<byte> value)
        {
            var full = new byte[prefix.Length + suffix.Length];
            prefix.CopyTo(full);
            suffix.CopyTo(full.AsSpan(prefix.Length));
            Names.Add(ByteString.FromOwned(full));
            return false;
        }
    }

    /// <summary>Finds an xattr by full name and returns its value without copying, or ENODATA.</summary>
    public readonly Errno GetXattr(ReadOnlySpan<byte> name, out ReadOnlySpan<byte> value)
    {
        var v = new FindVisitor(name);
        Errno err = IterXattrs(ref v);
        value = v.Value;
        if (err != Errno.NOERRNO)
        {
            value = default;
            return err;
        }
        return v.Found ? Errno.NOERRNO : Errno.ENODATA;
    }

    private ref struct FindVisitor(ReadOnlySpan<byte> name) : IXattrVisitor
    {
        private readonly ReadOnlySpan<byte> _name = name;
        public ReadOnlySpan<byte> Value;
        public bool Found;

        public bool Visit(ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> suffix, ReadOnlySpan<byte> value)
        {
            if (_name.Length != prefix.Length + suffix.Length ||
                !_name.StartsWith(prefix) ||
                !_name[prefix.Length..].SequenceEqual(suffix))
            {
                return false;
            }
            Value = value;
            Found = true;
            return true;
        }
    }
}

/// <summary>The saved fields of a decoded inode, in Go field order (Go: the stateify fields of erofs.Inode).</summary>
public readonly record struct InodeFields(ulong DataOff, ulong IdataOff, ulong Blocks, ushort Format, ushort ChunkFormat, ushort Mode, ulong Nid, ulong Size, ulong Mtime, uint MtimeNsec, uint Uid, uint Gid, uint Nlink, ulong XattrOff, uint XattrIsize, uint Rdev);
