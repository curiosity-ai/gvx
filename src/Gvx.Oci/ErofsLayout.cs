// Port of pkg/oci/erofs_layout.go.

using System.Buffers;
using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using Gvx.Erofs;
using static Gvx.Abi.Linux;

namespace Gvx.Oci;

/// <summary>Hashes and compares ByteString keys, and looks them up by span without allocating.</summary>
internal sealed class ByteStringComparer : IEqualityComparer<ByteString>, IAlternateEqualityComparer<ReadOnlySpan<byte>, ByteString>
{
    public static readonly ByteStringComparer Instance = new();

    public bool Equals(ByteString x, ByteString y) => x.Span.SequenceEqual(y.Span);

    public int GetHashCode(ByteString obj) => GetHashCode(obj.Span);

    public bool Equals(ReadOnlySpan<byte> alternate, ByteString other) => alternate.SequenceEqual(other.Span);

    public int GetHashCode(ReadOnlySpan<byte> alternate)
    {
        var h = new HashCode();
        h.AddBytes(alternate);
        return h.ToHashCode();
    }

    public ByteString Create(ReadOnlySpan<byte> alternate) => new(alternate);
}

/// <summary>One extended attribute of an inode (xattrKV).</summary>
internal readonly record struct XattrKV(ByteString Name, ByteString Value);

/// <summary>A run of consecutive blocks of one file. A start of NullAddr marks a sparse hole.</summary>
internal record struct BlockRun(uint Start, uint N);

/// <summary>One inode of the layer under construction (fsNode).</summary>
internal sealed class FsNode
{
    public ushort Mode;
    public uint Uid;
    public uint Gid;
    public ulong Mtime;
    public uint MtimeNsec;
    public uint Rdev;
    public uint Nlink;
    public uint Ino;
    public List<XattrKV>? Xattrs;

    // Directory state.
    public FsNode Parent = null!;
    public Dictionary<ByteString, FsNode>? Children;
    public Dictionary<ByteString, FsNode>? Whiteouts;
    public bool Opaque;

    // Regular file state.
    public ulong Size;
    public List<BlockRun>? Runs;
    public bool Chunked;

    // Symlink state.
    public byte[] Target = [];

    public bool IsDir => (Mode & S_IFMT) == S_IFDIR;

    public bool IsRegular => (Mode & S_IFMT) == S_IFREG;

    public bool IsSymlink => (Mode & S_IFMT) == S_IFLNK;

    public static FsNode NewDir(FsNode? parent)
    {
        var n = new FsNode
        {
            Mode = S_IFDIR | 0b111_101_101,
            Children = new Dictionary<ByteString, FsNode>(ByteStringComparer.Instance),
        };
        n.Parent = parent ?? n;
        return n;
    }
}

/// <summary>The placement of one inode (layoutNode).</summary>
internal sealed class LayoutNode(FsNode n)
{
    public readonly FsNode N = n;
    public byte[] Ibody = [];
    public ushort DataLayout;
    public byte[] Inline = [];
    public int ChunkMap;

    // Directory plan.
    public ByteString[] Names = [];
    public List<int> Starts = [];
    public int Last;

    public uint LateStart;
    public uint LateCount;
    public ulong MetaOff;
}

/// <summary>The placement of every inode of a layer (imageLayout).</summary>
internal sealed class ImageLayout
{
    public readonly List<LayoutNode> Nodes = [];
    public uint LateBase;
    public uint MetaBlk;
    public ulong MetaBytes;
    public uint Total;
    public bool Chunked;
    public int Bs;
}

internal static class ErofsLayout
{
    public const int MaxSymlinkTarget = 4096;
    public const int InodeAlign = 1 << ErofsFormat.InodeSlotBits;
    public static readonly ByteString OpaqueXattrName = ByteString.FromString("trusted.overlay.opaque");
    public static readonly ByteString OpaqueXattrValue = ByteString.FromString("y");

    private static readonly ByteString s_dot = ByteString.FromString(".");
    private static readonly ByteString s_dotdot = ByteString.FromString("..");

    /// <summary>
    /// encodeXattrIbody: returns the inline xattr area, or an empty array for
    /// no xattrs. Returns an error message instead when xs cannot be encoded.
    /// </summary>
    public static byte[] EncodeXattrIbody(List<XattrKV>? xs, out string? err)
    {
        err = null;
        if (xs is null || xs.Count == 0)
        {
            return [];
        }
        XattrKV[] sorted = [.. xs];
        Array.Sort(sorted, static (a, b) => a.Name.CompareTo(b.Name));
        int size = ErofsFormat.XattrIbodyHeaderSize;
        foreach (XattrKV x in sorted)
        {
            SplitXattrName(x.Name.Span, out ReadOnlySpan<byte> suffix);
            if (suffix.Length > ErofsFormat.MaxNameLen)
            {
                err = $"oci: xattr name {GoText.Quote(x.Name)} is too long";
                return [];
            }
            if (x.Value.Length > ushort.MaxValue)
            {
                err = $"oci: xattr {GoText.Quote(x.Name)} value of {x.Value.Length} bytes is too large";
                return [];
            }
            size = (size + ErofsFormat.XattrEntryHeaderSize + suffix.Length + x.Value.Length + ErofsFormat.XattrAlign - 1) & ~(ErofsFormat.XattrAlign - 1);
            if (size > ErofsFormat.MaxXattrIbodySize)
            {
                err = $"oci: xattrs of one inode need {size} bytes of inline space after {GoText.Quote(x.Name)}, above the limit of {ErofsFormat.MaxXattrIbodySize} bytes";
                return [];
            }
        }
        var outb = new byte[size];
        int pos = ErofsFormat.XattrIbodyHeaderSize;
        foreach (XattrKV x in sorted)
        {
            byte index = SplitXattrName(x.Name.Span, out ReadOnlySpan<byte> suffix);
            outb[pos] = (byte)suffix.Length;
            outb[pos + 1] = index;
            BinaryPrimitives.WriteUInt16LittleEndian(outb.AsSpan(pos + 2), (ushort)x.Value.Length);
            suffix.CopyTo(outb.AsSpan(pos + 4));
            x.Value.Span.CopyTo(outb.AsSpan(pos + 4 + suffix.Length));
            pos = (pos + 4 + suffix.Length + x.Value.Length + ErofsFormat.XattrAlign - 1) & ~(ErofsFormat.XattrAlign - 1);
        }
        return outb;
    }

    /// <summary>splitXattrName: the EROFS name index and the stored suffix.</summary>
    public static byte SplitXattrName(ReadOnlySpan<byte> s, out ReadOnlySpan<byte> suffix)
    {
        suffix = default;
        if (s.SequenceEqual("system.posix_acl_access"u8))
        {
            return ErofsFormat.XattrIndexPosixACLAccess;
        }
        if (s.SequenceEqual("system.posix_acl_default"u8))
        {
            return ErofsFormat.XattrIndexPosixACLDefault;
        }
        if (s.StartsWith("user."u8))
        {
            suffix = s["user.".Length..];
            return ErofsFormat.XattrIndexUser;
        }
        if (s.StartsWith("trusted."u8))
        {
            suffix = s["trusted.".Length..];
            return ErofsFormat.XattrIndexTrusted;
        }
        if (s.StartsWith("security."u8))
        {
            suffix = s["security.".Length..];
            return ErofsFormat.XattrIndexSecurity;
        }
        suffix = s;
        return 0;
    }

    /// <summary>direntType: the EROFS directory entry file type for mode.</summary>
    public static byte DirentType(ushort mode) => (mode & S_IFMT) switch
    {
        S_IFREG => FT_REG_FILE,
        S_IFDIR => FT_DIR,
        S_IFCHR => FT_CHRDEV,
        S_IFBLK => FT_BLKDEV,
        S_IFIFO => FT_FIFO,
        S_IFSOCK => FT_SOCK,
        S_IFLNK => FT_SYMLINK,
        _ => FT_UNKNOWN,
    };

    /// <summary>planDirBlocks: splits sorted names into blocks.</summary>
    private static void PlanDirBlocks(ByteString[] names, int bs, List<int> starts, out int lastUsed)
    {
        lastUsed = 0;
        for (int i = 0; i < names.Length;)
        {
            int count = 0, namesLen = 0;
            while (i + count < names.Length)
            {
                int l = names[i + count].Length;
                if (l == 0 || l > ErofsFormat.MaxNameLen)
                {
                    throw new OciException($"oci: invalid directory entry name length {l}");
                }
                if ((count + 1) * ErofsFormat.DirentSize + namesLen + l > bs)
                {
                    break;
                }
                namesLen += l;
                count++;
            }
            if (count == 0)
            {
                throw new OciException("oci: directory entry does not fit a block");
            }
            starts.Add(i);
            lastUsed = count * ErofsFormat.DirentSize + namesLen;
            i += count;
        }
    }

    private static ByteString[] SortedChildNames(FsNode d)
    {
        var names = new ByteString[d.Children!.Count + 2];
        names[0] = s_dot;
        names[1] = s_dotdot;
        int i = 2;
        foreach (ByteString name in d.Children.Keys)
        {
            names[i++] = name;
        }
        Array.Sort(names, static (a, b) => a.CompareTo(b));
        return names;
    }

    /// <summary>
    /// buildLayout: orders the inodes, counts links, and assigns metadata
    /// offsets and late block indexes. It writes nothing.
    /// </summary>
    public static ImageLayout Build(FsNode root, uint dataEnd, int bs)
    {
        var l = new ImageLayout { LateBase = dataEnd, Bs = bs };
        ulong blk = (ulong)bs;

        // Pre-order walk. Root comes first so that its nid is zero.
        var stack = new Stack<FsNode>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            FsNode n = stack.Pop();
            if (n.Ino != 0)
            {
                continue;
            }
            if ((uint)l.Nodes.Count >= uint.MaxValue - 1)
            {
                throw new OciException("oci: too many inodes");
            }
            n.Ino = (uint)(l.Nodes.Count + 1);
            var ln = new LayoutNode(n);
            l.Nodes.Add(ln);
            if (!n.IsDir)
            {
                continue;
            }
            ln.Names = SortedChildNames(n);
            n.Nlink = 2;
            for (int i = ln.Names.Length - 1; i >= 0; i--)
            {
                ByteString name = ln.Names[i];
                if (name == s_dot || name == s_dotdot)
                {
                    continue;
                }
                FsNode child = n.Children![name];
                if (child.IsDir)
                {
                    n.Nlink++;
                }
                else
                {
                    child.Nlink++;
                }
                stack.Push(child);
            }
        }

        ulong meta = 0;
        uint late = 0;
        foreach (LayoutNode ln in l.Nodes)
        {
            FsNode n = ln.N;
            List<XattrKV>? xs = n.Xattrs;
            if (n.IsDir && n.Opaque)
            {
                xs = xs is null ? [] : [.. xs];
                xs.Add(new XattrKV(OpaqueXattrName, OpaqueXattrValue));
            }
            ln.Ibody = EncodeXattrIbody(xs, out string? xerr);
            if (xerr is not null)
            {
                throw new OciException(xerr);
            }
            int @base = ErofsFormat.InodeExtendedSize + ln.Ibody.Length;

            if (n.IsDir)
            {
                PlanDirBlocks(ln.Names, bs, ln.Starts, out ln.Last);
                uint nb = (uint)ln.Starts.Count;
                if (ln.Last < bs && @base + ln.Last <= bs)
                {
                    ln.DataLayout = ErofsFormat.InodeDataLayoutFlatInline;
                    ln.LateCount = nb - 1;
                }
                else
                {
                    ln.DataLayout = ErofsFormat.InodeDataLayoutFlatPlain;
                    ln.LateCount = nb;
                }
                ln.LateStart = late;
                late += ln.LateCount;
            }
            else if (n.IsSymlink)
            {
                ln.DataLayout = ErofsFormat.InodeDataLayoutFlatPlain;
                if (n.Target.Length == 0 || n.Target.Length >= MaxSymlinkTarget)
                {
                    throw new OciException($"oci: symlink target of {n.Target.Length} bytes is invalid");
                }
                if (@base + n.Target.Length <= bs)
                {
                    ln.DataLayout = ErofsFormat.InodeDataLayoutFlatInline;
                    ln.Inline = n.Target;
                }
                else
                {
                    ln.LateStart = late;
                    ln.LateCount = 1;
                    late++;
                }
            }
            else if (n.IsRegular && n.Chunked)
            {
                ln.DataLayout = ErofsFormat.InodeDataLayoutChunkBased;
                ln.ChunkMap = (int)((n.Size + blk - 1) / blk);
                l.Chunked = true;
            }
            else
            {
                ln.DataLayout = ErofsFormat.InodeDataLayoutFlatPlain;
            }

            int inlineLen = ln.Inline.Length;
            if (n.IsDir && ln.DataLayout == ErofsFormat.InodeDataLayoutFlatInline)
            {
                inlineLen = ln.Last;
            }
            ulong total = (ulong)(@base + inlineLen + 4 * ln.ChunkMap);
            ulong start = (meta + InodeAlign - 1) & ~(ulong)(InodeAlign - 1);
            // The inode, its xattrs, and its inline data must not cross a block boundary.
            if (total <= blk && start % blk + total > blk)
            {
                start = (start + blk - 1) & ~(blk - 1);
            }
            ln.MetaOff = start;
            meta = start + total;
        }

        l.MetaBytes = meta;
        l.MetaBlk = l.LateBase + late;
        ulong metaBlocks = (meta + blk - 1) / blk;
        ulong end = l.MetaBlk + metaBlocks;
        if (end >= ErofsFormat.NullAddr)
        {
            throw new OciException("oci: image exceeds the EROFS block address space");
        }
        l.Total = (uint)end;
        return l;
    }

    private static ulong Nid(ImageLayout l, FsNode n) => l.Nodes[(int)n.Ino - 1].MetaOff / InodeAlign;

    /// <summary>writeImage: writes the late blocks, the metadata area, and the superblock.</summary>
    public static void Write(IImageFile dst, FsNode root, ImageLayout l)
    {
        int bs = l.Bs;
        byte[] scratch = ArrayPool<byte>.Shared.Rent(bs);
        try
        {
            // Late blocks: directory blocks and symlink targets.
            foreach (LayoutNode ln in l.Nodes)
            {
                if (ln.LateCount == 0)
                {
                    continue;
                }
                long off = ((long)l.LateBase + ln.LateStart) * bs;
                Span<byte> blk = scratch.AsSpan(0, bs);
                if (ln.N.IsDir)
                {
                    for (int b = 0; b < (int)ln.LateCount; b++)
                    {
                        blk.Clear();
                        FillDirBlock(blk, ln, b, l);
                        WriteData(dst, blk, off + (long)b * bs, "oci: write EROFS data blocks: ");
                    }
                }
                else
                {
                    blk.Clear();
                    ln.N.Target.CopyTo(blk);
                    WriteData(dst, blk, off, "oci: write EROFS data blocks: ");
                }
            }

            // Metadata area.
            using var mw = new OffsetBufferedWriter(dst, (long)l.MetaBlk * bs, 1 << 20);
            Span<byte> ino = stackalloc byte[ErofsFormat.InodeExtendedSize];
            Span<byte> entry = stackalloc byte[4];
            foreach (LayoutNode ln in l.Nodes)
            {
                mw.PadTo(ln.MetaOff);
                EncodeInode(ino, ln, l);
                mw.Write(ino);
                mw.Write(ln.Ibody);
                if (ln.N.IsDir && ln.DataLayout == ErofsFormat.InodeDataLayoutFlatInline)
                {
                    Span<byte> blk = scratch.AsSpan(0, bs);
                    blk.Clear();
                    FillDirBlock(blk, ln, ln.Starts.Count - 1, l);
                    mw.Write(blk[..ln.Last]);
                }
                else if (ln.Inline.Length > 0)
                {
                    mw.Write(ln.Inline);
                }
                else if (ln.ChunkMap > 0)
                {
                    foreach (BlockRun r in CollectionsMarshal.AsSpan(ln.N.Runs))
                    {
                        for (uint k = 0; k < r.N; k++)
                        {
                            uint addr = r.Start == ErofsFormat.NullAddr ? ErofsFormat.NullAddr : r.Start + k;
                            BinaryPrimitives.WriteUInt32LittleEndian(entry, addr);
                            mw.Write(entry);
                        }
                    }
                }
            }
            mw.PadTo((mw.Pos + (ulong)bs - 1) & ~((ulong)bs - 1));
            mw.Flush();

            Span<byte> block0 = scratch.AsSpan(0, bs);
            block0.Clear();
            WriteSuperBlock(block0.Slice((int)ErofsFormat.SuperBlockOffset, 128), Nid(l, root), (ulong)l.Nodes.Count, l.Total, l.MetaBlk, bs, l.Chunked);
            WriteData(dst, block0, 0, "oci: write EROFS superblock: ");
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(scratch);
        }
    }

    internal static void WriteData(IImageFile dst, ReadOnlySpan<byte> p, long off, string prefix)
    {
        try
        {
            dst.WriteAt(p, off);
        }
        catch (IOException e)
        {
            throw new OciException(prefix + e.Message, e);
        }
    }

    /// <summary>fillDirBlock: encodes block b of the directory ln into dst.</summary>
    private static void FillDirBlock(Span<byte> dst, LayoutNode ln, int b, ImageLayout l)
    {
        FsNode d = ln.N;
        int start = ln.Starts[b];
        int end = b + 1 < ln.Starts.Count ? ln.Starts[b + 1] : ln.Names.Length;
        int nameOff = (end - start) * ErofsFormat.DirentSize;
        for (int i = start; i < end; i++)
        {
            ByteString name = ln.Names[i];
            FsNode child = name == s_dot ? d : name == s_dotdot ? d.Parent : d.Children![name];
            Span<byte> e = dst[((i - start) * ErofsFormat.DirentSize)..];
            ulong nid = Nid(l, child);
            BinaryPrimitives.WriteUInt32LittleEndian(e, (uint)nid);
            BinaryPrimitives.WriteUInt32LittleEndian(e[4..], (uint)(nid >> 32));
            BinaryPrimitives.WriteUInt16LittleEndian(e[8..], (ushort)nameOff);
            e[10] = DirentType(child.Mode);
            e[11] = 0;
            name.Span.CopyTo(dst[nameOff..]);
            nameOff += name.Length;
        }
    }

    private static void EncodeInode(Span<byte> dst, LayoutNode ln, ImageLayout l)
    {
        FsNode n = ln.N;
        dst.Clear();
        BinaryPrimitives.WriteUInt16LittleEndian(dst, (ushort)(ln.DataLayout << 1 | ErofsFormat.InodeLayoutExtended));
        BinaryPrimitives.WriteUInt16LittleEndian(dst[2..], ErofsFormat.XattrIcount((uint)ln.Ibody.Length));
        BinaryPrimitives.WriteUInt16LittleEndian(dst[4..], n.Mode);
        ulong size;
        uint raw = 0;
        if (n.IsDir)
        {
            size = (ulong)(ln.Starts.Count - 1) * (ulong)l.Bs + (ulong)ln.Last;
            if (ln.LateCount > 0)
            {
                raw = l.LateBase + ln.LateStart;
            }
        }
        else if (n.IsSymlink)
        {
            size = (ulong)n.Target.Length;
            if (ln.LateCount > 0)
            {
                raw = l.LateBase + ln.LateStart;
            }
        }
        else if (n.IsRegular)
        {
            size = n.Size;
            // A chunk format of zero selects 4-byte block map entries with one-block chunks.
            if (ln.DataLayout != ErofsFormat.InodeDataLayoutChunkBased && n.Runs is { Count: > 0 })
            {
                raw = n.Runs[0].Start;
            }
        }
        else
        {
            size = 0;
            raw = n.Rdev;
        }
        BinaryPrimitives.WriteUInt64LittleEndian(dst[8..], size);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[16..], raw);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[20..], n.Ino);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[24..], n.Uid);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[28..], n.Gid);
        BinaryPrimitives.WriteUInt64LittleEndian(dst[32..], n.Mtime);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[40..], n.MtimeNsec);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[44..], n.Nlink);
    }

    private static void WriteSuperBlock(Span<byte> dst, ulong rootNid, ulong inodes, uint blocks, uint metaBlockAddr, int bs, bool chunked)
    {
        dst.Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(dst, ErofsFormat.SuperBlockMagicV1);
        dst[12] = (byte)BitOperations.TrailingZeroCount(bs);
        BinaryPrimitives.WriteUInt16LittleEndian(dst[14..], (ushort)rootNid);
        BinaryPrimitives.WriteUInt64LittleEndian(dst[16..], inodes);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[36..], blocks);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[40..], metaBlockAddr);
        "gvx-erofs"u8.CopyTo(dst[64..]);
        if (chunked)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(dst[80..], ErofsFormat.FeatureIncompatChunkedFile);
        }
    }
}

/// <summary>bufio.Writer over io.OffsetWriter: sequential buffered writes from a base offset.</summary>
internal sealed class OffsetBufferedWriter(IImageFile dst, long baseOff, int size) : IDisposable
{
    private readonly byte[] _buf = ArrayPool<byte>.Shared.Rent(size);
    private readonly int _size = size;
    private int _n;
    private long _written;

    /// <summary>Bytes written so far, including buffered bytes.</summary>
    public ulong Pos => (ulong)(_written + _n);

    public void Write(ReadOnlySpan<byte> p)
    {
        while (p.Length > 0)
        {
            if (_n == _size)
            {
                Flush();
            }
            int c = Math.Min(p.Length, _size - _n);
            p[..c].CopyTo(_buf.AsSpan(_n));
            _n += c;
            p = p[c..];
        }
    }

    /// <summary>Writes zero bytes up to position to.</summary>
    public void PadTo(ulong to)
    {
        while (Pos < to)
        {
            if (_n == _size)
            {
                Flush();
            }
            int c = (int)Math.Min(to - Pos, (ulong)(_size - _n));
            _buf.AsSpan(_n, c).Clear();
            _n += c;
        }
    }

    public void Flush()
    {
        if (_n == 0)
        {
            return;
        }
        ErofsLayout.WriteData(dst, _buf.AsSpan(0, _n), baseOff + _written, "oci: write EROFS metadata: ");
        _written += _n;
        _n = 0;
    }

    public void Dispose() => ArrayPool<byte>.Shared.Return(_buf);
}
