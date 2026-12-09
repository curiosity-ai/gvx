// Port of pkg/oci/tar2erofs.go: compiles a layer tar stream into an EROFS v1 image.

using System.Buffers;
using System.Security.Cryptography;
using Gvx.Erofs;
using static Gvx.Abi.Linux;

namespace Gvx.Oci;

/// <summary>Summarizes a compiled EROFS layer image (CompileStats).</summary>
public sealed record CompileStats
{
    public string SHA256Hex { get; init; } = "";

    public int BlockSize { get; init; }

    public long TotalBytes { get; init; }

    public uint TotalBlocks { get; init; }

    public ulong InodeCount { get; init; }

    /// <summary>Opaque directories, sorted, as absolute paths.</summary>
    public IReadOnlyList<ByteString> OpaqueDirs { get; init; } = [];

    /// <summary>Whiteout paths, sorted, as absolute paths.</summary>
    public IReadOnlyList<ByteString> Whiteouts { get; init; } = [];
}

/// <summary>The size budgets and the block size of a compilation. Zero fields select the defaults.</summary>
public record struct CompileOptions
{
    public Limits Limits { get; set; }

    /// <summary>The EROFS block size: a power of two from MinBlockSize to MaxBlockSize, or zero for DefaultBlockSize.</summary>
    public int BlockSize { get; set; }
}

/// <summary>Package-level API of pkg/oci for the layer compiler.</summary>
public static class Oci
{
    public const uint EROFSSuperBlockMagicV1 = ErofsFormat.SuperBlockMagicV1;
    public const ulong EROFSSuperBlockOffset = ErofsFormat.SuperBlockOffset;
    public const int EROFSBlockSize = 4096;
    public const int EROFSBlockSizeBits = 12;
    public const int DefaultBlockSize = EROFSBlockSize;
    public const int MinBlockSize = 4096;
    public const int MaxBlockSize = 65536;
    public const int EROFSInodeSlotBits = ErofsFormat.InodeSlotBits;
    public const int EROFSInodeExtendedSize = ErofsFormat.InodeExtendedSize;
    public const int EROFSDirentSize = ErofsFormat.DirentSize;
    public const string WhiteoutPrefix = ".wh.";
    public const string WhiteoutOpaqueMarker = ".wh..wh..opq";
    public const string OpaqueXattrName = "trusted.overlay.opaque";

    /// <summary>Reports whether n is a power of two from MinBlockSize to MaxBlockSize.</summary>
    public static bool ValidBlockSize(long n) => n >= MinBlockSize && n <= MaxBlockSize && (n & (n - 1)) == 0;

    internal static int ResolveBlockSize(int n)
    {
        if (n == 0)
        {
            return DefaultBlockSize;
        }
        if (!ValidBlockSize(n))
        {
            throw new OciException($"oci: block size {n} is not a power of two from {MinBlockSize} to {MaxBlockSize}");
        }
        return n;
    }

    /// <summary>
    /// Streams a raw, gzip, or zstd compressed tar layer and writes a complete
    /// EROFS v1 image with 4 KiB blocks to dst. Memory use depends on the
    /// number of entries, not on layer size. Throws OciException with the Go
    /// error text on failure.
    /// </summary>
    public static CompileStats CompileTarToEROFS(Stream src, IImageFile dst) =>
        CompileTarToEROFSWithOptions(src, dst, default);

    /// <summary>CompileTarToEROFS with explicit size budgets.</summary>
    public static CompileStats CompileTarToEROFSWithLimits(Stream src, IImageFile dst, Limits lim) =>
        CompileTarToEROFSWithOptions(src, dst, new CompileOptions { Limits = lim });

    /// <summary>CompileTarToEROFS with explicit budgets and block size.</summary>
    public static CompileStats CompileTarToEROFSWithOptions(Stream src, IImageFile dst, CompileOptions opts)
    {
        Limits lim = opts.Limits == default ? Limits.Default() : opts.Limits;
        lim.Validate();
        int bs = ResolveBlockSize(opts.BlockSize);
        return CompileLayer(src, dst, lim, bs, null, null);
    }

    /// <summary>
    /// compileLayer: compiles one layer. A non-null image budget accumulates
    /// the decompressed bytes of every layer of an image. A non-null diff ID
    /// (lowercase hex sha256) verifies the whole decompressed stream.
    /// </summary>
    internal static CompileStats CompileLayer(Stream src, IImageFile dst, Limits lim, int bs, ByteBudget? image, string? diffID) =>
        CompileLayer(new StreamGoReader(src), dst, lim, bs, image, diffID);

    /// <summary>compileLayer over a Go reader.</summary>
    internal static CompileStats CompileLayer(IGoReader src, IImageFile dst, Limits lim, int bs, ByteBudget? image, string? diffID)
    {
        IGoReader dec = Decompress.Open(src, lim, out IDisposable? owned);
        try
        {
            var bounded = new BoundedReader(dec, "decompressed layer size", lim.MaxLayerBytes, image);
            IGoReader stream = bounded;
            HashingReader? tee = null;
            if (diffID is not null)
            {
                tee = new HashingReader(bounded);
                stream = tee;
            }
            CompileStats stats = new Compiler(bounded, dst, lim, bs).Run(new TarReader(stream));
            if (tee is not null)
            {
                // The tar reader stops at the end-of-archive marker. The diff ID covers any bytes after it too.
                Exception? err = tee.Drain();
                if (err is not null)
                {
                    throw new OciException("oci: read layer trailer: " + err.Message, err);
                }
                string got = tee.HexDigest();
                if (got != diffID)
                {
                    throw new DigestMismatchException($"oci: content digest mismatch: layer diff ID is {got}, want {diffID}");
                }
            }
            return stats;
        }
        finally
        {
            owned?.Dispose();
        }
    }
}

/// <summary>io.TeeReader into a sha256 hash.</summary>
internal sealed class HashingReader(IGoReader r) : IGoReader
{
    private readonly IncrementalHash _h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

    public int Read(Span<byte> p, out Exception? err)
    {
        int n = r.Read(p, out err);
        _h.AppendData(p[..n]);
        return n;
    }

    public Exception? Drain()
    {
        byte[] buf = ArrayPool<byte>.Shared.Rent(32 << 10);
        try
        {
            while (true)
            {
                Read(buf, out Exception? err);
                if (err is not null)
                {
                    return ReferenceEquals(err, GoIO.EOF) ? null : err;
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    public string HexDigest() => Convert.ToHexStringLower(_h.GetHashAndReset());
}

/// <summary>Streams one layer into an image file (compiler).</summary>
internal sealed class Compiler
{
    private const int MaxTarName = PATH_MAX;
    private const int MinHoleBytes = 64 << 10;
    private const int CopyBytes = 256 << 10;

    // A run of zero blocks shorter than minHoleBlocks is stored as data. It is
    // below MinHoleBytes, so this buffer covers every such run.
    private static readonly byte[] s_zeros = new byte[MinHoleBytes];

    private static readonly ByteString s_whiteoutPrefix = ByteString.FromString(".wh.");
    private static readonly ByteString s_xattrPrefix = ByteString.FromString("SCHILY.xattr.");

    private readonly IImageFile _dst;
    private readonly BoundedReader _stream;
    private readonly Limits _lim;
    private readonly int _bs;
    private readonly FsNode _root = FsNode.NewDir(null);
    private long _entries;
    private uint _nextBlk = 1;
    private readonly uint _minHoleBlocks;
    private readonly ulong _copyBlocks;
    private readonly List<ByteString> _opaque = [];

    // fileWriter state of the regular file being streamed.
    private List<BlockRun> _runs = [];
    private uint _zeros;
    private bool _hasHole;

    public Compiler(BoundedReader stream, IImageFile dst, Limits lim, int bs)
    {
        _dst = dst;
        _stream = stream;
        _lim = lim;
        _bs = bs;
        _minHoleBlocks = (uint)Math.Max(1, MinHoleBytes / bs);
        _copyBlocks = (ulong)Math.Max(1, CopyBytes / bs);
    }

    public CompileStats Run(TarReader tr)
    {
        byte[] buf = ArrayPool<byte>.Shared.Rent((int)_copyBlocks * _bs);
        try
        {
            while (true)
            {
                TarHeader? hdr = tr.Next(out Exception? err);
                if (ReferenceEquals(err, GoIO.EOF))
                {
                    break;
                }
                if (err is not null)
                {
                    throw new OciException("oci: read tar entry: " + err.Message, err);
                }
                AddEntry(hdr!, tr, buf);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
        return Finish();
    }

    /// <summary>
    /// cleanTarPath: the slash-separated path relative to the layer root, or
    /// empty for the root. Rejects names that escape the root, contain NUL
    /// bytes or oversized components, or reach PATH_MAX bytes.
    /// </summary>
    internal static byte[] CleanTarPath(ReadOnlySpan<byte> name)
    {
        if (name.Length >= MaxTarName)
        {
            throw new OciException($"oci: tar entry name {GoText.Quote(name, 64)} has {name.Length} bytes, the limit is {MaxTarName - 1} bytes");
        }
        if (name.Contains((byte)0))
        {
            throw new OciException($"oci: tar entry name {GoText.Quote(name)} contains a NUL byte");
        }
        Span<Range> parts = name.Length < 1024 ? stackalloc Range[name.Length + 1] : new Range[name.Length + 1];
        int np = 0;
        int outLen = 0;
        foreach (Range r in name.Split((byte)'/'))
        {
            ReadOnlySpan<byte> comp = name[r];
            if (comp.IsEmpty || comp.SequenceEqual("."u8))
            {
                continue;
            }
            if (comp.SequenceEqual(".."u8))
            {
                if (np == 0)
                {
                    throw new OciException($"oci: tar entry {GoText.Quote(name)} escapes the layer root");
                }
                np--;
                continue;
            }
            if (comp.Length > ErofsFormat.MaxNameLen)
            {
                throw new OciException($"oci: tar entry {GoText.Quote(name)} has a component longer than {ErofsFormat.MaxNameLen} bytes");
            }
            parts[np++] = r;
        }
        for (int i = 0; i < np; i++)
        {
            outLen += name[parts[i]].Length + (i > 0 ? 1 : 0);
        }
        var result = new byte[outLen];
        int pos = 0;
        for (int i = 0; i < np; i++)
        {
            if (i > 0)
            {
                result[pos++] = (byte)'/';
            }
            ReadOnlySpan<byte> c = name[parts[i]];
            c.CopyTo(result.AsSpan(pos));
            pos += c.Length;
        }
        return result;
    }

    private void CountEntry()
    {
        if (++_entries > _lim.MaxEntries)
        {
            throw new LimitException("tar entry count", _lim.MaxEntries);
        }
    }

    /// <summary>ensureDir: returns the directory at dirPath, creating implicit parents.</summary>
    private FsNode EnsureDir(ReadOnlySpan<byte> dirPath)
    {
        FsNode cur = _root;
        if (dirPath.IsEmpty)
        {
            return cur;
        }
        foreach (Range r in dirPath.Split((byte)'/'))
        {
            ReadOnlySpan<byte> part = dirPath[r];
            var children = cur.Children!.GetAlternateLookup<ReadOnlySpan<byte>>();
            if (!children.TryGetValue(part, out FsNode? next))
            {
                CountEntry();
                next = FsNode.NewDir(cur);
                children[part] = next;
            }
            else if (!next.IsDir)
            {
                throw new OciException($"oci: tar entry below non-directory {GoText.Quote(part)}");
            }
            cur = next;
        }
        return cur;
    }

    /// <summary>lookupFile: the non-directory node at p, or null.</summary>
    private FsNode? LookupFile(ReadOnlySpan<byte> p)
    {
        FsNode cur = _root;
        if (p.IsEmpty)
        {
            return null;
        }
        foreach (Range r in p.Split((byte)'/'))
        {
            if (!cur.IsDir)
            {
                return null;
            }
            if (!cur.Children!.GetAlternateLookup<ReadOnlySpan<byte>>().TryGetValue(p[r], out FsNode? next))
            {
                return null;
            }
            cur = next;
        }
        return cur.IsDir ? null : cur;
    }

    private static List<XattrKV>? HeaderXattrs(TarHeader hdr)
    {
        if (hdr.PAXRecords is null)
        {
            return null;
        }
        List<XattrKV>? xs = null;
        foreach ((ByteString k, ByteString v) in hdr.PAXRecords)
        {
            if (k.Span.StartsWith(s_xattrPrefix.Span) && k.Length > s_xattrPrefix.Length)
            {
                (xs ??= []).Add(new XattrKV(new ByteString(k.Span[s_xattrPrefix.Length..]), v));
            }
        }
        return xs;
    }

    /// <summary>newNode: builds a node of the given file type from a tar header.</summary>
    private static FsNode NewNode(TarHeader hdr, int fileType)
    {
        if (hdr.Uid < 0 || hdr.Uid > uint.MaxValue || hdr.Gid < 0 || hdr.Gid > uint.MaxValue)
        {
            throw new OciException($"oci: tar entry {GoText.Quote(hdr.Name)} has owner {hdr.Uid}:{hdr.Gid} outside the 32-bit range");
        }
        var n = new FsNode
        {
            Mode = (ushort)(fileType | (int)(hdr.Mode & 0xfff)),
            Uid = (uint)hdr.Uid,
            Gid = (uint)hdr.Gid,
            Mtime = (ulong)Math.Max(hdr.ModSec, 0),
            MtimeNsec = (uint)hdr.ModNsec,
            Xattrs = HeaderXattrs(hdr),
        };
        // Encode once now so that an unencodable xattr names its entry.
        ErofsLayout.EncodeXattrIbody(n.Xattrs, out string? err);
        if (err is not null)
        {
            throw new OciException($"oci: tar entry {GoText.Quote(hdr.Name)}: {err}");
        }
        return n;
    }

    /// <summary>applyDirMeta: copies header metadata onto an existing directory node.</summary>
    private static void ApplyDirMeta(FsNode d, TarHeader hdr)
    {
        FsNode nd = NewNode(hdr, S_IFDIR);
        d.Mode = nd.Mode;
        d.Uid = nd.Uid;
        d.Gid = nd.Gid;
        d.Mtime = nd.Mtime;
        d.MtimeNsec = nd.MtimeNsec;
        d.Xattrs = nd.Xattrs;
        if (d.Xattrs is not null)
        {
            foreach (XattrKV x in d.Xattrs)
            {
                if (x.Name == ErofsLayout.OpaqueXattrName && x.Value == ErofsLayout.OpaqueXattrValue)
                {
                    d.Opaque = true;
                }
            }
            d.Xattrs.RemoveAll(static x => x.Name == ErofsLayout.OpaqueXattrName);
        }
    }

    private void AddEntry(TarHeader hdr, TarReader tr, byte[] buf)
    {
        if (hdr.Typeflag == TarHeader.TypeXGlobalHeader)
        {
            return;
        }
        CountEntry();
        byte[] clean = CleanTarPath(hdr.Name);
        if (clean.Length == 0)
        {
            if (hdr.Typeflag != TarHeader.TypeDir)
            {
                throw new OciException($"oci: tar entry {GoText.Quote(hdr.Name)} names the layer root but is not a directory");
            }
            ApplyDirMeta(_root, hdr);
            return;
        }
        int slash = clean.AsSpan().LastIndexOf((byte)'/');
        ReadOnlySpan<byte> dirPath = slash >= 0 ? clean.AsSpan(0, slash) : default;
        ReadOnlySpan<byte> baseName = clean.AsSpan(slash + 1);
        FsNode parent = EnsureDir(dirPath);

        if (baseName.SequenceEqual(".wh..wh..opq"u8))
        {
            // The marker hides lower layers only, never siblings of this layer.
            parent.Opaque = true;
            return;
        }
        if (baseName.StartsWith(".wh..wh."u8))
        {
            return;
        }
        if (baseName.StartsWith(s_whiteoutPrefix.Span))
        {
            ReadOnlySpan<byte> target = baseName[s_whiteoutPrefix.Length..];
            if (target.IsEmpty)
            {
                throw new OciException($"oci: tar entry {GoText.Quote(hdr.Name)} is an empty whiteout");
            }
            FsNode wh = NewNode(hdr, S_IFCHR);
            // Linux marks whiteouts as character device 0:0 with no permissions.
            wh.Mode = S_IFCHR;
            wh.Xattrs = null;
            wh.Rdev = 0;
            parent.Whiteouts ??= new Dictionary<ByteString, FsNode>(ByteStringComparer.Instance);
            parent.Whiteouts[new ByteString(target)] = wh;
            return;
        }

        var children = parent.Children!.GetAlternateLookup<ReadOnlySpan<byte>>();
        switch (hdr.Typeflag)
        {
            case TarHeader.TypeDir:
                {
                    if (!children.TryGetValue(baseName, out FsNode? existing) || !existing.IsDir)
                    {
                        existing = FsNode.NewDir(parent);
                        children[baseName] = existing;
                    }
                    ApplyDirMeta(existing, hdr);
                    return;
                }
            case TarHeader.TypeReg:
            case TarHeader.TypeRegA:
            case TarHeader.TypeGNUSparse:
            case TarHeader.TypeCont:
                {
                    if (hdr.Size < 0 || hdr.Size > _lim.MaxEntryBytes)
                    {
                        throw new LimitException($"size of {GoText.Quote(hdr.Name)}", _lim.MaxEntryBytes);
                    }
                    FsNode n = NewNode(hdr, S_IFREG);
                    try
                    {
                        StreamFile(tr, n, hdr.Size, buf);
                    }
                    catch (OciException e)
                    {
                        throw new OciException($"oci: read regular file {GoText.Quote(hdr.Name)}: {e.Message}", e);
                    }
                    children[baseName] = n;
                    return;
                }
            case TarHeader.TypeSymlink:
                {
                    FsNode n = NewNode(hdr, S_IFLNK);
                    if (hdr.Linkname.Length == 0 || hdr.Linkname.Length >= ErofsLayout.MaxSymlinkTarget)
                    {
                        throw new OciException($"oci: symlink {GoText.Quote(hdr.Name)} has an invalid target length {hdr.Linkname.Length}");
                    }
                    n.Mode = S_IFLNK | 0b111_111_111;
                    n.Target = hdr.Linkname;
                    children[baseName] = n;
                    return;
                }
            case TarHeader.TypeLink:
                {
                    byte[] targetPath = CleanTarPath(hdr.Linkname);
                    FsNode target = LookupFile(targetPath)
                        ?? throw new OciException($"oci: hardlink {GoText.Quote(hdr.Name)} targets {GoText.Quote(hdr.Linkname)}, which is not in the same layer");
                    children[baseName] = target;
                    return;
                }
            case TarHeader.TypeFifo:
                children[baseName] = NewNode(hdr, S_IFIFO);
                return;
            case TarHeader.TypeChar:
            case TarHeader.TypeBlock:
                {
                    FsNode n = NewNode(hdr, hdr.Typeflag == TarHeader.TypeBlock ? S_IFBLK : S_IFCHR);
                    if (hdr.Devmajor < 0 || hdr.Devmajor > 0xfff || hdr.Devminor < 0 || hdr.Devminor > 0xfffff)
                    {
                        throw new OciException($"oci: device {GoText.Quote(hdr.Name)} has number {hdr.Devmajor}:{hdr.Devminor} that EROFS cannot encode");
                    }
                    n.Rdev = MakeDeviceID((ushort)hdr.Devmajor, (uint)hdr.Devminor);
                    children[baseName] = n;
                    return;
                }
            default:
                throw new OciException($"oci: tar entry {GoText.Quote(hdr.Name)} has unsupported type {GoText.QuoteRune(hdr.Typeflag)}");
        }
    }

    private static OciException StreamError(string message, Exception? inner = null) => new(message, inner);

    /// <summary>addData: writes whole blocks at the next free block address.</summary>
    private void AddData(ReadOnlySpan<byte> p)
    {
        uint nb = (uint)(p.Length / _bs);
        if ((ulong)_nextBlk + nb >= ErofsFormat.NullAddr)
        {
            throw StreamError("oci: layer exceeds the EROFS block address space");
        }
        try
        {
            _dst.WriteAt(p, (long)_nextBlk * _bs);
        }
        catch (IOException e)
        {
            throw StreamError("write EROFS data blocks: " + e.Message, e);
        }
        int last = _runs.Count - 1;
        if (last >= 0 && _runs[last].Start != ErofsFormat.NullAddr && _runs[last].Start + _runs[last].N == _nextBlk)
        {
            _runs[last] = _runs[last] with { N = _runs[last].N + nb };
        }
        else
        {
            _runs.Add(new BlockRun(_nextBlk, nb));
        }
        _nextBlk += nb;
    }

    /// <summary>settleZeros: turns pending zero blocks into a hole when the run is long enough, else into data.</summary>
    private void SettleZeros()
    {
        uint z = _zeros;
        _zeros = 0;
        if (z == 0)
        {
            return;
        }
        if (z >= _minHoleBlocks)
        {
            _runs.Add(new BlockRun(ErofsFormat.NullAddr, z));
            _hasHole = true;
            return;
        }
        AddData(s_zeros.AsSpan(0, (int)z * _bs));
    }

    private bool IsZero(ReadOnlySpan<byte> block) => !block.ContainsAnyExcept((byte)0);

    /// <summary>addBlocks: data blocks reach the image immediately; zero blocks wait until their run length is known.</summary>
    private void AddBlocks(ReadOnlySpan<byte> p)
    {
        int bs = _bs;
        int nb = p.Length / bs;
        for (int i = 0; i < nb;)
        {
            int j = i + 1;
            if (IsZero(p.Slice(i * bs, bs)))
            {
                while (j < nb && IsZero(p.Slice(j * bs, bs)))
                {
                    j++;
                }
                _zeros += (uint)(j - i);
            }
            else
            {
                while (j < nb && !IsZero(p.Slice(j * bs, bs)))
                {
                    j++;
                }
                SettleZeros();
                AddData(p[(i * bs)..(j * bs)]);
            }
            i = j;
        }
    }

    /// <summary>
    /// readContent: fills p with file content. Sparse holes that the tar
    /// reader supplies draw from the stream budgets, so the budgets bound the
    /// logical file size.
    /// </summary>
    private void ReadContent(TarReader tr, Span<byte> p)
    {
        long before = _stream.N;
        GoIO.ReadFull(tr, p, out Exception? err);
        if (err is not null)
        {
            Exception e = GoIO.NoEOF(err)!;
            throw StreamError(e.Message, e);
        }
        long holes = p.Length - (_stream.N - before);
        if (holes > 0)
        {
            Exception? cerr = _stream.Charge(holes);
            if (cerr is not null)
            {
                throw StreamError(cerr.Message, cerr);
            }
        }
    }

    /// <summary>streamFile: copies size bytes of file content into data blocks.</summary>
    private void StreamFile(TarReader tr, FsNode n, long size, byte[] buf)
    {
        n.Size = (ulong)size;
        _runs = [];
        _zeros = 0;
        _hasHole = false;
        ulong full = (ulong)size / (ulong)_bs;
        int tailLen = (int)((ulong)size % (ulong)_bs);

        for (ulong remaining = full; remaining > 0;)
        {
            ulong cnt = Math.Min(remaining, _copyBlocks);
            Span<byte> chunk = buf.AsSpan(0, (int)cnt * _bs);
            ReadContent(tr, chunk);
            AddBlocks(chunk);
            remaining -= cnt;
        }

        if (tailLen > 0)
        {
            Span<byte> tail = buf.AsSpan(0, _bs);
            ReadContent(tr, tail[..tailLen]);
            tail[tailLen..].Clear();
            if (IsZero(tail))
            {
                _zeros++;
            }
            else
            {
                SettleZeros();
                // Regular files never tail-pack: every file byte sits in a block of its own.
                AddData(tail);
            }
        }
        SettleZeros();
        n.Runs = _runs;
        n.Chunked = _hasHole;
        if (!n.Chunked && _runs.Count > 1)
        {
            throw StreamError("oci: internal error: flat file with split data");
        }
    }

    /// <summary>path.Join(p, name) for a clean relative p and one name component.</summary>
    private static byte[] JoinPath(ReadOnlySpan<byte> p, ReadOnlySpan<byte> name)
    {
        if (p.IsEmpty)
        {
            return name.ToArray();
        }
        if (name.SequenceEqual("."u8))
        {
            return p.ToArray();
        }
        if (name.SequenceEqual(".."u8))
        {
            int i = p.LastIndexOf((byte)'/');
            return i < 0 ? [(byte)'.'] : p[..i].ToArray();
        }
        return [.. p, (byte)'/', .. name];
    }

    private static ByteString Abs(ReadOnlySpan<byte> p) => ByteString.FromOwned([(byte)'/', .. p]);

    private void Walk(FsNode d, byte[] p, List<ByteString> whiteouts)
    {
        if (d.Opaque)
        {
            _opaque.Add(Abs(p));
        }
        if (d.Whiteouts is not null)
        {
            foreach ((ByteString name, FsNode wh) in d.Whiteouts)
            {
                // A real entry of the same layer wins over its whiteout.
                if (d.Children!.TryAdd(name, wh))
                {
                    whiteouts.Add(Abs(JoinPath(p, name)));
                }
            }
        }
        foreach ((ByteString name, FsNode child) in d.Children!)
        {
            if (child.IsDir && child.Parent == d)
            {
                Walk(child, JoinPath(p, name), whiteouts);
            }
        }
    }

    /// <summary>finish: lays out the metadata and writes the image.</summary>
    private CompileStats Finish()
    {
        var whiteouts = new List<ByteString>();
        Walk(_root, [], whiteouts);

        ImageLayout layout = ErofsLayout.Build(_root, _nextBlk, _bs);
        ErofsLayout.Write(_dst, _root, layout);

        long total = (long)layout.Total * _bs;
        string sha;
        using (var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
        {
            byte[] hb = ArrayPool<byte>.Shared.Rent(1 << 20);
            try
            {
                for (long off = 0; off < total;)
                {
                    int want = (int)Math.Min(hb.Length, total - off);
                    int n;
                    try
                    {
                        n = _dst.ReadAt(hb.AsSpan(0, want), off);
                    }
                    catch (IOException e)
                    {
                        throw new OciException("oci: hash EROFS image: " + e.Message, e);
                    }
                    if (n == 0)
                    {
                        break;
                    }
                    h.AppendData(hb, 0, n);
                    off += n;
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(hb);
            }
            sha = Convert.ToHexStringLower(h.GetHashAndReset());
        }
        _opaque.Sort(static (a, b) => a.CompareTo(b));
        whiteouts.Sort(static (a, b) => a.CompareTo(b));
        return new CompileStats
        {
            SHA256Hex = sha,
            BlockSize = _bs,
            TotalBytes = total,
            TotalBlocks = layout.Total,
            InodeCount = (ulong)layout.Nodes.Count,
            OpaqueDirs = _opaque,
            Whiteouts = whiteouts,
        };
    }
}
