// Port of the Go archive/tar reader (reader.go, format.go, strconv.go, and
// the sparse helpers of common.go) from Go 1.27.
//
// System.Formats.Tar does not expand GNU sparse files, reports different
// errors, and accepts or rejects different malformed headers. The compiler's
// output and errors depend on those details, so the port carries Go's reader.
// Fields that the compiler never reads (user and group names, access and
// change times, the detected Format) are parsed only for their errors.

using Gvx;

namespace Gvx.Oci;

/// <summary>Sentinel errors of archive/tar.</summary>
internal static class TarErrors
{
    public static readonly GoError Header = new("archive/tar: invalid tar header");
    public static readonly GoError FieldTooLong = new("archive/tar: header field too long");
    public static readonly GoError MissData = new("archive/tar: sparse file references non-existent data");
    public static readonly GoError UnrefData = new("archive/tar: sparse file contains unreferenced data");
    public static readonly GoError SparseTooLong = new("archive/tar: sparse map too long");
}

/// <summary>A tar entry header (tar.Header) with the fields the compiler reads.</summary>
internal sealed class TarHeader
{
    public const byte TypeReg = (byte)'0';
    public const byte TypeRegA = 0;
    public const byte TypeLink = (byte)'1';
    public const byte TypeSymlink = (byte)'2';
    public const byte TypeChar = (byte)'3';
    public const byte TypeBlock = (byte)'4';
    public const byte TypeDir = (byte)'5';
    public const byte TypeFifo = (byte)'6';
    public const byte TypeCont = (byte)'7';
    public const byte TypeXHeader = (byte)'x';
    public const byte TypeXGlobalHeader = (byte)'g';
    public const byte TypeGNUSparse = (byte)'S';
    public const byte TypeGNULongName = (byte)'L';
    public const byte TypeGNULongLink = (byte)'K';

    public byte Typeflag;
    public byte[] Name = [];
    public byte[] Linkname = [];
    public long Size;
    public long Mode;
    public long Uid;
    public long Gid;
    // ModTime as time.Unix normalizes it: 0 <= ModNsec < 1e9.
    public long ModSec;
    public long ModNsec;
    public long Devmajor;
    public long Devminor;
    public Dictionary<ByteString, ByteString>? PAXRecords;

    public static bool IsHeaderOnlyType(byte flag) =>
        flag is TypeLink or TypeSymlink or TypeChar or TypeBlock or TypeDir or TypeFifo;
}

/// <summary>Go strconv subset with archive/tar semantics.</summary>
internal static class GoStrconv
{
    /// <summary>strconv.ParseUint(s, base, 64) for base 8 or 10, reporting only success.</summary>
    public static bool TryParseUint(ReadOnlySpan<byte> s, int radix, out ulong v)
    {
        v = 0;
        if (s.IsEmpty)
        {
            return false;
        }
        ulong cutoff = ulong.MaxValue / (ulong)radix + 1;
        foreach (byte c in s)
        {
            uint d = (uint)(c - '0');
            if (d >= (uint)radix)
            {
                return false;
            }
            if (v >= cutoff)
            {
                return false;
            }
            v *= (ulong)radix;
            ulong n1 = v + d;
            if (n1 < v)
            {
                return false;
            }
            v = n1;
        }
        return true;
    }

    /// <summary>strconv.ParseInt(s, 10, 64), reporting only success.</summary>
    public static bool TryParseInt(ReadOnlySpan<byte> s, out long v)
    {
        v = 0;
        if (s.IsEmpty)
        {
            return false;
        }
        bool neg = false;
        if (s[0] == '+')
        {
            s = s[1..];
        }
        else if (s[0] == '-')
        {
            neg = true;
            s = s[1..];
        }
        if (!TryParseUint(s, 10, out ulong un))
        {
            return false;
        }
        const ulong cutoff = 1UL << 63;
        if (!neg && un >= cutoff)
        {
            return false;
        }
        if (neg && un > cutoff)
        {
            return false;
        }
        v = neg ? -(long)un : (long)un;
        return true;
    }

    /// <summary>time.Unix(sec, nsec) normalization.</summary>
    public static (long Sec, long Nsec) NormalizeUnix(long sec, long nsec)
    {
        if (nsec < 0 || nsec >= 1_000_000_000)
        {
            long n = nsec / 1_000_000_000;
            sec += n;
            nsec -= n * 1_000_000_000;
            if (nsec < 0)
            {
                nsec += 1_000_000_000;
                sec--;
            }
        }
        return (sec, nsec);
    }
}

/// <summary>The numeric and string field parser of archive/tar (parser).</summary>
internal struct TarParser
{
    public Exception? Err;

    public static byte[] ParseString(ReadOnlySpan<byte> b)
    {
        int i = b.IndexOf((byte)0);
        return (i >= 0 ? b[..i] : b).ToArray();
    }

    private static ReadOnlySpan<byte> CutNul(ReadOnlySpan<byte> b)
    {
        int i = b.IndexOf((byte)0);
        return i >= 0 ? b[..i] : b;
    }

    public long ParseNumeric(ReadOnlySpan<byte> b)
    {
        if (b.Length > 0 && (b[0] & 0x80) != 0)
        {
            byte inv = (b[0] & 0x40) != 0 ? (byte)0xff : (byte)0;
            ulong x = 0;
            for (int i = 0; i < b.Length; i++)
            {
                byte c = (byte)(b[i] ^ inv);
                if (i == 0)
                {
                    c &= 0x7f;
                }
                if ((x >> 56) > 0)
                {
                    Err = TarErrors.Header;
                    return 0;
                }
                x = x << 8 | c;
            }
            if ((x >> 63) > 0)
            {
                Err = TarErrors.Header;
                return 0;
            }
            return inv == 0xff ? ~(long)x : (long)x;
        }
        return ParseOctal(b);
    }

    public long ParseOctal(ReadOnlySpan<byte> b)
    {
        b = b.Trim(" \0"u8);
        if (b.IsEmpty)
        {
            return 0;
        }
        if (!GoStrconv.TryParseUint(CutNul(b), 8, out ulong x))
        {
            Err = TarErrors.Header;
        }
        return (long)x;
    }
}

/// <summary>A tar entry reader: regFileReader or sparseFileReader.</summary>
internal interface ITarFileReader : IGoReader
{
    long LogicalRemaining { get; }

    long PhysicalRemaining { get; }
}

internal sealed class RegFileReader(IGoReader r, long nb) : ITarFileReader
{
    private long _nb = nb;

    public long LogicalRemaining => _nb;

    public long PhysicalRemaining => _nb;

    public int Read(Span<byte> b, out Exception? err)
    {
        if (b.Length > _nb)
        {
            b = b[..(int)_nb];
        }
        int n = 0;
        err = null;
        if (b.Length > 0)
        {
            n = r.Read(b, out err);
            _nb -= n;
        }
        if (ReferenceEquals(err, GoIO.EOF) && _nb > 0)
        {
            err = GoIO.UnexpectedEOF;
        }
        else if (err is null && _nb == 0)
        {
            err = GoIO.EOF;
        }
        return n;
    }
}

internal struct SparseEntry(long offset, long length)
{
    public long Offset = offset;
    public long Length = length;

    public readonly long EndOffset => Offset + Length;
}

internal sealed class SparseFileReader(ITarFileReader fr, List<SparseEntry> sp) : ITarFileReader
{
    private int _spIdx;
    private long _pos;

    public long LogicalRemaining => sp[^1].EndOffset - _pos;

    public long PhysicalRemaining => fr.PhysicalRemaining;

    public int Read(Span<byte> b, out Exception? err)
    {
        bool finished = b.Length >= LogicalRemaining;
        if (finished)
        {
            b = b[..(int)LogicalRemaining];
        }
        int total = b.Length;
        long endPos = _pos + b.Length;
        err = null;
        while (endPos > _pos && err is null)
        {
            int nf;
            SparseEntry hole = sp[_spIdx];
            long holeStart = hole.Offset, holeEnd = hole.EndOffset;
            if (_pos < holeStart)
            {
                Span<byte> bf = b[..(int)Math.Min(b.Length, holeStart - _pos)];
                nf = GoIO.TryReadFull(fr, bf, out err);
            }
            else
            {
                Span<byte> bf = b[..(int)Math.Min(b.Length, holeEnd - _pos)];
                bf.Clear();
                nf = bf.Length;
            }
            b = b[nf..];
            _pos += nf;
            if (_pos >= holeEnd && _spIdx < sp.Count - 1)
            {
                _spIdx++;
            }
        }
        int n = total - b.Length;
        if (ReferenceEquals(err, GoIO.EOF))
        {
            err = TarErrors.MissData;
        }
        else if (err is not null)
        {
        }
        else if (LogicalRemaining == 0 && PhysicalRemaining > 0)
        {
            err = TarErrors.UnrefData;
        }
        else if (finished)
        {
            err = GoIO.EOF;
        }
        return n;
    }
}

/// <summary>tar.Reader.</summary>
internal sealed class TarReader : IGoReader
{
    private const int BlockSize = 512;
    private const int MaxSpecialFileSize = 1 << 20;
    private const int MaxSparseFileEntries = 1 << 20;

    private static readonly ByteString PaxPath = ByteString.FromString("path");
    private static readonly ByteString PaxLinkpath = ByteString.FromString("linkpath");
    private static readonly ByteString PaxUname = ByteString.FromString("uname");
    private static readonly ByteString PaxGname = ByteString.FromString("gname");
    private static readonly ByteString PaxUid = ByteString.FromString("uid");
    private static readonly ByteString PaxGid = ByteString.FromString("gid");
    private static readonly ByteString PaxAtime = ByteString.FromString("atime");
    private static readonly ByteString PaxMtime = ByteString.FromString("mtime");
    private static readonly ByteString PaxCtime = ByteString.FromString("ctime");
    private static readonly ByteString PaxSize = ByteString.FromString("size");
    private static readonly ByteString GnuSparseNumBlocks = ByteString.FromString("GNU.sparse.numblocks");
    private static readonly ByteString GnuSparseMap = ByteString.FromString("GNU.sparse.map");
    private static readonly ByteString GnuSparseName = ByteString.FromString("GNU.sparse.name");
    private static readonly ByteString GnuSparseMajor = ByteString.FromString("GNU.sparse.major");
    private static readonly ByteString GnuSparseMinor = ByteString.FromString("GNU.sparse.minor");
    private static readonly ByteString GnuSparseSize = ByteString.FromString("GNU.sparse.size");
    private static readonly ByteString GnuSparseRealSize = ByteString.FromString("GNU.sparse.realsize");

    private readonly IGoReader _r;
    private long _pad;
    private ITarFileReader _curr;
    private readonly byte[] _blk = new byte[BlockSize];
    private Exception? _err;
    private byte[]? _discard;

    public TarReader(IGoReader r)
    {
        _r = r;
        _curr = new RegFileReader(r, 0);
    }

    /// <summary>Advances to the next entry. Returns null with err set at the end (io.EOF) or on failure.</summary>
    public TarHeader? Next(out Exception? err)
    {
        if (_err is not null)
        {
            err = _err;
            return null;
        }
        TarHeader? hdr = NextCore(out err);
        _err = err;
        return hdr;
    }

    private TarHeader? NextCore(out Exception? err)
    {
        Dictionary<ByteString, ByteString>? paxHdrs = null;
        byte[] gnuLongName = [];
        byte[] gnuLongLink = [];
        while (true)
        {
            if ((err = Discard(_curr.PhysicalRemaining)) is not null)
            {
                return null;
            }
            GoIO.TryReadFull(_r, _blk.AsSpan(0, (int)_pad), out err);
            if (err is not null)
            {
                return null;
            }
            _pad = 0;
            TarHeader? hdr = ReadHeader(out err);
            if (err is not null)
            {
                return null;
            }
            if ((err = HandleRegularFile(hdr!)) is not null)
            {
                return null;
            }
            switch (hdr!.Typeflag)
            {
                case TarHeader.TypeXHeader:
                case TarHeader.TypeXGlobalHeader:
                    paxHdrs = ParsePAX(out err);
                    if (err is not null)
                    {
                        return null;
                    }
                    if (hdr.Typeflag == TarHeader.TypeXGlobalHeader)
                    {
                        // Go ignores the merge error of a global header.
                        MergePAX(hdr, paxHdrs);
                        return new TarHeader { Name = hdr.Name, Typeflag = hdr.Typeflag, PAXRecords = hdr.PAXRecords };
                    }
                    continue;
                case TarHeader.TypeGNULongName:
                case TarHeader.TypeGNULongLink:
                    {
                        byte[]? realname = ReadSpecialFile(out err);
                        if (err is not null)
                        {
                            return null;
                        }
                        if (hdr.Typeflag == TarHeader.TypeGNULongName)
                        {
                            gnuLongName = TarParser.ParseString(realname);
                        }
                        else
                        {
                            gnuLongLink = TarParser.ParseString(realname);
                        }
                        continue;
                    }
                default:
                    if ((err = MergePAX(hdr, paxHdrs)) is not null)
                    {
                        return null;
                    }
                    if (gnuLongName.Length > 0)
                    {
                        hdr.Name = gnuLongName;
                    }
                    if (gnuLongLink.Length > 0)
                    {
                        hdr.Linkname = gnuLongLink;
                    }
                    if (hdr.Typeflag == TarHeader.TypeRegA)
                    {
                        hdr.Typeflag = hdr.Name.AsSpan().EndsWith("/"u8) ? TarHeader.TypeDir : TarHeader.TypeReg;
                    }
                    if ((err = HandleRegularFile(hdr)) is not null)
                    {
                        return null;
                    }
                    if ((err = HandleSparseFile(hdr)) is not null)
                    {
                        return null;
                    }
                    return hdr;
            }
        }
    }

    private Exception? HandleRegularFile(TarHeader hdr)
    {
        long nb = hdr.Size;
        if (TarHeader.IsHeaderOnlyType(hdr.Typeflag))
        {
            nb = 0;
        }
        if (nb < 0)
        {
            return TarErrors.Header;
        }
        _pad = -nb & (BlockSize - 1);
        _curr = new RegFileReader(_r, nb);
        return null;
    }

    private Exception? HandleSparseFile(TarHeader hdr)
    {
        List<SparseEntry>? spd;
        Exception? err;
        if (hdr.Typeflag == TarHeader.TypeGNUSparse)
        {
            spd = ReadOldGNUSparseMap(hdr, out err);
        }
        else
        {
            spd = ReadGNUSparsePAXHeaders(hdr, out err);
        }
        if (err is null && spd is not null)
        {
            if (TarHeader.IsHeaderOnlyType(hdr.Typeflag) || !ValidateSparseEntries(spd, hdr.Size))
            {
                return TarErrors.Header;
            }
            List<SparseEntry> sph = InvertSparseEntries(spd, hdr.Size);
            _curr = new SparseFileReader(_curr, sph);
        }
        return err;
    }

    private ByteString Pax(TarHeader hdr, ByteString key) =>
        hdr.PAXRecords is not null && hdr.PAXRecords.TryGetValue(key, out ByteString v) ? v : ByteString.Empty;

    private List<SparseEntry>? ReadGNUSparsePAXHeaders(TarHeader hdr, out Exception? err)
    {
        err = null;
        bool is1x0;
        ByteString major = Pax(hdr, GnuSparseMajor), minor = Pax(hdr, GnuSparseMinor);
        if (major.Equals("0"u8) && (minor.Equals("0"u8) || minor.Equals("1"u8)))
        {
            is1x0 = false;
        }
        else if (major.Equals("1"u8) && minor.Equals("0"u8))
        {
            is1x0 = true;
        }
        else if (!major.IsEmpty || !minor.IsEmpty)
        {
            return null;
        }
        else if (!Pax(hdr, GnuSparseMap).IsEmpty)
        {
            is1x0 = false;
        }
        else
        {
            return null;
        }
        ByteString name = Pax(hdr, GnuSparseName);
        if (!name.IsEmpty)
        {
            hdr.Name = name.Span.ToArray();
        }
        ByteString size = Pax(hdr, GnuSparseSize);
        if (size.IsEmpty)
        {
            size = Pax(hdr, GnuSparseRealSize);
        }
        if (!size.IsEmpty)
        {
            if (!GoStrconv.TryParseInt(size, out long n))
            {
                err = TarErrors.Header;
                return null;
            }
            hdr.Size = n;
        }
        return is1x0 ? ReadGNUSparseMap1x0(_curr, out err) : ReadGNUSparseMap0x1(hdr, out err);
    }

    private static Exception? MergePAX(TarHeader hdr, Dictionary<ByteString, ByteString>? paxHdrs)
    {
        if (paxHdrs is not null)
        {
            foreach ((ByteString k, ByteString v) in paxHdrs)
            {
                if (v.IsEmpty)
                {
                    continue;
                }
                bool ok = true;
                if (k == PaxPath)
                {
                    hdr.Name = v.Span.ToArray();
                }
                else if (k == PaxLinkpath)
                {
                    hdr.Linkname = v.Span.ToArray();
                }
                else if (k == PaxUname || k == PaxGname)
                {
                }
                else if (k == PaxUid)
                {
                    ok = GoStrconv.TryParseInt(v, out long id);
                    hdr.Uid = id;
                }
                else if (k == PaxGid)
                {
                    ok = GoStrconv.TryParseInt(v, out long id);
                    hdr.Gid = id;
                }
                else if (k == PaxAtime || k == PaxCtime)
                {
                    ok = TryParsePAXTime(v, out _, out _);
                }
                else if (k == PaxMtime)
                {
                    ok = TryParsePAXTime(v, out long sec, out long nsec);
                    if (ok)
                    {
                        hdr.ModSec = sec;
                        hdr.ModNsec = nsec;
                    }
                }
                else if (k == PaxSize)
                {
                    ok = GoStrconv.TryParseInt(v, out long size);
                    hdr.Size = size;
                }
                if (!ok)
                {
                    return TarErrors.Header;
                }
            }
        }
        hdr.PAXRecords = paxHdrs;
        return null;
    }

    /// <summary>parsePAXTime, returning the time.Unix-normalized seconds and nanoseconds.</summary>
    private static bool TryParsePAXTime(ReadOnlySpan<byte> s, out long sec, out long nsec)
    {
        sec = 0;
        nsec = 0;
        int dot = s.IndexOf((byte)'.');
        ReadOnlySpan<byte> ss = dot >= 0 ? s[..dot] : s;
        ReadOnlySpan<byte> sn = dot >= 0 ? s[(dot + 1)..] : default;
        if (!GoStrconv.TryParseInt(ss, out long secs))
        {
            return false;
        }
        if (sn.IsEmpty)
        {
            sec = secs;
            return true;
        }
        long nsecs = 0;
        for (int i = 0; i < sn.Length; i++)
        {
            byte c = sn[i];
            if (c < '0' || c > '9')
            {
                return false;
            }
        }
        for (int i = 0; i < 9; i++)
        {
            nsecs = nsecs * 10 + (i < sn.Length ? sn[i] - '0' : 0);
        }
        if (ss.Length > 0 && ss[0] == '-')
        {
            nsecs = -nsecs;
        }
        (sec, nsec) = GoStrconv.NormalizeUnix(secs, nsecs);
        return true;
    }

    private Dictionary<ByteString, ByteString>? ParsePAX(out Exception? err)
    {
        byte[]? buf = ReadSpecialFile(out err);
        if (err is not null)
        {
            return null;
        }
        ReadOnlySpan<byte> s = buf;
        List<byte[]>? sparseMap = null;
        var paxHdrs = new Dictionary<ByteString, ByteString>();
        while (s.Length > 0)
        {
            if (!TryParsePAXRecord(ref s, out ReadOnlySpan<byte> key, out ReadOnlySpan<byte> value))
            {
                err = TarErrors.Header;
                return null;
            }
            if (key.SequenceEqual("GNU.sparse.offset"u8) || key.SequenceEqual("GNU.sparse.numbytes"u8))
            {
                int count = sparseMap?.Count ?? 0;
                if ((count % 2 == 0 && !key.SequenceEqual("GNU.sparse.offset"u8)) ||
                    (count % 2 == 1 && !key.SequenceEqual("GNU.sparse.numbytes"u8)) ||
                    value.Contains((byte)','))
                {
                    err = TarErrors.Header;
                    return null;
                }
                (sparseMap ??= []).Add(value.ToArray());
            }
            else
            {
                paxHdrs[new ByteString(key)] = new ByteString(value);
            }
        }
        if (sparseMap is { Count: > 0 })
        {
            var joined = new List<byte>();
            for (int i = 0; i < sparseMap.Count; i++)
            {
                if (i > 0)
                {
                    joined.Add((byte)',');
                }
                joined.AddRange(sparseMap[i]);
            }
            paxHdrs[GnuSparseMap] = new ByteString(joined.ToArray());
        }
        return paxHdrs;
    }

    private static bool TryParsePAXRecord(ref ReadOnlySpan<byte> s, out ReadOnlySpan<byte> k, out ReadOnlySpan<byte> v)
    {
        k = default;
        v = default;
        int sp = s.IndexOf((byte)' ');
        if (sp < 0)
        {
            return false;
        }
        ReadOnlySpan<byte> nStr = s[..sp];
        ReadOnlySpan<byte> rest = s[(sp + 1)..];
        if (!GoStrconv.TryParseInt(nStr, out long n) || n < 5 || n > s.Length)
        {
            return false;
        }
        n -= nStr.Length + 1;
        if (n <= 0)
        {
            return false;
        }
        ReadOnlySpan<byte> rec = rest[..(int)(n - 1)];
        if (rest[(int)(n - 1)] != '\n')
        {
            return false;
        }
        ReadOnlySpan<byte> rem = rest[(int)n..];
        int eq = rec.IndexOf((byte)'=');
        if (eq < 0)
        {
            return false;
        }
        k = rec[..eq];
        v = rec[(eq + 1)..];
        if (k.IsEmpty || k.Contains((byte)'='))
        {
            return false;
        }
        bool basic = k.SequenceEqual("path"u8) || k.SequenceEqual("linkpath"u8) || k.SequenceEqual("uname"u8) || k.SequenceEqual("gname"u8);
        if (basic ? v.Contains((byte)0) : k.Contains((byte)0))
        {
            return false;
        }
        s = rem;
        return true;
    }

    private static int Checksum(ReadOnlySpan<byte> b, bool signed)
    {
        int sum = 0;
        for (int i = 0; i < b.Length; i++)
        {
            byte c = i is >= 148 and < 156 ? (byte)' ' : b[i];
            sum += signed ? (sbyte)c : c;
        }
        return sum;
    }

    private enum BlockFormat
    {
        Unknown,
        V7,
        UstarPax,
        Gnu,
        Star,
    }

    private static BlockFormat GetFormat(ReadOnlySpan<byte> b)
    {
        var p = new TarParser();
        long value = p.ParseOctal(b.Slice(148, 8));
        if (p.Err is not null || (value != Checksum(b, false) && value != Checksum(b, true)))
        {
            return BlockFormat.Unknown;
        }
        ReadOnlySpan<byte> magic = b.Slice(257, 6);
        ReadOnlySpan<byte> version = b.Slice(263, 2);
        ReadOnlySpan<byte> trailer = b.Slice(508, 4);
        if (magic.SequenceEqual("ustar\0"u8) && trailer.SequenceEqual("tar\0"u8))
        {
            return BlockFormat.Star;
        }
        if (magic.SequenceEqual("ustar\0"u8))
        {
            return BlockFormat.UstarPax;
        }
        if (magic.SequenceEqual("ustar "u8) && version.SequenceEqual(" \0"u8))
        {
            return BlockFormat.Gnu;
        }
        return BlockFormat.V7;
    }

    private TarHeader? ReadHeader(out Exception? err)
    {
        GoIO.ReadFull(_r, _blk, out err);
        if (err is not null)
        {
            return null;
        }
        ReadOnlySpan<byte> blk = _blk;
        if (!blk.ContainsAnyExcept((byte)0))
        {
            GoIO.ReadFull(_r, _blk, out err);
            if (err is not null)
            {
                return null;
            }
            err = !blk.ContainsAnyExcept((byte)0) ? GoIO.EOF : TarErrors.Header;
            return null;
        }
        BlockFormat format = GetFormat(blk);
        if (format == BlockFormat.Unknown)
        {
            err = TarErrors.Header;
            return null;
        }
        var p = new TarParser();
        var hdr = new TarHeader
        {
            Typeflag = blk[156],
            Name = TarParser.ParseString(blk[..100]),
            Linkname = TarParser.ParseString(blk.Slice(157, 100)),
        };
        hdr.Size = p.ParseNumeric(blk.Slice(124, 12));
        hdr.Mode = p.ParseNumeric(blk.Slice(100, 8));
        hdr.Uid = p.ParseNumeric(blk.Slice(108, 8));
        hdr.Gid = p.ParseNumeric(blk.Slice(116, 8));
        hdr.ModSec = p.ParseNumeric(blk.Slice(136, 12));
        if (format != BlockFormat.V7)
        {
            hdr.Devmajor = p.ParseNumeric(blk.Slice(329, 8));
            hdr.Devminor = p.ParseNumeric(blk.Slice(337, 8));
            byte[] prefix = [];
            switch (format)
            {
                case BlockFormat.UstarPax:
                    prefix = TarParser.ParseString(blk.Slice(345, 155));
                    break;
                case BlockFormat.Star:
                    prefix = TarParser.ParseString(blk.Slice(345, 131));
                    p.ParseNumeric(blk.Slice(476, 12));
                    p.ParseNumeric(blk.Slice(488, 12));
                    break;
                case BlockFormat.Gnu:
                    {
                        var p2 = new TarParser();
                        if (blk[345] != 0)
                        {
                            p2.ParseNumeric(blk.Slice(345, 12));
                        }
                        if (blk[357] != 0)
                        {
                            p2.ParseNumeric(blk.Slice(357, 12));
                        }
                        if (p2.Err is not null)
                        {
                            byte[] s = TarParser.ParseString(blk.Slice(345, 155));
                            if (!s.AsSpan().ContainsAnyInRange((byte)0x80, (byte)0xff))
                            {
                                prefix = s;
                            }
                        }
                        break;
                    }
            }
            if (prefix.Length > 0)
            {
                hdr.Name = [.. prefix, (byte)'/', .. hdr.Name];
            }
        }
        err = p.Err;
        return hdr;
    }

    private List<SparseEntry>? ReadOldGNUSparseMap(TarHeader hdr, out Exception? err)
    {
        err = null;
        if (GetFormat(_blk) != BlockFormat.Gnu)
        {
            err = TarErrors.Header;
            return null;
        }
        var p = new TarParser();
        hdr.Size = p.ParseNumeric(_blk.AsSpan(483, 12));
        if (p.Err is not null)
        {
            err = p.Err;
            return null;
        }
        // The sparse array starts at 386 in the header and at 0 in extension blocks.
        int sOff = 386;
        int maxEntries = 4;
        var spd = new List<SparseEntry>(maxEntries);
        int totalSize = 24 * 4 + 1;
        while (totalSize < MaxSpecialFileSize)
        {
            for (int i = 0; i < maxEntries; i++)
            {
                ReadOnlySpan<byte> e = _blk.AsSpan(sOff + i * 24, 24);
                if (e[0] == 0)
                {
                    break;
                }
                long offset = p.ParseNumeric(e[..12]);
                long length = p.ParseNumeric(e[12..]);
                if (p.Err is not null)
                {
                    err = p.Err;
                    return null;
                }
                if ((err = AppendSparseEntry(spd, new SparseEntry(offset, length))) is not null)
                {
                    return null;
                }
            }
            if (_blk[sOff + 24 * maxEntries] > 0)
            {
                GoIO.ReadFull(_r, _blk, out err);
                if ((err = GoIO.NoEOF(err)) is not null)
                {
                    return null;
                }
                sOff = 0;
                maxEntries = 21;
                totalSize += BlockSize;
                continue;
            }
            return spd;
        }
        err = TarErrors.SparseTooLong;
        return null;
    }

    private static List<SparseEntry>? ReadGNUSparseMap1x0(ITarFileReader r, out Exception? err)
    {
        long cntNewline = 0;
        var buf = new List<byte>();
        int bufPos = 0;
        byte[] blk = new byte[BlockSize];
        int totalSize = 0;

        Exception? FeedTokens(long n)
        {
            while (cntNewline < n)
            {
                totalSize += BlockSize;
                if (totalSize > MaxSpecialFileSize)
                {
                    return TarErrors.SparseTooLong;
                }
                GoIO.ReadFull(r, blk, out Exception? e);
                if (e is not null)
                {
                    return GoIO.NoEOF(e);
                }
                buf.AddRange(blk);
                foreach (byte c in blk)
                {
                    if (c == '\n')
                    {
                        cntNewline++;
                    }
                }
            }
            return null;
        }

        byte[] NextToken()
        {
            cntNewline--;
            int start = bufPos;
            int end = start;
            while (end < buf.Count && buf[end] != '\n')
            {
                end++;
            }
            bufPos = end < buf.Count ? end + 1 : end;
            var tok = new byte[end - start];
            buf.CopyTo(start, tok, 0, tok.Length);
            return tok;
        }

        if ((err = FeedTokens(1)) is not null)
        {
            return null;
        }
        if (!GoStrconv.TryParseInt(NextToken(), out long numEntries) || numEntries < 0 || 2 * numEntries < numEntries)
        {
            err = TarErrors.Header;
            return null;
        }
        if ((err = FeedTokens(2 * numEntries)) is not null)
        {
            return null;
        }
        var spd = new List<SparseEntry>();
        for (long i = 0; i < numEntries; i++)
        {
            bool ok1 = GoStrconv.TryParseInt(NextToken(), out long offset);
            bool ok2 = GoStrconv.TryParseInt(NextToken(), out long length);
            if (!ok1 || !ok2)
            {
                err = TarErrors.Header;
                return null;
            }
            if ((err = AppendSparseEntry(spd, new SparseEntry(offset, length))) is not null)
            {
                return null;
            }
        }
        return spd;
    }

    private List<SparseEntry>? ReadGNUSparseMap0x1(TarHeader hdr, out Exception? err)
    {
        err = null;
        if (!GoStrconv.TryParseInt(Pax(hdr, GnuSparseNumBlocks), out long numEntries) || numEntries < 0 || 2 * numEntries < numEntries)
        {
            err = TarErrors.Header;
            return null;
        }
        ReadOnlySpan<byte> map = Pax(hdr, GnuSparseMap);
        var parts = new List<Range>();
        if (!map.IsEmpty)
        {
            foreach (Range r in map.Split((byte)','))
            {
                parts.Add(r);
            }
        }
        if (parts.Count != 2 * numEntries)
        {
            err = TarErrors.Header;
            return null;
        }
        var spd = new List<SparseEntry>();
        for (int i = 0; i + 1 < parts.Count; i += 2)
        {
            bool ok1 = GoStrconv.TryParseInt(map[parts[i]], out long offset);
            bool ok2 = GoStrconv.TryParseInt(map[parts[i + 1]], out long length);
            if (!ok1 || !ok2)
            {
                err = TarErrors.Header;
                return null;
            }
            if ((err = AppendSparseEntry(spd, new SparseEntry(offset, length))) is not null)
            {
                return null;
            }
        }
        return spd;
    }

    private static Exception? AppendSparseEntry(List<SparseEntry> spd, SparseEntry ent)
    {
        if (spd.Count >= MaxSparseFileEntries)
        {
            return TarErrors.SparseTooLong;
        }
        spd.Add(ent);
        return null;
    }

    private static bool ValidateSparseEntries(List<SparseEntry> sp, long size)
    {
        if (size < 0)
        {
            return false;
        }
        SparseEntry pre = default;
        foreach (SparseEntry cur in sp)
        {
            if (cur.Offset < 0 || cur.Length < 0)
            {
                return false;
            }
            if (cur.Offset > long.MaxValue - cur.Length)
            {
                return false;
            }
            if (cur.EndOffset > size)
            {
                return false;
            }
            if (pre.EndOffset > cur.Offset)
            {
                return false;
            }
            pre = cur;
        }
        return true;
    }

    private static List<SparseEntry> InvertSparseEntries(List<SparseEntry> src, long size)
    {
        var dst = new List<SparseEntry>(src.Count + 1);
        SparseEntry pre = default;
        foreach (SparseEntry cur in src)
        {
            if (cur.Length == 0)
            {
                continue;
            }
            pre.Length = cur.Offset - pre.Offset;
            if (pre.Length > 0)
            {
                dst.Add(pre);
            }
            pre.Offset = cur.EndOffset;
        }
        pre.Length = size - pre.Offset;
        dst.Add(pre);
        return dst;
    }

    /// <summary>tar.Reader.Read: reads the content of the current entry.</summary>
    public int Read(Span<byte> b, out Exception? err)
    {
        if (_err is not null)
        {
            err = _err;
            return 0;
        }
        int n = _curr.Read(b, out err);
        if (err is not null && !ReferenceEquals(err, GoIO.EOF))
        {
            _err = err;
        }
        return n;
    }

    /// <summary>readSpecialFile: reads a meta entry of at most 1 MiB.</summary>
    private byte[]? ReadSpecialFile(out Exception? err)
    {
        // io.ReadAll(io.LimitReader(tr, maxSpecialFileSize+1)).
        var buf = new byte[512];
        int len = 0;
        long remaining = MaxSpecialFileSize + 1;
        err = null;
        while (true)
        {
            if (remaining <= 0)
            {
                break;
            }
            if (len == buf.Length)
            {
                Array.Resize(ref buf, buf.Length * 2);
            }
            int want = (int)Math.Min(buf.Length - len, remaining);
            int n = Read(buf.AsSpan(len, want), out Exception? e);
            len += n;
            remaining -= n;
            if (e is not null)
            {
                if (!ReferenceEquals(e, GoIO.EOF))
                {
                    err = e;
                }
                break;
            }
        }
        if (len > MaxSpecialFileSize)
        {
            err = TarErrors.FieldTooLong;
            return null;
        }
        return buf.AsSpan(0, len).ToArray();
    }

    /// <summary>discard: skips n bytes of the underlying stream.</summary>
    private Exception? Discard(long n)
    {
        long skipped = 0;
        Exception? err = null;
        while (skipped < n)
        {
            _discard ??= new byte[32 << 10];
            int want = (int)Math.Min(_discard.Length, n - skipped);
            int got = _r.Read(_discard.AsSpan(0, want), out err);
            skipped += got;
            if (err is not null)
            {
                break;
            }
        }
        if (skipped < n && (err is null || ReferenceEquals(err, GoIO.EOF)))
        {
            return GoIO.UnexpectedEOF;
        }
        return skipped >= n ? null : err;
    }
}
