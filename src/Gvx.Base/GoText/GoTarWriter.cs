// Port of the Go archive/tar writer (writer.go, the header checks of
// common.go, format.go, and the formatters of strconv.go) from Go 1.27.
// Sparse files, AccessTime, and ChangeTime are not ported; no caller sets
// them.
//
// Go strings are bytes. The port holds them as .NET strings with one char
// per byte (Latin-1), so ordinal comparison and slicing match Go.

using System.Globalization;
using System.Text;

namespace Gvx;

/// <summary>The tar formats of archive/tar (tar.Format), a bit set.</summary>
[Flags]
public enum GoTarFormat
{
    /// <summary>FormatUnknown.</summary>
    Unknown = 0,

    /// <summary>formatV7.</summary>
    V7 = 1,

    /// <summary>FormatUSTAR.</summary>
    USTAR = 2,

    /// <summary>FormatPAX.</summary>
    PAX = 4,

    /// <summary>FormatGNU.</summary>
    GNU = 8,

    /// <summary>formatSTAR.</summary>
    STAR = 16,
}

/// <summary>
/// A tar entry header (tar.Header). String fields hold one char per byte.
/// The modification time is Unix seconds and nanoseconds; Go's zero time is
/// not represented, because callers always set one.
/// </summary>
public sealed class GoTarHeader
{
    /// <summary>TypeReg.</summary>
    public const byte TypeReg = (byte)'0';

    /// <summary>TypeRegA (deprecated).</summary>
    public const byte TypeRegA = 0;

    /// <summary>TypeLink.</summary>
    public const byte TypeLink = (byte)'1';

    /// <summary>TypeSymlink.</summary>
    public const byte TypeSymlink = (byte)'2';

    /// <summary>TypeChar.</summary>
    public const byte TypeChar = (byte)'3';

    /// <summary>TypeBlock.</summary>
    public const byte TypeBlock = (byte)'4';

    /// <summary>TypeDir.</summary>
    public const byte TypeDir = (byte)'5';

    /// <summary>TypeFifo.</summary>
    public const byte TypeFifo = (byte)'6';

    /// <summary>TypeXHeader.</summary>
    public const byte TypeXHeader = (byte)'x';

    /// <summary>TypeXGlobalHeader.</summary>
    public const byte TypeXGlobalHeader = (byte)'g';

    /// <summary>TypeGNUSparse.</summary>
    public const byte TypeGNUSparse = (byte)'S';

    /// <summary>TypeGNULongName.</summary>
    public const byte TypeGNULongName = (byte)'L';

    /// <summary>TypeGNULongLink.</summary>
    public const byte TypeGNULongLink = (byte)'K';

    /// <summary>Typeflag.</summary>
    public byte Typeflag;

    /// <summary>Name, one char per byte.</summary>
    public string Name = "";

    /// <summary>Linkname, one char per byte.</summary>
    public string Linkname = "";

    /// <summary>Size.</summary>
    public long Size;

    /// <summary>Mode.</summary>
    public long Mode;

    /// <summary>Uid (Go int).</summary>
    public long Uid;

    /// <summary>Gid (Go int).</summary>
    public long Gid;

    /// <summary>Uname, one char per byte.</summary>
    public string Uname = "";

    /// <summary>Gname, one char per byte.</summary>
    public string Gname = "";

    /// <summary>ModTime as Unix seconds; ModNsec is in [0, 1e9).</summary>
    public long ModSec;

    /// <summary>The nanoseconds of ModTime.</summary>
    public long ModNsec;

    /// <summary>Devmajor.</summary>
    public long Devmajor;

    /// <summary>Devminor.</summary>
    public long Devminor;

    /// <summary>PAXRecords; keys and values hold one char per byte.</summary>
    public Dictionary<string, string>? PAXRecords;

    /// <summary>Format.</summary>
    public GoTarFormat Format;

    /// <summary>Sets ModTime to time.Unix(0, nsec).</summary>
    public void SetModTimeUnixNano(long nsec)
    {
        ModSec = Math.DivRem(nsec, 1_000_000_000L, out long rem);
        if (rem < 0)
        {
            rem += 1_000_000_000L;
            ModSec--;
        }
        ModNsec = rem;
    }

    internal GoTarHeader Clone() => (GoTarHeader)MemberwiseClone();
}

/// <summary>
/// Sequential writer of a tar archive (tar.Writer). Errors are IOException
/// values with Go's message text; a header the formats cannot encode is
/// reported without making the writer fail, as in Go.
/// </summary>
public sealed class GoTarWriter
{
    /// <summary>ErrWriteTooLong.</summary>
    public const string ErrWriteTooLong = "archive/tar: write too long";

    /// <summary>ErrFieldTooLong.</summary>
    public const string ErrFieldTooLong = "archive/tar: header field too long";

    /// <summary>ErrWriteAfterClose.</summary>
    public const string ErrWriteAfterClose = "archive/tar: write after close";

    /// <summary>ErrHeader.</summary>
    public const string ErrHeader = "archive/tar: invalid tar header";

    private const int BlockSize = 512;
    private const int NameSize = 100;
    private const int PrefixSize = 155;
    private const int MaxSpecialFileSize = 1 << 20;

    private static readonly byte[] s_zeroBlock = new byte[BlockSize];

    private readonly Stream _w;
    private long _pad;
    private long _nb; // bytes left in the current entry (regFileWriter.nb)
    private readonly byte[] _blk = new byte[BlockSize];

    // The sticky error; null while the writer works.
    private IOException? _err;
    private bool _closed;

    /// <summary>tar.NewWriter.</summary>
    public GoTarWriter(Stream w) => _w = w;

    private void ThrowSticky()
    {
        if (_err is not null)
        {
            throw _err;
        }
    }

    /// <summary>Writes the current entry's block padding (Flush).</summary>
    public void Flush()
    {
        ThrowSticky();
        if (_nb > 0)
        {
            throw new IOException($"archive/tar: missed writing {_nb} bytes");
        }
        WriteUnderlying(s_zeroBlock.AsSpan(0, (int)_pad));
        _pad = 0;
    }

    // Writes to the underlying stream; a failure becomes the sticky error.
    private void WriteUnderlying(ReadOnlySpan<byte> b)
    {
        if (b.IsEmpty)
        {
            return;
        }
        try
        {
            _w.Write(b);
        }
        catch (IOException e)
        {
            _err = e;
            throw;
        }
    }

    /// <summary>Writes hdr and prepares for the entry's contents (WriteHeader).</summary>
    public void WriteHeader(GoTarHeader hdr)
    {
        Flush();
        GoTarHeader h = hdr.Clone();
        if (h.Typeflag == GoTarHeader.TypeRegA)
        {
            h.Typeflag = h.Name.EndsWith('/') ? GoTarHeader.TypeDir : GoTarHeader.TypeReg;
        }
        if (h.Format == GoTarFormat.Unknown)
        {
            // time.Time.Round(time.Second): halves round up.
            if (h.ModNsec * 2 >= 1_000_000_000L)
            {
                h.ModSec++;
            }
            h.ModNsec = 0;
        }

        GoTarFormat allowed = AllowedFormats(h, out Dictionary<string, string>? paxHdrs, out string? err);
        if (allowed.HasFlag(GoTarFormat.USTAR))
        {
            WriteUSTARHeader(h);
        }
        else if (allowed.HasFlag(GoTarFormat.PAX))
        {
            WritePAXHeader(h, paxHdrs!);
        }
        else if (allowed.HasFlag(GoTarFormat.GNU))
        {
            WriteGNUHeader(h);
        }
        else
        {
            throw new IOException(err); // non-fatal
        }
    }

    // Runs a header writer; its failure becomes the sticky error.
    private void Sticky(Action write)
    {
        try
        {
            write();
        }
        catch (IOException e)
        {
            _err ??= e;
            throw;
        }
    }

    private void WriteUSTARHeader(GoTarHeader hdr) => Sticky(() =>
    {
        string namePrefix = "";
        if (SplitUSTARPath(hdr.Name, out string prefix, out string suffix))
        {
            namePrefix = prefix;
            hdr.Name = suffix;
        }
        var f = new Formatter();
        TemplateV7Plus(hdr, ref f, false, false);
        f.FormatString(_blk.AsSpan(345, 155), namePrefix);
        SetFormat(_blk, GoTarFormat.USTAR);
        if (f.Err is not null)
        {
            throw new IOException(f.Err);
        }
        WriteRawHeader(hdr.Size, hdr.Typeflag);
    });

    private void WritePAXHeader(GoTarHeader hdr, Dictionary<string, string> paxHdrs) => Sticky(() =>
    {
        string realName = hdr.Name;
        bool isGlobal = hdr.Typeflag == GoTarHeader.TypeXGlobalHeader;
        if (paxHdrs.Count > 0 || isGlobal)
        {
            var buf = new StringBuilder();
            string[] keys = [.. paxHdrs.Keys];
            Array.Sort(keys, StringComparer.Ordinal);
            foreach (string k in keys)
            {
                buf.Append(FormatPAXRecord(k, paxHdrs[k]));
            }
            string name;
            byte flag;
            if (isGlobal)
            {
                name = realName.Length == 0 ? "GlobalHead.0.0" : realName;
                flag = GoTarHeader.TypeXGlobalHeader;
            }
            else
            {
                int i = realName.LastIndexOf('/') + 1;
                name = GoPath.Join(realName[..i], "PaxHeaders.0", realName[i..]);
                flag = GoTarHeader.TypeXHeader;
            }
            string data = buf.ToString();
            if (data.Length > MaxSpecialFileSize)
            {
                throw new IOException(ErrFieldTooLong);
            }
            WriteRawFile(name, data, flag, GoTarFormat.PAX);
            if (isGlobal)
            {
                return;
            }
        }
        var f = new Formatter();
        TemplateV7Plus(hdr, ref f, true, false);
        SetFormat(_blk, GoTarFormat.PAX);
        WriteRawHeader(hdr.Size, hdr.Typeflag);
    });

    private void WriteGNUHeader(GoTarHeader hdr) => Sticky(() =>
    {
        const string longName = "././@LongLink";
        if (hdr.Name.Length > NameSize)
        {
            WriteRawFile(longName, hdr.Name + "\0", GoTarHeader.TypeGNULongName, GoTarFormat.GNU);
        }
        if (hdr.Linkname.Length > NameSize)
        {
            WriteRawFile(longName, hdr.Linkname + "\0", GoTarHeader.TypeGNULongLink, GoTarFormat.GNU);
        }
        var f = new Formatter();
        TemplateV7Plus(hdr, ref f, false, true);
        SetFormat(_blk, GoTarFormat.GNU);
        WriteRawHeader(hdr.Size, hdr.Typeflag);
    });

    // templateV7Plus. ascii applies toASCII to strings (the PAX header);
    // numeric selects formatNumeric (GNU) over formatOctal.
    private void TemplateV7Plus(GoTarHeader hdr, ref Formatter f, bool ascii, bool numeric)
    {
        Array.Clear(_blk);
        Span<byte> b = _blk;
        b[156] = hdr.Typeflag;
        Str(ref f, b.Slice(0, 100), hdr.Name, ascii);
        Str(ref f, b.Slice(157, 100), hdr.Linkname, ascii);
        Num(ref f, b.Slice(100, 8), hdr.Mode, numeric);
        Num(ref f, b.Slice(108, 8), hdr.Uid, numeric);
        Num(ref f, b.Slice(116, 8), hdr.Gid, numeric);
        Num(ref f, b.Slice(124, 12), hdr.Size, numeric);
        Num(ref f, b.Slice(136, 12), hdr.ModSec, numeric);
        Str(ref f, b.Slice(265, 32), hdr.Uname, ascii);
        Str(ref f, b.Slice(297, 32), hdr.Gname, ascii);
        Num(ref f, b.Slice(329, 8), hdr.Devmajor, numeric);
        Num(ref f, b.Slice(337, 8), hdr.Devminor, numeric);

        static void Str(ref Formatter f, Span<byte> b, string s, bool ascii) => f.FormatString(b, ascii ? ToASCII(s) : s);

        static void Num(ref Formatter f, Span<byte> b, long x, bool numeric)
        {
            if (numeric)
            {
                f.FormatNumeric(b, x);
            }
            else
            {
                f.FormatOctal(b, x);
            }
        }
    }

    // writeRawFile writes a minimal entry with the given name, flag, and body.
    private void WriteRawFile(string name, string data, byte flag, GoTarFormat format)
    {
        Array.Clear(_blk);
        name = ToASCII(name);
        if (name.Length > NameSize)
        {
            name = name[..NameSize];
        }
        name = name.TrimEnd('/');
        var f = new Formatter();
        Span<byte> b = _blk;
        b[156] = flag;
        f.FormatString(b.Slice(0, 100), name);
        f.FormatOctal(b.Slice(100, 8), 0);
        f.FormatOctal(b.Slice(108, 8), 0);
        f.FormatOctal(b.Slice(116, 8), 0);
        f.FormatOctal(b.Slice(124, 12), data.Length);
        f.FormatOctal(b.Slice(136, 12), 0);
        SetFormat(_blk, format);
        if (f.Err is not null)
        {
            throw new IOException(f.Err);
        }
        WriteRawHeader(data.Length, flag);
        Write(Encoding.Latin1.GetBytes(data));
    }

    // writeRawHeader writes _blk and sets up the entry's body of size bytes.
    private void WriteRawHeader(long size, byte flag)
    {
        Flush();
        WriteUnderlying(_blk);
        if (IsHeaderOnlyType(flag))
        {
            size = 0;
        }
        _nb = size;
        _pad = -size & (BlockSize - 1);
    }

    /// <summary>
    /// Writes to the current entry (Write). Returns the bytes written; writing
    /// past the header's size writes what fits and throws ErrWriteTooLong.
    /// </summary>
    public int Write(ReadOnlySpan<byte> b)
    {
        ThrowSticky();
        bool overwrite = b.Length > _nb;
        if (overwrite)
        {
            b = b[..(int)_nb];
        }
        if (!b.IsEmpty)
        {
            WriteUnderlying(b);
            _nb -= b.Length;
        }
        if (overwrite)
        {
            throw new IOException(ErrWriteTooLong);
        }
        return b.Length;
    }

    /// <summary>Writes the padding and the two-block trailer (Close).</summary>
    public void Close()
    {
        if (_closed)
        {
            return;
        }
        ThrowSticky();
        try
        {
            Flush();
            WriteUnderlying(s_zeroBlock);
            WriteUnderlying(s_zeroBlock);
        }
        finally
        {
            _closed = true;
            _err = new IOException(ErrWriteAfterClose);
        }
    }

    private static bool IsHeaderOnlyType(byte flag) =>
        flag is GoTarHeader.TypeLink or GoTarHeader.TypeSymlink or GoTarHeader.TypeChar or
            GoTarHeader.TypeBlock or GoTarHeader.TypeDir or GoTarHeader.TypeFifo;

    // ---------------------------------------------------------- format.go

    private static void SetFormat(byte[] b, GoTarFormat format)
    {
        if (format.HasFlag(GoTarFormat.V7))
        {
        }
        else if (format.HasFlag(GoTarFormat.GNU))
        {
            "ustar "u8.CopyTo(b.AsSpan(257));
            " \0"u8.CopyTo(b.AsSpan(263));
        }
        else if (format.HasFlag(GoTarFormat.STAR))
        {
            "ustar\0"u8.CopyTo(b.AsSpan(257));
            "00"u8.CopyTo(b.AsSpan(263));
            "tar\0"u8.CopyTo(b.AsSpan(508));
        }
        else if ((format & (GoTarFormat.USTAR | GoTarFormat.PAX)) != 0)
        {
            "ustar\0"u8.CopyTo(b.AsSpan(257));
            "00"u8.CopyTo(b.AsSpan(263));
        }
        else
        {
            throw new InvalidOperationException("invalid format");
        }
        long chksum = 0;
        for (int i = 0; i < BlockSize; i++)
        {
            chksum += i is >= 148 and < 156 ? ' ' : b[i];
        }
        var f = new Formatter();
        f.FormatOctal(b.AsSpan(148, 7), chksum);
        b[155] = (byte)' ';
    }

    // ---------------------------------------------------------- strconv.go

    private static bool HasNUL(string s) => s.Contains('\0', StringComparison.Ordinal);

    // isASCII: every byte is in 1..0x7f (other bytes decode to runes >= 0x80).
    private static bool IsASCII(string s)
    {
        foreach (char c in s)
        {
            if (c >= 0x80 || c == 0)
            {
                return false;
            }
        }
        return true;
    }

    private static string ToASCII(string s)
    {
        if (IsASCII(s))
        {
            return s;
        }
        var b = new StringBuilder(s.Length);
        foreach (char c in s)
        {
            if (c < 0x80 && c != 0)
            {
                b.Append(c);
            }
        }
        return b.ToString();
    }

    private struct Formatter
    {
        public string? Err;

        public void FormatString(Span<byte> b, string s)
        {
            if (s.Length > b.Length)
            {
                Err = ErrFieldTooLong;
            }
            int n = Math.Min(s.Length, b.Length);
            for (int i = 0; i < n; i++)
            {
                b[i] = (byte)s[i];
            }
            if (s.Length < b.Length)
            {
                b[s.Length] = 0;
            }
            if (s.Length > b.Length && b[^1] == '/')
            {
                int m = s[..(b.Length - 1)].TrimEnd('/').Length;
                b[m] = 0;
            }
        }

        public void FormatNumeric(Span<byte> b, long x)
        {
            if (FitsInOctal(b.Length, x))
            {
                FormatOctal(b, x);
                return;
            }
            if (FitsInBase256(b.Length, x))
            {
                for (int i = b.Length - 1; i >= 0; i--)
                {
                    b[i] = (byte)x;
                    x >>= 8;
                }
                b[0] |= 0x80;
                return;
            }
            FormatOctal(b, 0);
            Err = ErrFieldTooLong;
        }

        public void FormatOctal(Span<byte> b, long x)
        {
            if (!FitsInOctal(b.Length, x))
            {
                x = 0;
                Err = ErrFieldTooLong;
            }
            string s = Convert.ToString(x, 8);
            int n = b.Length - s.Length - 1;
            if (n > 0)
            {
                s = new string('0', n) + s;
            }
            FormatString(b, s);
        }
    }

    private static bool FitsInBase256(int n, long x)
    {
        int binBits = (n - 1) * 8;
        return n >= 9 || (x >= -(1L << binBits) && x < 1L << binBits);
    }

    private static bool FitsInOctal(int n, long x)
    {
        int octBits = (n - 1) * 3;
        return x >= 0 && (n >= 22 || x < 1L << octBits);
    }

    private static string FormatPAXTime(long secs, long nsecs)
    {
        if (nsecs == 0)
        {
            return secs.ToString(CultureInfo.InvariantCulture);
        }
        string sign = "";
        if (secs < 0)
        {
            sign = "-";
            secs = -(secs + 1);
            nsecs = -(nsecs - 1_000_000_000L);
        }
        return string.Create(CultureInfo.InvariantCulture, $"{sign}{secs}.{nsecs:D9}").TrimEnd('0');
    }

    private static string FormatPAXRecord(string k, string v)
    {
        if (!ValidPAXRecord(k, v))
        {
            throw new IOException(ErrHeader);
        }
        const int padding = 3;
        int size = k.Length + v.Length + padding;
        size += size.ToString(CultureInfo.InvariantCulture).Length;
        string record = $"{size.ToString(CultureInfo.InvariantCulture)} {k}={v}\n";
        if (record.Length != size)
        {
            size = record.Length;
            record = $"{size.ToString(CultureInfo.InvariantCulture)} {k}={v}\n";
        }
        return record;
    }

    private static bool ValidPAXRecord(string k, string v)
    {
        if (k.Length == 0 || k.Contains('=', StringComparison.Ordinal))
        {
            return false;
        }
        return k switch
        {
            PaxPath or PaxLinkpath or PaxUname or PaxGname => !HasNUL(v),
            _ => !HasNUL(k),
        };
    }

    // ---------------------------------------------------------- common.go

    private const string PaxNone = "";
    private const string PaxPath = "path";
    private const string PaxLinkpath = "linkpath";
    private const string PaxSize = "size";
    private const string PaxUid = "uid";
    private const string PaxGid = "gid";
    private const string PaxUname = "uname";
    private const string PaxGname = "gname";
    private const string PaxMtime = "mtime";
    private const string PaxAtime = "atime";
    private const string PaxCtime = "ctime";
    private const string PaxGNUSparse = "GNU.sparse.";

    private static bool IsBasicKey(string k) =>
        k is PaxPath or PaxLinkpath or PaxSize or PaxUid or PaxGid or PaxUname or PaxGname or PaxMtime or PaxAtime or PaxCtime;

    private static bool SplitUSTARPath(string name, out string prefix, out string suffix)
    {
        prefix = suffix = "";
        int length = name.Length;
        if (length <= NameSize || !IsASCII(name))
        {
            return false;
        }
        else if (length > PrefixSize + 1)
        {
            length = PrefixSize + 1;
        }
        else if (name[length - 1] == '/')
        {
            length--;
        }
        int i = name.AsSpan(0, length).LastIndexOf('/');
        int nlen = name.Length - i - 1;
        int plen = i;
        if (i <= 0 || nlen > NameSize || nlen == 0 || plen > PrefixSize)
        {
            return false;
        }
        prefix = name[..i];
        suffix = name[(i + 1)..];
        return true;
    }

    private static string HeaderError(params string?[] parts)
    {
        const string prefix = "archive/tar: cannot encode header";
        string[] ss = [.. parts.Where(s => !string.IsNullOrEmpty(s)).Select(s => s!)];
        return ss.Length == 0 ? prefix : $"{prefix}: {string.Join("; and ", ss)}";
    }

    // Go's %q of a byte string held one char per byte.
    private static string Q(string s) => GoText.Quote(Encoding.Latin1.GetBytes(s));

    // Go's %v of time.Unix(sec, nsec) in UTC.
    private static string TimeString(long sec, long nsec)
    {
        DateTime t = DateTime.UnixEpoch.AddSeconds(sec);
        string frac = nsec == 0 ? "" : "." + nsec.ToString("D9", CultureInfo.InvariantCulture).TrimEnd('0');
        return t.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + frac + " +0000 UTC";
    }

    // allowedFormats; err is the header error when no format is allowed.
    private static GoTarFormat AllowedFormats(GoTarHeader h, out Dictionary<string, string>? paxHdrs, out string? err)
    {
        GoTarFormat format = GoTarFormat.USTAR | GoTarFormat.PAX | GoTarFormat.GNU;
        var pax = new Dictionary<string, string>(StringComparer.Ordinal);
        paxHdrs = pax;
        err = null;
        string? whyNoUSTAR = null, whyNoPAX = null, whyNoGNU = null;
        bool preferPAX = false;

        void VerifyString(string s, int size, string name, string paxKey)
        {
            bool tooLong = s.Length > size;
            bool allowLongGNU = paxKey is PaxPath or PaxLinkpath;
            if (HasNUL(s) || (tooLong && !allowLongGNU))
            {
                whyNoGNU = $"GNU cannot encode {name}={Q(s)}";
                format &= ~GoTarFormat.GNU;
            }
            if (!IsASCII(s) || tooLong)
            {
                bool canSplitUSTAR = paxKey == PaxPath;
                if (!canSplitUSTAR || !SplitUSTARPath(s, out _, out _))
                {
                    whyNoUSTAR = $"USTAR cannot encode {name}={Q(s)}";
                    format &= ~GoTarFormat.USTAR;
                }
                if (paxKey == PaxNone)
                {
                    whyNoPAX = $"PAX cannot encode {name}={Q(s)}";
                    format &= ~GoTarFormat.PAX;
                }
                else
                {
                    pax[paxKey] = s;
                }
            }
            if (h.PAXRecords is { } r && r.TryGetValue(paxKey, out string? v) && v == s)
            {
                pax[paxKey] = v;
            }
        }

        void VerifyNumeric(long n, int size, string name, string paxKey)
        {
            string ns = n.ToString(CultureInfo.InvariantCulture);
            if (!FitsInBase256(size, n))
            {
                whyNoGNU = $"GNU cannot encode {name}={ns}";
                format &= ~GoTarFormat.GNU;
            }
            if (!FitsInOctal(size, n))
            {
                whyNoUSTAR = $"USTAR cannot encode {name}={ns}";
                format &= ~GoTarFormat.USTAR;
                if (paxKey == PaxNone)
                {
                    whyNoPAX = $"PAX cannot encode {name}={ns}";
                    format &= ~GoTarFormat.PAX;
                }
                else
                {
                    pax[paxKey] = ns;
                }
            }
            if (h.PAXRecords is { } r && r.TryGetValue(paxKey, out string? v) && v == ns)
            {
                pax[paxKey] = v;
            }
        }

        void VerifyModTime(long sec, long nsec)
        {
            // The zero time is never passed; ModTime is always set.
            const int size = 12;
            if (!FitsInBase256(size, sec))
            {
                whyNoGNU = $"GNU cannot encode ModTime={TimeString(sec, nsec)}";
                format &= ~GoTarFormat.GNU;
            }
            bool fitsOctal = FitsInOctal(size, sec);
            if (!fitsOctal)
            {
                whyNoUSTAR = $"USTAR cannot encode ModTime={TimeString(sec, nsec)}";
                format &= ~GoTarFormat.USTAR;
            }
            if (!fitsOctal || nsec != 0)
            {
                preferPAX = true;
                pax[PaxMtime] = FormatPAXTime(sec, nsec);
            }
            if (h.PAXRecords is { } r && r.TryGetValue(PaxMtime, out string? v) && v == FormatPAXTime(sec, nsec))
            {
                pax[PaxMtime] = v;
            }
        }

        VerifyString(h.Name, 100, "Name", PaxPath);
        VerifyString(h.Linkname, 100, "Linkname", PaxLinkpath);
        VerifyString(h.Uname, 32, "Uname", PaxUname);
        VerifyString(h.Gname, 32, "Gname", PaxGname);
        VerifyNumeric(h.Mode, 8, "Mode", PaxNone);
        VerifyNumeric(h.Uid, 8, "Uid", PaxUid);
        VerifyNumeric(h.Gid, 8, "Gid", PaxGid);
        VerifyNumeric(h.Size, 12, "Size", PaxSize);
        VerifyNumeric(h.Devmajor, 8, "Devmajor", PaxNone);
        VerifyNumeric(h.Devminor, 8, "Devminor", PaxNone);
        VerifyModTime(h.ModSec, h.ModNsec);

        string? whyOnlyPAX = null, whyOnlyGNU = null;
        switch (h.Typeflag)
        {
            case GoTarHeader.TypeReg or GoTarHeader.TypeChar or GoTarHeader.TypeBlock or GoTarHeader.TypeFifo or GoTarHeader.TypeGNUSparse:
                if (h.Name.EndsWith('/'))
                {
                    paxHdrs = null;
                    err = HeaderError("filename may not have trailing slash");
                    return GoTarFormat.Unknown;
                }
                break;
            case GoTarHeader.TypeXHeader or GoTarHeader.TypeGNULongName or GoTarHeader.TypeGNULongLink:
                paxHdrs = null;
                err = HeaderError("cannot manually encode TypeXHeader, TypeGNULongName, or TypeGNULongLink headers");
                return GoTarFormat.Unknown;
            case GoTarHeader.TypeXGlobalHeader:
                if (h.Linkname.Length != 0 || h.Size != 0 || h.Mode != 0 || h.Uid != 0 || h.Gid != 0 || h.Uname.Length != 0 ||
                    h.Gname.Length != 0 || h.ModSec != 0 || h.ModNsec != 0 || h.Devmajor != 0 || h.Devminor != 0)
                {
                    paxHdrs = null;
                    err = HeaderError("only PAXRecords should be set for TypeXGlobalHeader");
                    return GoTarFormat.Unknown;
                }
                whyOnlyPAX = "only PAX supports TypeXGlobalHeader";
                format &= GoTarFormat.PAX;
                break;
        }
        if (!IsHeaderOnlyType(h.Typeflag) && h.Size < 0)
        {
            paxHdrs = null;
            err = HeaderError("negative size on header-only type");
            return GoTarFormat.Unknown;
        }

        if (h.PAXRecords is { Count: > 0 } recs)
        {
            foreach ((string k, string v) in recs)
            {
                if (pax.ContainsKey(k))
                {
                    continue;
                }
                if (h.Typeflag == GoTarHeader.TypeXGlobalHeader)
                {
                    pax[k] = v;
                }
                else if (!IsBasicKey(k) && !k.StartsWith(PaxGNUSparse, StringComparison.Ordinal))
                {
                    pax[k] = v;
                }
            }
            whyOnlyPAX = "only PAX supports PAXRecords";
            format &= GoTarFormat.PAX;
        }
        // Go walks the map; the first invalid record in map order is
        // reported. The port reports the smallest key.
        foreach (string k in pax.Keys.Order(StringComparer.Ordinal))
        {
            if (!ValidPAXRecord(k, pax[k]))
            {
                paxHdrs = null;
                err = HeaderError($"invalid PAX record: {Q(k + " = " + pax[k])}");
                return GoTarFormat.Unknown;
            }
        }

        if (h.Format != GoTarFormat.Unknown)
        {
            GoTarFormat want = h.Format;
            if (want.HasFlag(GoTarFormat.PAX) && !preferPAX)
            {
                want |= GoTarFormat.USTAR;
            }
            format &= want;
        }
        if (format == GoTarFormat.Unknown)
        {
            err = h.Format switch
            {
                GoTarFormat.USTAR => HeaderError("Format specifies USTAR", whyNoUSTAR, whyOnlyPAX, whyOnlyGNU),
                GoTarFormat.PAX => HeaderError("Format specifies PAX", whyNoPAX, whyOnlyGNU),
                GoTarFormat.GNU => HeaderError("Format specifies GNU", whyNoGNU, whyOnlyPAX),
                _ => HeaderError(whyNoUSTAR, whyNoPAX, whyNoGNU, whyOnlyPAX, whyOnlyGNU),
            };
        }
        return format;
    }
}
