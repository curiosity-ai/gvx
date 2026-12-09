// The subset of golang.org/x/net/dns/dnsmessage that pkg/netbackend's DNS
// relay uses: Parser.Start and Parser.Question, and a Builder that writes a
// header, one question, and A and AAAA answers with name compression.
// Error texts are dnsmessage's.

using System.Buffers.Binary;
using System.Text;
using Gvx.Errors;

namespace Gvx.Netbackend;

/// <summary>A DNS message header (dnsmessage.Header).</summary>
internal record struct DnsHeader(
    ushort ID,
    bool Response,
    byte OpCode,
    bool Authoritative,
    bool Truncated,
    bool RecursionDesired,
    bool RecursionAvailable,
    bool AuthenticData,
    bool CheckingDisabled,
    ushort RCode)
{
    internal const ushort BitQR = 1 << 15;
    internal const ushort BitAA = 1 << 10;
    internal const ushort BitTC = 1 << 9;
    internal const ushort BitRD = 1 << 8;
    internal const ushort BitRA = 1 << 7;
    internal const ushort BitAD = 1 << 5;
    internal const ushort BitCD = 1 << 4;

    public static DnsHeader FromBits(ushort id, ushort bits) => new(
        id,
        (bits & BitQR) != 0,
        (byte)((bits >> 11) & 0xF),
        (bits & BitAA) != 0,
        (bits & BitTC) != 0,
        (bits & BitRD) != 0,
        (bits & BitRA) != 0,
        (bits & BitAD) != 0,
        (bits & BitCD) != 0,
        (ushort)(bits & 0xF));

    public readonly ushort Bits()
    {
        ushort bits = (ushort)((OpCode << 11) | RCode);
        if (RecursionAvailable)
        {
            bits |= BitRA;
        }
        if (RecursionDesired)
        {
            bits |= BitRD;
        }
        if (Truncated)
        {
            bits |= BitTC;
        }
        if (Authoritative)
        {
            bits |= BitAA;
        }
        if (Response)
        {
            bits |= BitQR;
        }
        if (AuthenticData)
        {
            bits |= BitAD;
        }
        if (CheckingDisabled)
        {
            bits |= BitCD;
        }
        return bits;
    }
}

/// <summary>A DNS question (dnsmessage.Question). Name holds the dotted name bytes.</summary>
internal record struct DnsQuestion(byte[] Name, ushort Type, ushort Class)
{
    /// <summary>Name.String(): the name text with its trailing dot, one char per byte.</summary>
    public readonly string NameString() => Encoding.Latin1.GetString(Name);
}

/// <summary>dnsmessage constants and the parser and builder subset.</summary>
internal static class DnsMessage
{
    public const ushort TypeA = 1;
    public const ushort TypeAAAA = 28;
    public const ushort ClassINET = 1;
    public const ushort RCodeSuccess = 0;
    public const ushort RCodeFormatError = 1;
    public const ushort RCodeServerFailure = 2;
    public const ushort RCodeNameError = 3;
    public const ushort RCodeRefused = 5;

    private const int HeaderLen = 12;
    private const int NonEncodedNameMax = 254;

    public static readonly GoError ErrSectionDone = new("parsing/packing of this section has completed");
    private static readonly GoError s_errBaseLen = new("insufficient data for base length type");
    private static readonly GoError s_errCalcLen = new("insufficient data for calculated length type");
    private static readonly GoError s_errReserved = new("segment prefix is reserved");
    private static readonly GoError s_errTooManyPtr = new("too many pointers (>10)");
    private static readonly GoError s_errInvalidPtr = new("invalid pointer");
    private static readonly GoError s_errNameTooLong = new("name too long");
    private static readonly GoError s_errInvalidName = new("invalid dns name");

    private static GoError Nested(string s, GoError err) => new($"{s}: {err.Message}", err);

    /// <summary>RCode.String for log text (dnsmessage.RCode.String).</summary>
    public static string RCodeText(ushort r) => r switch
    {
        0 => "RCodeSuccess",
        1 => "RCodeFormatError",
        2 => "RCodeServerFailure",
        3 => "RCodeNameError",
        4 => "RCodeNotImplemented",
        5 => "RCodeRefused",
        _ => r.ToString(System.Globalization.CultureInfo.InvariantCulture),
    };

    /// <summary>A started parser: the header and the question section state (dnsmessage.Parser).</summary>
    public struct Parser
    {
        private byte[] _msg;
        private int _off;
        private int _index;
        private ushort _questions;

        /// <summary>Parses the header (Start).</summary>
        public GoError? Start(byte[] msg, out DnsHeader hdr)
        {
            this = default;
            _msg = msg;
            hdr = default;
            string[] fields = ["id", "bits", "questions", "answers", "authorities", "additionals"];
            ushort[] v = new ushort[6];
            for (int i = 0; i < 6; i++)
            {
                if (msg.Length < (2 * i) + 2)
                {
                    return Nested("unpacking header", Nested(fields[i], s_errBaseLen));
                }
                v[i] = BinaryPrimitives.ReadUInt16BigEndian(msg.AsSpan(2 * i));
            }
            _off = HeaderLen;
            _questions = v[2];
            hdr = DnsHeader.FromBits(v[0], v[1]);
            return null;
        }

        /// <summary>Parses one question; ErrSectionDone after the last (Question).</summary>
        public GoError? Question(out DnsQuestion q)
        {
            q = default;
            if (_index == _questions)
            {
                return ErrSectionDone;
            }
            GoError? err = UnpackName(_msg, _off, out byte[]? name, out int off);
            if (err is not null)
            {
                return Nested("unpacking Question.Name", err);
            }
            if (_msg.Length < off + 2)
            {
                return Nested("unpacking Question.Type", s_errBaseLen);
            }
            ushort type = BinaryPrimitives.ReadUInt16BigEndian(_msg.AsSpan(off));
            off += 2;
            if (_msg.Length < off + 2)
            {
                return Nested("unpacking Question.Class", s_errBaseLen);
            }
            ushort cls = BinaryPrimitives.ReadUInt16BigEndian(_msg.AsSpan(off));
            off += 2;
            _off = off;
            _index++;
            q = new DnsQuestion(name!, type, cls);
            return null;
        }

        /// <summary>The section is done after the last question, so the guard above covers a second call.</summary>
        public void MarkDone() => _index = _questions;
    }

    // Name.unpack.
    private static GoError? UnpackName(byte[] msg, int off, out byte[]? name, out int newOff)
    {
        name = null;
        newOff = off;
        int currOff = off;
        int ptr = 0;
        var buf = new List<byte>(64);
        while (true)
        {
            if (currOff >= msg.Length)
            {
                return s_errBaseLen;
            }
            int c = msg[currOff++];
            switch (c & 0xC0)
            {
                case 0x00:
                    if (c == 0)
                    {
                        goto Done;
                    }
                    int endOff = currOff + c;
                    if (endOff > msg.Length)
                    {
                        return s_errCalcLen;
                    }
                    if (msg.AsSpan(currOff, c).Contains((byte)'.'))
                    {
                        return s_errInvalidName;
                    }
                    if (buf.Count + c >= NonEncodedNameMax)
                    {
                        return s_errNameTooLong;
                    }
                    for (int i = currOff; i < endOff; i++)
                    {
                        buf.Add(msg[i]);
                    }
                    buf.Add((byte)'.');
                    currOff = endOff;
                    break;
                case 0xC0:
                    if (currOff >= msg.Length)
                    {
                        return s_errInvalidPtr;
                    }
                    byte c1 = msg[currOff++];
                    if (ptr == 0)
                    {
                        newOff = currOff;
                    }
                    if (++ptr > 10)
                    {
                        return s_errTooManyPtr;
                    }
                    currOff = ((c ^ 0xC0) << 8) | c1;
                    break;
                default:
                    return s_errReserved;
            }
        }
    Done:
        if (buf.Count == 0)
        {
            buf.Add((byte)'.');
        }
        if (ptr == 0)
        {
            newOff = currOff;
        }
        name = [.. buf];
        return null;
    }

    /// <summary>A message builder with compression (dnsmessage.Builder after EnableCompression).</summary>
    public sealed class Builder
    {
        private readonly List<byte> _msg = new(512);
        private readonly Dictionary<string, ushort> _compression = new(StringComparer.Ordinal);
        private readonly DnsHeader _header;
        private ushort _questions;
        private ushort _answers;
        private bool _failed;

        public Builder(DnsHeader h)
        {
            _header = h;
            for (int i = 0; i < HeaderLen; i++)
            {
                _msg.Add(0);
            }
        }

        private static void PackUint16(List<byte> m, ushort v)
        {
            m.Add((byte)(v >> 8));
            m.Add((byte)v);
        }

        // Name.pack. Returns false on an error, leaving msg as it was.
        private bool PackName(byte[] n)
        {
            if (n.Length > NonEncodedNameMax)
            {
                // Go returns a nil message for this error.
                _failed = true;
                return false;
            }
            if (n.Length == 0 || n[^1] != '.')
            {
                return false;
            }
            if (n[0] == '.' && n.Length == 1)
            {
                _msg.Add(0);
                return true;
            }
            int start = _msg.Count;
            string text = Encoding.Latin1.GetString(n);
            for (int i = 0, begin = 0; i < n.Length; i++)
            {
                if (n[i] == '.')
                {
                    if (i - begin >= 1 << 6 || i - begin == 0)
                    {
                        _msg.RemoveRange(start, _msg.Count - start);
                        return false;
                    }
                    _msg.Add((byte)(i - begin));
                    for (int j = begin; j < i; j++)
                    {
                        _msg.Add(n[j]);
                    }
                    begin = i + 1;
                    continue;
                }
                if (i == 0 || n[i - 1] == '.')
                {
                    if (_compression.TryGetValue(text[i..], out ushort p))
                    {
                        _msg.Add((byte)((p >> 8) | 0xC0));
                        _msg.Add((byte)p);
                        return true;
                    }
                    int newPtr = _msg.Count;
                    if (newPtr <= ushort.MaxValue >> 2)
                    {
                        _compression[text[i..]] = (ushort)newPtr;
                    }
                }
            }
            _msg.Add(0);
            return true;
        }

        /// <summary>Adds a question. Go's Builder.Question ignores a packing error and still counts it.</summary>
        public void Question(in DnsQuestion q)
        {
            int start = _msg.Count;
            if (PackName(q.Name))
            {
                PackUint16(_msg, q.Type);
                PackUint16(_msg, q.Class);
            }
            else
            {
                _msg.RemoveRange(start, _msg.Count - start);
            }
            _questions++;
        }

        /// <summary>Adds an A or AAAA record with TTL ttl (AResource, AAAAResource).</summary>
        public bool AddressResource(byte[] name, ushort type, uint ttl, ReadOnlySpan<byte> addr)
        {
            int start = _msg.Count;
            if (!PackName(name))
            {
                _msg.RemoveRange(start, _msg.Count - start);
                return false;
            }
            PackUint16(_msg, type);
            PackUint16(_msg, ClassINET);
            PackUint16(_msg, (ushort)(ttl >> 16));
            PackUint16(_msg, (ushort)ttl);
            PackUint16(_msg, (ushort)addr.Length);
            foreach (byte b in addr)
            {
                _msg.Add(b);
            }
            _answers++;
            return true;
        }

        /// <summary>The message, or null when Go's builder would return a nil message (Finish).</summary>
        public byte[]? Finish()
        {
            if (_failed)
            {
                return null;
            }
            byte[] m = [.. _msg];
            BinaryPrimitives.WriteUInt16BigEndian(m, _header.ID);
            BinaryPrimitives.WriteUInt16BigEndian(m.AsSpan(2), _header.Bits());
            BinaryPrimitives.WriteUInt16BigEndian(m.AsSpan(4), _questions);
            BinaryPrimitives.WriteUInt16BigEndian(m.AsSpan(6), _answers);
            return m;
        }
    }
}
