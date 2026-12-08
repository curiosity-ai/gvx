// Port of pkg/tcpip/header/ipv6_extension_headers.go and the serializable
// fragment header of ipv6_fragment.go.
//
// Go iterates over a buffer.Buffer and copies each header body into a pooled
// buffer.View. Here the iterators walk a ReadOnlyMemory<byte> and headers
// expose slices of it without copying. The buffer.Buffer overload of
// MakeIPv6PayloadIterator owns the buffer until Release, as in Go; headers
// borrow its memory until then. Error messages match Go exactly.

using System.Buffers.Binary;
using Gvx.Errors;
using Gvx.Tcpip;

namespace Gvx.Tcpip.Header;

/// <summary>An IPv6 extension header identifier (the Next Header value).</summary>
public enum IPv6ExtensionHeaderIdentifier : byte
{
    IPv6HopByHopOptionsExtHdrIdentifier = 0,
    IPv6RoutingExtHdrIdentifier = 43,
    IPv6FragmentExtHdrIdentifier = 44,
    IPv6DestinationOptionsExtHdrIdentifier = 60,
    IPv6AuthenticationExtHdrIdentifier = 51,
    IPv6NoNextHeaderIdentifier = 59,
    IPv6ExperimentExtHdrIdentifier = 253,
    IPv6UnknownExtHdrIdentifier = 254,
}

/// <summary>What to do with an unknown extension header option (RFC 8200 section 4.2).</summary>
public enum IPv6OptionUnknownAction : long
{
    IPv6OptionUnknownActionSkip = 0,
    IPv6OptionUnknownActionDiscard = 1,
    IPv6OptionUnknownActionDiscardSendICMP = 2,
    IPv6OptionUnknownActionDiscardSendICMPNoMulticastDest = 3,
}

/// <summary>An extension header option identifier.</summary>
public enum IPv6ExtHdrOptionIdentifier : byte
{
}

/// <summary>A Router Alert option value (RFC 2711).</summary>
public enum IPv6RouterAlertValue : ushort
{
    IPv6RouterAlertMLD = 0,
    IPv6RouterAlertRSVP = 1,
    IPv6RouterAlertActiveNetworks = 2,
}

public static partial class Header
{
    /// <summary>The length of an IPv6 fragment extension header.</summary>
    public const int IPv6FragmentExtHdrLength = 8;

    /// <summary>The number of bytes each fragment offset unit stands for.</summary>
    public const int IPv6FragmentExtHdrFragmentOffsetBytesPerUnit = 8;

    /// <summary>The length of an experiment extension header.</summary>
    public const int IPv6ExperimentHdrLength = 8;

    /// <summary>The identifier of the fragment extension header.</summary>
    public const int IPv6FragmentHeader = 44;

    /// <summary>The size of the fragment extension header.</summary>
    public const int IPv6FragmentHeaderSize = 8;

    internal const int Ipv6UnknownExtHdrOptionActionMask = 192;
    internal const int Ipv6UnknownExtHdrOptionActionShift = 6;
    internal const int Ipv6ExtHdrLenBytesPerUnit = 8;
    internal const int Ipv6ExtHdrLenBytesExcluded = 6;
    internal const IPv6ExtHdrOptionIdentifier Ipv6Pad1ExtHdrOptionIdentifier = 0;
    internal const IPv6ExtHdrOptionIdentifier Ipv6PadNExtHdrOptionIdentifier = (IPv6ExtHdrOptionIdentifier)1;
    internal const IPv6ExtHdrOptionIdentifier Ipv6RouterAlertHopByHopOptionIdentifier = (IPv6ExtHdrOptionIdentifier)5;
    internal const int Ipv6ExtHdrOptionPayloadOffset = 2;
    internal const int Ipv6RouterAlertPayloadLength = 2;

    /// <summary>The error wrapped by malformed option errors.</summary>
    public static readonly GoError ErrMalformedIPv6ExtHdrOption = new("malformed IPv6 extension header option");

    internal static int PadIPv6OptionsLength(int length) => (length + Ipv6ExtHdrLenBytesPerUnit - 1) & ~(Ipv6ExtHdrLenBytesPerUnit - 1);

    internal static void PadIPv6Option(Span<byte> b)
    {
        switch (b.Length)
        {
            case 0:
                break;
            case 1:
                b[0] = (byte)Ipv6Pad1ExtHdrOptionIdentifier;
                break;
            default:
                Span<byte> s = b[Ipv6ExtHdrOptionPayloadOffset..];
                s.Clear();
                b[0] = (byte)Ipv6PadNExtHdrOptionIdentifier;
                b[1] = (byte)s.Length;
                break;
        }
    }

    internal static int Ipv6OptionsAlignmentPadding(int headerOffset, int align, int alignOffset)
    {
        int padLen = headerOffset - alignOffset;
        return ((padLen + align - 1) & ~(align - 1)) - padLen;
    }

    internal static IPv6OptionUnknownAction Ipv6UnknownActionFromIdentifier(IPv6ExtHdrOptionIdentifier id) =>
        (IPv6OptionUnknownAction)(((byte)id & Ipv6UnknownExtHdrOptionActionMask) >> Ipv6UnknownExtHdrOptionActionShift);

    /// <summary>An iterator over the extension headers in payload, starting with nextHdrIdentifier.</summary>
    public static IPv6PayloadIterator MakeIPv6PayloadIterator(IPv6ExtensionHeaderIdentifier nextHdrIdentifier, ReadOnlyMemory<byte> payload) =>
        new(nextHdrIdentifier, payload);

    /// <summary>
    /// An iterator over the extension headers in payload, which it takes
    /// ownership of. Call <see cref="IPv6PayloadIterator.Release"/> when done.
    /// A single-view payload is read in place; a multi-view payload is flattened once.
    /// </summary>
    public static IPv6PayloadIterator MakeIPv6PayloadIterator(IPv6ExtensionHeaderIdentifier nextHdrIdentifier, Buffer payload)
    {
        ViewList views = payload.AsViewList();
        View? front = views.Front;
        if (front is not null && ReferenceEquals(front, views.Back))
        {
            return new IPv6PayloadIterator(nextHdrIdentifier, front.AsSegment(), payload);
        }
        byte[]? flat = payload.Flatten();
        payload.Release();
        return new IPv6PayloadIterator(nextHdrIdentifier, flat, default);
    }
}

/// <summary>A header in the payload of an IPv6 packet (header.IPv6PayloadHeader).</summary>
public interface IPv6PayloadHeader
{
    /// <summary>Frees resources. Spans need no release; kept for API parity.</summary>
    void Release();
}

/// <summary>The remaining payload, not parsed as an extension header (header.IPv6RawPayloadHeader).</summary>
public readonly record struct IPv6RawPayloadHeader(IPv6ExtensionHeaderIdentifier Identifier, ReadOnlyMemory<byte> Buf) : IPv6PayloadHeader
{
    /// <summary>The buffer that backs Buf when the header took ownership of it from an iterator.</summary>
    internal Buffer Owner { get; init; }

    /// <summary>Releases the payload buffer if this header owns one.</summary>
    public void Release()
    {
        Buffer owner = Owner;
        owner.Release();
    }

    /// <summary>A new buffer holding a copy of Buf (the Go Buf field is a buffer.Buffer).</summary>
    public Buffer ToBuffer() => Buffer.MakeWithData(Buf.Span);
}

/// <summary>An extension header option (header.IPv6ExtHdrOption).</summary>
public interface IPv6ExtHdrOption
{
    /// <summary>The action to take if the option is not recognized.</summary>
    IPv6OptionUnknownAction UnknownAction();
}

/// <summary>An unrecognized extension header option (header.IPv6UnknownExtHdrOption).</summary>
public sealed class IPv6UnknownExtHdrOption : IPv6ExtHdrOption
{
    public IPv6ExtHdrOptionIdentifier Identifier;

    public ReadOnlyMemory<byte> Data;

    public IPv6OptionUnknownAction UnknownAction() => Header.Ipv6UnknownActionFromIdentifier(Identifier);
}

/// <summary>A hop-by-hop option the serializer can write (header.IPv6SerializableHopByHopOption).</summary>
public interface IPv6SerializableHopByHopOption
{
    internal IPv6ExtHdrOptionIdentifier Identifier();

    internal byte Length();

    internal (int Align, int Offset) Alignment();

    internal byte SerializeInto(Span<byte> b);
}

/// <summary>The Router Alert hop-by-hop option (header.IPv6RouterAlertOption).</summary>
public sealed class IPv6RouterAlertOption : IPv6ExtHdrOption, IPv6SerializableHopByHopOption
{
    public IPv6RouterAlertValue Value;

    public IPv6OptionUnknownAction UnknownAction() => Header.Ipv6UnknownActionFromIdentifier(Header.Ipv6RouterAlertHopByHopOptionIdentifier);

    IPv6ExtHdrOptionIdentifier IPv6SerializableHopByHopOption.Identifier() => Header.Ipv6RouterAlertHopByHopOptionIdentifier;

    byte IPv6SerializableHopByHopOption.Length() => Header.Ipv6RouterAlertPayloadLength;

    (int Align, int Offset) IPv6SerializableHopByHopOption.Alignment() => (2, 0);

    byte IPv6SerializableHopByHopOption.SerializeInto(Span<byte> b)
    {
        BinaryPrimitives.WriteUInt16BigEndian(b, (ushort)Value);
        return Header.Ipv6RouterAlertPayloadLength;
    }
}

/// <summary>Iterates over the options of a hop-by-hop or destination options header.</summary>
public struct IPv6OptionsExtHdrOptionsIterator
{
    private ReadOnlyMemory<byte> _reader;
    private uint _optionOffset;
    private uint _nextOptionOffset;

    internal IPv6OptionsExtHdrOptionsIterator(ReadOnlyMemory<byte> reader) => _reader = reader;

    /// <summary>The offset of the current option from the start of the options data.</summary>
    public readonly uint OptionOffset() => _optionOffset;

    /// <summary>
    /// Returns the next option. done is true when the options are exhausted or
    /// on error. Pad1 and PadN options are skipped.
    /// </summary>
    public GoError? Next(out IPv6ExtHdrOption? option, out bool done)
    {
        option = null;
        done = true;
        while (true)
        {
            _optionOffset = _nextOptionOffset;
            if (_reader.Length == 0)
            {
                return null;
            }
            var id = (IPv6ExtHdrOptionIdentifier)_reader.Span[0];
            _reader = _reader[1..];
            if (id == Header.Ipv6Pad1ExtHdrOptionIdentifier)
            {
                _nextOptionOffset = _optionOffset + 1;
                continue;
            }
            if (_reader.Length == 0)
            {
                return new GoError($"error when reading the option's Length field for option with id = {(byte)id}: unexpected EOF", GoError.ErrUnexpectedEOF);
            }
            byte length = _reader.Span[0];
            _reader = _reader[1..];
            int n = _reader.Length;
            if (n < length)
            {
                _reader = default;
                return new GoError($"read {n} out of {length} option data bytes for option with id = {(byte)id}: unexpected EOF", GoError.ErrUnexpectedEOF);
            }
            _nextOptionOffset = _optionOffset + length + 1 + 1;
            if (id == Header.Ipv6PadNExtHdrOptionIdentifier)
            {
                _reader = _reader[length..];
                continue;
            }
            if (id == Header.Ipv6RouterAlertHopByHopOptionIdentifier)
            {
                // Go reads exactly two bytes regardless of the length field.
                int read = Math.Min(_reader.Length, Header.Ipv6RouterAlertPayloadLength);
                ReadOnlySpan<byte> value = _reader.Span[..read];
                _reader = _reader[read..];
                if (read != Header.Ipv6RouterAlertPayloadLength || read != length)
                {
                    return new GoError($"got invalid length ({length}) for router alert option (want = {Header.Ipv6RouterAlertPayloadLength}): malformed IPv6 extension header option", Header.ErrMalformedIPv6ExtHdrOption);
                }
                option = new IPv6RouterAlertOption { Value = (IPv6RouterAlertValue)BinaryPrimitives.ReadUInt16BigEndian(value) };
                done = false;
                return null;
            }
            option = new IPv6UnknownExtHdrOption { Identifier = id, Data = _reader[..length] };
            _reader = _reader[length..];
            done = false;
            return null;
        }
    }
}

/// <summary>A hop-by-hop options extension header (header.IPv6HopByHopOptionsExtHdr).</summary>
public readonly record struct IPv6HopByHopOptionsExtHdr(ReadOnlyMemory<byte> Buf) : IPv6PayloadHeader
{
    public void Release()
    {
    }

    /// <summary>An iterator over the options.</summary>
    public IPv6OptionsExtHdrOptionsIterator Iter() => new(Buf);
}

/// <summary>A destination options extension header (header.IPv6DestinationOptionsExtHdr).</summary>
public readonly record struct IPv6DestinationOptionsExtHdr(ReadOnlyMemory<byte> Buf) : IPv6PayloadHeader
{
    public void Release()
    {
    }

    /// <summary>An iterator over the options.</summary>
    public IPv6OptionsExtHdrOptionsIterator Iter() => new(Buf);
}

/// <summary>A routing extension header (header.IPv6RoutingExtHdr).</summary>
public readonly record struct IPv6RoutingExtHdr(ReadOnlyMemory<byte> Buf) : IPv6PayloadHeader
{
    public void Release()
    {
    }

    /// <summary>The Segments Left field.</summary>
    public byte SegmentsLeft() => Buf.Span[1];
}

/// <summary>The six data bytes of a fragment extension header (header.IPv6FragmentExtHdr).</summary>
public readonly record struct IPv6FragmentExtHdr : IPv6PayloadHeader
{
    private readonly ushort _offsetFlags;
    private readonly uint _id;

    /// <summary>Reads the six bytes that follow the Next Header and Reserved fields.</summary>
    public IPv6FragmentExtHdr(ReadOnlySpan<byte> data)
    {
        _offsetFlags = BinaryPrimitives.ReadUInt16BigEndian(data);
        _id = BinaryPrimitives.ReadUInt32BigEndian(data[2..6]);
    }

    public void Release()
    {
    }

    /// <summary>The fragment offset in 8-byte units.</summary>
    public ushort FragmentOffset() => (ushort)(_offsetFlags >> 3);

    /// <summary>The M (more fragments) flag.</summary>
    public bool More() => (_offsetFlags & 1) != 0;

    /// <summary>The Identification field.</summary>
    public uint ID() => _id;

    /// <summary>Reports whether this is an atomic fragment (offset 0, no more fragments).</summary>
    public bool IsAtomic() => !More() && FragmentOffset() == 0;
}

/// <summary>An extension header the serializer can write (header.IPv6SerializableExtHdr).</summary>
public interface IPv6SerializableExtHdr
{
    internal IPv6ExtensionHeaderIdentifier Identifier();

    internal int Length();

    internal int SerializeInto(byte nextHeader, Span<byte> b);
}

/// <summary>An experiment extension header (header.IPv6ExperimentExtHdr).</summary>
public readonly record struct IPv6ExperimentExtHdr(ushort Value) : IPv6PayloadHeader, IPv6SerializableExtHdr
{
    public void Release()
    {
    }

    IPv6ExtensionHeaderIdentifier IPv6SerializableExtHdr.Identifier() => IPv6ExtensionHeaderIdentifier.IPv6ExperimentExtHdrIdentifier;

    int IPv6SerializableExtHdr.Length() => Header.IPv6ExperimentHdrLength;

    int IPv6SerializableExtHdr.SerializeInto(byte nextHeader, Span<byte> b)
    {
        b[0] = nextHeader;
        b[1] = Header.IPv6ExperimentHdrLength / Header.Ipv6ExtHdrLenBytesPerUnit - 1;
        BinaryPrimitives.WriteUInt16BigEndian(b.Slice(2, 2), Value);
        return Header.IPv6ExperimentHdrLength;
    }
}

/// <summary>A serializable hop-by-hop options header (header.IPv6SerializableHopByHopExtHdr).</summary>
public sealed class IPv6SerializableHopByHopExtHdr(params IPv6SerializableHopByHopOption[] options) : IPv6SerializableExtHdr
{
    private readonly IPv6SerializableHopByHopOption[] _options = options;

    IPv6ExtensionHeaderIdentifier IPv6SerializableExtHdr.Identifier() => IPv6ExtensionHeaderIdentifier.IPv6HopByHopOptionsExtHdrIdentifier;

    int IPv6SerializableExtHdr.Length()
    {
        int total = 0;
        foreach (IPv6SerializableHopByHopOption opt in _options)
        {
            (int align, int alignOffset) = opt.Alignment();
            total += Header.Ipv6OptionsAlignmentPadding(total, align, alignOffset);
            total += Header.Ipv6ExtHdrOptionPayloadOffset + opt.Length();
        }
        return Header.PadIPv6OptionsLength(2 + total);
    }

    int IPv6SerializableExtHdr.SerializeInto(byte nextHeader, Span<byte> b)
    {
        Span<byte> optBuffer = b[2..];
        int totalLength = 2;
        foreach (IPv6SerializableHopByHopOption opt in _options)
        {
            (int align, int alignOffset) = opt.Alignment();
            int padLen = Header.Ipv6OptionsAlignmentPadding(totalLength, align, alignOffset);
            if (padLen != 0)
            {
                Header.PadIPv6Option(optBuffer[..padLen]);
                totalLength += padLen;
                optBuffer = optBuffer[padLen..];
            }
            byte l = opt.SerializeInto(optBuffer[Header.Ipv6ExtHdrOptionPayloadOffset..]);
            optBuffer[0] = (byte)opt.Identifier();
            optBuffer[1] = l;
            l += Header.Ipv6ExtHdrOptionPayloadOffset;
            totalLength += l;
            optBuffer = optBuffer[l..];
        }
        int padded = Header.PadIPv6OptionsLength(totalLength);
        if (padded != totalLength)
        {
            Header.PadIPv6Option(optBuffer[..(padded - totalLength)]);
            totalLength = padded;
        }
        int wordsLen = totalLength / Header.Ipv6ExtHdrLenBytesPerUnit - 1;
        if (wordsLen > byte.MaxValue)
        {
            Header.ThrowPanic($"IPv6 hop by hop options too large: {wordsLen}+1 64-bit words");
        }
        b[0] = nextHeader;
        b[1] = (byte)wordsLen;
        return totalLength;
    }
}

/// <summary>A serializable fragment extension header (header.IPv6SerializableFragmentExtHdr).</summary>
public sealed class IPv6SerializableFragmentExtHdr : IPv6SerializableExtHdr
{
    /// <summary>The fragment offset in 8-byte units.</summary>
    public ushort FragmentOffset;

    /// <summary>The more fragments flag.</summary>
    public bool M;

    /// <summary>The Identification field.</summary>
    public uint Identification;

    IPv6ExtensionHeaderIdentifier IPv6SerializableExtHdr.Identifier() => (IPv6ExtensionHeaderIdentifier)Header.IPv6FragmentHeader;

    int IPv6SerializableExtHdr.Length() => Header.IPv6FragmentHeaderSize;

    int IPv6SerializableExtHdr.SerializeInto(byte nextHeader, Span<byte> b)
    {
        _ = b[Header.IPv6FragmentHeaderSize..];
        BinaryPrimitives.WriteUInt32BigEndian(b[4..], Identification);
        BinaryPrimitives.WriteUInt16BigEndian(b[2..], (ushort)(FragmentOffset << 3));
        b[0] = nextHeader;
        if (M)
        {
            b[3] |= 1;
        }
        return Header.IPv6FragmentHeaderSize;
    }
}

/// <summary>Serializes a chain of extension headers (header.IPv6ExtHdrSerializer).</summary>
public readonly struct IPv6ExtHdrSerializer(IPv6SerializableExtHdr[]? headers)
{
    private readonly IPv6SerializableExtHdr[]? _headers = headers;

    public static implicit operator IPv6ExtHdrSerializer(IPv6SerializableExtHdr[]? headers) => new(headers);

    /// <summary>The number of headers.</summary>
    public int Count => _headers?.Length ?? 0;

    /// <summary>Returns a serializer with h after the headers (Go's append to the slice).</summary>
    public IPv6ExtHdrSerializer Append(IPv6SerializableExtHdr h)
    {
        IPv6SerializableExtHdr[] n = new IPv6SerializableExtHdr[Count + 1];
        _headers?.CopyTo(n, 0);
        n[^1] = h;
        return new IPv6ExtHdrSerializer(n);
    }

    /// <summary>
    /// Writes the headers into b, chaining Next Header values, with
    /// transportProtocol last. Returns the first header's identifier and the
    /// total length.
    /// </summary>
    public (byte NextHeader, int Length) Serialize(TransportProtocolNumber transportProtocol, Span<byte> b)
    {
        byte nextHeader = (byte)transportProtocol;
        IPv6SerializableExtHdr[]? s = _headers;
        if (s is null || s.Length == 0)
        {
            return (nextHeader, 0);
        }
        int totalLength = 0;
        for (int i = 0; i < s.Length - 1; i++)
        {
            int length = s[i].SerializeInto((byte)s[i + 1].Identifier(), b);
            b = b[length..];
            totalLength += length;
        }
        totalLength += s[^1].SerializeInto(nextHeader, b);
        return ((byte)s[0].Identifier(), totalLength);
    }

    /// <summary>The total serialized length.</summary>
    public int Length()
    {
        int total = 0;
        foreach (IPv6SerializableExtHdr h in _headers ?? [])
        {
            total += h.Length();
        }
        return total;
    }
}

/// <summary>Iterates over the headers in the payload of an IPv6 packet (header.IPv6PayloadIterator).</summary>
public struct IPv6PayloadIterator
{
    private IPv6ExtensionHeaderIdentifier _nextHdrIdentifier;
    private ReadOnlyMemory<byte> _payload;
    private bool _forceRaw;
    private uint _headerOffset;
    private uint _parseOffset;
    private uint _nextOffset;
    private Buffer _owner;

    internal IPv6PayloadIterator(IPv6ExtensionHeaderIdentifier nextHdrIdentifier, ReadOnlyMemory<byte> payload, Buffer owner = default)
    {
        _nextHdrIdentifier = nextHdrIdentifier;
        _payload = payload;
        _nextOffset = Header.IPv6FixedHeaderSize;
        _owner = owner;
    }

    /// <summary>The offset of the last returned header from the start of the IPv6 header.</summary>
    public readonly uint HeaderOffset() => _headerOffset;

    /// <summary>The offset of the last parsed byte from the start of the IPv6 header.</summary>
    public readonly uint ParseOffset() => _headerOffset + _parseOffset;

    /// <summary>The identifier of the next header.</summary>
    public readonly IPv6ExtensionHeaderIdentifier NextHeaderIdentifier() => _nextHdrIdentifier;

    /// <summary>Releases the payload buffer the iterator owns, if any.</summary>
    public void Release() => _owner.Release();

    /// <summary>Returns the remaining payload as a raw header. With consume, the iterator ends.</summary>
    public IPv6RawPayloadHeader AsRawHeader(bool consume)
    {
        IPv6ExtensionHeaderIdentifier identifier = _nextHdrIdentifier;
        ReadOnlyMemory<byte> buf = _payload;
        if (consume)
        {
            // The header takes ownership of the payload buffer, as in Go.
            Buffer owner = _owner;
            this = new IPv6PayloadIterator
            {
                _nextHdrIdentifier = IPv6ExtensionHeaderIdentifier.IPv6NoNextHeaderIdentifier,
                _headerOffset = _headerOffset,
                _nextOffset = _nextOffset,
            };
            return new IPv6RawPayloadHeader(identifier, buf) { Owner = owner };
        }
        return new IPv6RawPayloadHeader(identifier, buf);
    }

    /// <summary>Returns the next header. done is true at the end or on error.</summary>
    public GoError? Next(out IPv6PayloadHeader? header, out bool done)
    {
        header = null;
        done = true;
        _headerOffset = _nextOffset;
        _parseOffset = 0;
        if (_forceRaw)
        {
            header = AsRawHeader(true);
            done = false;
            return null;
        }
        GoError? err;
        IPv6ExtensionHeaderIdentifier next;
        ReadOnlyMemory<byte> view;
        Span<byte> data = stackalloc byte[6];
        switch (_nextHdrIdentifier)
        {
            case IPv6ExtensionHeaderIdentifier.IPv6HopByHopOptionsExtHdrIdentifier:
                if ((err = NextHeaderData(false, default, out next, out view)) is not null)
                {
                    return err;
                }
                _nextHdrIdentifier = next;
                header = new IPv6HopByHopOptionsExtHdr(view);
                break;
            case IPv6ExtensionHeaderIdentifier.IPv6RoutingExtHdrIdentifier:
                if ((err = NextHeaderData(false, default, out next, out view)) is not null)
                {
                    return err;
                }
                _nextHdrIdentifier = next;
                header = new IPv6RoutingExtHdr(view);
                break;
            case IPv6ExtensionHeaderIdentifier.IPv6FragmentExtHdrIdentifier:
            {
                if ((err = NextHeaderData(true, data, out next, out _)) is not null)
                {
                    return err;
                }
                var frag = new IPv6FragmentExtHdr(data);
                if (frag.FragmentOffset() != 0)
                {
                    _forceRaw = true;
                }
                _nextHdrIdentifier = next;
                header = frag;
                break;
            }
            case IPv6ExtensionHeaderIdentifier.IPv6DestinationOptionsExtHdrIdentifier:
                if ((err = NextHeaderData(false, default, out next, out view)) is not null)
                {
                    return err;
                }
                _nextHdrIdentifier = next;
                header = new IPv6DestinationOptionsExtHdr(view);
                break;
            case IPv6ExtensionHeaderIdentifier.IPv6ExperimentExtHdrIdentifier:
                if ((err = NextHeaderData(true, data, out next, out _)) is not null)
                {
                    return err;
                }
                _nextHdrIdentifier = next;
                header = new IPv6ExperimentExtHdr(BinaryPrimitives.ReadUInt16BigEndian(data));
                break;
            case IPv6ExtensionHeaderIdentifier.IPv6NoNextHeaderIdentifier:
                return null;
            default:
                header = AsRawHeader(true);
                break;
        }
        done = false;
        return null;
    }

    private GoError? NextHeaderData(bool ignoreLength, Span<byte> bytes, out IPv6ExtensionHeaderIdentifier next, out ReadOnlyMemory<byte> view)
    {
        next = 0;
        view = default;
        byte id = (byte)_nextHdrIdentifier;
        if (_payload.Length == 0)
        {
            return new GoError($"error when reading the Next Header field for extension header with id = {id}: EOF", GoError.EOF);
        }
        byte nextHdrIdentifier = _payload.Span[0];
        _payload = _payload[1..];
        _parseOffset++;
        if (_payload.Length == 0)
        {
            string field = ignoreLength ? "Length" : "Reserved";
            return new GoError($"error when reading the {field} field for extension header with id = {id}: EOF", GoError.EOF);
        }
        byte length = _payload.Span[0];
        _payload = _payload[1..];
        if (ignoreLength)
        {
            length = 0;
        }
        _parseOffset++;
        // Go computes (length + 1) * 8 in uint8.
        _nextOffset += (byte)((length + 1) * Header.Ipv6ExtHdrLenBytesPerUnit);
        int bytesLen = length * Header.Ipv6ExtHdrLenBytesPerUnit + Header.Ipv6ExtHdrLenBytesExcluded;
        if (ignoreLength)
        {
            int n = Math.Min(_payload.Length, bytes.Length);
            _payload.Span[..n].CopyTo(bytes);
            _payload = _payload[n..];
            if (n < bytes.Length)
            {
                GoError e = n == 0 ? GoError.EOF : GoError.ErrUnexpectedEOF;
                return new GoError($"read {n} out of {bytesLen} extension header data bytes (length = {length}) for header with id = {id}: {e.Message}", e);
            }
            next = (IPv6ExtensionHeaderIdentifier)nextHdrIdentifier;
            return null;
        }
        int m = Math.Min(_payload.Length, bytesLen);
        view = _payload[..m];
        _payload = _payload[m..];
        if (m < bytesLen)
        {
            view = default;
            return new GoError($"read {m} out of {bytesLen} extension header data bytes (length = {length}) for header with id = {id}: unexpected EOF", GoError.ErrUnexpectedEOF);
        }
        next = (IPv6ExtensionHeaderIdentifier)nextHdrIdentifier;
        return null;
    }
}
