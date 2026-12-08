// Port of the IPv4 option types, iterator, and serializer in
// pkg/tcpip/header/ipv4.go.
//
// Go returns options through the IPv4Option interface and callers type-switch
// on the concrete slice type. Here the iterator yields an IPv4Option view with
// a Kind; As* methods give the typed views. Typed views convert back to
// IPv4Option implicitly. Nothing allocates.

using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using Gvx.Tcpip;

namespace Gvx.Tcpip.Header;

public static partial class Header
{
    /// <summary>Offset of the length byte of an IPv4 option.</summary>
    public const int IPv4OptionLengthOffset = 1;

    /// <summary>The length of the timestamp option header.</summary>
    public const int IPv4OptionTimestampHdrLength = 4;

    /// <summary>The size of an IP timestamp.</summary>
    public const int IPv4OptionTimestampSize = 4;

    /// <summary>The size of an IP timestamp and address pair.</summary>
    public const int IPv4OptionTimestampWithAddrSize = IPv4AddressSize + IPv4OptionTimestampSize;

    /// <summary>The largest a timestamp option can be.</summary>
    public const int IPv4OptionTimestampMaxSize = IPv4MaximumOptionsSize;

    /// <summary>Offset of the pointer field of the timestamp option.</summary>
    public const int IPv4OptTSPointerOffset = 2;

    /// <summary>Offset of the overflow and flags field of the timestamp option.</summary>
    public const int IPv4OptTSOFLWAndFLGOffset = 3;

    /// <summary>The length of the record route option header.</summary>
    public const int IPv4OptionRecordRouteHdrLength = 3;

    /// <summary>Offset of the pointer field of the record route option.</summary>
    public const int IPv4OptRRPointerOffset = 2;

    /// <summary>The length of a router alert option.</summary>
    public const int IPv4OptionRouterAlertLength = 4;

    /// <summary>The only defined router alert value: "router shall examine packet".</summary>
    public const int IPv4OptionRouterAlertValue = 0;

    /// <summary>Offset of the value of a router alert option.</summary>
    public const int IPv4OptionRouterAlertValueOffset = 2;

    /// <summary>The length of an IP option experiment.</summary>
    public const int IPv4OptionExperimentLength = 4;

    /// <summary>Offset of the value of an experiment option.</summary>
    public const int IPv4OptionExperimentValueOffset = 2;

    /// <summary>Milliseconds since midnight UTC, the RFC 791 timestamp format.</summary>
    internal static uint IPv4TimestampTime(IClock clock)
    {
        DateTime now = clock.Now().ToUniversalTime();
        return (uint)(now.Ticks % TimeSpan.TicksPerDay / TimeSpan.TicksPerMillisecond);
    }
}

/// <summary>The type of an IPv4 option.</summary>
public enum IPv4OptionType : byte
{
    /// <summary>The end of the option list.</summary>
    IPv4OptionListEndType = 0,

    /// <summary>The no-operation option.</summary>
    IPv4OptionNOPType = 1,

    /// <summary>The router alert option (RFC 2113).</summary>
    IPv4OptionRouterAlertType = 20 | 0x80,

    /// <summary>The record route option.</summary>
    IPv4OptionRecordRouteType = 7,

    /// <summary>The timestamp option.</summary>
    IPv4OptionTimestampType = 68,

    /// <summary>The experiment option (RFC 4727).</summary>
    IPv4OptionExperimentType = 30,
}

/// <summary>Flags of the timestamp option.</summary>
public enum IPv4OptTSFlags : byte
{
    /// <summary>Timestamps only.</summary>
    IPv4OptionTimestampOnlyFlag = 0,

    /// <summary>Timestamps preceded by the recording host's address.</summary>
    IPv4OptionTimestampWithIPFlag = 1,

    /// <summary>Timestamps for prespecified addresses only.</summary>
    IPv4OptionTimestampWithPredefinedIPFlag = 3,
}

/// <summary>A parameter problem found while parsing options.</summary>
public struct IPv4OptParameterProblem
{
    /// <summary>The offset of the problem from the start of the IP header.</summary>
    public byte Pointer;

    /// <summary>Whether an ICMP Parameter Problem message should be sent.</summary>
    public bool NeedICMP;
}

/// <summary>The concrete Go option type an IPv4Option view stands for.</summary>
public enum IPv4OptionKind : byte
{
    /// <summary>IPv4OptionGeneric.</summary>
    Generic,

    /// <summary>IPv4OptionTimestamp.</summary>
    Timestamp,

    /// <summary>IPv4OptionRecordRoute.</summary>
    RecordRoute,

    /// <summary>IPv4OptionRouterAlert.</summary>
    RouterAlert,

    /// <summary>IPv4OptionExperiment.</summary>
    Experiment,
}

/// <summary>An IPv4 option (the header.IPv4Option interface).</summary>
public readonly ref struct IPv4Option
{
    private readonly Span<byte> _b;

    public IPv4Option(IPv4OptionKind kind, Span<byte> contents)
    {
        Kind = kind;
        _b = contents;
    }

    /// <summary>The concrete option type.</summary>
    public IPv4OptionKind Kind { get; }

    /// <summary>The option type.</summary>
    public IPv4OptionType Type() => Kind switch
    {
        IPv4OptionKind.Timestamp => IPv4OptionType.IPv4OptionTimestampType,
        IPv4OptionKind.RecordRoute => IPv4OptionType.IPv4OptionRecordRouteType,
        IPv4OptionKind.RouterAlert => IPv4OptionType.IPv4OptionRouterAlertType,
        IPv4OptionKind.Experiment => IPv4OptionType.IPv4OptionExperimentType,
        _ => (IPv4OptionType)_b[0],
    };

    /// <summary>The option length in bytes.</summary>
    public byte Size() => Kind == IPv4OptionKind.Experiment ? (byte)Header.IPv4OptionExperimentLength : (byte)_b.Length;

    /// <summary>The option bytes.</summary>
    public Span<byte> Contents() => _b;

    public IPv4OptionTimestamp AsTimestamp() => new(_b);

    public IPv4OptionRecordRoute AsRecordRoute() => new(_b);

    public IPv4OptionRouterAlert AsRouterAlert() => new(_b);

    public IPv4OptionExperiment AsExperiment() => new(_b);
}

/// <summary>The IPv4 options field of a header (header.IPv4Options).</summary>
public readonly ref struct IPv4Options(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public static implicit operator IPv4Options(Span<byte> b) => new(b);

    public static implicit operator IPv4Options(byte[] b) => new(b);

    public Span<byte> AsSpan() => _b;

    public int Length => _b.Length;

    /// <summary>An iterator over the options.</summary>
    public IPv4OptionIterator MakeIterator() => new(_b);
}

/// <summary>Forty inline bytes: the IPv4 options rebuild buffer.</summary>
[InlineArray(Header.IPv4MaximumOptionsSize)]
public struct IPv4OptionsBuffer
{
    private byte _e0;
}

/// <summary>Iterates over IPv4 options and builds a replacement options field (header.IPv4OptionIterator).</summary>
public ref struct IPv4OptionIterator
{
    private Span<byte> _options;

    /// <summary>The offset from the start of the IP header of the option being processed.</summary>
    public byte ErrCursor;

    private byte _nextErrCursor;
    private IPv4OptionsBuffer _newOptions;
    private int _writePoint;

    internal IPv4OptionIterator(Span<byte> options)
    {
        _options = options;
        _nextErrCursor = Header.IPv4MinimumSize;
    }

    /// <summary>Copies option into the rebuild buffer and returns the copy, which aliases this iterator.</summary>
    [UnscopedRef]
    public IPv4Options InitReplacement(IPv4Option option)
    {
        Span<byte> replacementOption = RemainingBuffer().AsSpan()[..option.Size()];
        int copied = Ethernet.Copy(replacementOption, option.Contents());
        if (copied != replacementOption.Length)
        {
            Header.ThrowPanic($"copied {copied} bytes in the replacement option buffer, expected {replacementOption.Length} bytes");
        }
        return replacementOption;
    }

    /// <summary>The unused part of the rebuild buffer.</summary>
    [UnscopedRef]
    public IPv4Options RemainingBuffer() => ((Span<byte>)_newOptions)[_writePoint..];

    /// <summary>Marks size bytes of the rebuild buffer as used.</summary>
    public void ConsumeBuffer(int size) => _writePoint += size;

    /// <summary>Appends a NOP or End-of-List option. Throws (Go panics) for other types.</summary>
    public void PushNOPOrEnd(IPv4OptionType val)
    {
        if (val > IPv4OptionType.IPv4OptionNOPType)
        {
            Header.ThrowPanic($"invalid option type {(byte)val} pushed onto option build buffer");
        }
        _newOptions[_writePoint] = (byte)val;
        _writePoint++;
    }

    /// <summary>Pads the rebuilt options to 4 bytes and returns them. Further writes fail.</summary>
    [UnscopedRef]
    public IPv4Options Finalize()
    {
        IPv4Options options = ((Span<byte>)_newOptions)[..((_writePoint + 3) & ~3)];
        _writePoint = Header.IPv4MaximumOptionsSize;
        return options;
    }

    /// <summary>
    /// Returns the next option. done is true at the end of the list; a non-null
    /// result reports a parameter problem.
    /// </summary>
    public IPv4OptParameterProblem? Next(out IPv4Option option, out bool done)
    {
        option = default;
        done = false;
        if (_options.Length == 0)
        {
            done = true;
            return null;
        }
        ErrCursor = _nextErrCursor;
        var optType = (IPv4OptionType)_options[0];
        if (optType is IPv4OptionType.IPv4OptionNOPType or IPv4OptionType.IPv4OptionListEndType)
        {
            option = new IPv4Option(IPv4OptionKind.Generic, _options[..1]);
            _options = _options[1..];
            _nextErrCursor = (byte)(ErrCursor + 1);
            return null;
        }
        if (_options.Length == 1)
        {
            return Problem(ErrCursor);
        }
        byte optLen = _options[Header.IPv4OptionLengthOffset];
        if (optLen <= Header.IPv4OptionLengthOffset || optLen > (byte)_options.Length)
        {
            return Problem(ErrCursor);
        }
        Span<byte> optionBody = _options[..optLen];
        _nextErrCursor = (byte)(ErrCursor + optLen);
        _options = _options[optLen..];
        switch (optType)
        {
            case IPv4OptionType.IPv4OptionTimestampType:
                if (optLen < Header.IPv4OptionTimestampHdrLength)
                {
                    return Problem(++ErrCursor);
                }
                option = new IPv4Option(IPv4OptionKind.Timestamp, optionBody);
                return null;
            case IPv4OptionType.IPv4OptionRecordRouteType:
                if (optLen < Header.IPv4OptionRecordRouteHdrLength)
                {
                    return Problem(++ErrCursor);
                }
                option = new IPv4Option(IPv4OptionKind.RecordRoute, optionBody);
                return null;
            case IPv4OptionType.IPv4OptionRouterAlertType:
                if (optLen != Header.IPv4OptionRouterAlertLength)
                {
                    return Problem(++ErrCursor);
                }
                option = new IPv4Option(IPv4OptionKind.RouterAlert, optionBody);
                return null;
            case IPv4OptionType.IPv4OptionExperimentType:
                if (optLen != Header.IPv4OptionExperimentLength)
                {
                    return Problem(++ErrCursor);
                }
                option = new IPv4Option(IPv4OptionKind.Experiment, optionBody);
                return null;
        }
        option = new IPv4Option(IPv4OptionKind.Generic, optionBody);
        return null;
    }

    private static IPv4OptParameterProblem Problem(byte pointer) => new() { Pointer = pointer, NeedICMP = true };
}

/// <summary>An IPv4 timestamp option view (header.IPv4OptionTimestamp).</summary>
public readonly ref struct IPv4OptionTimestamp(Span<byte> b)
{
    private const int OverflowShift = 4;
    private const byte FlagsMask = 0x0f;

    private readonly Span<byte> _b = b;

    public static implicit operator IPv4Option(IPv4OptionTimestamp o) => new(IPv4OptionKind.Timestamp, o._b);

    public IPv4OptionType Type() => IPv4OptionType.IPv4OptionTimestampType;

    public byte Size() => (byte)_b.Length;

    public Span<byte> Contents() => _b;

    /// <summary>The 1-based offset of the next free slot.</summary>
    public byte Pointer() => _b[Header.IPv4OptTSPointerOffset];

    public IPv4OptTSFlags Flags() => (IPv4OptTSFlags)(_b[Header.IPv4OptTSOFLWAndFLGOffset] & FlagsMask);

    /// <summary>The number of hops that could not record a timestamp.</summary>
    public byte Overflow() => (byte)(_b[Header.IPv4OptTSOFLWAndFLGOffset] >> OverflowShift);

    /// <summary>Increments the overflow counter (wrapping in 4 bits) and returns it.</summary>
    public byte IncOverflow()
    {
        _b[Header.IPv4OptTSOFLWAndFLGOffset] += 1 << OverflowShift;
        return Overflow();
    }

    /// <summary>Records a timestamp (and address, depending on the flags) in the next slot.</summary>
    public void UpdateTimestamp(Address addr, IClock clock)
    {
        Span<byte> slot = _b[(byte)(Pointer() - 1)..];
        switch (Flags())
        {
            case IPv4OptTSFlags.IPv4OptionTimestampOnlyFlag:
                BinaryPrimitives.WriteUInt32BigEndian(slot, Header.IPv4TimestampTime(clock));
                _b[Header.IPv4OptTSPointerOffset] += Header.IPv4OptionTimestampSize;
                break;
            case IPv4OptTSFlags.IPv4OptionTimestampWithIPFlag:
            {
                int n = Ethernet.Copy(slot, addr.AsSlice());
                if (n != Header.IPv4AddressSize)
                {
                    Header.ThrowPanic($"copied {n} bytes, expected {Header.IPv4AddressSize} bytes");
                }
                BinaryPrimitives.WriteUInt32BigEndian(slot[Header.IPv4AddressSize..], Header.IPv4TimestampTime(clock));
                _b[Header.IPv4OptTSPointerOffset] += Header.IPv4OptionTimestampWithAddrSize;
                break;
            }
            case IPv4OptTSFlags.IPv4OptionTimestampWithPredefinedIPFlag:
                if (Address.AddrFrom4Slice(slot[..Header.IPv4AddressSize]) == addr)
                {
                    BinaryPrimitives.WriteUInt32BigEndian(slot[Header.IPv4AddressSize..], Header.IPv4TimestampTime(clock));
                    _b[Header.IPv4OptTSPointerOffset] += Header.IPv4OptionTimestampWithAddrSize;
                }
                break;
        }
    }
}

/// <summary>An IPv4 record route option view (header.IPv4OptionRecordRoute).</summary>
public readonly ref struct IPv4OptionRecordRoute(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public static implicit operator IPv4Option(IPv4OptionRecordRoute o) => new(IPv4OptionKind.RecordRoute, o._b);

    public IPv4OptionType Type() => IPv4OptionType.IPv4OptionRecordRouteType;

    public byte Size() => (byte)_b.Length;

    public Span<byte> Contents() => _b;

    /// <summary>The 1-based offset of the next free slot.</summary>
    public byte Pointer() => _b[Header.IPv4OptRRPointerOffset];

    /// <summary>Stores addr in the next slot and advances the pointer.</summary>
    public void StoreAddress(Address addr)
    {
        byte start = (byte)(Pointer() - 1);
        int n = Ethernet.Copy(_b[start..], addr.AsSlice());
        if (n != Header.IPv4AddressSize)
        {
            Header.ThrowPanic($"copied {n} bytes, expected {Header.IPv4AddressSize} bytes");
        }
        _b[Header.IPv4OptRRPointerOffset] += Header.IPv4AddressSize;
    }
}

/// <summary>An IPv4 router alert option view (header.IPv4OptionRouterAlert).</summary>
public readonly ref struct IPv4OptionRouterAlert(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public static implicit operator IPv4Option(IPv4OptionRouterAlert o) => new(IPv4OptionKind.RouterAlert, o._b);

    public IPv4OptionType Type() => IPv4OptionType.IPv4OptionRouterAlertType;

    public byte Size() => (byte)_b.Length;

    public Span<byte> Contents() => _b;

    /// <summary>The value of the option.</summary>
    public ushort Value() => BinaryPrimitives.ReadUInt16BigEndian(_b[Header.IPv4OptionRouterAlertValueOffset..]);
}

/// <summary>An IPv4 experiment option view (header.IPv4OptionExperiment).</summary>
public readonly ref struct IPv4OptionExperiment(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public static implicit operator IPv4Option(IPv4OptionExperiment o) => new(IPv4OptionKind.Experiment, o._b);

    public IPv4OptionType Type() => IPv4OptionType.IPv4OptionExperimentType;

    public byte Size() => Header.IPv4OptionExperimentLength;

    public Span<byte> Contents() => _b;

    /// <summary>The value of the option.</summary>
    public ushort Value() => BinaryPrimitives.ReadUInt16BigEndian(_b[Header.IPv4OptionExperimentValueOffset..]);
}

/// <summary>An option that the IPv4 options serializer can write (header.IPv4SerializableOption).</summary>
public abstract class IPv4SerializableOption
{
    private protected IPv4SerializableOption()
    {
    }

    internal abstract IPv4OptionType OptionType();

    /// <summary>Whether the option has a length byte and payload (header.IPv4SerializableOptionPayload).</summary>
    internal virtual bool HasPayload => false;

    internal virtual byte PayloadLength() => 0;

    internal virtual byte SerializeInto(Span<byte> buffer) => 0;
}

/// <summary>A serializable router alert option.</summary>
public sealed class IPv4SerializableRouterAlertOption : IPv4SerializableOption
{
    internal override IPv4OptionType OptionType() => IPv4OptionType.IPv4OptionRouterAlertType;

    internal override bool HasPayload => true;

    internal override byte PayloadLength() => Header.IPv4OptionRouterAlertLength - Header.IPv4OptionRouterAlertValueOffset;

    internal override byte SerializeInto(Span<byte> buffer)
    {
        BinaryPrimitives.WriteUInt16BigEndian(buffer, Header.IPv4OptionRouterAlertValue);
        return PayloadLength();
    }
}

/// <summary>A serializable experiment option.</summary>
public sealed class IPv4SerializableExperimentOption : IPv4SerializableOption
{
    /// <summary>The experiment tag.</summary>
    public ushort Tag;

    internal override IPv4OptionType OptionType() => IPv4OptionType.IPv4OptionExperimentType;

    internal override bool HasPayload => true;

    internal override byte PayloadLength() => Header.IPv4OptionExperimentLength - Header.IPv4OptionExperimentValueOffset;

    internal override byte SerializeInto(Span<byte> buffer)
    {
        BinaryPrimitives.WriteUInt16BigEndian(buffer, Tag);
        return PayloadLength();
    }
}

/// <summary>A serializable NOP option.</summary>
public sealed class IPv4SerializableNOPOption : IPv4SerializableOption
{
    internal override IPv4OptionType OptionType() => IPv4OptionType.IPv4OptionNOPType;
}

/// <summary>A serializable End-of-List option.</summary>
public sealed class IPv4SerializableListEndOption : IPv4SerializableOption
{
    internal override IPv4OptionType OptionType() => IPv4OptionType.IPv4OptionListEndType;
}

/// <summary>Serializes a list of IPv4 options (header.IPv4OptionsSerializer).</summary>
public readonly struct IPv4OptionsSerializer(IPv4SerializableOption[]? options)
{
    private readonly IPv4SerializableOption[]? _options = options;

    public static implicit operator IPv4OptionsSerializer(IPv4SerializableOption[]? options) => new(options);

    /// <summary>The number of options (len in Go).</summary>
    public int Count => _options?.Length ?? 0;

    /// <summary>A new serializer with opt after these options (Go append).</summary>
    public IPv4OptionsSerializer Append(IPv4SerializableOption opt)
    {
        var all = new IPv4SerializableOption[Count + 1];
        _options?.CopyTo(all, 0);
        all[^1] = opt;
        return new IPv4OptionsSerializer(all);
    }

    /// <summary>The serialized length, padded to 4 bytes (uint8 arithmetic).</summary>
    public byte Length()
    {
        byte total = 0;
        foreach (IPv4SerializableOption opt in _options ?? [])
        {
            total++;
            if (opt.HasPayload)
            {
                total += (byte)(1 + opt.PayloadLength());
            }
        }
        return Header.PadIPv4OptionsLength(total);
    }

    /// <summary>Serializes the options into b, pads with zeros to 4 bytes, and returns the padded length.</summary>
    public byte Serialize(Span<byte> b)
    {
        byte total = 0;
        foreach (IPv4SerializableOption opt in _options ?? [])
        {
            IPv4OptionType ty = opt.OptionType();
            if (opt.HasPayload)
            {
                byte l = (byte)(2 + opt.SerializeInto(b[2..]));
                b[0] = (byte)ty;
                b[1] = l;
                b = b[l..];
                total += l;
                continue;
            }
            b[0] = (byte)ty;
            b = b[1..];
            total++;
        }
        byte padded = Header.PadIPv4OptionsLength(total);
        b[..(byte)(padded - total)].Clear();
        return padded;
    }
}
