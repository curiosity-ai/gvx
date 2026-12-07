// Port of pkg/tcpip/header/ndp_neighbor_advert.go, ndp_neighbor_solicit.go,
// ndp_router_advert.go, ndp_router_solicit.go, ndp_options.go, and
// ndpoptionidentifier_string.go.
//
// Go parses options into types that also serialize. Here parsed options are
// ref struct views over the packet (no allocation), and options to serialize
// are NDPSerializableOption objects. Errors and String() texts match Go,
// including %T names such as "header.NDPNonceOption".

using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Gvx.Errors;
using Gvx.Tcpip;
using Gvx.Time;

namespace Gvx.Tcpip.Header;

/// <summary>An NDP option type (header.ndpOptionIdentifier).</summary>
public enum NDPOptionIdentifier : byte
{
    NdpSourceLinkLayerAddressOptionType = 1,
    NdpTargetLinkLayerAddressOptionType = 2,
    NdpPrefixInformationType = 3,
    NdpNonceOptionType = 14,
    NdpRouteInformationType = 24,
    NdpRecursiveDNSServerOptionType = 25,
    NdpDNSSearchListOptionType = 31,
}

/// <summary>A route preference (RFC 4191 section 2.1).</summary>
public enum NDPRoutePreference : byte
{
    HighRoutePreference = 0b01,
    MediumRoutePreference = 0b00,
    LowRoutePreference = 0b11,
    ReservedRoutePreference = 0b10,
}

/// <summary>Go String() methods of the NDP enums.</summary>
public static class NDPEnumStrings
{
    /// <summary>The stringer output for an option identifier.</summary>
    public static string String(this NDPOptionIdentifier i) => i switch
    {
        NDPOptionIdentifier.NdpSourceLinkLayerAddressOptionType => "ndpSourceLinkLayerAddressOptionType",
        NDPOptionIdentifier.NdpTargetLinkLayerAddressOptionType => "ndpTargetLinkLayerAddressOptionType",
        NDPOptionIdentifier.NdpPrefixInformationType => "ndpPrefixInformationType",
        NDPOptionIdentifier.NdpNonceOptionType => "ndpNonceOptionType",
        NDPOptionIdentifier.NdpRecursiveDNSServerOptionType => "ndpRecursiveDNSServerOptionType",
        NDPOptionIdentifier.NdpDNSSearchListOptionType => "ndpDNSSearchListOptionType",
        _ => "ndpOptionIdentifier(" + ((byte)i).ToString(CultureInfo.InvariantCulture) + ")",
    };

    /// <summary>The Go String() of a route preference.</summary>
    public static string String(this NDPRoutePreference p) => p switch
    {
        NDPRoutePreference.HighRoutePreference => "HighRoutePreference",
        NDPRoutePreference.MediumRoutePreference => "MediumRoutePreference",
        NDPRoutePreference.LowRoutePreference => "LowRoutePreference",
        NDPRoutePreference.ReservedRoutePreference => "ReservedRoutePreference",
        _ => "NDPRoutePreference(" + ((byte)p).ToString(CultureInfo.InvariantCulture) + ")",
    };
}

public static partial class Header
{
    public const int NDPNAMinimumSize = 20;
    public const int NDPNSMinimumSize = 20;
    public const int NDPRAMinimumSize = 12;
    public const int NDPRSMinimumSize = 4;

    /// <summary>The size of a source or target link layer address option for an Ethernet address.</summary>
    public const int NDPLinkLayerAddressSize = 8;

    internal const int NdpPrefixInformationLength = 30;
    internal const int NdpRouteInformationMaxLength = 22;
    internal const int LengthByteUnits = 8;
    private const int MinNDPRecursiveDNSServerBodySize = 22;
    private const int MinNDPDNSSearchListBodySize = 14;
    private const int MaxDomainNameLabelLength = 63;
    private const int MaxDomainNameLength = 255;

    /// <summary>A lifetime of all ones: infinite.</summary>
    public static readonly Duration NDPInfiniteLifetime = new(Duration.SecondNs * uint.MaxValue);

    public static readonly GoError ErrNDPOptMalformedBody = new("NDP option has a malformed body");

    public static readonly GoError ErrNDPOptMalformedHeader = new("NDP option has a malformed header");

    internal static int PaddedLength(int l)
    {
        if (l == 0)
        {
            return 0;
        }
        l += 2;
        l = (l + LengthByteUnits - 1) & ~(LengthByteUnits - 1);
        if (l / LengthByteUnits > 255)
        {
            return 0;
        }
        return l;
    }

    internal static Duration Seconds(uint s) => new(Duration.SecondNs * s);

    internal static GoError? IterRDNSSAddresses(ReadOnlySpan<byte> o, List<Address>? addrs)
    {
        if (o.Length < MinNDPRecursiveDNSServerBodySize)
        {
            return new GoError($"got {o.Length} bytes for NDP Recursive DNS Server option's body, expected at least {MinNDPRecursiveDNSServerBodySize} bytes: unexpected EOF", GoError.ErrUnexpectedEOF);
        }
        o = o[6..];
        if (o.Length % IPv6AddressSize != 0)
        {
            return new GoError($"NDP Recursive DNS Server option's body ends in the middle of an IPv6 address (addresses body size = {o.Length} bytes): {ErrNDPOptMalformedBody.Message}", ErrNDPOptMalformedBody);
        }
        for (int i = 0; o.Length != 0; i++)
        {
            Address addr = Address.AddrFrom16Slice(o[..IPv6AddressSize]);
            if (!IsV6UnicastAddress(addr))
            {
                return new GoError($"{i}-th address ({addr}) in NDP Recursive DNS Server option is not a valid unicast IPv6 address: {ErrNDPOptMalformedBody.Message}", ErrNDPOptMalformedBody);
            }
            addrs?.Add(addr);
            o = o[IPv6AddressSize..];
        }
        return null;
    }

    internal static GoError? IterDomainNames(ReadOnlySpan<byte> o, List<string>? names)
    {
        if (o.Length < MinNDPDNSSearchListBodySize)
        {
            return new GoError($"got {o.Length} bytes for NDP DNS Search List  option's body, expected at least {MinNDPDNSSearchListBodySize} bytes: unexpected EOF", GoError.ErrUnexpectedEOF);
        }
        ReadOnlySpan<byte> searchList = o[6..];
        Span<byte> domainName = stackalloc byte[MaxDomainNameLength];
        while (searchList.Length != 0)
        {
            int len = 0;
            while (true)
            {
                if (searchList.Length == 0)
                {
                    return new GoError("unexpected exhausted buffer while parsing a new label for a domain from NDP Search List option: unexpected EOF", GoError.ErrUnexpectedEOF);
                }
                int labelLen = searchList[0];
                searchList = searchList[1..];
                if (labelLen == 0)
                {
                    if (len == 0 || names is null)
                    {
                        break;
                    }
                    names.Add(Encoding.ASCII.GetString(domainName[..(len - 1)]));
                    break;
                }
                if (labelLen > MaxDomainNameLabelLength)
                {
                    return Malformed($"label length of {labelLen} bytes is greater than the max label length of {MaxDomainNameLabelLength} bytes for an NDP Search List option");
                }
                if (labelLen + 1 > MaxDomainNameLength - len)
                {
                    return Malformed($"label would make an NDP Search List option's domain name longer than the max domain name length of {MaxDomainNameLength} bytes");
                }
                for (int i = 0; i < labelLen; i++)
                {
                    if (searchList.Length == 0)
                    {
                        return new GoError($"read {i} out of {labelLen} bytes for a domain name's label from NDP Search List option: unexpected EOF", GoError.ErrUnexpectedEOF);
                    }
                    byte b = searchList[0];
                    searchList = searchList[1..];
                    if (!IsLetter(b))
                    {
                        if (i == 0)
                        {
                            return Malformed($"first character of a domain name's label in an NDP Search List option must be a letter, got character code = {b}");
                        }
                        if (b == '-')
                        {
                            if (i == labelLen - 1)
                            {
                                return Malformed("last character of a domain name's label in an NDP Search List option must not be a hyphen (-)");
                            }
                        }
                        else if (b is < (byte)'0' or > (byte)'9')
                        {
                            return Malformed($"domain name's label in an NDP Search List option may only contain letters, digits and hyphens, got character code = {b}");
                        }
                    }
                    if (b is >= (byte)'A' and <= (byte)'Z')
                    {
                        b = (byte)(b - 'A' + 'a');
                    }
                    domainName[len++] = b;
                }
                domainName[len++] = (byte)'.';
            }
        }
        return null;
    }

    private static bool IsLetter(byte b) => b is >= (byte)'a' and <= (byte)'z' or >= (byte)'A' and <= (byte)'Z';

    private static GoError Malformed(string text) => new($"{text}: {ErrNDPOptMalformedBody.Message}", ErrNDPOptMalformedBody);

    internal static GoError? RouteInformationHasError(ReadOnlySpan<byte> o)
    {
        int l = o.Length;
        if (l < 6)
        {
            return Malformed($"header.NDPRouteInformation too small, got = {l} bytes");
        }
        int prefixLength = o[0];
        const int max = IPv6AddressSize * 8;
        if (prefixLength > max)
        {
            return Malformed($"got prefix length = {prefixLength}, want <= {max}");
        }
        l += 2;
        int lengthField = l / LengthByteUnits;
        if (prefixLength > 64)
        {
            if (lengthField != 3)
            {
                return Malformed($"Length field must be 3 when Prefix Length ({prefixLength}) is > 64 (got = {lengthField})");
            }
        }
        else if (prefixLength > 0)
        {
            if (lengthField != 2 && lengthField != 3)
            {
                return Malformed($"Length field must be 2 or 3 when Prefix Length ({prefixLength}) is between 0 and 64 (got = {lengthField})");
            }
        }
        else if (lengthField == 0 || lengthField > 3)
        {
            return Malformed($"Length field must be 1, 2, or 3 when Prefix Length is zero (got = {lengthField})");
        }
        return null;
    }

    /// <summary>Formats bytes as a Go LinkAddress String().</summary>
    internal static string LinkAddressString(ReadOnlySpan<byte> b)
    {
        if (b.Length != 6)
        {
            return Convert.ToHexStringLower(b);
        }
        return new LinkAddress(b).ToString();
    }

    /// <summary>Formats a slice as Go %s does for []T: "[a b c]".</summary>
    internal static string GoList<T>(List<T>? items)
    {
        var sb = new StringBuilder("[");
        for (int i = 0; i < (items?.Count ?? 0); i++)
        {
            if (i > 0)
            {
                sb.Append(' ');
            }
            sb.Append(items![i]);
        }
        return sb.Append(']').ToString();
    }
}

/// <summary>An NDP Neighbor Advertisement message body (header.NDPNeighborAdvert).</summary>
public readonly ref struct NDPNeighborAdvert(Span<byte> b)
{
    private const byte RouterFlagMask = 1 << 7;
    private const byte SolicitedFlagMask = 1 << 6;
    private const byte OverrideFlagMask = 1 << 5;

    private readonly Span<byte> _b = b;

    public static implicit operator NDPNeighborAdvert(Span<byte> b) => new(b);

    public static implicit operator NDPNeighborAdvert(byte[] b) => new(b);

    public Span<byte> AsSpan() => _b;

    public Address TargetAddress() => Address.AddrFrom16Slice(_b.Slice(4, Header.IPv6AddressSize));

    public void SetTargetAddress(Address addr) => Ethernet.Copy(_b.Slice(4, Header.IPv6AddressSize), addr.AsSlice());

    public bool RouterFlag() => (_b[0] & RouterFlagMask) != 0;

    public void SetRouterFlag(bool f) => SetFlag(RouterFlagMask, f);

    public bool SolicitedFlag() => (_b[0] & SolicitedFlagMask) != 0;

    public void SetSolicitedFlag(bool f) => SetFlag(SolicitedFlagMask, f);

    public bool OverrideFlag() => (_b[0] & OverrideFlagMask) != 0;

    public void SetOverrideFlag(bool f) => SetFlag(OverrideFlagMask, f);

    public NDPOptions Options() => new(_b[(4 + Header.IPv6AddressSize)..]);

    private void SetFlag(byte mask, bool f) => _b[0] = f ? (byte)(_b[0] | mask) : (byte)(_b[0] & ~mask);
}

/// <summary>An NDP Neighbor Solicitation message body (header.NDPNeighborSolicit).</summary>
public readonly ref struct NDPNeighborSolicit(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public static implicit operator NDPNeighborSolicit(Span<byte> b) => new(b);

    public static implicit operator NDPNeighborSolicit(byte[] b) => new(b);

    public Span<byte> AsSpan() => _b;

    public Address TargetAddress() => Address.AddrFrom16Slice(_b.Slice(4, Header.IPv6AddressSize));

    public void SetTargetAddress(Address addr) => Ethernet.Copy(_b.Slice(4, Header.IPv6AddressSize), addr.AsSlice());

    public NDPOptions Options() => new(_b[(4 + Header.IPv6AddressSize)..]);
}

/// <summary>An NDP Router Advertisement message body (header.NDPRouterAdvert).</summary>
public readonly ref struct NDPRouterAdvert(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public static implicit operator NDPRouterAdvert(Span<byte> b) => new(b);

    public static implicit operator NDPRouterAdvert(byte[] b) => new(b);

    public Span<byte> AsSpan() => _b;

    public byte CurrHopLimit() => _b[0];

    public bool ManagedAddrConfFlag() => (_b[1] & (1 << 7)) != 0;

    public bool OtherConfFlag() => (_b[1] & (1 << 6)) != 0;

    public NDPRoutePreference DefaultRouterPreference() => (NDPRoutePreference)((_b[1] & (0b11 << 3)) >> 3);

    public Duration RouterLifetime() => Header.Seconds(BinaryPrimitives.ReadUInt16BigEndian(_b[2..]));

    public Duration ReachableTime() => new(Duration.MillisecondNs * BinaryPrimitives.ReadUInt32BigEndian(_b[4..]));

    public Duration RetransTimer() => new(Duration.MillisecondNs * BinaryPrimitives.ReadUInt32BigEndian(_b[8..]));

    public NDPOptions Options() => new(_b[12..]);
}

/// <summary>An NDP Router Solicitation message body (header.NDPRouterSolicit).</summary>
public readonly ref struct NDPRouterSolicit(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public static implicit operator NDPRouterSolicit(Span<byte> b) => new(b);

    public static implicit operator NDPRouterSolicit(byte[] b) => new(b);

    public Span<byte> AsSpan() => _b;

    public NDPOptions Options() => new(_b[4..]);
}

/// <summary>A buffer of NDP options (header.NDPOptions).</summary>
public readonly ref struct NDPOptions(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public static implicit operator NDPOptions(Span<byte> b) => new(b);

    public static implicit operator NDPOptions(byte[] b) => new(b);

    public Span<byte> AsSpan() => _b;

    /// <summary>An iterator over the options. With check, the whole buffer is validated first.</summary>
    public GoError? Iter(bool check, out NDPOptionIterator it)
    {
        it = new NDPOptionIterator(_b);
        if (check)
        {
            var it2 = new NDPOptionIterator(_b);
            while (true)
            {
                GoError? err = it2.Next(out _, out bool done);
                if (err is not null || done)
                {
                    return err;
                }
            }
        }
        return null;
    }

    /// <summary>Serializes s into the buffer and returns the bytes used.</summary>
    public int Serialize(NDPOptionsSerializer s)
    {
        Span<byte> b = _b;
        int done = 0;
        foreach (NDPSerializableOption o in s.Options)
        {
            int l = Header.PaddedLength(o.Length());
            if (l == 0)
            {
                continue;
            }
            b[0] = (byte)o.Kind;
            b[1] = (byte)(l / Header.LengthByteUnits);
            int used = o.SerializeInto(b[2..]);
            if (used + 2 < l)
            {
                b[(used + 2)..l].Clear();
            }
            b = b[l..];
            done += l;
        }
        return done;
    }
}

/// <summary>Iterates over NDP options (header.NDPOptionIterator).</summary>
public ref struct NDPOptionIterator
{
    private Span<byte> _opts;

    internal NDPOptionIterator(Span<byte> opts) => _opts = opts;

    /// <summary>
    /// Returns the next known option. Unknown options are skipped. done is
    /// true at the end or on error.
    /// </summary>
    public GoError? Next(out NDPOption option, out bool done)
    {
        option = default;
        done = true;
        while (true)
        {
            if (_opts.Length == 0)
            {
                return null;
            }
            var kind = (NDPOptionIdentifier)_opts[0];
            _opts = _opts[1..];
            if (_opts.Length == 0)
            {
                return new GoError($"unexpectedly exhausted buffer when reading the option's Length field for {kind.String()}: unexpected EOF", GoError.ErrUnexpectedEOF);
            }
            byte length = _opts[0];
            _opts = _opts[1..];
            if (length == 0)
            {
                return new GoError($"zero valued Length field for {kind.String()}: {Header.ErrNDPOptMalformedHeader.Message}", Header.ErrNDPOptMalformedHeader);
            }
            int numBodyBytes = length * Header.LengthByteUnits - 2;
            // bytes.Buffer.Next returns what is left when the buffer is short.
            int take = Math.Min(numBodyBytes, _opts.Length);
            Span<byte> body = _opts[..take];
            _opts = _opts[take..];
            if (body.Length < numBodyBytes)
            {
                return new GoError($"unexpectedly exhausted buffer when reading the option's Body for {kind.String()}: unexpected EOF", GoError.ErrUnexpectedEOF);
            }
            GoError? err;
            switch (kind)
            {
                case NDPOptionIdentifier.NdpSourceLinkLayerAddressOptionType:
                case NDPOptionIdentifier.NdpTargetLinkLayerAddressOptionType:
                case NDPOptionIdentifier.NdpNonceOptionType:
                    break;
                case NDPOptionIdentifier.NdpRouteInformationType:
                    if (numBodyBytes > Header.NdpRouteInformationMaxLength)
                    {
                        return new GoError($"got {numBodyBytes} bytes for NDP Route Information option's body, expected at max {Header.NdpRouteInformationMaxLength} bytes: {Header.ErrNDPOptMalformedBody.Message}", Header.ErrNDPOptMalformedBody);
                    }
                    if ((err = Header.RouteInformationHasError(body)) is not null)
                    {
                        return err;
                    }
                    break;
                case NDPOptionIdentifier.NdpPrefixInformationType:
                    if (numBodyBytes != Header.NdpPrefixInformationLength)
                    {
                        return new GoError($"got {numBodyBytes} bytes for NDP Prefix Information option's body, expected {Header.NdpPrefixInformationLength} bytes: {Header.ErrNDPOptMalformedBody.Message}", Header.ErrNDPOptMalformedBody);
                    }
                    break;
                case NDPOptionIdentifier.NdpRecursiveDNSServerOptionType:
                    if ((err = Header.IterRDNSSAddresses(body, null)) is not null)
                    {
                        return err;
                    }
                    break;
                case NDPOptionIdentifier.NdpDNSSearchListOptionType:
                    if ((err = Header.IterDomainNames(body, null)) is not null)
                    {
                        return err;
                    }
                    break;
                default:
                    continue;
            }
            option = new NDPOption(kind, body);
            done = false;
            return null;
        }
    }
}

/// <summary>A parsed NDP option: its kind and body (the header.NDPOption interface).</summary>
public readonly ref struct NDPOption(NDPOptionIdentifier kind, Span<byte> body)
{
    /// <summary>The option type.</summary>
    public NDPOptionIdentifier Kind { get; } = kind;

    /// <summary>The option body, without the type and length bytes.</summary>
    public Span<byte> Body { get; } = body;

    public NDPNonceOption AsNonce() => new(Body);

    public NDPSourceLinkLayerAddressOption AsSourceLinkLayerAddress() => new(Body);

    public NDPTargetLinkLayerAddressOption AsTargetLinkLayerAddress() => new(Body);

    public NDPPrefixInformation AsPrefixInformation() => new(Body);

    public NDPRecursiveDNSServer AsRecursiveDNSServer() => new(Body);

    public NDPDNSSearchList AsDNSSearchList() => new(Body);

    public NDPRouteInformation AsRouteInformation() => new(Body);

    /// <summary>The Go String() of the concrete option type.</summary>
    public override string ToString() => Kind switch
    {
        NDPOptionIdentifier.NdpNonceOptionType => AsNonce().ToString(),
        NDPOptionIdentifier.NdpSourceLinkLayerAddressOptionType => AsSourceLinkLayerAddress().ToString(),
        NDPOptionIdentifier.NdpTargetLinkLayerAddressOptionType => AsTargetLinkLayerAddress().ToString(),
        NDPOptionIdentifier.NdpPrefixInformationType => AsPrefixInformation().ToString(),
        NDPOptionIdentifier.NdpRecursiveDNSServerOptionType => AsRecursiveDNSServer().ToString(),
        NDPOptionIdentifier.NdpDNSSearchListOptionType => AsDNSSearchList().ToString(),
        NDPOptionIdentifier.NdpRouteInformationType => AsRouteInformation().ToString(),
        _ => Kind.String(),
    };
}

/// <summary>A nonce option view (header.NDPNonceOption).</summary>
public readonly ref struct NDPNonceOption(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public Span<byte> Nonce() => _b;

    public override string ToString() => $"header.NDPNonceOption({Convert.ToHexStringLower(_b)})";
}

/// <summary>A source link layer address option view (header.NDPSourceLinkLayerAddressOption).</summary>
public readonly ref struct NDPSourceLinkLayerAddressOption(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public Span<byte> AsSpan() => _b;

    /// <summary>The first 6 bytes as an Ethernet address, or an empty address if shorter.</summary>
    public LinkAddress EthernetAddress() => _b.Length >= Header.EthernetAddressSize ? new LinkAddress(_b[..Header.EthernetAddressSize]) : default;

    public override string ToString() => $"header.NDPSourceLinkLayerAddressOption({Header.LinkAddressString(_b)})";
}

/// <summary>A target link layer address option view (header.NDPTargetLinkLayerAddressOption).</summary>
public readonly ref struct NDPTargetLinkLayerAddressOption(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public Span<byte> AsSpan() => _b;

    /// <summary>The first 6 bytes as an Ethernet address, or an empty address if shorter.</summary>
    public LinkAddress EthernetAddress() => _b.Length >= Header.EthernetAddressSize ? new LinkAddress(_b[..Header.EthernetAddressSize]) : default;

    public override string ToString() => $"header.NDPTargetLinkLayerAddressOption({Header.LinkAddressString(_b)})";
}

/// <summary>A prefix information option view (header.NDPPrefixInformation).</summary>
public readonly ref struct NDPPrefixInformation(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public Span<byte> AsSpan() => _b;

    public byte PrefixLength() => _b[0];

    public bool OnLinkFlag() => (_b[1] & (1 << 7)) != 0;

    public bool AutonomousAddressConfigurationFlag() => (_b[1] & (1 << 6)) != 0;

    public Duration ValidLifetime() => Header.Seconds(BinaryPrimitives.ReadUInt32BigEndian(_b[2..]));

    public Duration PreferredLifetime() => Header.Seconds(BinaryPrimitives.ReadUInt32BigEndian(_b[6..]));

    public Address Prefix() => Address.AddrFrom16Slice(_b.Slice(14, Header.IPv6AddressSize));

    public Subnet Subnet() => new AddressWithPrefix(Prefix(), PrefixLength()).Subnet();

    public override string ToString() =>
        $"header.NDPPrefixInformation(O={GoBool(OnLinkFlag())}, A={GoBool(AutonomousAddressConfigurationFlag())}, PL={PreferredLifetime()}, VL={ValidLifetime()}, Prefix={Subnet()})";

    private static string GoBool(bool b) => b ? "true" : "false";
}

/// <summary>A recursive DNS server option view (header.NDPRecursiveDNSServer).</summary>
public readonly ref struct NDPRecursiveDNSServer(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public Span<byte> AsSpan() => _b;

    public Duration Lifetime() => Header.Seconds(BinaryPrimitives.ReadUInt32BigEndian(_b[2..]));

    /// <summary>The addresses, or the error that ended parsing. Addresses before the error are kept.</summary>
    public GoError? Addresses(out List<Address>? addrs)
    {
        List<Address> list = [];
        GoError? err = Header.IterRDNSSAddresses(_b, list);
        addrs = list.Count == 0 ? null : list;
        return err;
    }

    public override string ToString()
    {
        Duration lt = Lifetime();
        GoError? err = Addresses(out List<Address>? addrs);
        if (err is not null)
        {
            return $"header.NDPRecursiveDNSServer([] valid for {lt}; err = {err.Message})";
        }
        return $"header.NDPRecursiveDNSServer({Header.GoList(addrs)} valid for {lt})";
    }
}

/// <summary>A DNS search list option view (header.NDPDNSSearchList).</summary>
public readonly ref struct NDPDNSSearchList(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public Span<byte> AsSpan() => _b;

    public Duration Lifetime() => Header.Seconds(BinaryPrimitives.ReadUInt32BigEndian(_b[2..]));

    /// <summary>The domain names, or the error that ended parsing. Names before the error are kept.</summary>
    public GoError? DomainNames(out List<string>? names)
    {
        List<string> list = [];
        GoError? err = Header.IterDomainNames(_b, list);
        names = list.Count == 0 ? null : list;
        return err;
    }

    public override string ToString()
    {
        Duration lt = Lifetime();
        GoError? err = DomainNames(out List<string>? names);
        if (err is not null)
        {
            return $"header.NDPDNSSearchList([] valid for {lt}; err = {err.Message})";
        }
        return $"header.NDPDNSSearchList({Header.GoList(names)} valid for {lt})";
    }
}

/// <summary>A route information option view (header.NDPRouteInformation, RFC 4191).</summary>
public readonly ref struct NDPRouteInformation(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public Span<byte> AsSpan() => _b;

    public byte PrefixLength() => _b[0];

    public NDPRoutePreference RoutePreference() => (NDPRoutePreference)((_b[1] & (3 << 3)) >> 3);

    public Duration RouteLifetime() => Header.Seconds(BinaryPrimitives.ReadUInt32BigEndian(_b[2..]));

    /// <summary>The route prefix. Throws (Go panics) if the prefix field exceeds 16 bytes.</summary>
    public GoError? Prefix(out Subnet subnet)
    {
        subnet = default;
        int prefixLength = PrefixLength();
        const int max = Header.IPv6AddressSize * 8;
        if (prefixLength > max)
        {
            return new GoError($"got prefix length = {prefixLength}, want <= {max}");
        }
        Span<byte> prefix = _b[6..];
        Span<byte> addrBytes = stackalloc byte[Header.IPv6AddressSize];
        addrBytes.Clear();
        int n = Ethernet.Copy(addrBytes, prefix);
        if (n != prefix.Length)
        {
            Header.ThrowPanic($"got copy(addrBytes, prefix) = {n}, want = {prefix.Length}");
        }
        subnet = new AddressWithPrefix(Address.AddrFrom16(addrBytes), prefixLength).Subnet();
        return null;
    }

    public override string ToString() => "header.NDPRouteInformation";
}

/// <summary>
/// An NDP option to serialize (the header.NDPOption interface on the write
/// side). Build one with the static factories; each copies its body.
/// </summary>
public sealed class NDPSerializableOption
{
    private readonly byte[] _body;

    private NDPSerializableOption(NDPOptionIdentifier kind, ReadOnlySpan<byte> body)
    {
        Kind = kind;
        _body = body.ToArray();
    }

    /// <summary>The option type.</summary>
    public NDPOptionIdentifier Kind { get; }

    /// <summary>The option body.</summary>
    public ReadOnlySpan<byte> Body => _body;

    public static NDPSerializableOption Nonce(ReadOnlySpan<byte> nonce) => new(NDPOptionIdentifier.NdpNonceOptionType, nonce);

    public static NDPSerializableOption SourceLinkLayerAddress(ReadOnlySpan<byte> addr) => new(NDPOptionIdentifier.NdpSourceLinkLayerAddressOptionType, addr);

    public static NDPSerializableOption SourceLinkLayerAddress(LinkAddress addr) => new(NDPOptionIdentifier.NdpSourceLinkLayerAddressOptionType, addr.AsSpan());

    public static NDPSerializableOption TargetLinkLayerAddress(ReadOnlySpan<byte> addr) => new(NDPOptionIdentifier.NdpTargetLinkLayerAddressOptionType, addr);

    public static NDPSerializableOption TargetLinkLayerAddress(LinkAddress addr) => new(NDPOptionIdentifier.NdpTargetLinkLayerAddressOptionType, addr.AsSpan());

    public static NDPSerializableOption PrefixInformation(ReadOnlySpan<byte> body) => new(NDPOptionIdentifier.NdpPrefixInformationType, body);

    public static NDPSerializableOption RecursiveDNSServer(ReadOnlySpan<byte> body) => new(NDPOptionIdentifier.NdpRecursiveDNSServerOptionType, body);

    public static NDPSerializableOption DNSSearchList(ReadOnlySpan<byte> body) => new(NDPOptionIdentifier.NdpDNSSearchListOptionType, body);

    public static NDPSerializableOption RouteInformation(ReadOnlySpan<byte> body) => new(NDPOptionIdentifier.NdpRouteInformationType, body);

    /// <summary>The body length (fixed at 30 for prefix information).</summary>
    internal int Length() => Kind == NDPOptionIdentifier.NdpPrefixInformationType ? Header.NdpPrefixInformationLength : _body.Length;

    internal int SerializeInto(Span<byte> b)
    {
        int used = Ethernet.Copy(b, _body);
        switch (Kind)
        {
            case NDPOptionIdentifier.NdpPrefixInformationType:
                b[1] &= unchecked((byte)~63);
                b.Slice(10, 4).Clear();
                break;
            case NDPOptionIdentifier.NdpRecursiveDNSServerOptionType:
            case NDPOptionIdentifier.NdpDNSSearchListOptionType:
                b[..2].Clear();
                break;
        }
        return used;
    }

    /// <summary>The Go String() of the option.</summary>
    public override string ToString() => new NDPOption(Kind, _body).ToString();
}

/// <summary>A list of options to serialize (header.NDPOptionsSerializer).</summary>
public readonly struct NDPOptionsSerializer(NDPSerializableOption[]? options)
{
    private readonly NDPSerializableOption[]? _options = options;

    public static implicit operator NDPOptionsSerializer(NDPSerializableOption[]? options) => new(options);

    internal ReadOnlySpan<NDPSerializableOption> Options => _options;

    /// <summary>The serialized length of all options.</summary>
    public int Length()
    {
        int l = 0;
        foreach (NDPSerializableOption o in Options)
        {
            l += Header.PaddedLength(o.Length());
        }
        return l;
    }
}
