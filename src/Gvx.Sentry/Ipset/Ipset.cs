// Port of pkg/ipset/ipset.go, types.go, element.go, and kadt.go (types):
// constants, errors, addresses, set types, elements, and packets.
//
// Package ipset implements the IP sets of Linux (net/netfilter/ipset). A
// Registry holds the named sets of one network namespace. The port keeps the
// semantics and error codes of the Go package. Checkpointing (stateify) is
// not ported.

using System.Numerics;

namespace Gvx.Ipset;

/// <summary>Package-level constants and helpers of pkg/ipset.</summary>
public static class Ipset
{
    public const int ProtocolVersion = 7;
    public const int ProtocolVersionMin = 6;

    /// <summary>IPSET_MAXNAMELEN. A set name has at most MaxNameLen-1 bytes.</summary>
    public const int MaxNameLen = 32;

    /// <summary>IPSET_MAX_COMMENT_SIZE.</summary>
    public const int MaxCommentSize = 255;

    /// <summary>IPSET_INVALID_ID.</summary>
    public const ushort InvalidID = 65535;

    /// <summary>CONFIG_IP_SET_MAX of Linux.</summary>
    public const int DefaultMaxSets = 256;

    internal const int SetIncrement = 64;

    /// <summary>IPSET_NO_TIMEOUT.</summary>
    public const uint NoTimeout = uint.MaxValue;

    internal const uint MaxTimeout = (uint.MaxValue >> 1) / 1000;
    internal const uint DefaultHashSize = 1024;
    internal const uint MinimalHashSize = 64;
    internal const uint DefaultMaxElem = 65536;
    internal const byte AhashMaxSize = 12;
    internal const byte AhashInitSize = 2;
    internal const uint ListDefaultSize = 8;
    internal const uint ListMinSize = 4;
    internal const uint ListMaxSize = 65536;

    public const byte FamilyUnspec = 0;
    public const byte FamilyIPv4 = 2;
    public const byte FamilyIPv6 = 10;

    public const uint FlagExist = 1 << 0;
    public const uint FlagListSetname = 1 << 1;
    public const uint FlagListHeader = 1 << 2;
    public const uint FlagSkipCounterUpdate = 1 << 3;
    public const uint FlagSkipSubcounterUpdte = 1 << 4;
    public const uint FlagMatchCounters = 1 << 5;
    public const uint FlagReturnNomatch = 1 << 7;
    public const uint FlagMapSkbmark = 1 << 8;
    public const uint FlagMapSkbprio = 1 << 9;
    public const uint FlagMapSkbqueue = 1 << 10;

    public const uint CadtBefore = 1 << 0;
    public const uint CadtPhysdev = 1 << 1;
    public const uint CadtNomatch = 1 << 2;
    public const uint CadtWithCounters = 1 << 3;
    public const uint CadtWithComment = 1 << 4;
    public const uint CadtWithForceadd = 1 << 5;
    public const uint CadtWithSkbinfo = 1 << 6;
    public const uint CadtIfaceWildcard = 1 << 7;

    internal const uint CreateFlagForceadd = 1 << 0;
    internal const uint CreateFlagBucketsize = 1 << 1;

    internal const int ErrnoENOENT = 2;
    internal const int ErrnoEBUSY = 16;
    internal const int ErrnoEEXIST = 17;
    internal const int ErrnoEINVAL = 22;
    internal const int ErrnoERANGE = 34;
    internal const int ErrnoENOTEMPTY = 39;
    internal const int ErrnoEOVERFLOW = 75;
    internal const int ErrnoEOPNOTSUPP = 95;

    public const int ErrPrivate = 4096;
    public const int ErrProtocol = 4097;
    public const int ErrFindType = 4098;
    public const int ErrMaxSets = 4099;
    public const int ErrBusy = 4100;
    public const int ErrExistSetname2 = 4101;
    public const int ErrTypeMismatch = 4102;
    public const int ErrExist = 4103;
    public const int ErrInvalidCIDR = 4104;
    public const int ErrInvalidNetmask = 4105;
    public const int ErrInvalidFamily = 4106;
    public const int ErrTimeout = 4107;
    public const int ErrReferenced = 4108;
    public const int ErrIPAddrIPv4 = 4109;
    public const int ErrIPAddrIPv6 = 4110;
    public const int ErrCounter = 4111;
    public const int ErrComment = 4112;
    public const int ErrInvalidMarkmask = 4113;
    public const int ErrSkbinfo = 4114;
    public const int ErrBitmaskNetmaskExcl = 4115;
    internal const int ErrTypeSpecific = 4352;
    public const int ErrHashFull = ErrTypeSpecific;
    public const int ErrHashElem = ErrTypeSpecific + 1;
    public const int ErrInvalidProto = ErrTypeSpecific + 2;
    public const int ErrMissingProto = ErrTypeSpecific + 3;
    public const int ErrHashRangeUnsupported = ErrTypeSpecific + 4;
    public const int ErrHashRange = ErrTypeSpecific + 5;
    public const int ErrBitmapRange = ErrTypeSpecific;
    public const int ErrBitmapRangeSize = ErrTypeSpecific + 1;
    public const int ErrListName = ErrTypeSpecific;
    public const int ErrListLoop = ErrTypeSpecific + 1;
    public const int ErrListBefore = ErrTypeSpecific + 2;
    public const int ErrListNameref = ErrTypeSpecific + 3;
    public const int ErrListFull = ErrTypeSpecific + 4;
    public const int ErrListRefExist = ErrTypeSpecific + 5;

    /// <summary>Counter comparison operators (IPSET_COUNTER_*).</summary>
    public const byte CounterNone = 0;
    public const byte CounterEQ = 1;
    public const byte CounterNE = 2;
    public const byte CounterLT = 3;
    public const byte CounterGT = 4;

    public const uint KInvMatch = 1 << 0;
    public const uint KDimOneSrc = 1 << 1;
    public const uint KDimTwoSrc = 1 << 2;
    public const uint KDimThreeSrc = 1 << 3;
    public const uint KReturnNomatch = 1 << 7;

    /// <summary>IPSET_DIM_MAX.</summary>
    public const int DimMax = 6;

    internal const byte ProtoICMP = 1;
    internal const byte ProtoTCP = 6;
    internal const byte ProtoUDP = 17;
    internal const byte ProtoICMPv6 = 58;
    internal const byte ProtoSCTP = 132;
    internal const byte ProtoUDPLite = 136;

    internal const long Second = 1_000_000_000;

    /// <summary>Converts a negative result code to an error (errCode).</summary>
    internal static IpsetError? ErrCode(int ret) => ret >= 0 ? null : new IpsetError(-ret);

    internal static int AddrSize(byte family) => family == FamilyIPv6 ? 16 : 4;

    internal static byte HostBits(byte family) => family == FamilyIPv6 ? (byte)128 : (byte)32;

    /// <summary>The last address of the largest block from from that ends at or before to (ip_set_range_to_cidr).</summary>
    internal static (uint Last, byte Cidr) RangeToCIDR(uint from, uint to)
    {
        for (byte i = 1; i < 32; i++)
        {
            uint mask = uint.MaxValue << (32 - i);
            if ((from & mask) != from)
            {
                continue;
            }
            uint last = from | ~mask;
            if (last <= to)
            {
                return (last, i);
            }
        }
        return (from, 32);
    }

    internal static bool ProtoWithPorts(byte proto) => proto is ProtoTCP or ProtoUDP or ProtoUDPLite or ProtoSCTP;

    internal static bool ExpiredAt(long expires, long now) => expires != 0 && now >= expires;

    internal static long TimeoutToExpiry(uint seconds, long now) => seconds == 0 ? 0 : now + (seconds * Second);

    internal static bool MatchCounter(ulong counter, ulong match, byte op) => op switch
    {
        CounterNone => true,
        CounterEQ => counter == match,
        CounterNE => counter != match,
        CounterLT => counter < match,
        CounterGT => counter > match,
        _ => false,
    };

    /// <summary>Reports the revision range of a type for a family (FindType).</summary>
    public static IpsetError? FindType(string name, byte family, out byte revisionMin, out byte revisionMax)
    {
        revisionMin = revisionMax = 0;
        TypeSpec? t = TypeSpec.Find(name);
        if (t is null)
        {
            return new IpsetError(ErrFindType);
        }
        if (family != FamilyUnspec && family != FamilyIPv4 && family != FamilyIPv6)
        {
            return new IpsetError(ErrnoEOPNOTSUPP);
        }
        revisionMin = t.RevisionMin;
        revisionMax = t.RevisionMax;
        return null;
    }
}

/// <summary>A failure with a Linux error number (ipset.Error).</summary>
public sealed class IpsetError(int code)
{
    /// <summary>The positive number that a netlink error message carries as its negative.</summary>
    public int Code { get; } = code;

    public override string ToString() => $"ipset: error {Code}";
}

/// <summary>An IP address in network byte order; IPv4 uses the first four bytes (ipset.Addr).</summary>
public readonly record struct Addr(ulong Hi, ulong Lo)
{
    /// <summary>Byte i of the address.</summary>
    public byte this[int i] => (byte)((i < 8 ? Hi >> ((7 - i) * 8) : Lo >> ((15 - i) * 8)) & 0xff);

    /// <summary>The address of up to 16 bytes; the rest stays zero.</summary>
    public static Addr FromBytes(ReadOnlySpan<byte> b)
    {
        Span<byte> full = stackalloc byte[16];
        full.Clear();
        b[..Math.Min(b.Length, 16)].CopyTo(full);
        return new Addr(System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(full), System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(full[8..]));
    }

    /// <summary>Writes the 16 bytes.</summary>
    public void CopyTo(Span<byte> dst)
    {
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(dst, Hi);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(dst[8..], Lo);
    }

    /// <summary>The 16 bytes.</summary>
    public byte[] ToArray()
    {
        var b = new byte[16];
        CopyTo(b);
        return b;
    }

    /// <summary>The first n bits set over size bytes (prefixMask).</summary>
    internal static Addr PrefixMask(int n, int size)
    {
        Span<byte> m = stackalloc byte[16];
        m.Clear();
        for (int i = 0; i < size; i++)
        {
            if (n >= 8)
            {
                m[i] = 0xff;
            }
            else if (n > 0)
            {
                m[i] = (byte)(0xff << (8 - n));
            }
            n -= 8;
        }
        return FromBytes(m);
    }

    internal Addr And(Addr mask) => new(Hi & mask.Hi, Lo & mask.Lo);

    /// <summary>The IPv4 address in host order (ip4).</summary>
    internal uint Ip4() => (uint)(Hi >> 32);

    /// <summary>The address of an IPv4 address in host order (addr4).</summary>
    internal static Addr Addr4(uint v) => new((ulong)v << 32, 0);

    /// <summary>Counts the set bits of the first size bytes (popcount).</summary>
    internal int Popcount(int size)
    {
        int n = 0;
        for (int i = 0; i < size; i++)
        {
            n += BitOperations.PopCount(this[i]);
        }
        return n;
    }
}

/// <summary>A bit set of the attributes of an Element (ipset.Present).</summary>
[Flags]
public enum Present : uint
{
    HasIP = 1 << 0,
    HasIPTo = 1 << 1,
    HasCIDR = 1 << 2,
    HasPort = 1 << 3,
    HasPortTo = 1 << 4,
    HasProto = 1 << 5,
    HasIP2 = 1 << 6,
    HasIP2To = 1 << 7,
    HasCIDR2 = 1 << 8,
    HasName = 1 << 9,
    HasNameRef = 1 << 10,
    HasCadtFlags = 1 << 11,
    HasTimeout = 1 << 12,
    HasPackets = 1 << 13,
    HasBytes = 1 << 14,
    HasComment = 1 << 15,
    HasSkbMark = 1 << 16,
    HasSkbPrio = 1 << 17,
    HasSkbQueue = 1 << 18,
}

/// <summary>One element in the form of the ADD, DEL, and TEST attributes (ipset.Element).</summary>
public struct Element
{
    public Present Has;
    public Addr IP, IPTo;
    public Addr IP2, IP2To;
    public byte CIDR;
    public byte CIDR2;
    public ushort Port;
    public ushort PortTo;
    public byte Proto;
    public string Name;
    public string NameRef;
    public uint CadtFlags;
    public uint Timeout;
    public ulong Packets;
    public ulong Bytes;
    public string Comment;

    /// <summary>The mark in the upper half and the mask in the lower half.</summary>
    public ulong SkbMark;
    public uint SkbPrio;
    public ushort SkbQueue;

    internal readonly bool HasAttr(Present p) => (Has & p) != 0;
}

/// <summary>The packet information that an element stores (ipset.SkbInfo).</summary>
public record struct SkbInfo(uint Mark, uint MarkMask, uint Prio, ushort Queue);

/// <summary>The extension data of an add request (ipset.ext, struct ip_set_ext).</summary>
internal struct Ext
{
    public uint Timeout;
    public ulong Packets, Bytes;
    public string? Comment;
    public SkbInfo SkbInfo;
    public bool Target;
}

/// <summary>The kind of storage of a set type.</summary>
internal enum Kind : byte
{
    Hash,
    BitmapPort,
    ListSet,
}

/// <summary>One set type (ipset.typeSpec).</summary>
internal sealed class TypeSpec
{
    internal const ushort FeatureIP = 1 << 0;
    internal const ushort FeaturePort = 1 << 1;
    internal const ushort FeatureIP2 = 1 << 3;
    internal const ushort FeatureName = 1 << 4;
    internal const ushort FeatureNomatch = 1 << 7;
    internal const ushort FeatureDumpLast = 1 << 8;

    public string Name = "";
    public Kind Kind;
    public byte Dimension;
    public ushort Features;
    public byte RevisionMin, RevisionMax;
    public bool IPNet, HasPort, HasIP2, IP2Net, Netmask, Bitmask;

    internal static readonly TypeSpec[] Specs =
    [
        new() { Name = "hash:ip", Kind = Kind.Hash, Dimension = 1, Features = FeatureIP, RevisionMax = 6, Netmask = true, Bitmask = true },
        new() { Name = "hash:net", Kind = Kind.Hash, Dimension = 1, Features = FeatureIP | FeatureNomatch, RevisionMax = 7, IPNet = true },
        new() { Name = "hash:ip,port", Kind = Kind.Hash, Dimension = 2, Features = FeatureIP | FeaturePort, RevisionMax = 7, HasPort = true, Netmask = true, Bitmask = true },
        new() { Name = "hash:net,port", Kind = Kind.Hash, Dimension = 2, Features = FeatureIP | FeaturePort | FeatureNomatch, RevisionMax = 8, IPNet = true, HasPort = true },
        new() { Name = "hash:ip,port,ip", Kind = Kind.Hash, Dimension = 3, Features = FeatureIP | FeaturePort | FeatureIP2, RevisionMax = 6, HasPort = true, HasIP2 = true },
        new() { Name = "hash:ip,port,net", Kind = Kind.Hash, Dimension = 3, Features = FeatureIP | FeaturePort | FeatureIP2 | FeatureNomatch, RevisionMax = 8, HasPort = true, HasIP2 = true, IP2Net = true },
        new() { Name = "hash:net,net", Kind = Kind.Hash, Dimension = 2, Features = FeatureIP | FeatureIP2 | FeatureNomatch, RevisionMax = 4, IPNet = true, HasIP2 = true, IP2Net = true, Bitmask = true },
        new() { Name = "bitmap:port", Kind = Kind.BitmapPort, Dimension = 1, Features = FeaturePort, RevisionMax = 3 },
        new() { Name = "list:set", Kind = Kind.ListSet, Dimension = 1, Features = FeatureName | FeatureDumpLast, RevisionMax = 3 },
    ];

    internal static TypeSpec? Find(string name) => Array.Find(Specs, t => t.Name == name);
}

/// <summary>The fields of a packet that the set types read (ipset.Packet).</summary>
public struct Packet
{
    public byte Family;
    public Addr Src, Dst;

    /// <summary>Ports in host order; for ICMP, type in the upper byte and code in the lower.</summary>
    public ushort SrcPort, DstPort;
    public byte Proto;
    public bool PortsOK;
    public uint Len;
}

/// <summary>The options of a kernel operation (ipset.KOpt, struct ip_set_adt_opt).</summary>
public struct KOpt
{
    public byte Dim;
    public uint Flags;
    public uint CmdFlags;

    /// <summary>The timeout of an added element, or NoTimeout for the default of the set.</summary>
    public uint Timeout;
    public byte PacketsOp;
    public ulong PacketsValue;
    public byte BytesOp;
    public ulong BytesValue;

    /// <summary>Receives the packet information of the matching element.</summary>
    public SkbInfo SkbInfo;

    internal readonly uint TimeoutOr(uint def) => Timeout != Ipset.NoTimeout ? Timeout : def;
}
