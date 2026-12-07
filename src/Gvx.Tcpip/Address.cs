// Port of the address types in pkg/tcpip/tcpip.go: Address, AddressMask,
// Subnet, AddressWithPrefix, ProtocolAddress, LinkAddress, FullAddress.
//
// Address and AddressMask keep Go's layout: 16 inline bytes plus a length,
// with bytes past the length always zero. They never allocate.

using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Gvx.Errors;

namespace Gvx.Tcpip;

/// <summary>Sixteen inline bytes (Go [16]byte).</summary>
[InlineArray(16)]
public struct Array16
{
    private byte _e0;
}

/// <summary>Four inline bytes (Go [4]byte).</summary>
[InlineArray(4)]
public struct Array4
{
    private byte _e0;
}

/// <summary>
/// The address of a network node: 4 bytes (IPv4), 16 bytes (IPv6), or empty.
/// An immutable value type; equality compares length and bytes.
/// </summary>
public readonly struct Address : IEquatable<Address>
{
    internal const int IPv4AddressSize = 4;
    internal const int IPv6AddressSize = 16;

    private readonly Array16 _addr;
    private readonly int _length;

    private Address(ReadOnlySpan<byte> b)
    {
        b.CopyTo(_addr);
        _length = b.Length;
    }

    internal Address(in Array16 addr, int length)
    {
        _addr = addr;
        _length = length;
    }

    /// <summary>AddrFrom4: converts a 4-byte address. Throws if addr is not 4 bytes long.</summary>
    public static Address AddrFrom4(ReadOnlySpan<byte> addr) => AddrFrom4Slice(addr);

    /// <summary>AddrFrom4Slice: converts addr. Throws (Go panics) if len(addr) != 4.</summary>
    public static Address AddrFrom4Slice(ReadOnlySpan<byte> addr)
    {
        if (addr.Length != IPv4AddressSize)
        {
            ThrowBadLength(addr);
        }
        return new Address(addr);
    }

    /// <summary>AddrFrom4 from four octets.</summary>
    public static Address AddrFrom4(byte a, byte b, byte c, byte d)
    {
        Array16 x = default;
        x[0] = a;
        x[1] = b;
        x[2] = c;
        x[3] = d;
        return new Address(x, IPv4AddressSize);
    }

    /// <summary>AddrFrom16: converts a 16-byte address. Throws if addr is not 16 bytes long.</summary>
    public static Address AddrFrom16(ReadOnlySpan<byte> addr) => AddrFrom16Slice(addr);

    /// <summary>AddrFrom16Slice: converts addr. Throws (Go panics) if len(addr) != 16.</summary>
    public static Address AddrFrom16Slice(ReadOnlySpan<byte> addr)
    {
        if (addr.Length != IPv6AddressSize)
        {
            ThrowBadLength(addr);
        }
        return new Address(addr);
    }

    /// <summary>AddrFromSlice: converts addr, or returns the zero Address if len(addr) is not 4 or 16.</summary>
    public static Address AddrFromSlice(ReadOnlySpan<byte> addr) => addr.Length switch
    {
        IPv4AddressSize or IPv6AddressSize => new Address(addr),
        _ => default,
    };

    /// <summary>FullPrefix: the address with a prefix that represents a point subnet.</summary>
    public static AddressWithPrefix FullPrefix(Address a) => PrefixFrom(a, a.BitLen());

    /// <summary>PrefixFrom: an AddressWithPrefix with the given address and prefix length.</summary>
    public static AddressWithPrefix PrefixFrom(Address a, int prefixLen) => new(a, prefixLen);

    /// <summary>Returns a as 4 bytes. Throws (Go panics) if the length is not 4.</summary>
    public Array4 As4()
    {
        if (_length != IPv4AddressSize)
        {
            ThrowBadLength(_addr);
        }
        Array4 r = default;
        ((ReadOnlySpan<byte>)_addr)[..4].CopyTo(r);
        return r;
    }

    /// <summary>Returns a as 16 bytes. Throws (Go panics) if the length is not 16.</summary>
    public Array16 As16()
    {
        if (_length != IPv6AddressSize)
        {
            ThrowBadLength(_addr);
        }
        return _addr;
    }

    /// <summary>A view of the address bytes. The span aliases this value.</summary>
    [UnscopedRef]
    public ReadOnlySpan<byte> AsSlice() => ((ReadOnlySpan<byte>)_addr)[.._length];

    /// <summary>The length of a in bits.</summary>
    public int BitLen() => _length * 8;

    /// <summary>The length of a in bytes.</summary>
    public int Len() => _length;

    /// <summary>The address with a prefix that represents a point subnet.</summary>
    public AddressWithPrefix WithPrefix() => new(this, BitLen());

    /// <summary>Reports whether every address byte is zero.</summary>
    public bool Unspecified()
    {
        ReadOnlySpan<byte> s = _addr;
        return (MemoryMarshal.Read<ulong>(s) | MemoryMarshal.Read<ulong>(s[8..])) == 0;
    }

    /// <summary>Reports whether a and other are equal.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool Equal(Address other)
    {
        ReadOnlySpan<byte> x = _addr;
        ReadOnlySpan<byte> y = other._addr;
        return _length == other._length
            && ((MemoryMarshal.Read<ulong>(x) ^ MemoryMarshal.Read<ulong>(y)) | (MemoryMarshal.Read<ulong>(x[8..]) ^ MemoryMarshal.Read<ulong>(y[8..]))) == 0;
    }

    /// <summary>The matching prefix length in bits. Throws (Go panics) if the lengths differ.</summary>
    public byte MatchingPrefix(Address b)
    {
        if (_length != b._length)
        {
            ThrowLengthMismatch(this, b);
        }
        byte prefix = 0;
        for (int i = 0; i < _length; i++)
        {
            byte x = _addr[i], y = b._addr[i];
            if (x == y)
            {
                prefix += 8;
                continue;
            }
            prefix += (byte)BitOperations.LeadingZeroCount((uint)(byte)(x ^ y) << 24);
            break;
        }
        return prefix;
    }

    /// <summary>
    /// To4: converts an IPv4-mapped IPv6 address to IPv4. Returns a unchanged
    /// if it is IPv4, and the zero Address otherwise.
    /// </summary>
    public Address To4()
    {
        if (_length == IPv4AddressSize)
        {
            return this;
        }
        ReadOnlySpan<byte> s = _addr;
        if (_length == IPv6AddressSize && MemoryMarshal.Read<ulong>(s) == 0 && BinaryPrimitives.ReadUInt32BigEndian(s[8..]) == 0xffff)
        {
            return new Address(s[12..16]);
        }
        return default;
    }

    /// <summary>Formats like Go: dotted quad, RFC 5952 IPv6, or lowercase hex for other lengths.</summary>
    public override string ToString()
    {
        switch (_length)
        {
            case IPv4AddressSize:
                return FormatIPv4(_addr[0], _addr[1], _addr[2], _addr[3]);
            case IPv6AddressSize:
            {
                Span<char> buf = stackalloc char[40];
                return new string(buf[..FormatIPv6(buf)]);
            }
            default:
                return Convert.ToHexStringLower(((ReadOnlySpan<byte>)_addr)[.._length]);
        }
    }

    private static string FormatIPv4(byte a, byte b, byte c, byte d)
    {
        Span<char> buf = stackalloc char[15];
        int n = 0;
        n += Dec(buf[n..], a);
        buf[n++] = '.';
        n += Dec(buf[n..], b);
        buf[n++] = '.';
        n += Dec(buf[n..], c);
        buf[n++] = '.';
        n += Dec(buf[n..], d);
        return new string(buf[..n]);
    }

    private static int Dec(Span<char> buf, byte v)
    {
        if (v >= 100)
        {
            buf[0] = (char)('0' + v / 100);
            buf[1] = (char)('0' + v / 10 % 10);
            buf[2] = (char)('0' + v % 10);
            return 3;
        }
        if (v >= 10)
        {
            buf[0] = (char)('0' + v / 10);
            buf[1] = (char)('0' + v % 10);
            return 2;
        }
        buf[0] = (char)('0' + v);
        return 1;
    }

    /// <summary>Port of the 16-byte case of Address.String; returns the character count.</summary>
    private int FormatIPv6(Span<char> b)
    {
        ReadOnlySpan<byte> a = _addr;
        int start = -1, end = -1;
        for (int i = 0; i < 16; i += 2)
        {
            int j = i;
            while (j < 16 && a[j] == 0 && a[j + 1] == 0)
            {
                j += 2;
            }
            if (j > i + 2 && j - i > end - start)
            {
                start = i;
                end = j;
            }
        }
        int n = 0;
        for (int i = 0; i < 16; i += 2)
        {
            if (i == start)
            {
                b[n++] = ':';
                b[n++] = ':';
                i = end;
                if (end >= 16)
                {
                    break;
                }
            }
            else if (i > 0)
            {
                b[n++] = ':';
            }
            int v = a[i] << 8 | a[i + 1];
            if (v == 0)
            {
                b[n++] = '0';
            }
            else
            {
                for (int k = 3; k >= 0; k--)
                {
                    int d = v >> (k * 4);
                    if (d != 0)
                    {
                        b[n++] = "0123456789abcdef"[d & 0xf];
                    }
                }
            }
        }
        return n;
    }

    public bool Equals(Address other) => Equal(other);

    public override bool Equals(object? obj) => obj is Address a && Equal(a);

    public override int GetHashCode()
    {
        ReadOnlySpan<byte> s = _addr;
        return HashCode.Combine(MemoryMarshal.Read<ulong>(s), MemoryMarshal.Read<ulong>(s[8..]), _length);
    }

    public static bool operator ==(Address a, Address b) => a.Equal(b);

    public static bool operator !=(Address a, Address b) => !a.Equal(b);

    internal byte this[int i] => _addr[i];

    internal Array16 Raw => _addr;

    /// <summary>Formats bytes like Go's %v of a byte slice: "[1 2 3]".</summary>
    internal static string FormatV(ReadOnlySpan<byte> b)
    {
        var sb = new StringBuilder("[");
        for (int i = 0; i < b.Length; i++)
        {
            if (i > 0)
            {
                sb.Append(' ');
            }
            sb.Append(b[i].ToString(CultureInfo.InvariantCulture));
        }
        return sb.Append(']').ToString();
    }

    [DoesNotReturn]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowBadLength(ReadOnlySpan<byte> addr) =>
        throw new ArgumentException($"bad address length for address {FormatV(addr)}");

    [DoesNotReturn]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowLengthMismatch(Address a, Address b) =>
        throw new InvalidOperationException($"addresses {a} and {b} do not have the same length");
}

/// <summary>A bitmask for an address (tcpip.AddressMask).</summary>
public readonly struct AddressMask : IEquatable<AddressMask>
{
    private readonly Array16 _mask;
    private readonly int _length;

    internal AddressMask(in Array16 mask, int length)
    {
        _mask = mask;
        _length = length;
    }

    /// <summary>MaskFrom: a mask from the bytes of a Go string. Bytes past 16 are dropped; the length is kept.</summary>
    public static AddressMask MaskFrom(ReadOnlySpan<byte> str) => MaskFromBytes(str);

    /// <summary>MaskFromBytes: a mask from bs. Bytes past 16 are dropped; the length is kept, as in Go.</summary>
    public static AddressMask MaskFromBytes(ReadOnlySpan<byte> bs)
    {
        Array16 m = default;
        bs[..Math.Min(bs.Length, 16)].CopyTo(m);
        return new AddressMask(m, bs.Length);
    }

    /// <summary>Formats all 16 mask bytes as lowercase hex, as Go's %x of the array does.</summary>
    public override string ToString() => Convert.ToHexStringLower((ReadOnlySpan<byte>)_mask);

    /// <summary>A view of the mask bytes.</summary>
    [UnscopedRef]
    public ReadOnlySpan<byte> AsSlice() => ((ReadOnlySpan<byte>)_mask)[.._length];

    /// <summary>The length of the mask in bits.</summary>
    public int BitLen() => _length * 8;

    /// <summary>The length of the mask in bytes.</summary>
    public int Len() => _length;

    /// <summary>The number of bits before the first host bit, summed byte by byte as Go does.</summary>
    public int Prefix()
    {
        int p = 0;
        foreach (byte b in ((ReadOnlySpan<byte>)_mask)[.._length])
        {
            p += BitOperations.LeadingZeroCount((uint)(byte)~b << 24 | 0xffffffu) ;
        }
        return p;
    }

    public bool Equal(AddressMask other) => _length == other._length && ((ReadOnlySpan<byte>)_mask).SequenceEqual(other._mask);

    public bool Equals(AddressMask other) => Equal(other);

    public override bool Equals(object? obj) => obj is AddressMask m && Equal(m);

    public override int GetHashCode()
    {
        ReadOnlySpan<byte> s = _mask;
        return HashCode.Combine(MemoryMarshal.Read<ulong>(s), MemoryMarshal.Read<ulong>(s[8..]), _length);
    }

    public static bool operator ==(AddressMask a, AddressMask b) => a.Equal(b);

    public static bool operator !=(AddressMask a, AddressMask b) => !a.Equal(b);

    internal byte this[int i] => _mask[i];
}

/// <summary>A subnet defined by its address and mask (tcpip.Subnet).</summary>
public readonly struct Subnet : IEquatable<Subnet>
{
    /// <summary>errSubnetLengthMismatch.</summary>
    public static readonly GoError ErrSubnetLengthMismatch = new("subnet length of address and mask differ");

    /// <summary>errSubnetAddressMasked.</summary>
    public static readonly GoError ErrSubnetAddressMasked = new("subnet address has bits set outside the mask");

    private readonly Address _address;
    private readonly AddressMask _mask;

    private Subnet(Address a, AddressMask m)
    {
        _address = a;
        _mask = m;
    }

    /// <summary>NewSubnet: checks that a and m have the same length and that a has no bits outside m.</summary>
    public static GoError? NewSubnet(Address a, AddressMask m, out Subnet subnet)
    {
        subnet = default;
        if (a.Len() != m.Len())
        {
            return ErrSubnetLengthMismatch;
        }
        for (int i = 0; i < a.Len(); i++)
        {
            if ((a[i] & ~m[i] & 0xff) != 0)
            {
                return ErrSubnetAddressMasked;
            }
        }
        subnet = new Subnet(a, m);
        return null;
    }

    /// <summary>NewSubnet that throws (Go panics) on error, for package-level initializers.</summary>
    internal static Subnet MustNew(Address a, AddressMask m)
    {
        GoError? err = NewSubnet(a, m, out Subnet s);
        return err is null ? s : throw new InvalidOperationException(err.Message);
    }

    public override string ToString() => $"{_address}/{Prefix().ToString(CultureInfo.InvariantCulture)}";

    /// <summary>Reports whether a has the subnet's length and matches its address under the mask.</summary>
    public bool Contains(Address a)
    {
        if (a.Len() != _address.Len())
        {
            return false;
        }
        for (int i = 0; i < a.Len(); i++)
        {
            if ((a[i] & _mask[i]) != _address[i])
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>The subnet ID.</summary>
    public Address ID() => _address;

    /// <summary>The number of network (ones) and host (zeros) bits in the mask.</summary>
    public (int Ones, int Zeros) Bits()
    {
        int ones = _mask.Prefix();
        return (ones, _mask.BitLen() - ones);
    }

    /// <summary>The number of bits before the first host bit.</summary>
    public int Prefix() => _mask.Prefix();

    /// <summary>The subnet mask.</summary>
    public AddressMask Mask() => _mask;

    /// <summary>The subnet's broadcast address.</summary>
    public Address Broadcast()
    {
        Array16 a = _address.Raw;
        for (int i = 0; i < _address.Len(); i++)
        {
            a[i] |= (byte)~_mask[i];
        }
        return new Address(a, _address.Len());
    }

    /// <summary>Reports whether address is the broadcast address of an IPv4 subnet shorter than /31.</summary>
    public bool IsBroadcast(Address address)
    {
        if (address.Len() != Address.IPv4AddressSize)
        {
            return false;
        }
        return Prefix() <= 30 && Broadcast() == address;
    }

    public bool Equal(Subnet o) => _address == o._address && _mask == o._mask;

    public bool Equals(Subnet other) => Equal(other);

    public override bool Equals(object? obj) => obj is Subnet s && Equal(s);

    public override int GetHashCode() => HashCode.Combine(_address, _mask);

    public static bool operator ==(Subnet a, Subnet b) => a.Equal(b);

    public static bool operator !=(Subnet a, Subnet b) => !a.Equal(b);
}

/// <summary>An address and a prefix length (tcpip.AddressWithPrefix).</summary>
public struct AddressWithPrefix : IEquatable<AddressWithPrefix>
{
    /// <summary>The network address.</summary>
    public Address Address;

    /// <summary>The subnet prefix length.</summary>
    public int PrefixLen;

    public AddressWithPrefix(Address address, int prefixLen)
    {
        Address = address;
        PrefixLen = prefixLen;
    }

    public override readonly string ToString() => $"{Address}/{PrefixLen.ToString(CultureInfo.InvariantCulture)}";

    /// <summary>Converts to a subnet: the address masked by the prefix.</summary>
    public readonly Subnet Subnet()
    {
        int addrLen = Address.Len();
        if (PrefixLen <= 0)
        {
            return global::Gvx.Tcpip.Subnet.MustNew(new Address(default, addrLen), new AddressMask(default, addrLen));
        }
        if (PrefixLen >= addrLen * 8)
        {
            Array16 full = default;
            for (int i = 0; i < addrLen; i++)
            {
                full[i] = 0xff;
            }
            return global::Gvx.Tcpip.Subnet.MustNew(Address, new AddressMask(full, addrLen));
        }
        Array16 sa = default, sm = default;
        uint n = (uint)PrefixLen;
        for (int i = 0; i < addrLen; i++)
        {
            if (n >= 8)
            {
                sa[i] = Address[i];
                sm[i] = 0xff;
                n -= 8;
                continue;
            }
            sm[i] = (byte)~(0xff >> (int)n);
            sa[i] = (byte)(Address[i] & sm[i]);
            n = 0;
        }
        GoError? err = global::Gvx.Tcpip.Subnet.NewSubnet(new Address(sa, addrLen), new AddressMask(sm, addrLen), out Subnet s);
        return err is null ? s : throw new InvalidOperationException("invalid subnet: " + err.Message);
    }

    public readonly bool Equals(AddressWithPrefix other) => Address == other.Address && PrefixLen == other.PrefixLen;

    public override readonly bool Equals(object? obj) => obj is AddressWithPrefix o && Equals(o);

    public override readonly int GetHashCode() => HashCode.Combine(Address, PrefixLen);

    public static bool operator ==(AddressWithPrefix a, AddressWithPrefix b) => a.Equals(b);

    public static bool operator !=(AddressWithPrefix a, AddressWithPrefix b) => !a.Equals(b);
}

/// <summary>An address and the network protocol it belongs to (tcpip.ProtocolAddress).</summary>
public struct ProtocolAddress : IEquatable<ProtocolAddress>
{
    /// <summary>The protocol of the address.</summary>
    public NetworkProtocolNumber Protocol;

    /// <summary>The address and prefix.</summary>
    public AddressWithPrefix AddressWithPrefix;

    public readonly bool Equals(ProtocolAddress other) => Protocol == other.Protocol && AddressWithPrefix == other.AddressWithPrefix;

    public override readonly bool Equals(object? obj) => obj is ProtocolAddress o && Equals(o);

    public override readonly int GetHashCode() => HashCode.Combine(Protocol, AddressWithPrefix);

    public static bool operator ==(ProtocolAddress a, ProtocolAddress b) => a.Equals(b);

    public static bool operator !=(ProtocolAddress a, ProtocolAddress b) => !a.Equals(b);
}

/// <summary>
/// A link layer address (tcpip.LinkAddress, a Go string). Holds at most 16
/// bytes inline; MAC addresses use 6.
/// </summary>
public readonly struct LinkAddress : IEquatable<LinkAddress>
{
    /// <summary>The maximum length this port stores. Go strings are unbounded; see docs/port/divergences.md.</summary>
    public const int MaxLength = 16;

    private readonly Array16 _b;
    private readonly int _length;

    /// <summary>Copies b. Throws if b is longer than MaxLength.</summary>
    public LinkAddress(ReadOnlySpan<byte> b)
    {
        if (b.Length > MaxLength)
        {
            ThrowTooLong(b.Length);
        }
        b.CopyTo(_b);
        _length = b.Length;
    }

    /// <summary>The address bytes.</summary>
    [UnscopedRef]
    public ReadOnlySpan<byte> AsSpan() => ((ReadOnlySpan<byte>)_b)[.._length];

    /// <summary>len(a).</summary>
    public int Length => _length;

    public byte this[int i] => (uint)i < (uint)_length ? _b[i] : throw new IndexOutOfRangeException();

    /// <summary>Formats a 6-byte address as "aa:bb:cc:dd:ee:ff" and others as lowercase hex.</summary>
    public override string ToString()
    {
        if (_length != 6)
        {
            return Convert.ToHexStringLower(AsSpan());
        }
        Span<char> buf = stackalloc char[17];
        for (int i = 0; i < 6; i++)
        {
            byte v = _b[i];
            buf[i * 3] = "0123456789abcdef"[v >> 4];
            buf[i * 3 + 1] = "0123456789abcdef"[v & 0xf];
            if (i < 5)
            {
                buf[i * 3 + 2] = ':';
            }
        }
        return new string(buf);
    }

    /// <summary>ParseMACAddress: parses a MAC address with ':' or '-' separators.</summary>
    public static GoError? ParseMACAddress(string s, out LinkAddress addr)
    {
        addr = default;
        string[] parts = s.Split([':', '-'], StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 6)
        {
            return new GoError($"inconsistent parts: {s}");
        }
        Span<byte> b = stackalloc byte[6];
        for (int i = 0; i < parts.Length; i++)
        {
            if (!TryParseHexByte(parts[i], out b[i]))
            {
                return new GoError($"invalid hex digits: {s}");
            }
        }
        addr = new LinkAddress(b);
        return null;
    }

    /// <summary>strconv.ParseUint(part, 16, 8): hex digits only, value at most 255.</summary>
    private static bool TryParseHexByte(string part, out byte v)
    {
        v = 0;
        if (part.Length == 0)
        {
            return false;
        }
        uint acc = 0;
        foreach (char c in part)
        {
            int d = c switch
            {
                >= '0' and <= '9' => c - '0',
                >= 'a' and <= 'f' => c - 'a' + 10,
                >= 'A' and <= 'F' => c - 'A' + 10,
                _ => -1,
            };
            if (d < 0)
            {
                return false;
            }
            acc = acc * 16 + (uint)d;
            if (acc > 0xff)
            {
                return false;
            }
        }
        v = (byte)acc;
        return true;
    }

    /// <summary>GetRandMacAddr: a random unicast, locally administered MAC address.</summary>
    public static LinkAddress GetRandMacAddr()
    {
        Span<byte> mac = stackalloc byte[6];
        RandomNumberGenerator.Fill(mac);
        mac[0] &= unchecked((byte)~0x1);
        mac[0] |= 0x2;
        return new LinkAddress(mac);
    }

    public bool Equals(LinkAddress other) => _length == other._length && ((ReadOnlySpan<byte>)_b).SequenceEqual(other._b);

    public override bool Equals(object? obj) => obj is LinkAddress l && Equals(l);

    public override int GetHashCode()
    {
        ReadOnlySpan<byte> s = _b;
        return HashCode.Combine(MemoryMarshal.Read<ulong>(s), MemoryMarshal.Read<ulong>(s[8..]), _length);
    }

    public static bool operator ==(LinkAddress a, LinkAddress b) => a.Equals(b);

    public static bool operator !=(LinkAddress a, LinkAddress b) => !a.Equals(b);

    [DoesNotReturn]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowTooLong(int n) =>
        throw new ArgumentException($"link address of {n} bytes exceeds the {MaxLength}-byte limit of the port");
}

/// <summary>A full transport node address (tcpip.FullAddress).</summary>
public struct FullAddress : IEquatable<FullAddress>
{
    /// <summary>The ID of the NIC this address refers to.</summary>
    public NICID NIC;

    /// <summary>The network address.</summary>
    public Address Addr;

    /// <summary>The transport port.</summary>
    public ushort Port;

    /// <summary>The link layer address.</summary>
    public LinkAddress LinkAddr;

    public readonly bool Equals(FullAddress other) => NIC == other.NIC && Addr == other.Addr && Port == other.Port && LinkAddr == other.LinkAddr;

    public override readonly bool Equals(object? obj) => obj is FullAddress o && Equals(o);

    public override readonly int GetHashCode() => HashCode.Combine(NIC, Addr, Port, LinkAddr);

    public static bool operator ==(FullAddress a, FullAddress b) => a.Equals(b);

    public static bool operator !=(FullAddress a, FullAddress b) => !a.Equals(b);
}
