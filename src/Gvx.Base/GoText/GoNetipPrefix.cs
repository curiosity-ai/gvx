// Port of more of Go's net/netip (netip.go): the Addr predicates, BitLen,
// Compare, AddrFrom bytes, Prefix with ParsePrefix, PrefixFrom, Masked, and
// Contains, with Go's error texts.

using System.Globalization;

namespace Gvx;

public static partial class GoNetip
{
    public readonly partial struct Addr : IComparable<Addr>
    {
        /// <summary>Go's == on netip.Addr.</summary>
        public static bool operator ==(Addr a, Addr b) => a.Equals(b);

        /// <summary>Go's != on netip.Addr.</summary>
        public static bool operator !=(Addr a, Addr b) => !a.Equals(b);

        /// <summary>The 128-bit form of the address; IPv4 is IPv4-mapped.</summary>
        internal UInt128 Bits128 => _ip;

        /// <summary>32 for IPv4, 128 for IPv6, 0 for the zero Addr (BitLen).</summary>
        public int BitLen => _kind switch
        {
            4 => 32,
            6 => 128,
            _ => 0,
        };

        /// <summary>The address without its zone (withoutZone).</summary>
        public Addr WithoutZone() => Is6 ? new Addr(6, _ip, "") : this;

        private uint V4Value => (uint)_ip;

        /// <summary>Reports whether the address is 0.0.0.0 or :: (IsUnspecified).</summary>
        public bool IsUnspecified => (Is4 && V4Value == 0) || (Is6 && _ip == 0);

        /// <summary>Reports whether the address is a loopback address (IsLoopback).</summary>
        public bool IsLoopback => (Is4 && V4(0) == 127) || (Is6 && _ip == 1);

        /// <summary>Reports whether the address is a multicast address (IsMulticast).</summary>
        public bool IsMulticast => (Is4 && (V4(0) & 0xf0) == 0xe0) || (Is6 && (byte)(_ip >> 120) == 0xff);

        /// <summary>Reports whether the address is in 169.254.0.0/16 or fe80::/10 (IsLinkLocalUnicast).</summary>
        public bool IsLinkLocalUnicast =>
            (Is4 && V4(0) == 169 && V4(1) == 254) || (Is6 && (ushort)(_ip >> 112 & 0xffc0) == 0xfe80);

        /// <summary>Reports whether the address is in 224.0.0.0/24 or ff02::/16 (IsLinkLocalMulticast).</summary>
        public bool IsLinkLocalMulticast =>
            (Is4 && V4(0) == 224 && V4(1) == 0 && V4(2) == 0) || (Is6 && (ushort)(_ip >> 112 & 0xff0f) == 0xff02);

        /// <summary>Reports whether the address is in ffx1::/16 (IsInterfaceLocalMulticast).</summary>
        public bool IsInterfaceLocalMulticast => Is6 && (ushort)(_ip >> 112 & 0xff0f) == 0xff01;

        /// <summary>Reports whether the address is RFC 1918 or RFC 4193 private (IsPrivate).</summary>
        public bool IsPrivate => Is4
            ? V4(0) == 10 || (V4(0) == 172 && (V4(1) & 0xf0) == 16) || (V4(0) == 192 && V4(1) == 168)
            : Is6 && (byte)(_ip >> 120 & 0xfe) == 0xfc;

        /// <summary>Reports whether the address is a global unicast address (IsGlobalUnicast).</summary>
        public bool IsGlobalUnicast
        {
            get
            {
                if (!IsValid)
                {
                    return false;
                }
                if (Is4 && (V4Value == 0xffffffff))
                {
                    return false;
                }
                return !IsUnspecified && !IsLoopback && !IsMulticast && !IsLinkLocalUnicast;
            }
        }

        /// <summary>The four bytes of an IPv4 or IPv4-mapped address (As4). Throws for others, as Go panics.</summary>
        public byte[] As4()
        {
            if (Is4 || Is4In6)
            {
                return [V4(0), V4(1), V4(2), V4(3)];
            }
            throw new InvalidOperationException(_kind == 0 ? "As4 called on IP zero value" : "As4 called on IPv6 address");
        }

        /// <summary>The sixteen bytes of the address in IPv6 form (As16).</summary>
        public byte[] As16()
        {
            byte[] b = new byte[16];
            for (int i = 0; i < 16; i++)
            {
                b[15 - i] = (byte)(_ip >> (8 * i));
            }
            return b;
        }

        /// <summary>Orders by BitLen, then value, then zone (Compare).</summary>
        public int CompareTo(Addr other)
        {
            int c = BitLen.CompareTo(other.BitLen);
            if (c != 0)
            {
                return c;
            }
            c = _ip.CompareTo(other._ip);
            if (c != 0)
            {
                return c;
            }
            if (Is6)
            {
                return string.CompareOrdinal(Zone, other.Zone) switch
                {
                    < 0 => -1,
                    > 0 => 1,
                    _ => 0,
                };
            }
            return 0;
        }

        /// <summary>Reports whether the address sorts before other (Less).</summary>
        public bool Less(Addr other) => CompareTo(other) < 0;

        /// <summary>The address with the low bits after the first bits cleared. Invalid bits give the zero Addr.</summary>
        internal Addr MaskTo(int bits)
        {
            int full = _kind == 4 ? bits + 96 : bits;
            UInt128 mask = full == 0 ? UInt128.Zero : UInt128.MaxValue << (128 - full);
            return new Addr(_kind, _ip & mask, "");
        }
    }

    /// <summary>An IP prefix (netip.Prefix). The zero value is invalid.</summary>
    public readonly record struct Prefix
    {
        private readonly Addr _addr;

        // Bits plus one, so the zero value means invalid (-1 bits).
        private readonly short _bitsPlusOne;

        private Prefix(Addr addr, int bits)
        {
            _addr = addr;
            _bitsPlusOne = (short)(bits + 1);
        }

        /// <summary>The prefix's address (Addr).</summary>
        public Addr Addr => _addr;

        /// <summary>The prefix length, or -1 if invalid (Bits).</summary>
        public int Bits => _bitsPlusOne - 1;

        /// <summary>Reports whether the prefix is valid (IsValid).</summary>
        public bool IsValid => _bitsPlusOne > 0;

        /// <summary>Builds a prefix; a bit count out of range gives an invalid prefix with the address kept (PrefixFrom).</summary>
        public static Prefix From(Addr ip, int bits)
        {
            if (bits < 0 || bits > ip.BitLen)
            {
                bits = -1;
            }
            return new Prefix(ip.WithoutZone(), bits);
        }

        /// <summary>The prefix with its host bits cleared; an invalid prefix gives the zero Prefix (Masked).</summary>
        public Prefix Masked() => IsValid ? new Prefix(_addr.MaskTo(Bits), Bits) : default;

        /// <summary>Reports whether ip is in the prefix (Contains). Zoned addresses never match.</summary>
        public bool Contains(Addr ip)
        {
            if (!IsValid || ip.Zone.Length != 0)
            {
                return false;
            }
            int f1 = _addr.BitLen, f2 = ip.BitLen;
            if (f1 == 0 || f2 == 0 || f1 != f2)
            {
                return false;
            }
            return ip.MaskTo(Bits).Bits128 == _addr.MaskTo(Bits).Bits128;
        }

        /// <summary>Reports whether p and o share any address (Overlaps).</summary>
        public bool Overlaps(Prefix o)
        {
            if (!IsValid || !o.IsValid || _addr.BitLen != o._addr.BitLen)
            {
                return false;
            }
            int min = Math.Min(Bits, o.Bits);
            return _addr.MaskTo(min).Bits128 == o._addr.MaskTo(min).Bits128;
        }

        /// <summary>Formats as "addr/bits", or "invalid Prefix" (String).</summary>
        public override string ToString() =>
            IsValid ? _addr + "/" + Bits.ToString(CultureInfo.InvariantCulture) : "invalid Prefix";
    }

    /// <summary>Builds a prefix (PrefixFrom).</summary>
    public static Prefix PrefixFrom(Addr ip, int bits) => Prefix.From(ip, bits);

    /// <summary>Parses "addr/bits" (ParsePrefix). Throws GoNetipException with Go's text.</summary>
    public static Prefix ParsePrefix(string s)
    {
        int i = s.LastIndexOf('/');
        if (i < 0)
        {
            throw PrefixError(s, "no '/'");
        }
        Addr ip;
        try
        {
            ip = ParseAddr(s[..i]);
        }
        catch (GoNetipException e)
        {
            throw PrefixError(s, e.Message);
        }
        if (ip.Is6 && ip.Zone.Length != 0)
        {
            throw PrefixError(s, "IPv6 zones cannot be present in a prefix");
        }
        string bitsStr = s[(i + 1)..];
        if (bitsStr.Length > 1 && (bitsStr[0] < '1' || bitsStr[0] > '9'))
        {
            throw PrefixError(s, "bad bits after slash: " + GoText.Quote(bitsStr));
        }
        if (bitsStr.Length == 0 || bitsStr.Length > 4 || !bitsStr.All(char.IsAsciiDigit))
        {
            if (bitsStr.Length > 0 && (bitsStr[0] == '-' || bitsStr[0] == '+'))
            {
                throw PrefixError(s, "bad bits after slash: " + GoText.Quote(bitsStr));
            }
            if (bitsStr.Length > 4 && bitsStr.All(char.IsAsciiDigit))
            {
                throw PrefixError(s, "prefix length out of range");
            }
            throw PrefixError(s, "bad bits after slash: " + GoText.Quote(bitsStr));
        }
        int bits = int.Parse(bitsStr, CultureInfo.InvariantCulture);
        if (bits > ip.BitLen)
        {
            throw PrefixError(s, "prefix length out of range");
        }
        return PrefixFrom(ip, bits);
    }

    private static GoNetipException PrefixError(string input, string msg) =>
        new($"netip.ParsePrefix({GoText.Quote(input)}): {msg}");
}
