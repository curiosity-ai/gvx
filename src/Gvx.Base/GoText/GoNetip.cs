// Port of the parsers and formatters of Go's net/netip (netip.go):
// ParseAddr, ParseAddrPort, Addr.Unmap, and the String methods, with Go's
// error texts.

using System.Text;

namespace Gvx;

/// <summary>A net/netip parse error. The message is Go's error text.</summary>
public sealed class GoNetipException(string message) : FormatException(message);

/// <summary>Go's net/netip address types and parsers.</summary>
public static partial class GoNetip
{
    /// <summary>An IP address with an optional IPv6 zone (netip.Addr).</summary>
    public readonly partial struct Addr : IEquatable<Addr>
    {
        // 0 is the invalid zero Addr, 4 an IPv4 address, 6 an IPv6 address.
        private readonly byte _kind;
        private readonly UInt128 _ip;
        private readonly string _zone;

        private Addr(byte kind, UInt128 ip, string zone)
        {
            _kind = kind;
            _ip = ip;
            _zone = zone;
        }

        /// <summary>An IPv4 address from its four bytes (AddrFrom4).</summary>
        public static Addr From4(ReadOnlySpan<byte> b) =>
            new(4, ((UInt128)0xffff << 32) | ((uint)b[0] << 24 | (uint)b[1] << 16 | (uint)b[2] << 8 | b[3]), "");

        /// <summary>An IPv6 address from its sixteen bytes (AddrFrom16).</summary>
        public static Addr From16(ReadOnlySpan<byte> b)
        {
            UInt128 v = 0;
            for (int i = 0; i < 16; i++)
            {
                v = (v << 8) | b[i];
            }
            return new Addr(6, v, "");
        }

        /// <summary>Reports whether the address is not the zero Addr (IsValid).</summary>
        public bool IsValid => _kind != 0;

        /// <summary>Reports whether the address is IPv4 (Is4).</summary>
        public bool Is4 => _kind == 4;

        /// <summary>Reports whether the address is IPv6 (Is6).</summary>
        public bool Is6 => _kind == 6;

        /// <summary>Reports whether the address is an IPv4-mapped IPv6 address (Is4In6).</summary>
        public bool Is4In6 => Is6 && (_ip >> 32) == 0xffff;

        /// <summary>The IPv6 zone, or "" (Zone).</summary>
        public string Zone => _zone ?? "";

        /// <summary>Drops an IPv4-mapped IPv6 prefix and the zone with it (Unmap).</summary>
        public Addr Unmap() => Is4In6 ? new Addr(4, _ip, "") : this;

        /// <summary>Returns the address with zone; IPv4 addresses ignore it (WithZone).</summary>
        public Addr WithZone(string zone) => Is6 ? new Addr(6, _ip, zone) : this;

        /// <summary>The address bytes: 4 for IPv4, 16 for IPv6 (AsSlice).</summary>
        public byte[] AsSlice()
        {
            byte[] b = new byte[_kind == 4 ? 4 : _kind == 6 ? 16 : 0];
            for (int i = 0; i < b.Length; i++)
            {
                b[b.Length - 1 - i] = (byte)(_ip >> (8 * i));
            }
            return b;
        }

        private byte V4(int i) => (byte)(_ip >> (8 * (3 - i)));

        private ushort V6U16(int i) => (ushort)(_ip >> (16 * (7 - i)));

        /// <summary>Formats the address as Go does (String).</summary>
        public override string ToString()
        {
            if (!IsValid)
            {
                return "invalid IP";
            }
            var sb = new StringBuilder();
            AppendTo(sb);
            return sb.ToString();
        }

        internal void AppendTo(StringBuilder sb)
        {
            if (_kind == 4)
            {
                AppendTo4(sb);
            }
            else if (Is4In6)
            {
                sb.Append("::ffff:");
                AppendTo4(sb);
                AppendZone(sb);
            }
            else
            {
                AppendTo6(sb);
            }
        }

        private void AppendTo4(StringBuilder sb) => sb.Append(V4(0)).Append('.').Append(V4(1)).Append('.').Append(V4(2)).Append('.').Append(V4(3));

        private void AppendZone(StringBuilder sb)
        {
            if (Zone.Length != 0)
            {
                sb.Append('%').Append(Zone);
            }
        }

        private void AppendTo6(StringBuilder sb)
        {
            int zeroStart = 255, zeroEnd = 255;
            for (int i = 0; i < 8; i++)
            {
                int j = i;
                while (j < 8 && V6U16(j) == 0)
                {
                    j++;
                }
                int l = j - i;
                if (l >= 2 && l > zeroEnd - zeroStart)
                {
                    zeroStart = i;
                    zeroEnd = j;
                }
            }
            for (int i = 0; i < 8; i++)
            {
                if (i == zeroStart)
                {
                    sb.Append("::");
                    i = zeroEnd;
                    if (i >= 8)
                    {
                        break;
                    }
                }
                else if (i > 0)
                {
                    sb.Append(':');
                }
                sb.Append(V6U16(i).ToString("x", System.Globalization.CultureInfo.InvariantCulture));
            }
            AppendZone(sb);
        }

        /// <inheritdoc/>
        public bool Equals(Addr other) => _kind == other._kind && _ip == other._ip && Zone == other.Zone;

        /// <inheritdoc/>
        public override bool Equals(object? obj) => obj is Addr a && Equals(a);

        /// <inheritdoc/>
        public override int GetHashCode() => HashCode.Combine(_kind, _ip, Zone);
    }

    /// <summary>An IP address and port (netip.AddrPort).</summary>
    public readonly record struct AddrPort(Addr Addr, ushort Port)
    {
        /// <summary>Formats the pair as Go does (String).</summary>
        public override string ToString()
        {
            if (!Addr.IsValid)
            {
                return "invalid AddrPort";
            }
            var sb = new StringBuilder();
            if (Addr.Is4)
            {
                Addr.AppendTo(sb);
            }
            else
            {
                sb.Append('[');
                Addr.AppendTo(sb);
                sb.Append(']');
            }
            return sb.Append(':').Append(Port).ToString();
        }
    }

    private static GoNetipException AddrError(string input, string msg, string at = "") =>
        new(at.Length != 0
            ? $"ParseAddr({GoText.Quote(input)}): {msg} (at {GoText.Quote(at)})"
            : $"ParseAddr({GoText.Quote(input)}): {msg}");

    /// <summary>Parses an IPv4, IPv6, or zoned IPv6 address (ParseAddr). Throws GoNetipException.</summary>
    public static Addr ParseAddr(string s)
    {
        foreach (char c in s)
        {
            switch (c)
            {
                case '.':
                    return ParseIPv4(s);
                case ':':
                    return ParseIPv6(s);
                case '%':
                    // An IPv6 zone without the address.
                    throw AddrError(s, "missing IPv6 address");
            }
        }
        throw AddrError(s, "unable to parse IP");
    }

    private static void ParseIPv4Fields(string input, int off, int end, Span<byte> fields)
    {
        int val = 0, pos = 0, digLen = 0;
        string s = input[off..end];
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (c >= '0' && c <= '9')
            {
                if (digLen == 1 && val == 0)
                {
                    throw AddrError(input, "IPv4 field has octet with leading zero");
                }
                val = val * 10 + (c - '0');
                digLen++;
                if (val > 255)
                {
                    throw AddrError(input, "IPv4 field has value >255");
                }
            }
            else if (c == '.')
            {
                if (i == 0 || i == s.Length - 1 || s[i - 1] == '.')
                {
                    throw AddrError(input, "IPv4 field must have at least one digit", s[i..]);
                }
                if (pos == 3)
                {
                    throw AddrError(input, "IPv4 address too long");
                }
                fields[pos++] = (byte)val;
                val = 0;
                digLen = 0;
            }
            else
            {
                throw AddrError(input, "unexpected character", s[i..]);
            }
        }
        if (pos < 3)
        {
            throw AddrError(input, "IPv4 address too short");
        }
        fields[3] = (byte)val;
    }

    private static Addr ParseIPv4(string s)
    {
        Span<byte> fields = stackalloc byte[4];
        ParseIPv4Fields(s, 0, s.Length, fields);
        return Addr.From4(fields);
    }

    private static Addr ParseIPv6(string input)
    {
        string s = input;
        string zone = "";
        int z = s.IndexOf('%');
        if (z != -1)
        {
            (s, zone) = (s[..z], s[(z + 1)..]);
            if (zone.Length == 0)
            {
                throw AddrError(input, "zone must be a non-empty string");
            }
        }
        Span<byte> ip = stackalloc byte[16];
        ip.Clear();
        int ellipsis = -1;
        if (s.Length >= 2 && s[0] == ':' && s[1] == ':')
        {
            ellipsis = 0;
            s = s[2..];
            if (s.Length == 0)
            {
                return Addr.From16(ip).WithZone(zone);
            }
        }
        int i = 0;
        while (i < 16)
        {
            int off = 0;
            uint acc = 0;
            for (; off < s.Length; off++)
            {
                char c = s[off];
                if (c >= '0' && c <= '9')
                {
                    acc = (acc << 4) + (uint)(c - '0');
                }
                else if (c >= 'a' && c <= 'f')
                {
                    acc = (acc << 4) + (uint)(c - 'a' + 10);
                }
                else if (c >= 'A' && c <= 'F')
                {
                    acc = (acc << 4) + (uint)(c - 'A' + 10);
                }
                else
                {
                    break;
                }
                if (off > 3)
                {
                    throw AddrError(input, "each group must have 4 or less digits", s);
                }
                if (acc > ushort.MaxValue)
                {
                    throw AddrError(input, "IPv6 field has value >=2^16", s);
                }
            }
            if (off == 0)
            {
                throw AddrError(input, "each colon-separated field must have at least one digit", s);
            }
            if (off < s.Length && s[off] == '.')
            {
                if (ellipsis < 0 && i != 12)
                {
                    throw AddrError(input, "embedded IPv4 address must replace the final 2 fields of the address", s);
                }
                if (i + 4 > 16)
                {
                    throw AddrError(input, "too many hex fields to fit an embedded IPv4 at the end of the address", s);
                }
                int end = input.Length;
                if (zone.Length > 0)
                {
                    end -= zone.Length + 1;
                }
                ParseIPv4Fields(input, end - s.Length, end, ip.Slice(i, 4));
                s = "";
                i += 4;
                break;
            }
            ip[i] = (byte)(acc >> 8);
            ip[i + 1] = (byte)acc;
            i += 2;
            s = s[off..];
            if (s.Length == 0)
            {
                break;
            }
            if (s[0] != ':')
            {
                throw AddrError(input, "unexpected character, want colon", s);
            }
            else if (s.Length == 1)
            {
                throw AddrError(input, "colon must be followed by more characters", s);
            }
            s = s[1..];
            if (s[0] == ':')
            {
                if (ellipsis >= 0)
                {
                    throw AddrError(input, "multiple :: in address", s);
                }
                ellipsis = i;
                s = s[1..];
                if (s.Length == 0)
                {
                    break;
                }
            }
        }
        if (s.Length != 0)
        {
            throw AddrError(input, "trailing garbage after address", s);
        }
        if (i < 16)
        {
            if (ellipsis < 0)
            {
                throw AddrError(input, "address string too short");
            }
            int n = 16 - i;
            for (int j = i - 1; j >= ellipsis; j--)
            {
                ip[j + n] = ip[j];
            }
            ip.Slice(ellipsis, n).Clear();
        }
        else if (ellipsis >= 0)
        {
            throw AddrError(input, "the :: must expand to at least one field of zeros");
        }
        return Addr.From16(ip).WithZone(zone);
    }

    /// <summary>Parses "ip:port" or "[ipv6]:port" without name resolution (ParseAddrPort). Throws GoNetipException.</summary>
    public static AddrPort ParseAddrPort(string s)
    {
        int colon = s.LastIndexOf(':');
        if (colon == -1)
        {
            throw new GoNetipException("not an ip:port");
        }
        string ip = s[..colon];
        string port = s[(colon + 1)..];
        if (ip.Length == 0)
        {
            throw new GoNetipException("no IP");
        }
        if (port.Length == 0)
        {
            throw new GoNetipException("no port");
        }
        bool v6 = false;
        if (ip[0] == '[')
        {
            if (ip.Length < 2 || ip[^1] != ']')
            {
                throw new GoNetipException("missing ]");
            }
            ip = ip[1..^1];
            v6 = true;
        }
        if (!TryParsePort(port, out ushort port16))
        {
            throw new GoNetipException($"invalid port {GoText.Quote(port)} parsing {GoText.Quote(s)}");
        }
        Addr a = ParseAddr(ip);
        if (v6 && a.Is4)
        {
            throw new GoNetipException($"invalid ip:port {GoText.Quote(s)}, square brackets can only be used with IPv6 addresses");
        }
        if (!v6 && a.Is6)
        {
            throw new GoNetipException($"invalid ip:port {GoText.Quote(s)}, IPv6 addresses must be surrounded by square brackets");
        }
        return new AddrPort(a, port16);
    }

    // strconv.ParseUint(port, 10, 16): decimal digits only, at most 65535.
    private static bool TryParsePort(string port, out ushort v)
    {
        v = 0;
        uint acc = 0;
        foreach (char c in port)
        {
            if (c < '0' || c > '9')
            {
                return false;
            }
            acc = acc * 10 + (uint)(c - '0');
            if (acc > ushort.MaxValue)
            {
                return false;
            }
        }
        v = (ushort)acc;
        return port.Length != 0;
    }
}
