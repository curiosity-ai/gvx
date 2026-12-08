// Port of the parts of Go's net/netip Addr and of net.SplitHostPort and
// net.JoinHostPort that host configuration code uses (Go: net/netip/netip.go
// and net/ipsock.go).

using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace Gvx;

/// <summary>A netip.Addr: an IPv4 or IPv6 address, the latter with an optional zone.</summary>
public readonly struct NetipAddr : IEquatable<NetipAddr>
{
    private readonly ulong _hi;
    private readonly ulong _lo;

    // 0 is the invalid zero value, 4 an IPv4 address, 6 an IPv6 address.
    private readonly byte _kind;
    private readonly string? _zone;

    private NetipAddr(ulong hi, ulong lo, byte kind, string? zone)
    {
        _hi = hi;
        _lo = lo;
        _kind = kind;
        _zone = zone;
    }

    /// <summary>netip.AddrFrom4.</summary>
    public static NetipAddr From4(ReadOnlySpan<byte> b) =>
        new(0, 0xffff00000000UL | BinaryPrimitives.ReadUInt32BigEndian(b), 4, null);

    /// <summary>netip.AddrFrom16.</summary>
    public static NetipAddr From16(ReadOnlySpan<byte> b) =>
        new(BinaryPrimitives.ReadUInt64BigEndian(b), BinaryPrimitives.ReadUInt64BigEndian(b[8..]), 6, null);

    /// <summary>Addr.IsValid: false for the zero value.</summary>
    public bool IsValid => _kind != 0;

    /// <summary>Addr.Is4.</summary>
    public bool Is4 => _kind == 4;

    /// <summary>Addr.Is6, true for IPv4-mapped IPv6 addresses too.</summary>
    public bool Is6 => _kind == 6;

    /// <summary>Addr.Is4In6.</summary>
    public bool Is4In6 => Is6 && _hi == 0 && _lo >> 32 == 0xffff;

    /// <summary>Addr.Zone.</summary>
    public string Zone => _zone ?? "";

    /// <summary>Addr.Unmap: an IPv4-mapped IPv6 address becomes IPv4.</summary>
    public NetipAddr Unmap() => Is4In6 ? new NetipAddr(_hi, _lo, 4, null) : this;

    /// <summary>Addr.WithZone; IPv4 addresses ignore the zone.</summary>
    public NetipAddr WithZone(string zone) => Is6 ? new NetipAddr(_hi, _lo, 6, zone.Length == 0 ? null : zone) : this;

    /// <summary>Addr.IsLoopback.</summary>
    public bool IsLoopback
    {
        get
        {
            NetipAddr ip = Is4In6 ? Unmap() : this;
            if (ip.Is4)
            {
                return (byte)(ip._lo >> 24) == 127;
            }
            return ip.Is6 && ip._hi == 0 && ip._lo == 1;
        }
    }

    /// <summary>Writes the 16-byte form (IPv4 as IPv4-mapped IPv6).</summary>
    public void As16(Span<byte> b)
    {
        BinaryPrimitives.WriteUInt64BigEndian(b, _hi);
        BinaryPrimitives.WriteUInt64BigEndian(b[8..], _lo);
    }

    /// <summary>Writes the 4-byte form of an IPv4 or IPv4-mapped address.</summary>
    public void As4(Span<byte> b) => BinaryPrimitives.WriteUInt32BigEndian(b, (uint)_lo);

    private ushort V6U16(int i) => (ushort)((i < 4 ? _hi : _lo) >> ((3 - (i & 3)) * 16));

    /// <summary>netip.ParseAddr. Go's error text is not kept; callers here replace it.</summary>
    public static bool TryParse(string s, out NetipAddr addr)
    {
        addr = default;
        for (int i = 0; i < s.Length; i++)
        {
            switch (s[i])
            {
                case '.':
                    return TryParse4(s, out addr);
                case ':':
                    return TryParse6(s, out addr);
                case '%':
                    return false;
            }
        }
        return false;
    }

    private static bool ParseIPv4Fields(ReadOnlySpan<char> s, Span<byte> fields)
    {
        int val = 0, pos = 0, digLen = 0;
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (c >= '0' && c <= '9')
            {
                if (digLen == 1 && val == 0)
                {
                    return false;
                }
                val = val * 10 + c - '0';
                digLen++;
                if (val > 255)
                {
                    return false;
                }
            }
            else if (c == '.')
            {
                if (i == 0 || i == s.Length - 1 || s[i - 1] == '.' || pos == 3)
                {
                    return false;
                }
                fields[pos++] = (byte)val;
                val = 0;
                digLen = 0;
            }
            else
            {
                return false;
            }
        }
        if (pos < 3)
        {
            return false;
        }
        fields[3] = (byte)val;
        return true;
    }

    private static bool TryParse4(string s, out NetipAddr addr)
    {
        addr = default;
        Span<byte> f = stackalloc byte[4];
        if (!ParseIPv4Fields(s, f))
        {
            return false;
        }
        addr = From4(f);
        return true;
    }

    private static bool TryParse6(string input, out NetipAddr addr)
    {
        addr = default;
        ReadOnlySpan<char> s = input;
        string zone = "";
        int pct = input.IndexOf('%');
        if (pct != -1)
        {
            zone = input[(pct + 1)..];
            s = s[..pct];
            if (zone.Length == 0)
            {
                return false;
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
                addr = From16(ip).WithZone(zone);
                return true;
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
                if (off > 3 || acc > ushort.MaxValue)
                {
                    return false;
                }
            }
            if (off == 0)
            {
                return false;
            }
            if (off < s.Length && s[off] == '.')
            {
                if ((ellipsis < 0 && i != 12) || i + 4 > 16)
                {
                    return false;
                }
                int end = input.Length;
                if (zone.Length > 0)
                {
                    end -= zone.Length + 1;
                }
                if (!ParseIPv4Fields(input.AsSpan(end - s.Length, s.Length), ip.Slice(i, 4)))
                {
                    return false;
                }
                s = default;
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
            if (s[0] != ':' || s.Length == 1)
            {
                return false;
            }
            s = s[1..];
            if (s[0] == ':')
            {
                if (ellipsis >= 0)
                {
                    return false;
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
            return false;
        }
        if (i < 16)
        {
            if (ellipsis < 0)
            {
                return false;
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
            return false;
        }
        addr = From16(ip).WithZone(zone);
        return true;
    }

    /// <summary>Addr.String.</summary>
    public override string ToString()
    {
        if (_kind == 0)
        {
            return "invalid IP";
        }
        var b = new StringBuilder(46);
        if (_kind == 4)
        {
            Append4(b);
            return b.ToString();
        }
        if (Is4In6)
        {
            b.Append("::ffff:");
            Append4(b);
        }
        else
        {
            Append6(b);
        }
        if (_zone is not null)
        {
            b.Append('%').Append(_zone);
        }
        return b.ToString();
    }

    private void Append4(StringBuilder b)
    {
        uint v = (uint)_lo;
        b.Append(CultureInfo.InvariantCulture, $"{v >> 24}.{(v >> 16) & 0xff}.{(v >> 8) & 0xff}.{v & 0xff}");
    }

    private void Append6(StringBuilder b)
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
                b.Append("::");
                i = zeroEnd;
                if (i >= 8)
                {
                    break;
                }
            }
            else if (i > 0)
            {
                b.Append(':');
            }
            b.Append(V6U16(i).ToString("x", CultureInfo.InvariantCulture));
        }
    }

    public bool Equals(NetipAddr other) =>
        _hi == other._hi && _lo == other._lo && _kind == other._kind && Zone == other.Zone;

    public override bool Equals(object? obj) => obj is NetipAddr a && Equals(a);

    public override int GetHashCode() => HashCode.Combine(_hi, _lo, _kind, Zone);

    public static bool operator ==(NetipAddr a, NetipAddr b) => a.Equals(b);

    public static bool operator !=(NetipAddr a, NetipAddr b) => !a.Equals(b);
}

/// <summary>Go's net.SplitHostPort and net.JoinHostPort.</summary>
public static class GoNet
{
    /// <summary>
    /// net.SplitHostPort. On failure returns false and the text of Go's
    /// *AddrError ("address x: missing port in address").
    /// </summary>
    public static bool SplitHostPort(string hostport, out string host, out string port, out string? err)
    {
        const string missingPort = "missing port in address";
        const string tooManyColons = "too many colons in address";
        host = port = "";
        err = null;
        int j = 0, k = 0;
        int i = hostport.LastIndexOf(':');
        if (i < 0)
        {
            return Fail(hostport, missingPort, out err);
        }
        if (hostport[0] == '[')
        {
            int end = hostport.IndexOf(']');
            if (end < 0)
            {
                return Fail(hostport, "missing ']' in address", out err);
            }
            if (end + 1 == hostport.Length)
            {
                return Fail(hostport, missingPort, out err);
            }
            if (end + 1 != i)
            {
                return Fail(hostport, hostport[end + 1] == ':' ? tooManyColons : missingPort, out err);
            }
            host = hostport[1..end];
            j = 1;
            k = end + 1;
        }
        else
        {
            host = hostport[..i];
            if (host.Contains(':'))
            {
                host = "";
                return Fail(hostport, tooManyColons, out err);
            }
        }
        if (hostport.AsSpan(j).Contains('['))
        {
            host = "";
            return Fail(hostport, "unexpected '[' in address", out err);
        }
        if (hostport.AsSpan(k).Contains(']'))
        {
            host = "";
            return Fail(hostport, "unexpected ']' in address", out err);
        }
        port = hostport[(i + 1)..];
        return true;
    }

    private static bool Fail(string addr, string why, out string err)
    {
        err = addr.Length != 0 ? "address " + addr + ": " + why : why;
        return false;
    }

    /// <summary>net.JoinHostPort.</summary>
    public static string JoinHostPort(string host, string port) =>
        host.Contains(':') ? "[" + host + "]:" + port : host + ":" + port;
}
