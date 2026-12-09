// Port of pkg/sentry/socket/netlink/genetlink/wireguard/config.go: the state
// of a device as wireguard-go reports it, its UAPI text form, and the
// attribute codecs of drivers/net/wireguard/netlink.c.

using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using SysErr = Gvx.Syserr.Error;

namespace Gvx.Sentry.Socket.Netlink.Genetlink.Wireguard;

/// <summary>The state of one peer as wireguard-go reports it (Go: peerInfo).</summary>
internal sealed class PeerInfo
{
    public byte[] PublicKey = new byte[Wireguard.KeyLen];
    public byte[] PresharedKey = new byte[Wireguard.KeyLen];
    public GoNetip.AddrPort Endpoint;
    public ushort Keepalive;
    public long HandshakeSec;
    public long HandshakeNsec;
    public ulong RxBytes;
    public ulong TxBytes;
    public List<GoNetip.Prefix> AllowedIPs = [];

    /// <summary>saveEndpoint: the endpoint as text, empty when unset.</summary>
    public string SaveEndpoint() => Endpoint.Addr.IsValid ? Endpoint.ToString() : "";

    /// <summary>loadEndpoint: the inverse of SaveEndpoint; unparsable text leaves the endpoint unset.</summary>
    public void LoadEndpoint(string s)
    {
        if (s.Length == 0)
        {
            return;
        }
        try
        {
            GoNetip.AddrPort ap = GoNetip.ParseAddrPort(s);
            Endpoint = new GoNetip.AddrPort(ap.Addr.Unmap(), ap.Port);
        }
        catch (GoNetipException)
        {
        }
    }

    /// <summary>saveAllowedIPs: the prefixes as text, null when there are none.</summary>
    public string[]? SaveAllowedIPs() => AllowedIPs.Count == 0 ? null : [.. AllowedIPs.Select(p => p.ToString())];

    /// <summary>loadAllowedIPs: the inverse of SaveAllowedIPs; unparsable entries are skipped.</summary>
    public void LoadAllowedIPs(string[]? ss)
    {
        if (ss is null || ss.Length == 0)
        {
            return;
        }
        AllowedIPs = new List<GoNetip.Prefix>(ss.Length);
        foreach (string s in ss)
        {
            try
            {
                AllowedIPs.Add(GoNetip.ParsePrefix(s));
            }
            catch (GoNetipException)
            {
            }
        }
    }

    /// <summary>
    /// set: stores one peer line of the configuration text. It ignores keys
    /// that the netlink interface does not report. The result is Go's error
    /// text, or null.
    /// </summary>
    public string? Set(string key, string value)
    {
        try
        {
            switch (key)
            {
                case "preshared_key":
                    return Wireguard.DecodeKey(PresharedKey, value);
                case "endpoint":
                    try
                    {
                        GoNetip.AddrPort ap = GoNetip.ParseAddrPort(value);
                        Endpoint = new GoNetip.AddrPort(ap.Addr.Unmap(), ap.Port);
                    }
                    catch (GoNetipException)
                    {
                        Endpoint = default;
                        throw;
                    }
                    return null;
                case "persistent_keepalive_interval":
                    return Wireguard.ParseUint(value, 16, out _, v => Keepalive = (ushort)v);
                case "last_handshake_time_sec":
                    return Wireguard.ParseInt(value, v => HandshakeSec = v);
                case "last_handshake_time_nsec":
                    return Wireguard.ParseInt(value, v => HandshakeNsec = v);
                case "rx_bytes":
                    return Wireguard.ParseUint(value, 64, out _, v => RxBytes = v);
                case "tx_bytes":
                    return Wireguard.ParseUint(value, 64, out _, v => TxBytes = v);
                case "allowed_ip":
                    AllowedIPs.Add(GoNetip.ParsePrefix(value));
                    return null;
            }
            return null;
        }
        catch (GoNetipException e)
        {
            return e.Message;
        }
    }
}

/// <summary>The state of one device as wireguard-go reports it (Go: deviceInfo).</summary>
internal sealed class DeviceInfo
{
    public byte[] PrivateKey = new byte[Wireguard.KeyLen];
    public ushort ListenPort;
    public uint Fwmark;
    public List<PeerInfo> Peers = [];
}

public static partial class Wireguard
{
    /// <summary>Sizes of struct sockaddr_in and struct sockaddr_in6.</summary>
    internal const int SockaddrInSize = 16;

    internal const int SockaddrIn6Size = 28;

    /// <summary>EPFNOSUPPORT, the answer of Linux to a peer with a protocol version other than 1.</summary>
    internal static readonly SysErr ErrProtocolVersion = Syserr.FromError(Errno.EPFNOSUPPORT)!;

    /// <summary>
    /// formatIpcSet: the static device and peer configuration in UAPI text
    /// form, without the ephemeral session state.
    /// </summary>
    internal static string FormatIpcSet(DeviceInfo? info)
    {
        if (info is null)
        {
            return "";
        }
        var b = new StringBuilder();
        b.Append($"private_key={Convert.ToHexStringLower(info.PrivateKey)}\n");
        b.Append("replace_peers=true\n");
        foreach (PeerInfo p in info.Peers)
        {
            b.Append($"public_key={Convert.ToHexStringLower(p.PublicKey)}\n");
            if (p.PresharedKey.AsSpan().ContainsAnyExcept((byte)0))
            {
                b.Append($"preshared_key={Convert.ToHexStringLower(p.PresharedKey)}\n");
            }
            if (p.Endpoint.Addr.IsValid)
            {
                b.Append($"endpoint={p.Endpoint}\n");
            }
            b.Append("replace_allowed_ips=true\n");
            foreach (GoNetip.Prefix prefix in p.AllowedIPs)
            {
                b.Append($"allowed_ip={prefix}\n");
            }
            if (p.Keepalive != 0)
            {
                b.Append($"persistent_keepalive_interval={p.Keepalive}\n");
            }
        }
        return b.ToString();
    }

    /// <summary>
    /// parseIpcGet: parses the text of Device.IpcGet. The peers come in the
    /// order of a wireguard-go map, so the caller orders them. err is Go's
    /// error text.
    /// </summary>
    internal static DeviceInfo? ParseIpcGet(string text, out string? err)
    {
        err = null;
        var d = new DeviceInfo();
        PeerInfo? p = null;
        foreach (string line in text.Split('\n'))
        {
            if (line.Length == 0)
            {
                continue;
            }
            int eq = line.IndexOf('=');
            if (eq < 0)
            {
                err = $"wireguard: malformed configuration line {GoText.Quote(line)}";
                return null;
            }
            string key = line[..eq], value = line[(eq + 1)..];
            string? e;
            switch (key)
            {
                case "private_key":
                    e = DecodeKey(d.PrivateKey, value);
                    break;
                case "listen_port":
                    e = ParseUint(value, 16, out _, v => d.ListenPort = (ushort)v);
                    break;
                case "fwmark":
                    e = ParseUint(value, 32, out _, v => d.Fwmark = (uint)v);
                    break;
                case "public_key":
                    p = new PeerInfo();
                    d.Peers.Add(p);
                    e = DecodeKey(p.PublicKey, value);
                    break;
                default:
                    if (p is null)
                    {
                        continue;
                    }
                    e = p.Set(key, value);
                    break;
            }
            if (e is not null)
            {
                err = $"wireguard: configuration line {GoText.Quote(line)}: {e}";
                return null;
            }
        }
        return d;
    }

    internal static string? ParseUint(string value, int bitSize, out ulong v, Action<ulong> store)
    {
        if (!GoText.TryParseUint(value, 10, bitSize, out v, out string? err))
        {
            return err;
        }
        store(v);
        return null;
    }

    internal static string? ParseInt(string value, Action<long> store)
    {
        if (!GoText.TryParseInt(Encoding.UTF8.GetBytes(value), 10, 64, out long v, out string? err))
        {
            return err;
        }
        store(v);
        return null;
    }

    /// <summary>decodeKey: decodes a hexadecimal key of 32 bytes into dst. The result is Go's error text, or null.</summary>
    internal static string? DecodeKey(byte[] dst, string value)
    {
        string? err = HexDecode(value, out byte[] b);
        if (err is not null)
        {
            return err;
        }
        if (b.Length != KeyLen)
        {
            return $"key has {b.Length} bytes, want {KeyLen}";
        }
        b.CopyTo(dst, 0);
        return null;
    }

    // Go's hex.DecodeString with its error texts.
    private static string? HexDecode(string s, out byte[] b)
    {
        byte[] src = Encoding.UTF8.GetBytes(s);
        b = new byte[src.Length / 2];
        int j = 1;
        for (; j < src.Length; j += 2)
        {
            int a = HexVal(src[j - 1]), c = HexVal(src[j]);
            if (a < 0)
            {
                return InvalidByte(src[j - 1]);
            }
            if (c < 0)
            {
                return InvalidByte(src[j]);
            }
            b[j / 2] = (byte)((a << 4) | c);
        }
        if (src.Length % 2 == 1)
        {
            return HexVal(src[j - 1]) < 0 ? InvalidByte(src[j - 1]) : "encoding/hex: odd length hex string";
        }
        return null;
    }

    private static int HexVal(byte c) => c switch
    {
        >= (byte)'0' and <= (byte)'9' => c - '0',
        >= (byte)'a' and <= (byte)'f' => c - 'a' + 10,
        >= (byte)'A' and <= (byte)'F' => c - 'A' + 10,
        _ => -1,
    };

    // hex.InvalidByteError: %#U of the byte as a rune.
    private static string InvalidByte(byte c)
    {
        bool print = c is >= 0x20 and < 0x7f || (c >= 0xa1 && c != 0xad);
        string u = ((int)c).ToString("X4", CultureInfo.InvariantCulture);
        return print ? $"encoding/hex: invalid byte: U+{u} '{(char)c}'" : $"encoding/hex: invalid byte: U+{u}";
    }

    /// <summary>
    /// endpointText: the endpoint of a struct sockaddr_in or sockaddr_in6 in
    /// the form wireguard-go reads, or false for any other value.
    /// </summary>
    internal static bool EndpointText(ReadOnlySpan<byte> v, out string text)
    {
        text = "";
        if (v.Length < 2)
        {
            return false;
        }
        ushort family = BinaryPrimitives.ReadUInt16LittleEndian(v);
        if (family == Linux.AF_INET && v.Length == SockaddrInSize)
        {
            text = new GoNetip.AddrPort(GoNetip.Addr.From4(v[4..8]), BinaryPrimitives.ReadUInt16BigEndian(v[2..])).ToString();
            return true;
        }
        if (family == Linux.AF_INET6 && v.Length == SockaddrIn6Size)
        {
            text = new GoNetip.AddrPort(GoNetip.Addr.From16(v[8..24]), BinaryPrimitives.ReadUInt16BigEndian(v[2..])).ToString();
            return true;
        }
        return false;
    }

    /// <summary>decodeAllowedIP: the attributes of one allowed IP address, as set_allowedip reads them.</summary>
    internal static SysErr? DecodeAllowedIP(Dictionary<ushort, BytesView> attrs, out GoNetip.Prefix prefix, out bool remove)
    {
        prefix = default;
        remove = false;
        if (!attrs.TryGetValue(AllowedIPAttrFamily, out BytesView fam) ||
            !attrs.TryGetValue(AllowedIPAttrIPAddr, out BytesView addr) ||
            !attrs.TryGetValue(AllowedIPAttrCIDR, out BytesView cidrAttr))
        {
            return Syserr.ErrInvalidArgument;
        }
        ReadOnlySpan<byte> fs = fam.Memory.Span, cs = cidrAttr.Memory.Span, a = addr.Memory.Span;
        ushort family = fs.Length >= 2 ? BinaryPrimitives.ReadUInt16LittleEndian(fs) : (ushort)0;
        byte cidr = cs.Length >= 1 ? cs[0] : (byte)0;
        GoNetip.Addr ip;
        if (family == Linux.AF_INET && cidr <= 32 && a.Length == 4)
        {
            ip = GoNetip.Addr.From4(a);
        }
        else if (family == Linux.AF_INET6 && cidr <= 128 && a.Length == 16)
        {
            ip = GoNetip.Addr.From16(a);
        }
        else
        {
            return Syserr.ErrInvalidArgument;
        }
        if (attrs.TryGetValue(AllowedIPAttrFlags, out BytesView fv))
        {
            ReadOnlySpan<byte> f = fv.Memory.Span;
            uint flags = f.Length >= 4 ? BinaryPrimitives.ReadUInt32LittleEndian(f) : 0;
            remove = (flags & AllowedIPFlagRemoveMe) != 0;
        }
        prefix = GoNetip.PrefixFrom(ip, cidr);
        return null;
    }

    /// <summary>encodeEndpoint: ap as a struct sockaddr_in or struct sockaddr_in6.</summary>
    internal static byte[] EncodeEndpoint(GoNetip.AddrPort ap)
    {
        if (ap.Addr.Is4)
        {
            byte[] b4 = new byte[SockaddrInSize];
            BinaryPrimitives.WriteUInt16LittleEndian(b4, Linux.AF_INET);
            BinaryPrimitives.WriteUInt16BigEndian(b4.AsSpan(2), ap.Port);
            ap.Addr.As4().CopyTo(b4, 4);
            return b4;
        }
        byte[] b = new byte[SockaddrIn6Size];
        BinaryPrimitives.WriteUInt16LittleEndian(b, Linux.AF_INET6);
        BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(2), ap.Port);
        ap.Addr.As16().CopyTo(b, 8);
        return b;
    }

    /// <summary>encodeAllowedIP: the nested attribute of one allowed IP address.</summary>
    internal static byte[] EncodeAllowedIP(GoNetip.Prefix prefix)
    {
        var entry = new NestedAttr();
        GoNetip.Addr addr = prefix.Addr;
        ushort family = addr.Is6 ? (ushort)Linux.AF_INET6 : (ushort)Linux.AF_INET;
        // get_allowedips puts the mask, the family, and the address, in this order.
        entry.PutAttr(AllowedIPAttrCIDR, (byte)prefix.Bits);
        entry.PutAttr(AllowedIPAttrFamily, family);
        entry.PutAttrBytes(AllowedIPAttrIPAddr, addr.AsSlice());
        var outAttr = new NestedAttr();
        outAttr.PutAttrBytes(Linux.NLA_F_NESTED, entry.Span);
        return outAttr.Span.ToArray();
    }

    /// <summary>
    /// encodePeer: the attributes of a peer without its allowed IP addresses,
    /// in the order of drivers/net/wireguard/netlink.c:get_peer.
    /// </summary>
    internal static NestedAttr EncodePeer(PeerInfo p)
    {
        var n = new NestedAttr();
        n.PutAttrBytes(PeerAttrPublicKey, p.PublicKey);
        n.PutAttrBytes(PeerAttrPresharedKey, p.PresharedKey);
        Span<byte> ts = stackalloc byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(ts, (ulong)p.HandshakeSec);
        BinaryPrimitives.WriteUInt64LittleEndian(ts[8..], (ulong)p.HandshakeNsec);
        n.PutAttrBytes(PeerAttrLastHshake, ts);
        n.PutAttr(PeerAttrKeepalive, p.Keepalive);
        n.PutAttr(PeerAttrTxBytes, p.TxBytes);
        n.PutAttr(PeerAttrRxBytes, p.RxBytes);
        n.PutAttr(PeerAttrProtoVersion, 1u);
        if (p.Endpoint.Addr.IsValid)
        {
            n.PutAttrBytes(PeerAttrEndpoint, EncodeEndpoint(p.Endpoint));
        }
        return n;
    }

    /// <summary>encodeKeyOnlyPeer: a peer that continues in a later message, with only its public key.</summary>
    internal static NestedAttr EncodeKeyOnlyPeer(PeerInfo p)
    {
        var n = new NestedAttr();
        n.PutAttrBytes(PeerAttrPublicKey, p.PublicKey);
        return n;
    }
}
