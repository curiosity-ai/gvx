// Port of the device-independent parts of
// pkg/sentry/socket/netlink/genetlink/wireguard: the constants of
// wireguard.go, the attribute policies of policy.go, and the UAPI text and
// attribute codecs of config.go. The link kind, the family's operations, the
// dump, and the memory accounting drive a wireguard-go device, which the port
// does not have (docs/port/divergences.md).

using System.Buffers.Binary;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using SysErr = Gvx.Syserr.Error;

namespace Gvx.Sentry.Socket.Netlink.Genetlink.Wireguard;

/// <summary>Constants and codecs of the WireGuard netlink family (Go package wireguard).</summary>
public static partial class Wireguard
{
    /// <summary>kind is the IFLA_INFO_KIND value of the link.</summary>
    public const string Kind = "wireguard";

    /// <summary>WG_GENL_NAME.</summary>
    public const string FamilyName = "wireguard";

    /// <summary>WG_GENL_VERSION.</summary>
    public const int FamilyVersion = 1;

    /// <summary>The MTU of a new link, as in drivers/net/wireguard.</summary>
    public const int DefaultMTU = 1420;

    /// <summary>ETH_MIN_MTU.</summary>
    public const int MinMTU = 68;

    /// <summary>dev->max_mtu of wg_setup.</summary>
    public const int MaxMTU = 2147483632 - 80;

    internal const int CmdGetDevice = 0;
    internal const int CmdSetDevice = 1;

    internal const uint DeviceFlagReplacePeers = 1 << 0;
    internal const ushort DeviceAttrIfindex = 1;
    internal const ushort DeviceAttrIfname = 2;
    internal const ushort DeviceAttrPrivateKey = 3;
    internal const ushort DeviceAttrPublicKey = 4;
    internal const ushort DeviceAttrFlags = 5;
    internal const ushort DeviceAttrListenPort = 6;
    internal const ushort DeviceAttrFwmark = 7;
    internal const ushort DeviceAttrPeers = 8;

    internal const uint PeerFlagRemoveMe = 1 << 0;
    internal const uint PeerFlagReplaceAllowedIP = 1 << 1;
    internal const uint PeerFlagUpdateOnly = 1 << 2;
    internal const ushort PeerAttrPublicKey = 1;
    internal const ushort PeerAttrPresharedKey = 2;
    internal const ushort PeerAttrFlags = 3;
    internal const ushort PeerAttrEndpoint = 4;
    internal const ushort PeerAttrKeepalive = 5;
    internal const ushort PeerAttrLastHshake = 6;
    internal const ushort PeerAttrRxBytes = 7;
    internal const ushort PeerAttrTxBytes = 8;
    internal const ushort PeerAttrAllowedIPs = 9;
    internal const ushort PeerAttrProtoVersion = 10;

    internal const uint AllowedIPFlagRemoveMe = 1 << 0;
    internal const ushort AllowedIPAttrFamily = 1;
    internal const ushort AllowedIPAttrIPAddr = 2;
    internal const ushort AllowedIPAttrCIDR = 3;
    internal const ushort AllowedIPAttrFlags = 4;

    /// <summary>NOISE_PUBLIC_KEY_LEN, the length of every WireGuard key.</summary>
    internal const int KeyLen = 32;

    // --- policy.go ---

    /// <summary>ERANGE: a binary attribute of the wrong size and a malformed array fail with it.</summary>
    internal static readonly SysErr ErrRange = Syserr.FromError(Errno.ERANGE)!;

    /// <summary>The type of an attribute in a policy, as the NLA_* values of Linux (Go: attrKind).</summary>
    internal enum AttrKind : byte
    {
        Unspec,
        U8,
        U16,
        U32,
        U64,
        Exact,
        Min,
        String,
        Array,
    }

    /// <summary>The policy of one attribute type (Go: attrPolicy).</summary>
    internal readonly record struct AttrPolicy(AttrKind Kind, int N = 0, uint Mask = 0, AttrPolicy[]? Nested = null);

    /// <summary>IFNAMSIZ - 1, the longest interface name.</summary>
    internal const int IfnameMax = 15;

    internal static readonly AttrPolicy[] AllowedIPPolicy =
    [
        default,
        new(AttrKind.U16),
        new(AttrKind.Min, 4),
        new(AttrKind.U8),
        new(AttrKind.U32, Mask: AllowedIPFlagRemoveMe),
    ];

    internal static readonly AttrPolicy[] PeerPolicy =
    [
        default,
        new(AttrKind.Exact, KeyLen),
        new(AttrKind.Exact, KeyLen),
        new(AttrKind.U32, Mask: PeerFlagRemoveMe | PeerFlagReplaceAllowedIP | PeerFlagUpdateOnly),
        new(AttrKind.Min, SockaddrInSize),
        new(AttrKind.U16),
        new(AttrKind.Exact, 16),
        new(AttrKind.U64),
        new(AttrKind.U64),
        new(AttrKind.Array, Nested: AllowedIPPolicy),
        new(AttrKind.U32),
    ];

    /// <summary>The policy of WG_CMD_GET_DEVICE.</summary>
    internal static readonly AttrPolicy[] GetDevicePolicy =
    [
        default,
        new(AttrKind.U32),
        new(AttrKind.String, IfnameMax),
    ];

    /// <summary>The policy of WG_CMD_SET_DEVICE.</summary>
    internal static readonly AttrPolicy[] SetDevicePolicy =
    [
        default,
        new(AttrKind.U32),
        new(AttrKind.String, IfnameMax),
        new(AttrKind.Exact, KeyLen),
        new(AttrKind.Exact, KeyLen),
        new(AttrKind.U32, Mask: DeviceFlagReplacePeers),
        new(AttrKind.U16),
        new(AttrKind.U32),
        new(AttrKind.Array, Nested: PeerPolicy),
    ];

    /// <summary>
    /// parseWithPolicy: validates view against p and returns its attributes
    /// by type, without NLA_F_NESTED. A later attribute of one type replaces
    /// an earlier one. It fails on the first violation in attribute order.
    /// </summary>
    internal static SysErr? ParseWithPolicy(AttrsView view, AttrPolicy[] p, out Dictionary<ushort, BytesView>? attrs)
    {
        attrs = null;
        var result = new Dictionary<ushort, BytesView>();
        while (!view.Empty())
        {
            if (!view.ParseFirst(out NetlinkAttrHeader hdr, out ReadOnlyMemory<byte> value, out AttrsView rest))
            {
                return Syserr.ErrInvalidArgument;
            }
            view = rest;
            ushort typ = (ushort)(hdr.Type & Linux.NLA_TYPE_MASK);
            if (typ == 0 || typ >= p.Length)
            {
                return Syserr.ErrInvalidArgument;
            }
            SysErr? err = ValidateAttr(hdr.Type, value.Span, p[typ]);
            if (err is not null)
            {
                return err;
            }
            result[typ] = new BytesView(value);
        }
        attrs = result;
        return null;
    }

    // validateAttr applies one attribute policy.
    private static SysErr? ValidateAttr(ushort rawType, ReadOnlySpan<byte> value, in AttrPolicy p)
    {
        bool nestedFlag = (rawType & Linux.NLA_F_NESTED) != 0;
        if (p.Kind == AttrKind.Array)
        {
            if (!nestedFlag)
            {
                return Syserr.ErrInvalidArgument;
            }
        }
        else if (p.Kind != AttrKind.Unspec && nestedFlag)
        {
            return Syserr.ErrInvalidArgument;
        }
        switch (p.Kind)
        {
            case AttrKind.Unspec:
                return Syserr.ErrInvalidArgument;
            case AttrKind.U8 or AttrKind.U16 or AttrKind.U32 or AttrKind.U64:
                if (value.Length != IntSize(p.Kind))
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (p.Mask != 0 && p.Kind == AttrKind.U32 && (BinaryPrimitives.ReadUInt32LittleEndian(value) & ~p.Mask) != 0)
                {
                    return Syserr.ErrInvalidArgument;
                }
                break;
            case AttrKind.Exact:
                if (value.Length != p.N)
                {
                    return ErrRange;
                }
                break;
            case AttrKind.Min:
                if (value.Length < p.N)
                {
                    return ErrRange;
                }
                break;
            case AttrKind.String:
                return ValidateString(value, p.N);
            case AttrKind.Array:
                return ValidateArray(value, p.Nested!);
        }
        return null;
    }

    private static int IntSize(AttrKind k) => k switch
    {
        AttrKind.U8 => 1,
        AttrKind.U16 => 2,
        AttrKind.U32 => 4,
        _ => 8,
    };

    // validateString applies NLA_NUL_STRING with the maximum length max.
    private static SysErr? ValidateString(ReadOnlySpan<byte> value, int max)
    {
        ReadOnlySpan<byte> head = value[..Math.Min(value.Length, max + 1)];
        if (head.Length == 0 || head.IndexOf((byte)0) < 0)
        {
            return Syserr.ErrInvalidArgument;
        }
        int n = value.Length;
        if (value[n - 1] == 0)
        {
            n--;
        }
        return n > max ? ErrRange : null;
    }

    // validateArray applies NLA_NESTED_ARRAY. Each element that has a
    // payload holds the attributes of the element policy.
    private static SysErr? ValidateArray(ReadOnlySpan<byte> value, AttrPolicy[] elem)
    {
        if (value.Length == 0)
        {
            return null;
        }
        if (value.Length < Linux.NetlinkAttrHeaderSize)
        {
            return ErrRange;
        }
        var view = new AttrsView(value.ToArray());
        while (!view.Empty())
        {
            if (!view.ParseFirst(out _, out ReadOnlyMemory<byte> payload, out AttrsView rest))
            {
                return Syserr.ErrInvalidArgument;
            }
            view = rest;
            if (payload.Length == 0)
            {
                continue;
            }
            if (payload.Length < Linux.NetlinkAttrHeaderSize)
            {
                return ErrRange;
            }
            SysErr? err = ParseWithPolicy(new AttrsView(payload), elem, out _);
            if (err is not null)
            {
                return err;
            }
        }
        return null;
    }
}
