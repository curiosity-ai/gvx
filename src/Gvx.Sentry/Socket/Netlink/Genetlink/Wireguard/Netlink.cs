// Port of pkg/sentry/socket/netlink/genetlink/wireguard/netlink.go: the
// WG_CMD_SET_DEVICE handler and the device lookup of
// drivers/net/wireguard/netlink.c.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using Gvx.Wireguard;
using Gvx.Wireguard.Crypto;
using SentryNetstack = Gvx.Sentry.Socket.Netstack.Stack;
using SysErr = Gvx.Syserr.Error;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;

namespace Gvx.Sentry.Socket.Netlink.Genetlink.Wireguard;

public static partial class Wireguard
{
    /// <summary>EBADR: a request that names no device or both selectors.</summary>
    internal static readonly SysErr ErrNoDeviceSelector = Syserr.FromError(Errno.EBADR)!;

    // lookupDevice finds the link that the request names with
    // WGDEVICE_A_IFINDEX or WGDEVICE_A_IFNAME (netlink.c:lookup_interface).
    private static SysErr? LookupDevice(Request req, Dictionary<ushort, BytesView> attrs, out LinkEndpoint? ep, out NICID id, out string name)
    {
        ep = null;
        id = 0;
        name = "";
        if (req.Socket.NetworkNamespace().Stack() is not SentryNetstack st)
        {
            return Syserr.ErrNoDevice;
        }
        bool haveIdx = attrs.TryGetValue(DeviceAttrIfindex, out BytesView idxAttr);
        bool haveName = attrs.TryGetValue(DeviceAttrIfname, out BytesView nameAttr);
        if (haveIdx == haveName)
        {
            return ErrNoDeviceSelector;
        }
        if (haveIdx)
        {
            idxAttr.TryUint32(out uint idx);
            if (!st.TcpipStack.SingleNICInfo((NICID)idx, out NICInfo info))
            {
                return Syserr.ErrNoDevice;
            }
            id = (NICID)idx;
            name = info.Name;
        }
        else
        {
            string want = nameAttr.ToString();
            foreach ((NICID nid, NICInfo info) in st.TcpipStack.NICInfo())
            {
                if (info.Name == want)
                {
                    id = nid;
                    name = info.Name;
                    break;
                }
            }
            if (name.Length == 0)
            {
                return Syserr.ErrNoDevice;
            }
        }
        if (st.TcpipStack.GetLinkEndpointByName(name) is not LinkEndpoint le)
        {
            return SyserrNetstack.ErrNotSupported;
        }
        ep = le;
        return null;
    }

    // setDevice answers WG_CMD_SET_DEVICE. A request that sets the listen
    // port or the mark needs CAP_NET_ADMIN in the user namespace of the
    // namespace that created the link.
    private static SysErr? SetDevice(IContext ctx, Request req, Reply reply)
    {
        SysErr? err = ParseWithPolicy(req.Attrs, SetDevicePolicy, out Dictionary<ushort, BytesView>? attrs);
        if (err is not null)
        {
            return err;
        }
        err = LookupDevice(req, attrs!, out LinkEndpoint? ep, out _, out _);
        if (err is not null)
        {
            return err;
        }
        bool canSetSocket = ep!.UserNS is null || AuthPkg.CredentialsFromContext(ctx).HasCapabilityIn(Linux.CAP_NET_ADMIN, ep.UserNS);
        return ApplySet(ep, attrs!, canSetSocket);
    }

    /// <summary>
    /// Runs a validated WG_CMD_SET_DEVICE request in the order of
    /// wg_set_device_doit: the mark, the port, the removal of every peer, the
    /// private key, and then the peers (Go: applySet).
    /// </summary>
    internal static SysErr? ApplySet(LinkEndpoint e, Dictionary<ushort, BytesView> attrs, bool canSetSocket)
    {
        lock (e.UpdateMu)
        {
            if (e.Closed)
            {
                return Syserr.ErrNoDevice;
            }
            e.EnsureDeviceLocked();
            uint flags = 0;
            if (attrs.TryGetValue(DeviceAttrFlags, out BytesView fv))
            {
                fv.TryUint32(out flags);
            }
            bool haveMark = attrs.TryGetValue(DeviceAttrFwmark, out BytesView markAttr);
            bool havePort = attrs.TryGetValue(DeviceAttrListenPort, out BytesView portAttr);
            if ((haveMark || havePort) && !canSetSocket)
            {
                return Syserr.ErrNotPermitted;
            }
            if (haveMark)
            {
                markAttr.TryUint32(out uint mark);
                e.Fwmark = mark;
                e.Bind.SetMarkValue(mark);
            }
            if (havePort)
            {
                portAttr.TryUint16(out ushort port);
                if (SetPort(e, port) is { } perr)
                {
                    return perr;
                }
            }
            if ((flags & DeviceFlagReplacePeers) != 0)
            {
                e.Dev!.RemoveAllPeers();
                e.Peers.Clear();
                e.ResizeCharge();
            }
            if (attrs.TryGetValue(DeviceAttrPrivateKey, out BytesView kv))
            {
                if (SetPrivateKey(e, kv) is { } kerr)
                {
                    return kerr;
                }
            }
            if (attrs.TryGetValue(DeviceAttrPeers, out BytesView pv))
            {
                return SetPeers(e, new AttrsView(pv.Memory));
            }
            return null;
        }
    }

    // setPort (netlink.c:set_port). A device that is down only stores the
    // port; a device that is up binds the new sockets first.
    private static SysErr? SetPort(LinkEndpoint e, ushort port)
    {
        if (e.Bind.IncomingPort() == port)
        {
            return null;
        }
        if (!e.Up)
        {
            e.Bind.SetIncoming(port);
            return null;
        }
        if (e.Bind.Prepare(port) is { } err)
        {
            return BindSyserr(err);
        }
        if (e.Dev!.BindUpdate() is { } err2)
        {
            return BindSyserr(err2);
        }
        return null;
    }

    // setPrivateKey. A key of zeros removes the identity. A peer with the
    // public key of the new identity leaves the device.
    private static SysErr? SetPrivateKey(LinkEndpoint e, BytesView v)
    {
        Span<byte> priv = stackalloc byte[KeyLen];
        priv.Clear();
        ReadOnlySpan<byte> src = v.Memory.Span;
        src[..Math.Min(src.Length, KeyLen)].CopyTo(priv);
        if (e.Dev!.IpcSet("private_key=" + Convert.ToHexStringLower(priv) + "\n") is { } err)
        {
            return BindSyserr(err);
        }
        e.HasKey = priv.ContainsAnyExcept((byte)0);
        e.Public = default;
        if (e.HasKey)
        {
            Span<byte> pub = stackalloc byte[KeyLen];
            X25519.ScalarBaseMult(pub, priv);
            e.Public = WgKey.From(pub);
            SyncPeer(e, e.Public);
            e.ResizeCharge();
        }
        return null;
    }

    // syncPeer makes the peer list agree with the device after a change of
    // the peer with the key.
    private static void SyncPeer(LinkEndpoint e, in WgKey key)
    {
        if (e.Dev!.LookupPeer(NoisePublicKey.From(key.ToBytes())) is not null)
        {
            e.Peers.Add(key);
        }
        else
        {
            e.Peers.Remove(key);
        }
    }

    // setPeers runs the peer entries of the request, one after the other.
    private static SysErr? SetPeers(LinkEndpoint e, AttrsView list)
    {
        while (!list.Empty())
        {
            if (!list.ParseFirst(out _, out ReadOnlyMemory<byte> value, out AttrsView rest))
            {
                return Syserr.ErrInvalidArgument;
            }
            list = rest;
            Dictionary<ushort, BytesView>? attrs = Genetlink.ParseAttrs(new AttrsView(value));
            if (attrs is null)
            {
                return Syserr.ErrInvalidArgument;
            }
            if (SetPeer(e, attrs) is { } err)
            {
                return err;
            }
        }
        return null;
    }

    // setPeer runs one peer entry in the order of netlink.c:set_peer. It
    // applies the lines written before an error, as Linux keeps the changes
    // before a failure.
    private static SysErr? SetPeer(LinkEndpoint e, Dictionary<ushort, BytesView> attrs)
    {
        if (!attrs.TryGetValue(PeerAttrPublicKey, out BytesView keyAttr) || keyAttr.Length != KeyLen)
        {
            return Syserr.ErrInvalidArgument;
        }
        WgKey key = WgKey.From(keyAttr.Memory.Span);
        uint flags = 0;
        if (attrs.TryGetValue(PeerAttrFlags, out BytesView fv))
        {
            fv.TryUint32(out flags);
        }
        if (attrs.TryGetValue(PeerAttrProtoVersion, out BytesView vv))
        {
            vv.TryUint32(out uint version);
            if (version != 1)
            {
                return ErrProtocolVersion;
            }
        }
        bool exists = e.Peers.Has(key);
        if (!exists)
        {
            if ((flags & (PeerFlagRemoveMe | PeerFlagUpdateOnly)) != 0)
            {
                return null;
            }
            // A new peer has no allowed IP addresses to replace.
            flags &= ~PeerFlagReplaceAllowedIP;
            if (e.HasKey && key == e.Public)
            {
                // Linux ignores a peer with the public key of the device.
                return null;
            }
            if (e.Peers.Len >= PeerLimit)
            {
                return Syserr.ErrNoMemory;
            }
            if (ChargeMemory(e.Acct, PeerMemory) is { } cerr)
            {
                return cerr;
            }
            e.Charged += PeerMemory;
        }
        var b = new StringBuilder();
        b.Append("public_key=").Append(key.Hex()).Append('\n');
        SysErr? result = BuildPeer(b, attrs, flags);
        if (e.Dev!.IpcSet(b.ToString()) is { } err && result is null)
        {
            result = BindSyserr(err);
        }
        SyncPeer(e, key);
        e.ResizeCharge();
        return result;
    }

    // buildPeer appends the lines for the attributes of a peer. It returns
    // the first error and keeps the lines that come before it.
    private static SysErr? BuildPeer(StringBuilder b, Dictionary<ushort, BytesView> attrs, uint flags)
    {
        if ((flags & PeerFlagRemoveMe) != 0)
        {
            b.Append("remove=true\n");
            return null;
        }
        if (attrs.TryGetValue(PeerAttrPresharedKey, out BytesView psk))
        {
            b.Append("preshared_key=").Append(Convert.ToHexStringLower(psk.Memory.Span)).Append('\n');
        }
        if (attrs.TryGetValue(PeerAttrEndpoint, out BytesView epv))
        {
            if (EndpointText(epv.Memory.Span, out string ep))
            {
                b.Append("endpoint=").Append(ep).Append('\n');
            }
        }
        if ((flags & PeerFlagReplaceAllowedIP) != 0)
        {
            b.Append("replace_allowed_ips=true\n");
        }
        if (attrs.TryGetValue(PeerAttrAllowedIPs, out BytesView ips))
        {
            if (AppendAllowedIPs(b, new AttrsView(ips.Memory)) is { } err)
            {
                return err;
            }
        }
        if (attrs.TryGetValue(PeerAttrKeepalive, out BytesView ka))
        {
            ka.TryUint16(out ushort secs);
            b.Append("persistent_keepalive_interval=").Append(secs).Append('\n');
        }
        return null;
    }

    // appendAllowedIPs appends one "allowed_ip" line for each entry. It stops
    // at the first invalid entry and keeps the lines before it.
    private static SysErr? AppendAllowedIPs(StringBuilder b, AttrsView list)
    {
        while (!list.Empty())
        {
            if (!list.ParseFirst(out _, out ReadOnlyMemory<byte> value, out AttrsView rest))
            {
                return Syserr.ErrInvalidArgument;
            }
            list = rest;
            Dictionary<ushort, BytesView>? attrs = Genetlink.ParseAttrs(new AttrsView(value));
            if (attrs is null)
            {
                return Syserr.ErrInvalidArgument;
            }
            if (DecodeAllowedIP(attrs, out GoNetip.Prefix prefix, out bool remove) is { } err)
            {
                return err;
            }
            b.Append(remove ? "allowed_ip=-" : "allowed_ip=").Append(prefix.ToString()).Append('\n');
        }
        return null;
    }
}
