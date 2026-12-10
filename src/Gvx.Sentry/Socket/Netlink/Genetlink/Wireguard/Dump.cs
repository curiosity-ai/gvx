// Port of pkg/sentry/socket/netlink/genetlink/wireguard/dump.go: the answer
// to WG_CMD_GET_DEVICE with NLM_F_DUMP, one message for each chunk.

using System.Buffers;
using Gvx.Abi;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using SysErr = Gvx.Syserr.Error;

namespace Gvx.Sentry.Socket.Netlink.Genetlink.Wireguard;

public static partial class Wireguard
{
    // getDevice reads the state of the device once, when the dump starts.
    private static SysErr? GetDevice(IContext ctx, Request req, out IDumper? dumper)
    {
        dumper = null;
        SysErr? err = ParseWithPolicy(req.Attrs, GetDevicePolicy, out Dictionary<ushort, BytesView>? attrs);
        if (err is not null)
        {
            return err;
        }
        err = LookupDevice(req, attrs!, out LinkEndpoint? ep, out Gvx.Tcpip.NICID id, out string name);
        if (err is not null)
        {
            return err;
        }
        err = Snapshot(ep!, out DeviceDump? d);
        if (err is not null)
        {
            return err;
        }
        d!.Ifindex = (uint)id;
        d.Name = name;
        dumper = d;
        return null;
    }

    /// <summary>Reads the device under the update lock, so a dump shows one state (Go: snapshot).</summary>
    internal static SysErr? Snapshot(LinkEndpoint e, out DeviceDump? dump)
    {
        dump = null;
        lock (e.UpdateMu)
        {
            if (e.Closed)
            {
                return Syserr.ErrNoDevice;
            }
            e.EnsureDeviceLocked();
            string text;
            try
            {
                text = e.Dev!.IpcGet();
            }
            catch (IOException)
            {
                return Syserr.ErrIO;
            }
            DeviceInfo? info = ParseIpcGet(text, out string? perr);
            if (perr is not null || info is null)
            {
                return Syserr.ErrIO;
            }
            e.Peers.SortPeers(info.Peers);
            info.ListenPort = e.Bind.IncomingPort();
            info.Fwmark = e.Fwmark;
            dump = new DeviceDump { Info = info, Public = e.Public };
            return null;
        }
    }
}

/// <summary>The snapshot of a device, sent one message for each chunk (Go: deviceDump).</summary>
internal sealed class DeviceDump : IDumper
{
    public uint Ifindex;
    public string Name = "";
    public DeviceInfo? Info;
    public WgKey Public;

    // peer is the index of the next peer. When midPeer is true, the message
    // before sent a part of the allowed IP addresses of that peer, and ip is
    // the index of the next address.
    private int _peer;
    private bool _midPeer;
    private int _ip;
    private bool _started;

    /// <summary>
    /// Writes one message, as wg_get_device_dumpit does for each call. A peer
    /// whose allowed IP addresses do not fit continues in the next message
    /// with its public key only.
    /// </summary>
    public SysErr? DumpChunk(IContext ctx, Chunk chunk, out bool more)
    {
        Message m = chunk.Message(Wireguard.CmdGetDevice);
        if (!_started)
        {
            _started = true;
            PutDeviceAttrs(m);
        }
        int prefix = m.Buffer().Length;
        int limit = chunk.Limit();
        var peers = new NestedAttr();
        List<PeerInfo> list = Info!.Peers;
        while (_peer < list.Count)
        {
            PeerInfo p = list[_peer];
            NestedAttr head = _midPeer ? Wireguard.EncodeKeyOnlyPeer(p) : Wireguard.EncodePeer(p);
            bool first = peers.Span.Length == 0;
            if (!first && !Room(prefix, limit, peers, PieceSize(head, 0, 0)))
            {
                break;
            }
            var ips = new System.Buffers.ArrayBufferWriter<byte>();
            int ipsLen = 0;
            int i = _midPeer ? _ip : 0;
            for (; i < p.AllowedIPs.Count; i++)
            {
                byte[] enc = Wireguard.EncodeAllowedIP(p.AllowedIPs[i]);
                // A message holds at least one entry, so the dump advances.
                if (!Room(prefix, limit, peers, PieceSize(head, ipsLen, enc.Length)) && !(first && ipsLen == 0))
                {
                    break;
                }
                ips.Write(enc);
                ipsLen += enc.Length;
            }
            AddPiece(peers, head, ips);
            if (i < p.AllowedIPs.Count)
            {
                _midPeer = true;
                _ip = i;
                break;
            }
            _peer++;
            _midPeer = false;
            _ip = 0;
        }
        if (peers.Span.Length > 0)
        {
            m.PutNestedAttr((ushort)(Wireguard.DeviceAttrPeers | Linux.NLA_F_NESTED), peers);
        }
        more = _peer < list.Count;
        return null;
    }

    // room reports whether an entry of n bytes still fits in the message.
    private static bool Room(int prefix, int limit, NestedAttr peers, int n) =>
        prefix + Linux.NetlinkAttrHeaderSize + peers.Span.Length + n <= limit;

    /// <summary>Drops the snapshot (Go: DumpDone).</summary>
    public void DumpDone() => Info = null;

    // putDeviceAttrs: the port, the mark, the interface, and the keys of the
    // first message, in the order of wg_get_device_dumpit.
    private void PutDeviceAttrs(Message m)
    {
        m.PutAttr(Wireguard.DeviceAttrListenPort, Info!.ListenPort);
        m.PutAttr(Wireguard.DeviceAttrFwmark, Info.Fwmark);
        m.PutAttr(Wireguard.DeviceAttrIfindex, Ifindex);
        m.PutAttrString(Wireguard.DeviceAttrIfname, Name);
        if (Info.PrivateKey.AsSpan().ContainsAnyExcept((byte)0))
        {
            m.PutAttrBytes(Wireguard.DeviceAttrPrivateKey, Info.PrivateKey);
            m.PutAttrBytes(Wireguard.DeviceAttrPublicKey, Public.ToBytes());
        }
    }

    // pieceSize: the size of one entry of the peer list that holds head and
    // ipsLen plus extra bytes of allowed IP addresses.
    private static int PieceSize(NestedAttr head, int ipsLen, int extra)
    {
        int n = head.Span.Length;
        if (ipsLen + extra > 0)
        {
            n += Linux.NetlinkAttrHeaderSize + ipsLen + extra;
        }
        return Linux.NetlinkAttrHeaderSize + n;
    }

    private static void AddPiece(NestedAttr peers, NestedAttr head, System.Buffers.ArrayBufferWriter<byte> ips)
    {
        if (ips.WrittenCount > 0)
        {
            head.PutAttrBytes((ushort)(Wireguard.PeerAttrAllowedIPs | Linux.NLA_F_NESTED), ips.WrittenSpan);
        }
        peers.PutAttrBytes((ushort)Linux.NLA_F_NESTED, head.Span);
    }
}
