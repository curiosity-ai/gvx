// Port of pkg/sentry/socket/netlink/rdma/protocol.go: NETLINK_RDMA, the
// RDMA_NL_NLDEV client that rdma-core uses to find devices and their uverbs
// character devices. It answers from the host sysfs snapshot that Init
// publishes. Call Rdma.Register at startup, as Go's init does.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using IbConsts = Gvx.Abi.Ib.Ib;
using KTask = Gvx.Sentry.Kernel.Task;
using NetlinkPkg = Gvx.Sentry.Socket.Netlink.Netlink;
using NetlinkSocket = Gvx.Sentry.Socket.Netlink.Socket;
using RdmaSnapshot = Gvx.Rdma.Snapshot;
using SysErr = Gvx.Syserr.Error;

namespace Gvx.Sentry.Socket.Netlink.Rdma;

/// <summary>Package-level declarations of pkg/sentry/socket/netlink/rdma.</summary>
public static class Rdma
{
    private static volatile RdmaSnapshot? s_devData;
    private static int s_registered;

    /// <summary>
    /// Publishes the snapshot that answers requests (Go: Init). Sockets can be
    /// created only after it is set; it never changes afterwards.
    /// </summary>
    public static void Init(RdmaSnapshot? snap) => s_devData = snap;

    /// <summary>Registers the NETLINK_RDMA provider, as Go's init does. Idempotent.</summary>
    public static void Register()
    {
        if (Interlocked.Exchange(ref s_registered, 1) != 0)
        {
            return;
        }
        NetlinkPkg.RegisterProvider(Linux.NETLINK_RDMA, NewProtocol);
    }

    /// <summary>Creates the protocol of a NETLINK_RDMA socket (Go: NewProtocol).</summary>
    public static SysErr? NewProtocol(KTask t, out IProtocol? protocol)
    {
        protocol = null;
        if (s_devData is null)
        {
            return Syserr.ErrProtocolNotSupported;
        }
        protocol = new Protocol();
        return null;
    }

    /// <summary>The NETLINK_RDMA protocol (Go: Protocol).</summary>
    public sealed class Protocol : IProtocol
    {
        int IProtocol.Protocol() => Linux.NETLINK_RDMA;

        public bool CanSend() => true;

        public SysErr? Receive(IContext ctx, NetlinkSocket s, ReadOnlyMemory<byte> buf) => s.ProcessMessages(ctx, buf);

        public SysErr? ProcessMessage(IContext ctx, NetlinkSocket s, Message msg, MessageSet ms)
        {
            NetlinkMessageHeader hdr = msg.Header();
            if (hdr.RDMANetlinkClient() != Linux.RDMA_NL_NLDEV)
            {
                Log.Debugf($"Netlink RDMA: unsupported client {hdr.RDMANetlinkClient()}");
                return Syserr.ErrInvalidArgument;
            }
            // Sockets exist only after Init published a snapshot.
            if (s_devData is not { } data)
            {
                return Syserr.ErrInvalidArgument;
            }
            switch (hdr.RDMANetlinkOp())
            {
                case Linux.RDMA_NLDEV_CMD_GET:
                    return DumpDevices(data, msg, ms);
                case Linux.RDMA_NLDEV_CMD_GET_CHARDEV:
                    return GetChardev(data, msg, ms);
                case Linux.RDMA_NLDEV_CMD_SYS_GET:
                    return SysGet(msg, ms);
                default:
                    // Linux returns EINVAL for ops without a handler; rdma-core
                    // then falls back to sysfs discovery.
                    return Syserr.ErrInvalidArgument;
            }
        }
    }

    // Go: dumpDevices. Only the dump form exists; rdma-core does not use doit.
    private static SysErr? DumpDevices(RdmaSnapshot data, Message msg, MessageSet ms)
    {
        NetlinkMessageHeader hdr = msg.Header();
        if ((hdr.Flags & Linux.NLM_F_DUMP) != Linux.NLM_F_DUMP)
        {
            return Gvx.Tcpip.SyserrNetstack.ErrNotSupported;
        }
        ms.Multi = true;
        List<Gvx.Rdma.Device> devices = data.Devices ?? [];
        for (int i = 0; i < devices.Count; i++)
        {
            Gvx.Rdma.Device dev = devices[i];
            Message m = ms.AddMessage(new NetlinkMessageHeader { Type = hdr.Type });
            m.PutAttr(Linux.RDMA_NLDEV_ATTR_DEV_INDEX, (uint)i);
            m.PutAttrString(Linux.RDMA_NLDEV_ATTR_DEV_NAME, dev.IBDev);
            m.PutAttr(Linux.RDMA_NLDEV_ATTR_PORT_INDEX, (uint)(dev.Ports?.Count ?? 0));
            m.PutAttr(Linux.RDMA_NLDEV_ATTR_DEV_NODE_TYPE, ParseNodeType(Attr(dev, "node_type")));
            m.PutAttrBytes(Linux.RDMA_NLDEV_ATTR_NODE_GUID, ParseNodeGUID(Attr(dev, "node_guid")));
        }
        return null;
    }

    private static string Attr(Gvx.Rdma.Device dev, string name) => dev.IBAttrs?.GetValueOrDefault(name) ?? "";

    // Go: getChardev.
    private static SysErr? GetChardev(RdmaSnapshot data, Message msg, MessageSet ms)
    {
        if (ChardevAttrs(msg) is not { } attrs)
        {
            return Syserr.ErrInvalidArgument;
        }
        if (!attrs.TryGetValue(Linux.RDMA_NLDEV_ATTR_CHARDEV_TYPE, out BytesView typAttr))
        {
            return Syserr.ErrInvalidArgument;
        }
        NetlinkMessageHeader hdr = msg.Header();
        string typ = typAttr.ToString();
        if (typ != "uverbs")
        {
            // Linux fails with ENOENT when no client matches the type.
            Log.Debugf($"Netlink RDMA: unsupported chardev type {GoText.Quote(typ)}");
            return Syserr.ErrNoFileOrDir;
        }
        // The uverbs client is per-device; Linux fails requests without one.
        if (!attrs.TryGetValue(Linux.RDMA_NLDEV_ATTR_DEV_INDEX, out BytesView idxAttr))
        {
            return Syserr.ErrInvalidArgument;
        }
        List<Gvx.Rdma.Device> devices = data.Devices ?? [];
        if (!idxAttr.TryUint32(out uint idx) || (long)idx >= devices.Count)
        {
            return Syserr.ErrInvalidArgument;
        }
        Gvx.Rdma.Device dev = devices[(int)idx];
        if (!ParseDevMinor(dev.Dev, out uint minor))
        {
            Log.Warningf($"Netlink RDMA: cannot parse dev {GoText.Quote(dev.Dev)} of {dev.Uverbs}");
            return Syserr.ErrInvalidArgument;
        }
        Message m = ms.AddMessage(new NetlinkMessageHeader { Type = hdr.Type });
        m.PutAttrString(Linux.RDMA_NLDEV_ATTR_CHARDEV_NAME, dev.Uverbs);
        m.PutAttr(Linux.RDMA_NLDEV_ATTR_CHARDEV_ABI, ParseUint64(dev.ABIVersion));
        m.PutAttr(Linux.RDMA_NLDEV_ATTR_CHARDEV, Linux.HugeEncodeDev(IbConsts.IB_UVERBS_MAJOR, minor));
        // The driver ID was inferred at collection time, so rdma-core needs
        // no sysfs scan to match devices to drivers.
        m.PutAttr(Linux.RDMA_NLDEV_ATTR_UVERBS_DRIVER_ID, dev.DriverID);
        return null;
    }

    // Go: sysGet. Devices are visible in every network namespace, as with
    // Linux's default ib_devices_shared_netns=true.
    private static SysErr? SysGet(Message msg, MessageSet ms)
    {
        Message m = ms.AddMessage(new NetlinkMessageHeader { Type = msg.Header().Type });
        m.PutAttr(Linux.RDMA_NLDEV_SYS_ATTR_NETNS_MODE, (byte)1);
        m.PutAttr(Linux.RDMA_NLDEV_SYS_ATTR_COPY_ON_FORK, (byte)1);
        return null;
    }

    // Go: chardevAttrs. nldev messages have no fixed payload header.
    private static Dictionary<ushort, BytesView>? ChardevAttrs(Message msg)
    {
        if (!msg.GetData(new OptBytes([]), out AttrsView view))
        {
            return null;
        }
        return view.Parse(out Dictionary<ushort, BytesView>? attrs) ? attrs : null;
    }

    /// <summary>Parses node_type ("1: CA"); 1 (RDMA_NODE_IB_CA) when malformed (Go: parseNodeType).</summary>
    internal static byte ParseNodeType(string s)
    {
        int colon = s.IndexOf(':', StringComparison.Ordinal);
        string num = colon >= 0 ? s[..colon] : s;
        try
        {
            return (byte)GoText.ParseUint(GoText.TrimSpace(num), 10, 8);
        }
        catch (GoNumError)
        {
            Log.Warningf($"Netlink RDMA: cannot parse node_type {GoText.Quote(s)}, defaulting to CA");
            return 1;
        }
    }

    /// <summary>Parses node_guid ("0002:c903:0031:7a2e"); zero when malformed (Go: parseNodeGUID).</summary>
    internal static byte[] ParseNodeGUID(string s)
    {
        var guid = new byte[8];
        string hex = GoText.TrimSpace(s).Replace(":", "", StringComparison.Ordinal);
        byte[]? b = null;
        if (hex.Length % 2 == 0 && hex.All(Uri.IsHexDigit))
        {
            b = Convert.FromHexString(hex);
        }
        if (b is null || b.Length != guid.Length)
        {
            Log.Warningf($"Netlink RDMA: cannot parse node_guid {GoText.Quote(s)}");
            return guid;
        }
        return b;
    }

    /// <summary>Parses the minor of "major:minor" (Go: parseDevMinor).</summary>
    internal static bool ParseDevMinor(string s, out uint minor)
    {
        minor = 0;
        string t = GoText.TrimSpace(s);
        int colon = t.IndexOf(':', StringComparison.Ordinal);
        if (colon < 0)
        {
            return false;
        }
        try
        {
            minor = (uint)GoText.ParseUint(t[(colon + 1)..], 10, 32);
            return true;
        }
        catch (GoNumError)
        {
            return false;
        }
    }

    /// <summary>Parses a decimal uint64; 0 when malformed (Go: parseUint64).</summary>
    internal static ulong ParseUint64(string s)
    {
        try
        {
            return GoText.ParseUint(GoText.TrimSpace(s), 10, 64);
        }
        catch (GoNumError)
        {
            return 0;
        }
    }
}
