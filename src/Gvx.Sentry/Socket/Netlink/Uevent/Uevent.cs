// Port of pkg/sentry/socket/netlink/uevent/protocol.go: NETLINK_KOBJECT_UEVENT
// sockets. The Sentry has no device events, so these sockets never send.

using Gvx.Abi;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using KTask = Gvx.Sentry.Kernel.Task;
using NetlinkSocket = Gvx.Sentry.Socket.Netlink.Socket;
using SysErr = Gvx.Syserr.Error;

namespace Gvx.Sentry.Socket.Netlink.Uevent;

/// <summary>The NETLINK_KOBJECT_UEVENT protocol (Go: uevent.Protocol).</summary>
public sealed class Protocol : IProtocol
{
    /// <summary>Creates the protocol (Go: NewProtocol).</summary>
    public static SysErr? NewProtocol(KTask t, out IProtocol? protocol)
    {
        protocol = new Protocol();
        return null;
    }

    int IProtocol.Protocol() => Linux.NETLINK_KOBJECT_UEVENT;

    public bool CanSend() => false;

    // From lib/kobject_uevent.c:uevent_net_rcv.
    public SysErr? Receive(IContext ctx, NetlinkSocket s, ReadOnlyMemory<byte> buf) => s.ProcessMessages(ctx, buf);

    // All messages are silently ignored.
    public SysErr? ProcessMessage(IContext ctx, NetlinkSocket s, Message msg, MessageSet ms) => null;
}
