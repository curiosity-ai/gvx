// Port of pkg/sentry/inet/test_stack.go and the TestStack parts of
// namespace_restore_xplat.go (state hooks are not ported).

using Gvx.Errors;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using SysErr = Gvx.Syserr.Error;
using TcpipStats = Gvx.Tcpip.Stats;

namespace Gvx.Sentry.Inet;

/// <summary>A dummy IStack for tests (Go TestStack).</summary>
public class TestStack : IStack, IStackCreatorProvider
{
    public Dictionary<int, Interface> InterfacesMap = [];
    public Dictionary<int, InterfaceAddr[]> InterfaceAddrsMap = [];
    public Route[] RouteList = [];
    public bool SupportsIPv6Flag;
    public TCPBufferSize TCPRecvBufSize;
    public TCPBufferSize TCPSendBufSize;
    public bool TCPSACKFlag;
    public TCPLossRecovery Recovery;
    public bool IPForwarding;
    public bool AllowExternalLoopbackTraffic;
    public bool IPv6KeepAddrOnDownFlag;

    /// <summary>
    /// Returns a TestStack with no interfaces. Other options are
    /// unspecified; tests that rely on them must set them (Go NewTestStack).
    /// </summary>
    public static TestStack NewTestStack() => new();

    public virtual Dictionary<int, Interface> Interfaces() => InterfacesMap;

    public virtual void Destroy()
    {
    }

    public virtual Errno RemoveInterface(IContext ctx, int idx)
    {
        InterfacesMap.Remove(idx);
        return Errno.NOERRNO;
    }

    /// <summary>Not implemented, as in Go.</summary>
    public virtual SysErr? SetInterface(IContext ctx, Message msg) => throw new NotImplementedException("unimplemented");

    public virtual Dictionary<int, InterfaceAddr[]> InterfaceAddrs() => InterfaceAddrsMap;

    /// <summary>Returns the interface indexes in increasing order, since the map has no order.</summary>
    public virtual int[] InterfaceIDs()
    {
        int[] ids = [.. InterfacesMap.Keys];
        Array.Sort(ids);
        return ids;
    }

    public virtual Errno AddInterfaceAddr(IContext ctx, int idx, InterfaceAddr addr)
    {
        InterfaceAddrsMap.TryGetValue(idx, out InterfaceAddr[]? addrs);
        InterfaceAddrsMap[idx] = [.. addrs ?? [], addr];
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Removes addresses equal to addr. As in Go, the kept entries are copies
    /// of addr rather than the old addresses. Go fails an unknown idx with
    /// fmt.Errorf("unknown idx: %d"); the port returns EINVAL.
    /// </summary>
    public virtual Errno RemoveInterfaceAddr(IContext ctx, int idx, InterfaceAddr addr)
    {
        if (!InterfaceAddrsMap.TryGetValue(idx, out InterfaceAddr[]? interfaceAddrs))
        {
            return Errno.EINVAL;
        }
        var filteredAddrs = new List<InterfaceAddr>();
        foreach (InterfaceAddr interfaceAddr in interfaceAddrs)
        {
            if (!interfaceAddr.Addr.AsSpan().SequenceEqual(addr.Addr))
            {
                filteredAddrs.Add(addr);
            }
        }
        InterfaceAddrsMap[idx] = [.. filteredAddrs];
        return Errno.NOERRNO;
    }

    public virtual bool SupportsIPv6() => SupportsIPv6Flag;

    public virtual bool IPv6KeepAddrOnDown() => IPv6KeepAddrOnDownFlag;

    public virtual Errno SetIPv6KeepAddrOnDown(bool enabled)
    {
        IPv6KeepAddrOnDownFlag = enabled;
        return Errno.NOERRNO;
    }

    public virtual Errno TCPReceiveBufferSize(out TCPBufferSize size)
    {
        size = TCPRecvBufSize;
        return Errno.NOERRNO;
    }

    public virtual Errno SetTCPReceiveBufferSize(TCPBufferSize size)
    {
        TCPRecvBufSize = size;
        return Errno.NOERRNO;
    }

    public virtual Errno TCPSendBufferSize(out TCPBufferSize size)
    {
        size = TCPSendBufSize;
        return Errno.NOERRNO;
    }

    public virtual Errno SetTCPSendBufferSize(TCPBufferSize size)
    {
        TCPSendBufSize = size;
        return Errno.NOERRNO;
    }

    public virtual Errno TCPSACKEnabled(out bool enabled)
    {
        enabled = TCPSACKFlag;
        return Errno.NOERRNO;
    }

    public virtual Errno SetTCPSACKEnabled(bool enabled)
    {
        TCPSACKFlag = enabled;
        return Errno.NOERRNO;
    }

    public virtual Errno TCPRecovery(out TCPLossRecovery recovery)
    {
        recovery = Recovery;
        return Errno.NOERRNO;
    }

    public virtual Errno SetTCPRecovery(TCPLossRecovery recovery)
    {
        Recovery = recovery;
        return Errno.NOERRNO;
    }

    public virtual Errno Statistics(object? stat, string arg) => Errno.NOERRNO;

    public virtual Route[] RouteTable() => RouteList;

    public virtual SysErr? RemoveRoute(IContext ctx, Message msg) => null;

    public virtual SysErr? NewRoute(IContext ctx, Message msg) => Syserr.ErrNotPermitted;

    public virtual void Pause()
    {
    }

    public virtual void Restore()
    {
    }

    public virtual void ResetConfig()
    {
        InterfacesMap = [];
        InterfaceAddrsMap = [];
        RouteList = [];
    }

    public virtual void Resume()
    {
    }

    public virtual ITransportEndpoint[] RegisteredEndpoints() => [];

    public virtual ITransportEndpoint[] CleanupEndpoints() => [];

    public virtual void RestoreCleanupEndpoints(ITransportEndpoint[] eps)
    {
    }

    public virtual Errno SetForwarding(NetworkProtocolNumber protocol, bool enable)
    {
        IPForwarding = enable;
        return Errno.NOERRNO;
    }

    public virtual Errno GetAllowExternalLoopbackTraffic(NetworkProtocolNumber protocol, out bool allowed)
    {
        allowed = AllowExternalLoopbackTraffic;
        return Errno.NOERRNO;
    }

    public virtual Errno SetAllowExternalLoopbackTraffic(NetworkProtocolNumber protocol, bool enable)
    {
        AllowExternalLoopbackTraffic = enable;
        return Errno.NOERRNO;
    }

    /// <summary>The default Linux range, per net/ipv4/af_inet.c:inet_init_net().</summary>
    public virtual (ushort Start, ushort End) PortRange() => (32768, 60999);

    /// <summary>A no-op.</summary>
    public virtual Errno SetPortRange(ushort start, ushort end) => Errno.NOERRNO;

    /// <summary>A no-op.</summary>
    public virtual Errno GROTimeout(int nicID, out long timeout)
    {
        timeout = 0;
        return Errno.NOERRNO;
    }

    /// <summary>A no-op.</summary>
    public virtual Errno SetGROTimeout(int nicID, long timeout) => Errno.NOERRNO;

    /// <summary>Returns zero stats.</summary>
    public virtual TcpipStats Stats() => default;

    /// <summary>A no-op.</summary>
    public virtual void SetRemoveConf(bool removeConf)
    {
    }

    /// <summary>Always false.</summary>
    public virtual bool GetRemoveConf() => false;

    /// <summary>Returns a creator of TestStacks for restored namespaces.</summary>
    public virtual INetworkStackCreator? RestoreNetworkNamespaceCreator() => new TestStackCreator();
}
