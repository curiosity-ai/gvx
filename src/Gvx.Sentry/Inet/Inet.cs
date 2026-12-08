// Port of pkg/sentry/inet/inet.go and context.go: the semantics of IP
// stacks.
//
// Stack methods that return a Go error return an Errno here, since every
// caller only tests the error or its errno.

using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using SysErr = Gvx.Syserr.Error;
using TcpipStats = Gvx.Tcpip.Stats;

namespace Gvx.Sentry.Inet;

/// <summary>A TCP/IP stack (Go inet.Stack).</summary>
public interface IStack
{
    /// <summary>Returns all interfaces, keyed by their strictly positive index.</summary>
    Dictionary<int, Interface> Interfaces();

    /// <summary>Removes the interface idx.</summary>
    Errno RemoveInterface(IContext ctx, int idx);

    /// <summary>Returns the addresses of each interface, keyed by interface index.</summary>
    Dictionary<int, InterfaceAddr[]> InterfaceAddrs();

    /// <summary>Returns all interface indexes in registration order, as Linux orders them by ifindex.</summary>
    int[] InterfaceIDs();

    /// <summary>Adds an address to the interface idx.</summary>
    Errno AddInterfaceAddr(IContext ctx, int idx, InterfaceAddr addr);

    /// <summary>Modifies or adds an interface.</summary>
    SysErr? SetInterface(IContext ctx, Message msg);

    /// <summary>Removes an address from the interface idx.</summary>
    Errno RemoveInterfaceAddr(IContext ctx, int idx, InterfaceAddr addr);

    /// <summary>Reports whether the stack supports IPv6 connectivity.</summary>
    bool SupportsIPv6();

    /// <summary>Reports whether IPv6 keeps permanent, non-local addresses when an interface goes down.</summary>
    bool IPv6KeepAddrOnDown();

    /// <summary>Changes the IPv6 keep_addr_on_down behavior.</summary>
    Errno SetIPv6KeepAddrOnDown(bool enabled);

    /// <summary>Returns the TCP receive buffer size settings.</summary>
    Errno TCPReceiveBufferSize(out TCPBufferSize size);

    /// <summary>Changes the TCP receive buffer size settings.</summary>
    Errno SetTCPReceiveBufferSize(TCPBufferSize size);

    /// <summary>Returns the TCP send buffer size settings.</summary>
    Errno TCPSendBufferSize(out TCPBufferSize size);

    /// <summary>Changes the TCP send buffer size settings.</summary>
    Errno SetTCPSendBufferSize(TCPBufferSize size);

    /// <summary>Reports whether RFC 2018 selective acknowledgements are enabled.</summary>
    Errno TCPSACKEnabled(out bool enabled);

    /// <summary>Changes the selective acknowledgement setting.</summary>
    Errno SetTCPSACKEnabled(bool enabled);

    /// <summary>Returns the TCP loss detection algorithm.</summary>
    Errno TCPRecovery(out TCPLossRecovery recovery);

    /// <summary>Changes the TCP loss detection algorithm.</summary>
    Errno SetTCPRecovery(TCPLossRecovery recovery);

    /// <summary>Reports stack statistics into stat (a Stat* array) for arg.</summary>
    Errno Statistics(object? stat, string arg);

    /// <summary>Returns the route table.</summary>
    Route[] RouteTable();

    /// <summary>Deletes the route that msg describes.</summary>
    SysErr? RemoveRoute(IContext ctx, Message msg);

    /// <summary>Adds the route that msg describes.</summary>
    SysErr? NewRoute(IContext ctx, Message msg);

    /// <summary>Pauses the stack before save.</summary>
    void Pause();

    /// <summary>Resumes the stack after save.</summary>
    void Resume();

    /// <summary>Restarts the stack after restore.</summary>
    void Restore();

    /// <summary>Resets the stack's NICs and configuration.</summary>
    void ResetConfig();

    /// <summary>Destroys the stack.</summary>
    void Destroy();

    /// <summary>Returns all registered endpoints.</summary>
    ITransportEndpoint[] RegisteredEndpoints();

    /// <summary>Returns endpoints in the cleanup state.</summary>
    ITransportEndpoint[] CleanupEndpoints();

    /// <summary>Adds endpoints to cleanup tracking, as after a restore.</summary>
    void RestoreCleanupEndpoints(ITransportEndpoint[] eps);

    /// <summary>Enables or disables forwarding between NICs.</summary>
    Errno SetForwarding(NetworkProtocolNumber protocol, bool enable);

    /// <summary>Reports whether martian loopback packets are accepted (route_localnet).</summary>
    Errno GetAllowExternalLoopbackTraffic(NetworkProtocolNumber protocol, out bool allowed);

    /// <summary>Enables or disables acceptance of martian loopback packets.</summary>
    Errno SetAllowExternalLoopbackTraffic(NetworkProtocolNumber protocol, bool enable);

    /// <summary>Returns the inclusive ephemeral port range of UDP and TCP.</summary>
    (ushort Start, ushort End) PortRange();

    /// <summary>Sets the inclusive ephemeral port range.</summary>
    Errno SetPortRange(ushort start, ushort end);

    /// <summary>Returns the network stats.</summary>
    TcpipStats Stats();

    /// <summary>Sets removeConf.</summary>
    void SetRemoveConf(bool removeConf);

    /// <summary>Returns removeConf.</summary>
    bool GetRemoveConf();
}

/// <summary>A network interface (Go inet.Interface).</summary>
public struct Interface
{
    /// <summary>The device type, a Linux ARPHRD_* constant.</summary>
    public ushort DeviceType;

    /// <summary>The device flags; see netdevice(7).</summary>
    public uint Flags;

    /// <summary>The device name.</summary>
    public string Name;

    /// <summary>The hardware address.</summary>
    public byte[]? Addr;

    /// <summary>The maximum transmission unit.</summary>
    public uint MTU;

    /// <summary>The device features queried from the host at stack creation. Immutable after startup.</summary>
    public EthtoolGetFeaturesBlock[]? Features;

    /// <summary>The index of the controlling interface in a bonded setup.</summary>
    public uint Master;

    /// <summary>The link kind, such as "veth" or "bridge".</summary>
    public string Kind;
}

/// <summary>A network interface address (Go inet.InterfaceAddr).</summary>
public struct InterfaceAddr
{
    /// <summary>The address family, a Linux AF_* constant.</summary>
    public byte Family;

    /// <summary>The prefix length.</summary>
    public byte PrefixLen;

    /// <summary>The address flags.</summary>
    public byte Flags;

    /// <summary>The address.</summary>
    public byte[]? Addr;
}

/// <summary>TCP buffer sizing settings (Go inet.TCPBufferSize).</summary>
public struct TCPBufferSize : IEquatable<TCPBufferSize>
{
    /// <summary>The minimum size.</summary>
    public long Min;

    /// <summary>The default size.</summary>
    public long Default;

    /// <summary>The maximum size.</summary>
    public long Max;

    public readonly bool Equals(TCPBufferSize other) => Min == other.Min && Default == other.Default && Max == other.Max;

    public override readonly bool Equals(object? obj) => obj is TCPBufferSize o && Equals(o);

    public override readonly int GetHashCode() => HashCode.Combine(Min, Default, Max);

    public static bool operator ==(TCPBufferSize a, TCPBufferSize b) => a.Equals(b);

    public static bool operator !=(TCPBufferSize a, TCPBufferSize b) => !a.Equals(b);
}

/// <summary>A network route (Go inet.Route).</summary>
public struct Route
{
    /// <summary>The address family, a Linux AF_* constant.</summary>
    public byte Family;

    /// <summary>The length of the destination address.</summary>
    public byte DstLen;

    /// <summary>The length of the source address.</summary>
    public byte SrcLen;

    /// <summary>The Type of Service filter.</summary>
    public byte TOS;

    /// <summary>The routing table ID.</summary>
    public uint Table;

    /// <summary>The route origin, a Linux RTPROT_* constant.</summary>
    public byte Protocol;

    /// <summary>The distance to the destination, a Linux RT_SCOPE_* constant.</summary>
    public byte Scope;

    /// <summary>The route type, a Linux RTN_* constant.</summary>
    public byte Type;

    /// <summary>Route flags; see rtnetlink(7) under "rtm_flags".</summary>
    public uint Flags;

    /// <summary>The destination address (RTA_DST).</summary>
    public byte[]? DstAddr;

    /// <summary>The source address (RTA_SRC).</summary>
    public byte[]? SrcAddr;

    /// <summary>The output interface index (RTA_OIF).</summary>
    public int OutputInterface;

    /// <summary>The gateway address (RTA_GATEWAY).</summary>
    public byte[]? GatewayAddr;

    /// <summary>The route metric (RTA_PRIORITY).</summary>
    public uint Priority;

    /// <summary>The preferred source address (RTA_PREFSRC).</summary>
    public byte[]? PrefSrc;

    /// <summary>The route MTU (RTAX_MTU of RTA_METRICS); 0 means the output interface MTU.</summary>
    public uint MTU;
}

/// <summary>One line of /proc/net/dev: the stats of one interface (Go StatDev).</summary>
[InlineArray(16)]
public struct StatDev
{
    private ulong _e0;
}

/// <summary>The Ip line of /proc/net/snmp (Go StatSNMPIP).</summary>
[InlineArray(19)]
public struct StatSNMPIP
{
    private ulong _e0;
}

/// <summary>The Icmp line of /proc/net/snmp (Go StatSNMPICMP).</summary>
[InlineArray(27)]
public struct StatSNMPICMP
{
    private ulong _e0;
}

/// <summary>The IcmpMsg line of /proc/net/snmp (Go StatSNMPICMPMSG).</summary>
[InlineArray(512)]
public struct StatSNMPICMPMSG
{
    private ulong _e0;
}

/// <summary>The Tcp line of /proc/net/snmp (Go StatSNMPTCP).</summary>
[InlineArray(15)]
public struct StatSNMPTCP
{
    private ulong _e0;
}

/// <summary>The Udp line of /proc/net/snmp (Go StatSNMPUDP).</summary>
[InlineArray(8)]
public struct StatSNMPUDP
{
    private ulong _e0;
}

/// <summary>The UdpLite line of /proc/net/snmp (Go StatSNMPUDPLite).</summary>
[InlineArray(8)]
public struct StatSNMPUDPLite
{
    private ulong _e0;
}

/// <summary>
/// TCP loss detection and recovery methods, from include/net/tcp.h, as set
/// through /proc/sys/net/ipv4/tcp_recovery (Go TCPLossRecovery).
/// </summary>
[Flags]
public enum TCPLossRecovery
{
    TCP_RACK_LOSS_DETECTION = 1 << 0,
    TCP_RACK_STATIC_REO_WND = 1 << 1,
    TCP_RACK_NO_DUPTHRESH = 1 << 2,
}

/// <summary>Information about an interface being added (Go InterfaceRequest).</summary>
public struct InterfaceRequest
{
    /// <summary>The link type.</summary>
    public string Kind;

    /// <summary>The interface name.</summary>
    public string Name;

    /// <summary>The hardware address.</summary>
    public byte[]? Addr;

    /// <summary>The maximum transmission unit.</summary>
    public uint MTU;

    /// <summary>Link type specific device properties.</summary>
    public object? Data;
}

/// <summary>The second interface of a new veth pair (Go VethPeerReq).</summary>
public struct VethPeerReq
{
    /// <summary>The second end of the new veth pair.</summary>
    public InterfaceRequest Req;

    /// <summary>The stack to add the second end to.</summary>
    public IStack? Stack;
}

/// <summary>Configures a network stack directly (Go NetworkArgs).</summary>
public interface INetworkArgs
{
    Errno ConfigureNetwork(IStack s);
}

/// <summary>Context.Value keys of the inet package (Go contextID).</summary>
public enum ContextID : long
{
    /// <summary>The key for a network stack.</summary>
    CtxStack = 0,

    /// <summary>The key for a NamespaceByFD.</summary>
    CtxNamespaceByFD = 1,
}

/// <summary>Returns the network namespace of the file descriptor fd (Go NamespaceByFD).</summary>
public delegate Errno NamespaceByFD(int fd, out Namespace? ns);

/// <summary>Package-level members of pkg/sentry/inet.</summary>
public static class Inet
{
    /// <summary>The Context.Value key for a network stack.</summary>
    public const ContextID CtxStack = ContextID.CtxStack;

    /// <summary>The Context.Value key for a NamespaceByFD.</summary>
    public const ContextID CtxNamespaceByFD = ContextID.CtxNamespaceByFD;

    // Boxed once so that lookups do not allocate.
    private static readonly object s_ctxStackKey = CtxStack;
    private static readonly object s_ctxNamespaceByFDKey = CtxNamespaceByFD;

    /// <summary>Returns the network stack of ctx, or null.</summary>
    public static IStack? StackFromContext(IContext ctx) => ctx.Value(s_ctxStackKey) as IStack;

    /// <summary>Returns the NamespaceByFD of ctx, or null.</summary>
    public static NamespaceByFD? NamespaceByFDFromContext(IContext ctx) => ctx.Value(s_ctxNamespaceByFDKey) as NamespaceByFD;

    // The key of a NetlinkOrigin; only this package can make it (Go netlinkOriginKey).
    private static readonly object s_netlinkOriginKey = new();

    /// <summary>Returns a context that records the netlink request being processed.</summary>
    public static IContext WithNetlinkOrigin(IContext ctx, NetlinkOrigin o) => Context.WithValue(ctx, s_netlinkOriginKey, o);

    /// <summary>
    /// Returns the netlink request that ctx is processing, or the zero value
    /// for a change that no netlink request triggered.
    /// </summary>
    public static NetlinkOrigin NetlinkOriginFromContext(IContext ctx) =>
        ctx.Value(s_netlinkOriginKey) is NetlinkOrigin o ? o : default;
}
