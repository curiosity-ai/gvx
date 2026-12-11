// Port of the link parts of pkg/sentry/socket/netstack: stack.go (newVeth,
// newBridge, newInterface), linkstate_xplat.go, linkkind_xplat.go,
// bridgeport_xplat.go, linkmtu_xplat.go, linkconf_xplat.go,
// linkhooks_xplat.go, hostfilter_xplat.go, and vxlan_xplat.go.
//
// Go's vethLink embeds *veth.Endpoint; the port wraps it in a nested
// endpoint that overrides MTU, since veth.Endpoint is sealed.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Inet;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using EthernetLink = Gvx.Tcpip.Link.Ethernet.Ethernet;
using H = Gvx.Tcpip.Header.Header;
using IfReq = Gvx.Abi.IFReq;
using Ipv4Endpoint = Gvx.Tcpip.Network.Ipv4.IMartianLoopbackEndpoint;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using InetPkg = Gvx.Sentry.Inet.Inet;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using NestedEndpoint = Gvx.Tcpip.Link.Nested.Endpoint;
using PacketSocketLink = Gvx.Tcpip.Link.PacketSocket.PacketSocket;
using SysErr = Gvx.Syserr.Error;
using TcpipStack = Gvx.Tcpip.Stack.Stack;
using VethEndpoint = Gvx.Tcpip.Link.Veth.Endpoint;
using VethPkg = Gvx.Tcpip.Link.Veth.Veth;
using VxlanConfig = Gvx.Tcpip.Link.Vxlan.Config;
using VxlanEndpoint = Gvx.Tcpip.Link.Vxlan.Endpoint;
using VxlanPkg = Gvx.Tcpip.Link.Vxlan.Vxlan;

namespace Gvx.Sentry.Socket.Netstack;

/// <summary>A request to create a link of a registered kind (Go: NewLinkRequest).</summary>
public sealed class NewLinkRequest
{
    /// <summary>The stack the link is created in.</summary>
    public Stack Stack = null!;

    /// <summary>The NIC ID the link will have.</summary>
    public NICID ID;

    /// <summary>The link name.</summary>
    public string Name = "";

    /// <summary>The user namespace of the creating task's network namespace, or null.</summary>
    public UserNamespace? UserNS;

    /// <summary>The parsed IFLA_INFO_DATA attributes, or null.</summary>
    public Dictionary<ushort, BytesView>? Data;
}

/// <summary>A link kind that netlink can create (Go: LinkKind).</summary>
public sealed class LinkKind
{
    /// <summary>The prefix of generated names.</summary>
    public string NamePrefix = "";

    /// <summary>Creates the link endpoint.</summary>
    public Func<IContext, NewLinkRequest, (ILinkEndpoint? Ep, SysErr? Err)>? New;

    /// <summary>The allowed MTU range of an endpoint, or null for none.</summary>
    public Func<ILinkEndpoint, (uint Min, uint Max)>? MTURange;

    /// <summary>Whether links have an administrative state that LinkUp and LinkDown follow.</summary>
    public bool AdminState;

    /// <summary>Flags added to the links' Linux flags.</summary>
    public uint Flags;

    /// <summary>Whether links have no link layer.</summary>
    public bool NoLinkLayer;

    /// <summary>Whether links report IF_OPER_UNKNOWN when up.</summary>
    public bool OperStateUnknown;

    /// <summary>Called when a stack ends.</summary>
    public Action<TcpipStack>? StackEnded;

    /// <summary>Changes a link's IFLA_INFO_DATA, or null if links cannot change.</summary>
    public Func<IContext, ILinkEndpoint?, Dictionary<ushort, BytesView>, SysErr?>? Change;
}

/// <summary>A link endpoint that follows the administrative state (Go: LinkStateListener).</summary>
public interface ILinkStateListener
{
    Error? LinkUp();

    void LinkDown();
}

/// <summary>A veth end whose MTU excludes the Ethernet header (Go: vethLink).</summary>
internal sealed class VethLink : NestedEndpoint
{
    private uint _mtu;

    public VethLink(VethEndpoint end, uint mtu)
    {
        Init(end, this);
        SetMTU(mtu);
    }

    public override uint MTU() => Volatile.Read(ref _mtu);

    public override void SetMTU(uint mtu) => Volatile.Write(ref _mtu, mtu + H.EthernetMinimumSize);
}

/// <summary>Drops frames for other hosts unless the link is a bridge port (Go: hostFilterEndpoint).</summary>
internal sealed class HostFilterEndpoint : NestedEndpoint
{
    internal int _bridged;

    public HostFilterEndpoint(ILinkEndpoint child) => Init(child, this);

    public override void Attach(INetworkDispatcher? d)
    {
        Volatile.Write(ref _bridged, d is not null && BridgeEndpoint.IsBridgePort(d) ? 1 : 0);
        base.Attach(d);
    }

    public override void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        if (pkt.PktType == PacketType.PacketOtherHost && Volatile.Read(ref _bridged) == 0)
        {
            return;
        }
        base.DeliverNetworkPacket(protocol, pkt);
    }
}

public sealed partial class Stack
{
    private const uint EthernetMinMTU = H.IPv4MinimumMTU;
    private const uint EthernetMaxMTU = 65535;

    private static readonly Lock s_linkKindsMu = new();
    private static readonly Dictionary<string, LinkKind> s_linkKinds = [];

    static Stack()
    {
        // Go registers vxlan in vxlan_xplat.go's init.
        RegisterLinkKind("vxlan", new LinkKind
        {
            NamePrefix = "vxlan",
            New = NewVxlanLink,
            MTURange = VxlanMTURange,
            StackEnded = VxlanPkg.CloseStack,
        });
    }

    private static bool LookupLinkKind(string kind, out LinkKind k)
    {
        lock (s_linkKindsMu)
        {
            return s_linkKinds.TryGetValue(kind, out k!);
        }
    }

    /// <summary>Registers a link kind that RTM_NEWLINK can create (Go: RegisterLinkKind).</summary>
    public static void RegisterLinkKind(string kind, LinkKind k)
    {
        if (kind == "" || k.New is null || k.NamePrefix == "")
        {
            throw new InvalidOperationException("netstack: link kind needs a name, a name prefix, and a New function");
        }
        if (kind is "bridge" or "veth")
        {
            throw new InvalidOperationException($"netstack: link kind \"{kind}\" belongs to the stack");
        }
        lock (s_linkKindsMu)
        {
            if (!s_linkKinds.TryAdd(kind, k))
            {
                throw new InvalidOperationException($"netstack: link kind \"{kind}\" is already registered");
            }
        }
    }

    private static bool AdminKind(string kind, out LinkKind k) => LookupLinkKind(kind, out k) && k.AdminState;

    // Reports whether id is of an administrative kind, which LinkUp and
    // LinkDown handle; err is the result in that case.
    private bool SetAdminKindUp(NICID id, bool up, out SysErr? err)
    {
        err = null;
        if (!TcpipStack.SingleNICInfo(id, out NICInfo info))
        {
            err = SyserrNetstack.ErrUnknownNICID;
            return true;
        }
        if (!AdminKind(info.Kind, out _))
        {
            return false;
        }
        if (TcpipStack.GetLinkEndpointByName(info.Name) is not ILinkStateListener l)
        {
            err = SyserrNetstack.ErrNotSupported;
            return true;
        }
        if (info.Flags.Running == up)
        {
            return true;
        }
        if (up)
        {
            if (l.LinkUp() is { } e)
            {
                err = SyserrNetstack.TranslateNetstackError(e);
                return true;
            }
            if (TcpipStack.EnableNIC(id) is { } e2)
            {
                l.LinkDown();
                err = SyserrNetstack.TranslateNetstackError(e2);
                return true;
            }
        }
        else
        {
            if (TcpipStack.DisableNIC(id) is { } e)
            {
                err = SyserrNetstack.TranslateNetstackError(e);
                return true;
            }
            l.LinkDown();
        }
        return true;
    }

    private SysErr? SetLinkAdminState(IContext ctx, NICID id, bool up)
    {
        if (!TcpipStack.SingleNICInfo(id, out NICInfo info))
        {
            return SyserrNetstack.ErrUnknownNICID;
        }
        bool wasRunning = info.Flags.Running;
        bool handled = SetAdminKindUp(id, up, out SysErr? err);
        if (err is not null)
        {
            return err;
        }
        if (handled && wasRunning != up)
        {
            SendChangeEvent(ctx, id);
        }
        return null;
    }

    private void DisableMovedLink(NICID id, string kind)
    {
        if (AdminKind(kind, out _))
        {
            TcpipStack.DisableNIC(id);
        }
    }

    /// <summary>The IFF_UP request of an ifinfomsg and whether it asks for a change (Go: requestedUp).</summary>
    internal static (bool Up, bool Change) RequestedUp(in InterfaceInfoMessage ifi)
    {
        if (ifi.Flags == 0 && ifi.Change == 0)
        {
            return (false, false);
        }
        if (ifi.Change != 0 && (ifi.Change & Linux.IFF_UP) == 0)
        {
            return (false, false);
        }
        return ((ifi.Flags & Linux.IFF_UP) != 0, true);
    }

    /// <summary>The Linux interface flags of a NIC (Go: linuxFlags).</summary>
    internal static uint LinuxFlags(in NICInfo ni)
    {
        uint flags = NicStateFlagsToLinux(ni.Flags);
        if (!LookupLinkKind(ni.Kind, out LinkKind k))
        {
            return flags;
        }
        if (k.AdminState && !ni.Flags.Running)
        {
            flags &= ~(uint)(Linux.IFF_UP | Linux.IFF_LOWER_UP);
        }
        return flags | k.Flags;
    }

    /// <summary>Converts NIC state flags to Linux interface flags.</summary>
    internal static uint NicStateFlagsToLinux(NICStateFlags f)
    {
        uint rv = 0;
        if (f.Up)
        {
            rv |= Linux.IFF_UP;
        }
        // An up NIC that is disabled reads like a device without carrier.
        if (f.Running)
        {
            rv |= Linux.IFF_RUNNING | Linux.IFF_LOWER_UP;
        }
        if (f.Promiscuous)
        {
            rv |= Linux.IFF_PROMISC;
        }
        if (f.Loopback)
        {
            rv |= Linux.IFF_LOOPBACK;
        }
        if (f.Multicast)
        {
            rv |= Linux.IFF_MULTICAST;
        }
        return rv;
    }

    /// <summary>The operstate name of a registered kind (Go: LinkOperStateName).</summary>
    public static bool LinkOperStateName(string kind, uint flags, out string name)
    {
        name = "";
        if (!LinkOperState(kind, flags, out byte st))
        {
            return false;
        }
        name = st == Linux.IF_OPER_DOWN ? "down" : "unknown";
        return true;
    }

    /// <summary>The IF_OPER_* state of a registered kind (Go: LinkOperState).</summary>
    public static bool LinkOperState(string kind, uint flags, out byte st)
    {
        st = 0;
        if (!LookupLinkKind(kind, out LinkKind k) || !k.OperStateUnknown)
        {
            return false;
        }
        st = (flags & Linux.IFF_UP) == 0 ? (byte)Linux.IF_OPER_DOWN : (byte)Linux.IF_OPER_UNKNOWN;
        return true;
    }

    private SysErr? CheckLinkUp(NICID id)
    {
        if (id == 0 || !TcpipStack.SingleNICInfo(id, out NICInfo info))
        {
            return null;
        }
        return (LinuxFlags(info) & Linux.IFF_UP) == 0 ? Syserr.ErrNetworkDown : null;
    }

    /// <summary>Reports whether links of kind have no link layer (Go: LinkHasNoLinkLayer).</summary>
    public static bool LinkHasNoLinkLayer(string kind) => LookupLinkKind(kind, out LinkKind k) && k.NoLinkLayer;

    private SysErr? NewRegisteredLink(IContext ctx, string kind, bool up, Dictionary<ushort, BytesView> linkAttrs, Dictionary<ushort, BytesView>? linkInfoAttrs)
    {
        if (!LookupLinkKind(kind, out LinkKind k))
        {
            return SyserrNetstack.ErrNotSupported;
        }
        Dictionary<ushort, BytesView>? data = null;
        if (LookupNestedAttr(linkInfoAttrs, Linux.IFLA_INFO_DATA, out BytesView v) && !new AttrsView(v.Memory).Parse(out data))
        {
            return Syserr.ErrInvalidArgument;
        }
        SysErr? lerr = LockSrcAndDst(ctx, linkAttrs, out InetNamespace? dstNs);
        if (lerr is not null)
        {
            return lerr;
        }
        try
        {
            string ifname = linkAttrs.TryGetValue(Linux.IFLA_IFNAME, out BytesView nv) ? nv.ToString() : "";
            if (ifname == "")
            {
                ifname = AllocDeviceName(k.NamePrefix, dstNs);
            }
            UserNamespace? userNS = KernelT.TaskFromContext(ctx)?.NetworkNamespace()?.UserNamespace();
            NICID id = TcpipStack.NextNICID();
            var (ep, nerr) = k.New!(ctx, new NewLinkRequest { Stack = this, ID = id, Name = ifname, Data = data, UserNS = userNS });
            if (nerr is not null)
            {
                return nerr;
            }
            var opts = new NICOptions { Name = ifname, Kind = kind, Disabled = k.AdminState };
            if (k.MTURange is not null)
            {
                (opts.MinMTU, opts.MaxMTU) = k.MTURange(ep!);
            }
            if (TcpipStack.CreateNICWithOptions(id, ep!, opts) is { } cerr)
            {
                ep!.Close();
                return SyserrNetstack.TranslateNetstackError(cerr);
            }
            uint flags = 0, change = 0;
            if (up && k.AdminState)
            {
                flags = change = Linux.IFF_UP;
            }
            SysErr? serr = SetLinkLockedEx(ctx, id, linkAttrs, flags, change, dstNs, true, false, out Stack curStack, out NICID curID);
            if (serr is not null)
            {
                curStack.TcpipStack.RemoveNIC(curID);
                return serr;
            }
            return null;
        }
        finally
        {
            UnlockSrcAndDst(ctx, dstNs);
        }
    }

    /// <summary>Rejects an IFLA_INFO_DATA change of a kind that cannot change (Go: ValidateRegisteredLinkChange).</summary>
    public SysErr? ValidateRegisteredLinkChange(string kind)
    {
        if (!LookupLinkKind(kind, out LinkKind k))
        {
            return null;
        }
        return k.Change is null ? SyserrNetstack.ErrNotSupported : null;
    }

    /// <summary>Applies IFLA_INFO_DATA to a link of a registered kind (Go: ChangeRegisteredLink).</summary>
    public SysErr? ChangeRegisteredLink(IContext ctx, NICID id, Dictionary<ushort, BytesView> data) => ChangeRegisteredLinkCore(ctx, id, data, out _);

    private SysErr? ChangeRegisteredLinkCore(IContext ctx, NICID id, Dictionary<ushort, BytesView> data, out bool applied)
    {
        applied = false;
        if (!TcpipStack.SingleNICInfo(id, out NICInfo info) || !LookupLinkKind(info.Kind, out LinkKind k))
        {
            return null;
        }
        if (k.Change is null)
        {
            return SyserrNetstack.ErrNotSupported;
        }
        if (k.Change(ctx, TcpipStack.GetLinkEndpointByName(info.Name), data) is { } err)
        {
            return err;
        }
        applied = true;
        return null;
    }

    /// <summary>Removes the links of registered kinds from stk (Go: RemoveRegisteredLinks).</summary>
    public static void RemoveRegisteredLinks(TcpipStack stk)
    {
        foreach (var (id, info) in stk.NICInfo())
        {
            if (LookupLinkKind(info.Kind, out _))
            {
                stk.RemoveNIC(id);
            }
        }
        LinkKind[] kinds;
        lock (s_linkKindsMu)
        {
            kinds = [.. s_linkKinds.Values];
        }
        foreach (LinkKind k in kinds)
        {
            k.StackEnded?.Invoke(stk);
        }
    }

    private void DropLinkState(NICID id)
    {
        DropLinkFeatures(id);
        DropLinkRPFilter(id);
        DropLinkConf(id);
    }

    private void MoveLinkState(NICID id, Stack dst, NICID newID) => MoveLinkFeatures(id, dst, newID);

    // ---- veth, bridge, and new interfaces (stack.go) ----

    private static ILinkEndpoint NewVethNICEndpoint(VethEndpoint end) =>
        new HostFilterEndpoint(PacketSocketLink.New(EthernetLink.New(new VethLink(end, DefaultMTU))));

    private SysErr? NewVeth(IContext ctx, Dictionary<ushort, BytesView> linkAttrs, Dictionary<ushort, BytesView>? linkInfoAttrs)
    {
        Dictionary<ushort, BytesView>? peerLinkAttrs = null;
        Stack peerStack = this;
        string peerName = "";
        string ifname = linkAttrs.TryGetValue(Linux.IFLA_IFNAME, out BytesView nv) ? nv.ToString() : "";
        InetNamespace? peerNs = null;
        try
        {
            if (LookupNestedAttr(linkInfoAttrs, Linux.IFLA_INFO_DATA, out BytesView value))
            {
                if (!new AttrsView(value.Memory).Parse(out var linkInfoData))
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (LookupNestedAttr(linkInfoData, Linux.VETH_INFO_PEER, out BytesView pv))
                {
                    int ifiSize = Marshalling.Marshaller.SizeBytes<InterfaceInfoMessage>();
                    if (pv.Length < ifiSize)
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    if (!new AttrsView(pv.Memory[ifiSize..]).Parse(out peerLinkAttrs))
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    if (peerLinkAttrs!.TryGetValue(Linux.IFLA_IFNAME, out BytesView pn))
                    {
                        peerName = pn.ToString();
                    }
                    if (peerLinkAttrs.TryGetValue(Linux.IFLA_NET_NS_FD, out BytesView fdv))
                    {
                        if (!fdv.TryUint32(out uint fd))
                        {
                            return Syserr.ErrInvalidArgument;
                        }
                        NamespaceByFD? f = InetPkg.NamespaceByFDFromContext(ctx);
                        if (f is null)
                        {
                            return Syserr.ErrInvalidArgument;
                        }
                        Errno e = f((int)fd, out InetNamespace? ns);
                        if (e != Errno.NOERRNO)
                        {
                            return Syserr.FromError(e);
                        }
                        peerNs = ns;
                        if (!ns!.HasCapability(ctx, Linux.CAP_NET_ADMIN))
                        {
                            return SyserrNetstack.ErrNotPermittedNet;
                        }
                        peerStack = (Stack)ns.Stack()!;
                        // Do not resolve IFLA_NET_NS_FD a second time below.
                        peerLinkAttrs = new Dictionary<ushort, BytesView>(peerLinkAttrs);
                        peerLinkAttrs.Remove(Linux.IFLA_NET_NS_FD);
                    }
                }
            }
            return NewVethCore(ctx, linkAttrs, ifname, peerStack, peerName, peerLinkAttrs);
        }
        finally
        {
            peerNs?.DecRef(ctx);
        }
    }

    private SysErr? NewVethCore(IContext ctx, Dictionary<ushort, BytesView> linkAttrs, string ifname, Stack peerStack, string peerName, Dictionary<ushort, BytesView>? peerLinkAttrs)
    {
        if (peerStack.PreValidateVethPeerAttrs(peerName, peerLinkAttrs) is { } verr)
        {
            return verr;
        }
        SysErr? sysErr = LockSrcAndDst(ctx, linkAttrs, out InetNamespace? dstNs);
        if (sysErr is not null)
        {
            return sysErr;
        }
        var (ep, peerEP) = VethPkg.NewPair(DefaultMTU, VethPkg.DefaultBacklogSize);
        NICID id = TcpipStack.NextNICID();
        NICID peerID = peerStack.TcpipStack.NextNICID();
        if (ifname == "")
        {
            ifname = AllocDeviceName("veth", dstNs);
        }
        // Linux's veth_setup uses ether_setup, which sets IFF_MULTICAST.
        if (TcpipStack.CreateNICWithOptions(id, NewVethNICEndpoint(ep), new NICOptions
        {
            Name = ifname,
            Kind = "veth",
            MinMTU = EthernetMinMTU,
            MaxMTU = EthernetMaxMTU,
            Multicast = true,
        }) is { } cerr)
        {
            UnlockSrcAndDst(ctx, dstNs);
            peerEP.Close();
            return SyserrNetstack.TranslateNetstackError(cerr);
        }
        SysErr? setErr = SetLinkLockedEx(ctx, id, linkAttrs, 0, 0, dstNs, true, false, out Stack firstStack, out NICID firstID);
        if (setErr is not null)
        {
            firstStack.TcpipStack.RemoveNIC(firstID);
            UnlockSrcAndDst(ctx, dstNs);
            peerEP.Close();
            return setErr;
        }
        // Pin dstNs until the end so firstStack stays valid across rollback,
        // and snapshot firstInfo while its stack is locked.
        bool haveFirst = firstStack.TcpipStack.SingleNICInfo(firstID, out NICInfo firstInfo);
        dstNs?.IncRef();
        try
        {
            UnlockSrcAndDst(ctx, dstNs);
            void RollbackFirst()
            {
                lock (firstStack._linkMu)
                {
                    firstStack.TcpipStack.RemoveNIC(firstID);
                    if (haveFirst)
                    {
                        firstStack.SendDeleteEvent(ctx, firstID, firstInfo);
                    }
                }
                peerEP.Close();
            }
            sysErr = peerStack.LockSrcAndDst(ctx, peerLinkAttrs, out InetNamespace? peerDstNs);
            if (sysErr is not null)
            {
                RollbackFirst();
                return sysErr;
            }
            if (peerName == "")
            {
                peerName = peerStack.AllocDeviceName("veth", peerDstNs);
            }
            if (peerStack.TcpipStack.CreateNICWithOptions(peerID, NewVethNICEndpoint(peerEP), new NICOptions
            {
                Name = peerName,
                Kind = "veth",
                MinMTU = EthernetMinMTU,
                MaxMTU = EthernetMaxMTU,
                Multicast = true,
            }) is { } perr)
            {
                peerStack.UnlockSrcAndDst(ctx, peerDstNs);
                RollbackFirst();
                return SyserrNetstack.TranslateNetstackError(perr);
            }
            if (peerLinkAttrs is not null)
            {
                SysErr? err = peerStack.SetLinkLockedEx(ctx, peerID, peerLinkAttrs, 0, 0, peerDstNs, true, false, out Stack curPeerStack, out NICID curPeerID);
                if (err is not null)
                {
                    curPeerStack.TcpipStack.RemoveNIC(curPeerID);
                    peerStack.UnlockSrcAndDst(ctx, peerDstNs);
                    RollbackFirst();
                    return err;
                }
            }
            peerStack.UnlockSrcAndDst(ctx, peerDstNs);
            return null;
        }
        finally
        {
            dstNs?.DecRef(ctx);
        }
    }

    private SysErr? NewBridge(IContext ctx, Dictionary<ushort, BytesView> linkAttrs)
    {
        SysErr? sysErr = LockSrcAndDst(ctx, linkAttrs, out InetNamespace? dstNs);
        if (sysErr is not null)
        {
            return sysErr;
        }
        try
        {
            string ifname = linkAttrs.TryGetValue(Linux.IFLA_IFNAME, out BytesView nv) ? nv.ToString() : "";
            if (ifname == "")
            {
                ifname = AllocDeviceName("bridge", dstNs);
            }
            var ep = BridgeEndpoint.NewBridgeEndpoint(DefaultMTU);
            NICID id = TcpipStack.NextNICID();
            // Linux's br_dev_setup inherits IFF_MULTICAST from ether_setup.
            if (TcpipStack.CreateNICWithOptions(id, ep, new NICOptions
            {
                Name = ifname,
                Kind = "bridge",
                MinMTU = EthernetMinMTU,
                MaxMTU = EthernetMaxMTU,
                Multicast = true,
            }) is { } err)
            {
                return SyserrNetstack.TranslateNetstackError(err);
            }
            SysErr? serr = SetLinkLockedEx(ctx, id, linkAttrs, 0, 0, dstNs, true, false, out Stack curStack, out NICID curID);
            if (serr is not null)
            {
                curStack.TcpipStack.RemoveNIC(curID);
                return serr;
            }
            return null;
        }
        finally
        {
            UnlockSrcAndDst(ctx, dstNs);
        }
    }

    private SysErr? NewInterface(IContext ctx, Message msg, Dictionary<ushort, BytesView> linkAttrs)
    {
        Dictionary<ushort, BytesView>? linkInfoAttrs = null;
        string kind = "";
        if (LookupNestedAttr(linkAttrs, Linux.IFLA_LINKINFO, out BytesView v))
        {
            if (!new AttrsView(v.Memory).Parse(out linkInfoAttrs))
            {
                return Syserr.ErrInvalidArgument;
            }
            foreach (var (attr, value) in linkInfoAttrs!)
            {
                switch (attr)
                {
                    case Linux.IFLA_INFO_KIND:
                        kind = value.ToString();
                        break;
                    case Linux.IFLA_INFO_DATA:
                    case Linux.IFLA_INFO_DATA | Linux.NLA_F_NESTED:
                    case Linux.IFLA_INFO_SLAVE_KIND:
                    case Linux.IFLA_INFO_SLAVE_DATA:
                    case Linux.IFLA_INFO_SLAVE_DATA | Linux.NLA_F_NESTED:
                        break;
                    default:
                        Log.Warningf($"unexpected link info attribute: {attr:x}");
                        return SyserrNetstack.ErrNotSupported;
                }
            }
        }
        switch (kind)
        {
            case "":
                return Syserr.ErrInvalidArgument;
            case "bridge":
                return NewBridge(ctx, linkAttrs);
            case "veth":
                return NewVeth(ctx, linkAttrs, linkInfoAttrs);
        }
        var ifi = default(InterfaceInfoMessage);
        if (!msg.GetData(ref ifi, out _))
        {
            return Syserr.ErrInvalidArgument;
        }
        var (up, _) = RequestedUp(ifi);
        return NewRegisteredLink(ctx, kind, up, linkAttrs, linkInfoAttrs);
    }

    // ---- bridge ports (bridgeport_xplat.go) ----

    private struct BridgePortUpdate
    {
        public bool Present;
        public bool SetIsolated;
        public bool Isolated;
        public bool SetHairpin;
        public bool Hairpin;
    }

    private struct ParsedLinkInfo
    {
        public BridgePortUpdate PortUpdate;
        public bool HasInfoData;
        public BytesView InfoData;
    }

    /// <summary>Looks up typ, plain or with NLA_F_NESTED (Go: lookupNestedAttr).</summary>
    internal static bool LookupNestedAttr(Dictionary<ushort, BytesView>? attrs, ushort typ, out BytesView v)
    {
        v = default;
        if (attrs is null)
        {
            return false;
        }
        if (attrs.TryGetValue(typ, out v))
        {
            return true;
        }
        return attrs.TryGetValue((ushort)(typ | Linux.NLA_F_NESTED), out v);
    }

    private static SysErr? ParseBridgePortInfo(BytesView protinfo, out BridgePortUpdate u)
    {
        var view = new AttrsView(protinfo.Memory);
        u = new BridgePortUpdate { Present = true };
        while (!view.Empty())
        {
            if (!view.ParseFirst(out NetlinkAttrHeader ahdr, out ReadOnlyMemory<byte> val, out AttrsView rest))
            {
                u = default;
                return Syserr.ErrInvalidArgument;
            }
            view = rest;
            switch (ahdr.Type & Linux.NLA_TYPE_MASK)
            {
                case Linux.IFLA_BRPORT_MODE:
                    if (val.Length != 1)
                    {
                        u = default;
                        return Syserr.ErrInvalidArgument;
                    }
                    u.SetHairpin = true;
                    u.Hairpin = val.Span[0] != 0;
                    break;
                case Linux.IFLA_BRPORT_ISOLATED:
                    if (val.Length != 1)
                    {
                        u = default;
                        return Syserr.ErrInvalidArgument;
                    }
                    u.SetIsolated = true;
                    u.Isolated = val.Span[0] != 0;
                    break;
                default:
                    u = default;
                    return SyserrNetstack.ErrNotSupported;
            }
        }
        return null;
    }

    private static SysErr? ParseLinkInfo(BytesView linkInfo, out ParsedLinkInfo res)
    {
        var view = new AttrsView(linkInfo.Memory);
        bool hasSlaveKind = false, hasSlaveData = false;
        string slaveKind = "";
        BytesView slaveData = default;
        res = default;
        while (!view.Empty())
        {
            if (!view.ParseFirst(out NetlinkAttrHeader ahdr, out ReadOnlyMemory<byte> val, out AttrsView rest))
            {
                res = default;
                return Syserr.ErrInvalidArgument;
            }
            view = rest;
            switch (ahdr.Type)
            {
                case Linux.IFLA_INFO_KIND:
                    break;
                case Linux.IFLA_INFO_DATA:
                case Linux.IFLA_INFO_DATA | Linux.NLA_F_NESTED:
                    res.HasInfoData = true;
                    res.InfoData = new BytesView(val);
                    break;
                case Linux.IFLA_INFO_SLAVE_KIND:
                    hasSlaveKind = true;
                    slaveKind = new BytesView(val).ToString();
                    break;
                case Linux.IFLA_INFO_SLAVE_DATA:
                case Linux.IFLA_INFO_SLAVE_DATA | Linux.NLA_F_NESTED:
                    hasSlaveData = true;
                    slaveData = new BytesView(val);
                    break;
                default:
                    res = default;
                    return SyserrNetstack.ErrNotSupported;
            }
        }
        if (!hasSlaveKind && !hasSlaveData)
        {
            return null;
        }
        if (hasSlaveKind && slaveKind != "bridge")
        {
            res = default;
            return SyserrNetstack.ErrNotSupported;
        }
        if (hasSlaveData)
        {
            SysErr? err = ParseBridgePortInfo(slaveData, out BridgePortUpdate u);
            if (err is not null)
            {
                res = default;
                return err;
            }
            res.PortUpdate = u;
        }
        else
        {
            res.PortUpdate = new BridgePortUpdate { Present = true };
        }
        return null;
    }

    private static BridgePortUpdate MergeBridgePortUpdate(BridgePortUpdate prot, BridgePortUpdate slave)
    {
        BridgePortUpdate o = prot;
        if (slave.Present)
        {
            o.Present = true;
        }
        if (slave.SetIsolated)
        {
            o.SetIsolated = true;
            o.Isolated = slave.Isolated;
        }
        if (slave.SetHairpin)
        {
            o.SetHairpin = true;
            o.Hairpin = slave.Hairpin;
        }
        return o;
    }

    private SysErr? ApplyBridgePortUpdate(NICID id, BridgePortUpdate u, out bool changed)
    {
        if (TcpipStack.SetBridgePortFlags(id, u.SetIsolated, u.Isolated, u.SetHairpin, u.Hairpin, out changed) is { } err)
        {
            changed = false;
            return SyserrNetstack.TranslateNetstackError(err);
        }
        return null;
    }

    /// <summary>The bridge port flags of id (Go: BridgePortFlags).</summary>
    public bool BridgePortFlags(int id, out bool isolated, out bool hairpin) => TcpipStack.BridgePortFlags((NICID)id, out isolated, out hairpin);

    private SysErr? PreValidateVethPeerAttrs(string peerName, Dictionary<ushort, BytesView>? peerAttrs)
    {
        if (peerAttrs is null)
        {
            return null;
        }
        if (peerAttrs.TryGetValue(Linux.IFLA_IFNAME, out BytesView nv) && nv.ToString() == "")
        {
            return Syserr.ErrInvalidArgument;
        }
        if (peerAttrs.TryGetValue(Linux.IFLA_ADDRESS, out BytesView av) && av.Length != Tcpip.Tcpip.LinkAddressSize)
        {
            return Syserr.ErrInvalidArgument;
        }
        if (peerAttrs.TryGetValue(Linux.IFLA_MTU, out BytesView mv))
        {
            if (!mv.TryUint32(out uint mtu))
            {
                return Syserr.ErrInvalidArgument;
            }
            if (mtu < EthernetMinMTU || mtu > EthernetMaxMTU)
            {
                return SyserrNetstack.ErrInvalidOptionValue;
            }
        }
        BridgePortUpdate protUpdate = default, slaveUpdate = default;
        if (LookupNestedAttr(peerAttrs, Linux.IFLA_PROTINFO, out BytesView pv) && ParseBridgePortInfo(pv, out protUpdate) is { } perr)
        {
            return perr;
        }
        if (LookupNestedAttr(peerAttrs, Linux.IFLA_LINKINFO, out BytesView lv))
        {
            if (ParseLinkInfo(lv, out ParsedLinkInfo parsed) is { } lerr)
            {
                return lerr;
            }
            slaveUpdate = parsed.PortUpdate;
        }
        BridgePortUpdate portUpdate = MergeBridgePortUpdate(protUpdate, slaveUpdate);
        lock (_linkMu)
        {
            if (peerName != "" && TcpipStack.HasNICName(peerName))
            {
                return SyserrNetstack.ErrDuplicateNICID;
            }
            bool willBeBridgePort = false;
            if (peerAttrs.TryGetValue(Linux.IFLA_MASTER, out BytesView masterV))
            {
                if (!masterV.TryUint32(out uint master))
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (master != 0 && TcpipStack.ValidateCoordinatorTarget((NICID)master, out willBeBridgePort) is { } err)
                {
                    return SyserrNetstack.TranslateNetstackError(err);
                }
            }
            if (portUpdate.Present && !willBeBridgePort)
            {
                return SyserrNetstack.ErrNotSupported;
            }
            return null;
        }
    }

    // ---- MTU (linkmtu_xplat.go) ----

    /// <summary>Implements SIOCSIFMTU (Go: setInterfaceMTUIoctl).</summary>
    internal static SysErr? SetInterfaceMTUIoctl(IContext ctx, KTask t, in IfReq ifr)
    {
        if (!t.NetworkNamespace()!.HasCapability(ctx, Linux.CAP_NET_ADMIN))
        {
            return SyserrNetstack.ErrNotPermittedNet;
        }
        if (InetPkg.StackFromContext(ctx) is not Stack stk)
        {
            return Syserr.ErrNoDevice;
        }
        int mtu = BinaryPrimitives.ReadInt32LittleEndian(ifr.Data);
        if (mtu < 0)
        {
            return Syserr.ErrInvalidArgument;
        }
        return stk.SetLinkMTUByName(ctx, System.Text.Encoding.UTF8.GetString(ifr.Name().Span), (uint)mtu);
    }

    private SysErr? SetLinkMTUByName(IContext ctx, string name, uint mtu)
    {
        lock (_linkMu)
        {
            foreach (var (id, info) in TcpipStack.NICInfo())
            {
                if (info.Name != name)
                {
                    continue;
                }
                if (info.MTU == mtu)
                {
                    return null;
                }
                if (TcpipStack.SetNICMTU(id, mtu) is { } err)
                {
                    return SyserrNetstack.TranslateNetstackError(err);
                }
                SendChangeEvent(ctx, id);
                return null;
            }
            return Syserr.ErrNoDevice;
        }
    }

    // ---- route_localnet (linkconf_xplat.go) ----

    private Errno MartianEndpoint(int id, out Ipv4Endpoint? m)
    {
        m = null;
        if (TcpipStack.GetNetworkEndpoint((NICID)id, H.IPv4ProtocolNumber, out INetworkEndpoint? ep) is { } err)
        {
            return SyserrNetstack.TranslateNetstackError(err).ToError();
        }
        if (ep is not Ipv4Endpoint me)
        {
            return SyserrNetstack.ErrNotSupported.ToError();
        }
        m = me;
        return Errno.NOERRNO;
    }

    /// <summary>The route_localnet value of a link (Go: LinkRouteLocalnet).</summary>
    public Errno LinkRouteLocalnet(int id, out bool enabled)
    {
        enabled = false;
        Errno err = MartianEndpoint(id, out Ipv4Endpoint? m);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        enabled = m!.AllowMartianLoopback();
        return Errno.NOERRNO;
    }

    /// <summary>Sets the route_localnet value of a link (Go: SetLinkRouteLocalnet).</summary>
    public Errno SetLinkRouteLocalnet(int id, bool enable)
    {
        Errno err = MartianEndpoint(id, out Ipv4Endpoint? m);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        m!.SetAllowMartianLoopback(enable);
        return Errno.NOERRNO;
    }

    // ---- vxlan (vxlan_xplat.go) ----

    private const ushort IflaVxlanID = 1;
    private const ushort IflaVxlanGroup = 2;
    private const ushort IflaVxlanLink = 3;
    private const ushort IflaVxlanLocal = 4;
    private const ushort IflaVxlanTTL = 5;
    private const ushort IflaVxlanTOS = 6;
    private const ushort IflaVxlanLearning = 7;
    private const ushort IflaVxlanAgeing = 8;
    private const ushort IflaVxlanLimit = 9;
    private const ushort IflaVxlanPortRange = 10;
    private const ushort IflaVxlanProxy = 11;
    private const ushort IflaVxlanRSC = 12;
    private const ushort IflaVxlanL2Miss = 13;
    private const ushort IflaVxlanL3Miss = 14;
    private const ushort IflaVxlanPort = 15;
    private const ushort IflaVxlanGroup6 = 16;
    private const ushort IflaVxlanLocal6 = 17;
    private const ushort IflaVxlanUDPCsum = 18;
    private const ushort IflaVxlanUDPZeroCsum6Tx = 19;
    private const ushort IflaVxlanUDPZeroCsum6Rx = 20;
    private const ushort IflaVxlanRemcsumTx = 21;
    private const ushort IflaVxlanRemcsumRx = 22;
    private const ushort IflaVxlanGBP = 23;
    private const ushort IflaVxlanRemcsumNoPart = 24;
    private const ushort IflaVxlanCollectMeta = 25;
    private const ushort IflaVxlanLabel = 26;
    private const ushort IflaVxlanGPE = 27;
    private const ushort IflaVxlanTTLInherit = 28;
    private const ushort IflaVxlanDF = 29;
    private const byte VxlanDFInherit = 2;

    private static SysErr? VxU8(Dictionary<ushort, BytesView> a, ushort typ, out byte v, out bool present)
    {
        v = 0;
        present = a.TryGetValue(typ, out BytesView b);
        if (!present)
        {
            return null;
        }
        return b.TryUint8(out v) ? null : Syserr.ErrInvalidArgument;
    }

    private static SysErr? VxU32(Dictionary<ushort, BytesView> a, ushort typ, out uint v, out bool present)
    {
        v = 0;
        present = a.TryGetValue(typ, out BytesView b);
        if (!present)
        {
            return null;
        }
        return b.TryUint32(out v) ? null : Syserr.ErrInvalidArgument;
    }

    private static SysErr? VxAddr(Dictionary<ushort, BytesView> a, ushort typ, int size, out Address addr)
    {
        addr = default;
        if (!a.TryGetValue(typ, out BytesView b))
        {
            return null;
        }
        if (b.Length != size)
        {
            return Syserr.ErrInvalidArgument;
        }
        addr = Address.AddrFromSlice(b.Memory.Span);
        return null;
    }

    private static SysErr? ParseVxlanConfig(NewLinkRequest req, out VxlanConfig cfg)
    {
        Dictionary<ushort, BytesView> a = req.Data ?? [];
        cfg = new VxlanConfig { ID = req.ID, Learning = true, AgeingSeconds = VxlanPkg.DefaultAgeing };
        if (VxU32(a, IflaVxlanID, out uint vni, out bool ok) is { } err)
        {
            return err;
        }
        if (!ok)
        {
            return Syserr.ErrInvalidArgument;
        }
        if (vni > VxlanPkg.MaxVNI)
        {
            return Syserr.ErrRange;
        }
        cfg.VNI = vni;
        if ((a.ContainsKey(IflaVxlanGroup) && a.ContainsKey(IflaVxlanGroup6)) || (a.ContainsKey(IflaVxlanLocal) && a.ContainsKey(IflaVxlanLocal6)))
        {
            return Syserr.ErrInvalidArgument;
        }
        if (a.ContainsKey(IflaVxlanGPE))
        {
            return SyserrNetstack.ErrNotSupported;
        }
        if (VxU8(a, IflaVxlanCollectMeta, out byte meta, out bool present) is { } merr)
        {
            return merr;
        }
        if (present && meta != 0)
        {
            return SyserrNetstack.ErrNotSupported;
        }
        foreach (var (typ, size, group) in new (ushort, int, bool)[]
        {
            (IflaVxlanGroup, H.IPv4AddressSize, true),
            (IflaVxlanGroup6, H.IPv6AddressSize, true),
            (IflaVxlanLocal, H.IPv4AddressSize, false),
            (IflaVxlanLocal6, H.IPv6AddressSize, false),
        })
        {
            if (VxAddr(a, typ, size, out Address v) is { } aerr)
            {
                return aerr;
            }
            if (v.Len() != 0)
            {
                if (group)
                {
                    cfg.Group = v;
                }
                else
                {
                    cfg.Local = v;
                }
            }
        }
        if (cfg.Local.Len() != 0 && cfg.Group.Len() != 0 && cfg.Local.Len() != cfg.Group.Len())
        {
            return Syserr.ErrInvalidArgument;
        }
        if (a.TryGetValue(IflaVxlanPort, out BytesView pb))
        {
            if (pb.Length != 2)
            {
                return Syserr.ErrInvalidArgument;
            }
            cfg.Port = BinaryPrimitives.ReadUInt16BigEndian(pb.Memory.Span);
        }
        if (a.TryGetValue(IflaVxlanPortRange, out BytesView rb))
        {
            if (rb.Length != 4)
            {
                return Syserr.ErrInvalidArgument;
            }
            cfg.PortLow = BinaryPrimitives.ReadUInt16BigEndian(rb.Memory.Span);
            cfg.PortHigh = BinaryPrimitives.ReadUInt16BigEndian(rb.Memory.Span[2..]);
        }
        if (VxU32(a, IflaVxlanLink, out uint link, out bool hasLink) is { } lerr)
        {
            return lerr;
        }
        if (hasLink && link != 0)
        {
            if (!req.Stack.TcpipStack.SingleNICInfo((NICID)link, out _))
            {
                return Syserr.ErrNoDevice;
            }
            cfg.Link = (NICID)link;
        }
        foreach (ushort typ in (ReadOnlySpan<ushort>)[IflaVxlanTTL, IflaVxlanTOS, IflaVxlanDF])
        {
            if (VxU8(a, typ, out byte v, out bool has) is { } e)
            {
                return e;
            }
            if (has)
            {
                switch (typ)
                {
                    case IflaVxlanTTL:
                        cfg.TTL = v;
                        break;
                    case IflaVxlanTOS:
                        cfg.TOS = v;
                        break;
                    default:
                        cfg.DF = v;
                        break;
                }
            }
        }
        if (cfg.DF > VxlanDFInherit)
        {
            return Syserr.ErrInvalidArgument;
        }
        foreach (ushort typ in (ReadOnlySpan<ushort>)[IflaVxlanLearning, IflaVxlanProxy, IflaVxlanRSC, IflaVxlanL2Miss, IflaVxlanL3Miss,
            IflaVxlanUDPCsum, IflaVxlanUDPZeroCsum6Tx, IflaVxlanUDPZeroCsum6Rx, IflaVxlanRemcsumTx, IflaVxlanRemcsumRx])
        {
            if (VxU8(a, typ, out byte v, out bool has) is { } e)
            {
                return e;
            }
            if (!has)
            {
                continue;
            }
            bool b = v != 0;
            switch (typ)
            {
                case IflaVxlanLearning: cfg.Learning = b; break;
                case IflaVxlanProxy: cfg.Proxy = b; break;
                case IflaVxlanRSC: cfg.RSC = b; break;
                case IflaVxlanL2Miss: cfg.L2Miss = b; break;
                case IflaVxlanL3Miss: cfg.L3Miss = b; break;
                case IflaVxlanUDPCsum: cfg.UDPCsum = b; break;
                case IflaVxlanUDPZeroCsum6Tx: cfg.UDPZeroCsum6Tx = b; break;
                case IflaVxlanUDPZeroCsum6Rx: cfg.UDPZeroCsum6Rx = b; break;
                case IflaVxlanRemcsumTx: cfg.RemcsumTx = b; break;
                default: cfg.RemcsumRx = b; break;
            }
        }
        cfg.GBP = a.ContainsKey(IflaVxlanGBP);
        cfg.RemcsumNoPartial = a.ContainsKey(IflaVxlanRemcsumNoPart);
        cfg.TTLInherit = a.ContainsKey(IflaVxlanTTLInherit);
        if (VxU32(a, IflaVxlanAgeing, out uint ageing, out bool hasAgeing) is { } gerr)
        {
            return gerr;
        }
        if (hasAgeing)
        {
            cfg.AgeingSeconds = ageing;
        }
        if (VxU32(a, IflaVxlanLimit, out uint limit, out _) is { } lmerr)
        {
            return lmerr;
        }
        cfg.Limit = limit;
        if (a.TryGetValue(IflaVxlanLabel, out BytesView lb))
        {
            if (lb.Length != 4)
            {
                return Syserr.ErrInvalidArgument;
            }
            cfg.Label = BinaryPrimitives.ReadUInt32BigEndian(lb.Memory.Span);
        }
        return null;
    }

    private static (ILinkEndpoint? Ep, SysErr? Err) NewVxlanLink(IContext ctx, NewLinkRequest req)
    {
        if (ParseVxlanConfig(req, out VxlanConfig cfg) is { } err)
        {
            return (null, err);
        }
        if (VxlanPkg.New(req.Stack.TcpipStack, cfg, out VxlanEndpoint? ep) is { } verr)
        {
            return (null, VxlanSyserr(verr));
        }
        return (PacketSocketLink.New(ep!), null);
    }

    private static (uint Min, uint Max) VxlanMTURange(ILinkEndpoint ep)
    {
        if (UnwrapVxlan(ep) is { } v)
        {
            return (VxlanPkg.MinMTU, v.Config().MaxMTU());
        }
        return (0, 0);
    }

    private static VxlanEndpoint? UnwrapVxlan(ILinkEndpoint? ep)
    {
        while (ep is not null)
        {
            switch (ep)
            {
                case VxlanEndpoint e:
                    return e;
                case NestedEndpoint n:
                    ep = n.Child();
                    break;
                default:
                    return null;
            }
        }
        return null;
    }

    /// <summary>Maps a vxlan error to a syserr error (Go: VxlanSyserr).</summary>
    public static SysErr VxlanSyserr(GoError err)
    {
        if (err.Is(VxlanPkg.ErrDuplicate) || err.Is(VxlanPkg.ErrExists))
        {
            return Syserr.ErrExists;
        }
        for (GoError? e = err; e is not null; e = e.Wrapped)
        {
            if (e is Gvx.Tcpip.Link.Vxlan.StackError se)
            {
                return SyserrNetstack.TranslateNetstackError(se.Err)!;
            }
        }
        if (err.Is(VxlanPkg.ErrNotFound))
        {
            return Syserr.ErrNoFileOrDir;
        }
        if (err.Is(VxlanPkg.ErrNotSupported))
        {
            return SyserrNetstack.ErrNotSupported;
        }
        if (err.Is(VxlanPkg.ErrNoSpace))
        {
            return Syserr.ErrNoSpace;
        }
        if (err.Is(VxlanPkg.ErrBadAddress))
        {
            return Syserr.ErrAddressFamilyNotSupported;
        }
        return Syserr.ErrInvalidArgument;
    }

    /// <summary>The vxlan endpoint of NIC id, or null (Go: VxlanLink).</summary>
    public VxlanEndpoint? VxlanLink(NICID id)
    {
        if (!TcpipStack.SingleNICInfo(id, out NICInfo info) || info.Kind != "vxlan")
        {
            return null;
        }
        return UnwrapVxlan(TcpipStack.GetLinkEndpointByName(info.Name));
    }

    /// <summary>Puts the IFLA_INFO_DATA of vxlan NIC id into info (Go: VxlanInfoData).</summary>
    public void VxlanInfoData(NICID id, NestedAttr info)
    {
        VxlanEndpoint? ep = VxlanLink(id);
        if (ep is null)
        {
            return;
        }
        VxlanConfig c = ep.Config();
        var d = new NestedAttr();
        void U8(ushort typ, byte v) => d.PutAttr(typ, v);
        void Bool(ushort typ, bool v) => U8(typ, v ? (byte)1 : (byte)0);
        void Flag(ushort typ, bool v)
        {
            if (v)
            {
                d.PutAttrBytes(typ, []);
            }
        }
        Span<byte> be = stackalloc byte[4];
        d.PutAttr(IflaVxlanID, c.VNI);
        if (!c.Group.Unspecified())
        {
            d.PutAttrBytes(c.Group.Len() == H.IPv6AddressSize ? IflaVxlanGroup6 : IflaVxlanGroup, c.Group.AsSlice());
        }
        if (c.Link != 0)
        {
            d.PutAttr(IflaVxlanLink, (uint)c.Link);
        }
        if (!c.Local.Unspecified())
        {
            d.PutAttrBytes(c.Local.Len() == H.IPv6AddressSize ? IflaVxlanLocal6 : IflaVxlanLocal, c.Local.AsSlice());
        }
        U8(IflaVxlanTTL, c.TTL);
        Flag(IflaVxlanTTLInherit, c.TTLInherit);
        U8(IflaVxlanTOS, c.TOS);
        U8(IflaVxlanDF, c.DF);
        BinaryPrimitives.WriteUInt32BigEndian(be, c.Label);
        d.PutAttrBytes(IflaVxlanLabel, be);
        Bool(IflaVxlanLearning, c.Learning);
        Bool(IflaVxlanProxy, c.Proxy);
        Bool(IflaVxlanRSC, c.RSC);
        Bool(IflaVxlanL2Miss, c.L2Miss);
        Bool(IflaVxlanL3Miss, c.L3Miss);
        U8(IflaVxlanCollectMeta, 0);
        d.PutAttr(IflaVxlanAgeing, c.AgeingSeconds);
        d.PutAttr(IflaVxlanLimit, c.Limit);
        ushort low = c.PortLow, high = c.PortHigh;
        if (low == 0 && high == 0)
        {
            low = 32768;
            high = 60999;
        }
        BinaryPrimitives.WriteUInt16BigEndian(be, low);
        BinaryPrimitives.WriteUInt16BigEndian(be[2..], high);
        d.PutAttrBytes(IflaVxlanPortRange, be);
        BinaryPrimitives.WriteUInt16BigEndian(be, c.Port);
        d.PutAttrBytes(IflaVxlanPort, be[..2]);
        Bool(IflaVxlanUDPCsum, c.UDPCsum);
        Bool(IflaVxlanUDPZeroCsum6Tx, c.UDPZeroCsum6Tx);
        Bool(IflaVxlanUDPZeroCsum6Rx, c.UDPZeroCsum6Rx);
        Bool(IflaVxlanRemcsumTx, c.RemcsumTx);
        Bool(IflaVxlanRemcsumRx, c.RemcsumRx);
        Flag(IflaVxlanGBP, c.GBP);
        Flag(IflaVxlanRemcsumNoPart, c.RemcsumNoPartial);
        info.PutAttrBytes(Linux.IFLA_INFO_DATA, d.Span);
    }
}
