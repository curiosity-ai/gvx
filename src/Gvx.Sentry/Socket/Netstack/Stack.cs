// Port of pkg/sentry/socket/netstack/stack.go: inet.IStack over a netstack
// tcpip stack. route_xplat.go, the link files (*_xplat.go), and ethtool live
// in the sibling Stack*.cs files.
//
// Go iterates the link attribute map of a netlink request, so the order in
// which IFLA_ADDRESS, IFLA_IFNAME, and IFLA_MTU apply is random; the port
// applies them in ascending attribute order (docs/port/divergences.md).
// Statistics takes a StrongBox of the inet stat struct, since a boxed
// struct cannot be filled in place.

using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Inet;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using Gvx.Sync;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using H = Gvx.Tcpip.Header.Header;
using InetRoute = Gvx.Sentry.Inet.Route;
using InetStack = Gvx.Sentry.Inet.IStack;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using InetPkg = Gvx.Sentry.Inet.Inet;
using SysErr = Gvx.Syserr.Error;
using TcpipRoute = Gvx.Tcpip.Route;
using TcpipStack = Gvx.Tcpip.Stack.Stack;
using TcpipStats = Gvx.Tcpip.Stats;
using TcpProtocol = Gvx.Tcpip.Transport.Tcp.Tcp;

namespace Gvx.Sentry.Socket.Netstack;

/// <summary>inet.IStack for a netstack tcpip stack (Go: netstack.Stack).</summary>
public sealed partial class Stack : InetStack, IInterfaceEventPublisher
{
    /// <summary>The tcpip stack.</summary>
    public TcpipStack TcpipStack { get; }

    private IInterfaceEventSubscriber? _eventSubscriber;

    // Serializes link creation, modification, and deletion, like Linux's
    // per-netns rtnl_mutex (Go: linkMu).
    private readonly Lock _linkMu = new();

    // A unique identifier used for a deterministic lock order.
    private readonly ulong _id;

    private int _ipv6KeepAddrOnDown;

    private const uint DefaultMTU = 1500;

    /// <summary>Creates a Stack over s (Go: NewStack).</summary>
    public Stack(TcpipStack s, ulong id)
    {
        TcpipStack = s;
        _id = id;
        s.SetProxyARPPolicy(ProxyARPEnabled);
        s.SetRPFilterPolicy(RPFilterPolicy);
    }

    /// <summary>Go: NewStack.</summary>
    public static Stack NewStack(TcpipStack s, ulong id) => new(s, id);

    public void AddInterfaceEventSubscriber(IInterfaceEventSubscriber sub)
    {
        if (_eventSubscriber is not null)
        {
            throw new InvalidOperationException("AddInterfaceEventSubscriber called twice: multiple subscribers yet to be supported");
        }
        _eventSubscriber = sub;
    }

    internal static Interface MakeInterfaceInfo(in NICInfo ni) => new()
    {
        Name = ni.Name,
        Addr = ni.LinkAddress.AsSpan().ToArray(),
        Flags = LinuxFlags(ni),
        DeviceType = ToLinuxARPHardwareType(ni.ARPHardwareType),
        MTU = ni.MTU,
        Master = (uint)ni.Primary,
        Kind = ni.Kind,
    };

    private void SendChangeEvent(IContext ctx, NICID id)
    {
        if (_eventSubscriber is null)
        {
            return;
        }
        if (TcpipStack.SingleNICInfo(id, out NICInfo nicInfo))
        {
            _eventSubscriber.OnInterfaceChangeEvent(ctx, (int)id, MakeInterfaceInfo(nicInfo));
        }
    }

    private void SendDeleteEvent(IContext ctx, NICID id, in NICInfo nicInfo)
    {
        DropLinkState(id);
        _eventSubscriber?.OnInterfaceDeleteEvent(ctx, (int)id, MakeInterfaceInfo(nicInfo));
    }

    private void SendAddressEvent(IContext ctx, NICID id, InterfaceAddr addr, bool added)
    {
        if (_eventSubscriber is null)
        {
            return;
        }
        if (TcpipStack.SingleNICInfo(id, out NICInfo nicInfo))
        {
            _eventSubscriber.OnAddressEvent(ctx, (int)id, MakeInterfaceInfo(nicInfo), addr, added);
        }
    }

    private void SendRouteEvent(IContext ctx, TcpipRoute rt, bool added, ushort nlFlags)
    {
        if (_eventSubscriber is null)
        {
            return;
        }
        if (MakeInetRoute(rt, out InetRoute r))
        {
            _eventSubscriber.OnRouteEvent(ctx, r, added, nlFlags);
        }
    }

    public void Destroy()
    {
        RemoveRegisteredLinks(TcpipStack);
        TcpipStack.Close();
        // Go waits for the stack's goroutines in the background under
        // refs.CleanupSync.
        System.Threading.Tasks.Task.Run(TcpipStack.Wait);
    }

    public bool SupportsIPv6() => TcpipStack.CheckNetworkProtocol(H.IPv6ProtocolNumber);

    /// <summary>Converts a netstack ARP hardware type to the Linux constant.</summary>
    internal static ushort ToLinuxARPHardwareType(Gvx.Tcpip.Header.ARPHardwareType t) => t switch
    {
        Gvx.Tcpip.Header.ARPHardwareType.ARPHardwareNone => Linux.ARPHRD_NONE,
        Gvx.Tcpip.Header.ARPHardwareType.ARPHardwareLoopback => Linux.ARPHRD_LOOPBACK,
        Gvx.Tcpip.Header.ARPHardwareType.ARPHardwareEther => Linux.ARPHRD_ETHER,
        _ => throw new InvalidOperationException($"unknown ARPHRD type: {(ushort)t}"),
    };

    public Dictionary<int, Interface> Interfaces()
    {
        var @is = new Dictionary<int, Interface>();
        foreach (var (id, ni) in TcpipStack.NICInfo())
        {
            @is[(int)id] = MakeInterfaceInfo(ni);
        }
        return @is;
    }

    public int[] InterfaceIDs()
    {
        // NIC IDs are allocated monotonically, like Linux ifindex, so sorting
        // by ID is registration order.
        int[] ids = [.. Interfaces().Keys];
        Array.Sort(ids);
        return ids;
    }

    public Errno RemoveInterface(IContext ctx, int idx)
    {
        lock (_linkMu)
        {
            var nic = (NICID)idx;
            if (!TcpipStack.SingleNICInfo(nic, out NICInfo nicInfo))
            {
                return SyserrNetstack.ErrUnknownNICID.ToError();
            }
            // Removing the loopback interface is not allowed.
            if (nicInfo.Flags.Loopback)
            {
                return SyserrNetstack.ErrNotSupported.ToError();
            }
            if (SyserrNetstack.TranslateNetstackError(TcpipStack.RemoveNIC(nic)) is { } err)
            {
                return err.ToError();
            }
            SendDeleteEvent(ctx, nic, nicInfo);
            return Errno.NOERRNO;
        }
    }

    public SysErr? SetInterface(IContext ctx, Message msg)
    {
        var ifinfomsg = default(InterfaceInfoMessage);
        if (!msg.GetData(ref ifinfomsg, out AttrsView attrsView))
        {
            return Syserr.ErrInvalidArgument;
        }
        if (!attrsView.Parse(out var attrs))
        {
            return Syserr.ErrInvalidArgument;
        }
        foreach (var (attr, value) in attrs!)
        {
            switch (attr)
            {
                case Linux.IFLA_IFNAME:
                    if (value.Length < 1)
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    if (ifinfomsg.Index == 0)
                    {
                        string ifname = value.ToString();
                        foreach (var (idx, ifa) in Interfaces())
                        {
                            if (ifname == ifa.Name)
                            {
                                ifinfomsg.Index = idx;
                                break;
                            }
                        }
                    }
                    break;
                case Linux.IFLA_MASTER:
                case Linux.IFLA_PROTINFO:
                case Linux.IFLA_PROTINFO | Linux.NLA_F_NESTED:
                case Linux.IFLA_LINKINFO:
                case Linux.IFLA_LINKINFO | Linux.NLA_F_NESTED:
                case Linux.IFLA_ADDRESS:
                case Linux.IFLA_MTU:
                case Linux.IFLA_NET_NS_FD:
                case Linux.IFLA_TXQLEN:
                case Linux.IFLA_NUM_TX_QUEUES:
                case Linux.IFLA_NUM_RX_QUEUES:
                case Linux.IFLA_GSO_MAX_SEGS:
                case Linux.IFLA_GSO_MAX_SIZE:
                case Linux.IFLA_GROUP:
                    // A link has one queue here, and Linux accepts these values.
                    break;
                default:
                    Log.Warningf($"unexpected attribute: {attr:x}");
                    return SyserrNetstack.ErrNotSupported;
            }
        }
        ushort flags = msg.Header().Flags;
        if (ifinfomsg.Index == 0)
        {
            if ((flags & Linux.NLM_F_CREATE) != 0)
            {
                return NewInterface(ctx, msg, attrs);
            }
            return Syserr.ErrNoDevice;
        }
        if ((flags & (Linux.NLM_F_EXCL | Linux.NLM_F_REPLACE)) != 0)
        {
            return Syserr.ErrExists;
        }
        SysErr? err = LockSrcAndDst(ctx, attrs, out InetNamespace? dstNs);
        if (err is not null)
        {
            return err;
        }
        try
        {
            return SetLinkLockedEx(ctx, (NICID)ifinfomsg.Index, attrs, ifinfomsg.Flags, ifinfomsg.Change, dstNs, false, (flags & Linux.NLM_F_CREATE) == 0, out _, out _);
        }
        finally
        {
            UnlockSrcAndDst(ctx, dstNs);
        }
    }

    /// <summary>
    /// Locks this stack and, when linkAttrs holds IFLA_NET_NS_FD for another
    /// namespace, that namespace's stack too, and returns that namespace
    /// (Go: lockSrcAndDst). Pass the result to UnlockSrcAndDst.
    /// </summary>
    private SysErr? LockSrcAndDst(IContext ctx, Dictionary<ushort, BytesView>? linkAttrs, out InetNamespace? dstNs)
    {
        dstNs = null;
        if (linkAttrs is null || !linkAttrs.TryGetValue(Linux.IFLA_NET_NS_FD, out BytesView v))
        {
            _linkMu.Enter();
            return null;
        }
        if (!v.TryUint32(out uint fd))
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
        if (!AuthPkg.CredentialsFromContext(ctx).HasCapabilityIn(Linux.CAP_NET_ADMIN, ns!.UserNamespace()))
        {
            ns.DecRef(ctx);
            return SyserrNetstack.ErrNotPermittedNet;
        }
        var dst = (Stack)ns.Stack()!;
        if (ReferenceEquals(this, dst))
        {
            ns.DecRef(ctx);
            _linkMu.Enter();
            return null;
        }
        // No failures from here; UnlockSrcAndDst drops the reference.
        if (_id < dst._id)
        {
            _linkMu.Enter();
            dst._linkMu.Enter();
        }
        else
        {
            dst._linkMu.Enter();
            _linkMu.Enter();
        }
        dstNs = ns;
        return null;
    }

    private void UnlockSrcAndDst(IContext ctx, InetNamespace? ns)
    {
        if (ns is null)
        {
            _linkMu.Exit();
            return;
        }
        var dst = (Stack)ns.Stack()!;
        if (ReferenceEquals(this, dst))
        {
            throw new InvalidOperationException("unlockSrcAndDst called with dst == src");
        }
        if (_id < dst._id)
        {
            dst._linkMu.Exit();
            _linkMu.Exit();
        }
        else
        {
            _linkMu.Exit();
            dst._linkMu.Exit();
        }
        ns.DecRef(ctx);
    }

    // Preconditions: _linkMu is held, and the destination's too if dstNs is not null.
    private SysErr? SetLinkLocked(IContext ctx, NICID id, Dictionary<ushort, BytesView>? linkAttrs, uint flags, uint change, InetNamespace? dstNs) =>
        SetLinkLockedEx(ctx, id, linkAttrs, flags, change, dstNs, false, false, out _, out _);

    /// <summary>
    /// Applies linkAttrs and the ifi_flags and ifi_change of a request to NIC
    /// id (Go: setLinkLockedEx). curStack and curID name the NIC afterwards,
    /// which differ from this stack and id when the NIC moved namespaces.
    /// </summary>
    private SysErr? SetLinkLockedEx(IContext ctx, NICID id, Dictionary<ushort, BytesView>? linkAttrs, uint flags, uint change, InetNamespace? dstNs, bool creating, bool applyInfoData, out Stack curStack, out NICID curID)
    {
        Stack src = this;
        bool changed = false;
        SysErr? retErr = null;
        try
        {
            retErr = SetLinkLockedCore(ctx, ref id, linkAttrs, flags, change, dstNs, creating, applyInfoData, ref src, ref changed);
            return retErr;
        }
        finally
        {
            curStack = src;
            curID = id;
            // Emit RTM_NEWLINK whenever mutations occurred, except when a
            // newly created NIC failed setup and is about to be removed.
            if (changed && (retErr is null || !creating))
            {
                src.SendChangeEvent(ctx, id);
            }
        }
    }

    private static IEnumerable<KeyValuePair<ushort, BytesView>> Sorted(Dictionary<ushort, BytesView>? attrs) =>
        attrs is null ? [] : attrs.OrderBy(kv => kv.Key);

    private SysErr? SetLinkLockedCore(IContext ctx, ref NICID id, Dictionary<ushort, BytesView>? linkAttrs, uint flags, uint change, InetNamespace? dstNs, bool creating, bool applyInfoData, ref Stack src, ref bool changed)
    {
        if (!src.TcpipStack.SingleNICInfo(id, out NICInfo nicInfo))
        {
            return SyserrNetstack.ErrUnknownNICID;
        }
        linkAttrs ??= [];
        // Reject an unsupported flag change before applying any attribute.
        bool setFlags = flags != 0 || change != 0;
        uint want = 0;
        if (setFlags)
        {
            SysErr? ferr = CombineLinkFlags(LinuxFlags(nicInfo), flags, change, out want);
            if (ferr is not null)
            {
                Log.Warningf($"Unsupported interface flag change: ifi_flags {flags:#x}, ifi_change {change:#x}");
                return ferr;
            }
        }
        Stack dst = src;
        if (dstNs is not null)
        {
            dst = (Stack)dstNs.Stack()!;
        }

        // Validate name, address, MTU, link info, master, and bridge port
        // attributes before any change, so invalid requests fail atomically.
        string targetName = nicInfo.Name;
        if (linkAttrs.TryGetValue(Linux.IFLA_IFNAME, out BytesView nameV))
        {
            targetName = nameV.ToString();
            if (targetName == "")
            {
                return Syserr.ErrInvalidArgument;
            }
        }
        if (!ReferenceEquals(dst, src))
        {
            if (dst.TcpipStack.HasNICName(targetName))
            {
                return SyserrNetstack.ErrDuplicateNICID;
            }
        }
        else if (targetName != nicInfo.Name && src.TcpipStack.HasNICName(targetName))
        {
            return SyserrNetstack.ErrDuplicateNICID;
        }
        if (linkAttrs.TryGetValue(Linux.IFLA_ADDRESS, out BytesView addrV) && addrV.Length != Tcpip.Tcpip.LinkAddressSize)
        {
            return Syserr.ErrInvalidArgument;
        }
        if (linkAttrs.TryGetValue(Linux.IFLA_MTU, out BytesView mtuV))
        {
            if (!mtuV.TryUint32(out uint mtu))
            {
                return Syserr.ErrInvalidArgument;
            }
            if (src.TcpipStack.ValidateNICMTU(id, mtu) is { } merr)
            {
                return SyserrNetstack.TranslateNetstackError(merr);
            }
        }
        BridgePortUpdate protUpdate = default, slaveUpdate = default;
        Dictionary<ushort, BytesView>? infoData = null;
        if (LookupNestedAttr(linkAttrs, Linux.IFLA_PROTINFO, out BytesView protV))
        {
            SysErr? perr = ParseBridgePortInfo(protV, out protUpdate);
            if (perr is not null)
            {
                return perr;
            }
        }
        if (LookupNestedAttr(linkAttrs, Linux.IFLA_LINKINFO, out BytesView liV))
        {
            SysErr? lerr = ParseLinkInfo(liV, out ParsedLinkInfo parsed);
            if (lerr is not null)
            {
                return lerr;
            }
            slaveUpdate = parsed.PortUpdate;
            if (applyInfoData && !creating && parsed.HasInfoData)
            {
                if (!new AttrsView(parsed.InfoData.Memory).Parse(out infoData))
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (src.ValidateRegisteredLinkChange(nicInfo.Kind) is { } verr)
                {
                    return verr;
                }
            }
        }
        BridgePortUpdate portUpdate = MergeBridgePortUpdate(protUpdate, slaveUpdate);

        bool hasMaster = false;
        uint master = 0;
        bool willBeBridgePort = false;
        if (linkAttrs.TryGetValue(Linux.IFLA_MASTER, out BytesView masterV))
        {
            if (!masterV.TryUint32(out master))
            {
                return Syserr.ErrInvalidArgument;
            }
            hasMaster = true;
            if (master != 0)
            {
                Error? terr;
                if (ReferenceEquals(dst, src))
                {
                    terr = src.TcpipStack.ValidateNICCoordinator(id, (NICID)master, out willBeBridgePort);
                }
                else if (src.TcpipStack.IsCoordinatorNIC(id))
                {
                    terr = ErrNoSuchFile.Instance;
                }
                else
                {
                    terr = dst.TcpipStack.ValidateCoordinatorTarget((NICID)master, out willBeBridgePort);
                }
                if (terr is not null)
                {
                    return SyserrNetstack.TranslateNetstackError(terr);
                }
            }
        }
        else if (ReferenceEquals(dst, src))
        {
            willBeBridgePort = src.TcpipStack.BridgePortFlags(id, out _, out _);
        }
        if (portUpdate.Present && !willBeBridgePort)
        {
            return SyserrNetstack.ErrNotSupported;
        }

        if (!ReferenceEquals(dst, src))
        {
            NICID oldID = id;
            // Linux closes a device before it moves it to another network
            // namespace, so the link is down in the new namespace.
            if (src.SetLinkAdminState(ctx, id, false) is { } aerr)
            {
                return aerr;
            }
            if (src.TcpipStack.SetNICStackWithName(id, dst.TcpipStack, targetName, out NICID newID) is { } serr)
            {
                id = newID;
                return SyserrNetstack.TranslateNetstackError(serr);
            }
            id = newID;
            dst.DisableMovedLink(id, nicInfo.Kind);
            src.MoveLinkState(oldID, dst, id);
            if (!creating)
            {
                // Inform about the exit from the old namespace.
                src.SendDeleteEvent(ctx, oldID, nicInfo);
            }
            // Inform about the entry into the new namespace.
            changed = true;
            if (!dst.TcpipStack.SingleNICInfo(id, out nicInfo))
            {
                // dst._linkMu is held, so this cannot happen.
                Log.Warningf($"Newly rehomed NIC {(int)id} not found in new stack");
                src = dst;
                return SyserrNetstack.ErrUnknownNICID;
            }
            src = dst;
        }

        foreach (var (t, v) in Sorted(linkAttrs))
        {
            switch (t)
            {
                case Linux.IFLA_MASTER:
                    // Enslavement applies after the up/down change below, as in
                    // Linux's do_setlink.
                    break;
                case Linux.IFLA_ADDRESS:
                {
                    if (v.Length != Tcpip.Tcpip.LinkAddressSize)
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    var addr = new LinkAddress(v.Memory.Span);
                    if (nicInfo.LinkAddress == addr)
                    {
                        continue;
                    }
                    if (src.TcpipStack.SetNICAddress(id, addr) is { } e)
                    {
                        return SyserrNetstack.TranslateNetstackError(e);
                    }
                    changed = true;
                    break;
                }
                case Linux.IFLA_IFNAME:
                {
                    if (nicInfo.Name == v.ToString())
                    {
                        continue;
                    }
                    if (src.TcpipStack.SetNICName(id, v.ToString()) is { } e)
                    {
                        return SyserrNetstack.TranslateNetstackError(e);
                    }
                    changed = true;
                    break;
                }
                case Linux.IFLA_MTU:
                {
                    if (!v.TryUint32(out uint mtu))
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    if (nicInfo.MTU == mtu)
                    {
                        continue;
                    }
                    if (src.TcpipStack.SetNICMTU(id, mtu) is { } e)
                    {
                        return SyserrNetstack.TranslateNetstackError(e);
                    }
                    changed = true;
                    break;
                }
                case Linux.IFLA_TXQLEN:
                    // IFLA_TXQLEN is not supported.
                    break;
            }
        }

        if (infoData is not null)
        {
            SysErr? cerr = src.ChangeRegisteredLinkCore(ctx, id, infoData, out bool applied);
            if (cerr is not null)
            {
                return cerr;
            }
            if (applied)
            {
                changed = true;
            }
        }

        // Apply the up/down change after the attribute changes. Skip a no-op
        // change, as Linux sends no notification for it.
        bool up = (want & Linux.IFF_UP) != 0;
        if (setFlags && up != nicInfo.Flags.Up)
        {
            if (src.SetUpLocked(ctx, id, up) is { } uerr)
            {
                return uerr;
            }
            changed = true;
        }

        // Apply enslavement after the up/down change, as Linux's do_setlink
        // does, and before bridge port attributes.
        if (hasMaster)
        {
            if (master == 0)
            {
                if (src.TcpipStack.ClearNICCoordinator(id, out bool detached) is { } e)
                {
                    return SyserrNetstack.TranslateNetstackError(e);
                }
                if (detached)
                {
                    changed = true;
                }
            }
            else
            {
                if (src.TcpipStack.EnsureNICCoordinator(id, (NICID)master, out bool attached) is { } e)
                {
                    return SyserrNetstack.TranslateNetstackError(e);
                }
                if (attached)
                {
                    changed = true;
                }
            }
        }

        if (portUpdate.Present)
        {
            SysErr? berr = src.ApplyBridgePortUpdate(id, portUpdate, out bool portChanged);
            if (berr is not null)
            {
                return berr;
            }
            if (portChanged)
            {
                changed = true;
            }
        }
        return null;
    }

    // The flags userspace can change on Linux but netstack does not model.
    private const uint UnmodeledLinkFlags = Linux.IFF_DEBUG | Linux.IFF_NOTRAILERS | Linux.IFF_NOARP |
        Linux.IFF_DYNAMIC | Linux.IFF_MULTICAST | Linux.IFF_PORTSEL | Linux.IFF_AUTOMEDIA |
        Linux.IFF_PROMISC | Linux.IFF_ALLMULTI;

    /// <summary>
    /// Returns the complete flags a request asks for on a NIC with flags cur,
    /// like Linux's rtnl_dev_combine_flags (Go: combineLinkFlags).
    /// </summary>
    internal static SysErr? CombineLinkFlags(uint curFlags, uint flags, uint change, out uint result)
    {
        if (change != 0)
        {
            flags = (flags & change) | (curFlags & ~change);
        }
        if (((flags ^ curFlags) & UnmodeledLinkFlags) != 0)
        {
            result = 0;
            return SyserrNetstack.ErrNotSupported;
        }
        result = flags;
        return null;
    }

    /// <summary>Sets the complete interface flags of id, like SIOCSIFFLAGS.</summary>
    public SysErr? SetInterfaceFlags(IContext ctx, NICID id, uint flags)
    {
        lock (_linkMu)
        {
            if (!TcpipStack.SingleNICInfo(id, out NICInfo nicInfo))
            {
                return Syserr.ErrNoDevice;
            }
            SysErr? err = CombineLinkFlags(LinuxFlags(nicInfo), flags, 0, out uint want);
            if (err is not null)
            {
                Log.Debugf($"Unsupported interface flag change: flags {flags:#x}");
                return err;
            }
            bool up = (want & Linux.IFF_UP) != 0;
            if (up != nicInfo.Flags.Up)
            {
                if (SetUpLocked(ctx, id, up) is { } uerr)
                {
                    return uerr;
                }
                SendChangeEvent(ctx, id);
            }
            return null;
        }
    }

    // Brings id up or down, like Linux's dev_open and dev_close.
    // Preconditions: _linkMu is held.
    private SysErr? SetUpLocked(IContext ctx, NICID id, bool up)
    {
        if (SetAdminKindUp(id, up, out SysErr? kerr))
        {
            return kerr;
        }
        if (!up)
        {
            // Snapshot addresses before disabling: IPv6 address enumeration
            // hides addresses while disabled.
            TcpipStack.AllAddressInfo().TryGetValue(id, out List<ProtocolAddressInfo>? addrs);
            if (TcpipStack.DisableNIC(id) is { } derr)
            {
                return SyserrNetstack.TranslateNetstackError(derr);
            }
            RemoveIPv6Addrs(ctx, id, addrs ?? []);
            return null;
        }
        if (TcpipStack.EnableNIC(id) is { } eerr)
        {
            return SyserrNetstack.TranslateNetstackError(eerr);
        }
        // Restore the connected routes of IPv6 addresses kept across the down.
        if (TcpipStack.AllAddressInfo().TryGetValue(id, out List<ProtocolAddressInfo>? now))
        {
            foreach (ProtocolAddressInfo addr in now)
            {
                if (addr.Protocol == H.IPv6ProtocolNumber)
                {
                    AddConnectedRoute(ctx, id, addr.AddressWithPrefix);
                }
            }
        }
        // As Linux, auto-configure the interface's addresses when it comes up.
        return AddrconfInitAutoAddrs(ctx, id);
    }

    // Adds the addresses Linux auto-configures when an interface comes up.
    private SysErr? AddrconfInitAutoAddrs(IContext ctx, NICID id)
    {
        if (!TcpipStack.SingleNICInfo(id, out NICInfo nicInfo))
        {
            return SyserrNetstack.ErrUnknownNICID;
        }
        if (nicInfo.Flags.Loopback)
        {
            return AddLoopbackAddrs(ctx, id);
        }
        return AddLinkLocalAddr(ctx, id, nicInfo.LinkAddress);
    }

    // The addresses Linux assigns to a loopback interface when it comes up.
    private static readonly ProtocolAddress[] s_loopbackAddrs =
    [
        new() { Protocol = H.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(H.IPv4Loopback, 8) },
        new() { Protocol = H.IPv6ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(H.IPv6Loopback, H.IPv6AddressSize * 8) },
    ];

    private SysErr? AddLoopbackAddrs(IContext ctx, NICID id)
    {
        foreach (ProtocolAddress pa in s_loopbackAddrs)
        {
            if (pa.Protocol == H.IPv6ProtocolNumber && !SupportsIPv6())
            {
                continue;
            }
            SysErr? err = AddInterfaceAddrCore(ctx, id, pa);
            if (err is not null && err != SyserrNetstack.ErrDuplicateAddress)
            {
                return err;
            }
        }
        return null;
    }

    private SysErr? AddLinkLocalAddr(IContext ctx, NICID id, LinkAddress linkAddr)
    {
        if (!SupportsIPv6() || !H.IsValidUnicastEthernetAddress(linkAddr))
        {
            return null;
        }
        var pa = new ProtocolAddress
        {
            Protocol = H.IPv6ProtocolNumber,
            AddressWithPrefix = new AddressWithPrefix(H.LinkLocalAddr(linkAddr), H.IPv6LinkLocalPrefix.PrefixLen),
        };
        SysErr? err = AddInterfaceAddrCore(ctx, id, pa);
        if (err is not null && err != SyserrNetstack.ErrDuplicateAddress)
        {
            return err;
        }
        return null;
    }

    // Handles IPv6 state when id goes down, like Linux's addrconf_ifdown.
    private void RemoveIPv6Addrs(IContext ctx, NICID id, List<ProtocolAddressInfo> addrs)
    {
        // The kernel removes these, so notifications carry port 0 and seq 0.
        ctx = InetPkg.WithNetlinkOrigin(ctx, default);
        var removed = new List<TcpipRoute>();
        TcpipStack.RemoveRoutes(rt =>
        {
            if (rt.NIC != id || rt.Destination.ID().BitLen() != H.IPv6AddressSize * 8)
            {
                return false;
            }
            removed.Add(rt);
            return true;
        });
        foreach (TcpipRoute rt in removed)
        {
            SendRouteEvent(ctx, rt, false, 0);
        }
        bool keepAddrOnDown = IPv6KeepAddrOnDown();
        foreach (ProtocolAddressInfo addr in addrs)
        {
            if (!ShouldRemoveIPv6AddrOnDown(addr, keepAddrOnDown))
            {
                continue;
            }
            var protocolAddress = new ProtocolAddress { Protocol = addr.Protocol, AddressWithPrefix = addr.AddressWithPrefix };
            SysErr? err = RemoveInterfaceAddrCore(ctx, id, protocolAddress);
            if (err is not null && err != SyserrNetstack.ErrBadLocalAddress)
            {
                Log.Warningf($"Failed to remove IPv6 address {addr.AddressWithPrefix} from NIC {(int)id} on interface down: {err}");
            }
        }
    }

    private static bool ShouldRemoveIPv6AddrOnDown(ProtocolAddressInfo addr, bool keepAddrOnDown)
    {
        if (addr.Protocol != H.IPv6ProtocolNumber)
        {
            return false;
        }
        if (!keepAddrOnDown)
        {
            return true;
        }
        return !addr.Permanent || IPv6AddrIsLocal(addr.AddressWithPrefix.Address);
    }

    private static bool IPv6AddrIsLocal(Address addr) => H.IsV6LinkLocalUnicastAddress(addr) || H.IsV6LoopbackAddress(addr);

    /// <summary>
    /// Returns the first free name prefix+N, counting from zero, like Linux's
    /// dev_alloc_name; it must also be free in dstNs when given.
    /// </summary>
    private string AllocDeviceName(string prefix, InetNamespace? dstNs)
    {
        var taken = new HashSet<string>();
        foreach (NICInfo ni in TcpipStack.NICInfo().Values)
        {
            taken.Add(ni.Name);
        }
        if (dstNs is not null)
        {
            foreach (NICInfo ni in ((Stack)dstNs.Stack()!).TcpipStack.NICInfo().Values)
            {
                taken.Add(ni.Name);
            }
        }
        for (long i = 0; ; i++)
        {
            string name = prefix + i.ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (!taken.Contains(name))
            {
                return name;
            }
        }
    }

    public Dictionary<int, InterfaceAddr[]> InterfaceAddrs()
    {
        var nicAddrs = new Dictionary<int, InterfaceAddr[]>();
        foreach (var (id, ni) in TcpipStack.NICInfo())
        {
            var addrs = new List<InterfaceAddr>();
            foreach (ProtocolAddress a in ni.ProtocolAddresses)
            {
                byte family;
                if (a.Protocol == H.IPv4ProtocolNumber)
                {
                    family = Linux.AF_INET;
                }
                else if (a.Protocol == H.IPv6ProtocolNumber)
                {
                    family = Linux.AF_INET6;
                }
                else
                {
                    Log.Warningf($"Unknown network protocol in {a}");
                    continue;
                }
                addrs.Add(new InterfaceAddr
                {
                    Family = family,
                    PrefixLen = (byte)a.AddressWithPrefix.PrefixLen,
                    Addr = a.AddressWithPrefix.Address.AsSlice().ToArray(),
                });
            }
            nicAddrs[(int)id] = [.. addrs];
        }
        return nicAddrs;
    }

    /// <summary>Converts an InterfaceAddr to a ProtocolAddress (Go: convertAddr).</summary>
    internal static Errno ConvertAddr(InterfaceAddr addr, out ProtocolAddress protocolAddress)
    {
        protocolAddress = default;
        NetworkProtocolNumber protocol;
        Address address;
        byte[] a = addr.Addr ?? [];
        switch (addr.Family)
        {
            case Linux.AF_INET:
                if (a.Length != H.IPv4AddressSize || addr.PrefixLen > H.IPv4AddressSize * 8)
                {
                    return Errno.EINVAL;
                }
                protocol = H.IPv4ProtocolNumber;
                address = Address.AddrFrom4Slice(a);
                break;
            case Linux.AF_INET6:
                if (a.Length != H.IPv6AddressSize || addr.PrefixLen > H.IPv6AddressSize * 8)
                {
                    return Errno.EINVAL;
                }
                protocol = H.IPv6ProtocolNumber;
                address = Address.AddrFrom16Slice(a);
                break;
            default:
                return Errno.EOPNOTSUPP;
        }
        protocolAddress = new ProtocolAddress { Protocol = protocol, AddressWithPrefix = new AddressWithPrefix(address, addr.PrefixLen) };
        return Errno.NOERRNO;
    }

    /// <summary>Converts a ProtocolAddress to an InterfaceAddr (Go: makeInterfaceAddr).</summary>
    internal static InterfaceAddr MakeInterfaceAddr(in ProtocolAddress protocolAddress) => new()
    {
        Family = protocolAddress.Protocol == H.IPv6ProtocolNumber ? (byte)Linux.AF_INET6 : (byte)Linux.AF_INET,
        PrefixLen = (byte)protocolAddress.AddressWithPrefix.PrefixLen,
        Addr = protocolAddress.AddressWithPrefix.Address.AsSlice().ToArray(),
    };

    public Errno AddInterfaceAddr(IContext ctx, int idx, InterfaceAddr addr)
    {
        Errno err = ConvertAddr(addr, out ProtocolAddress protocolAddress);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return AddInterfaceAddrCore(ctx, (NICID)idx, protocolAddress).ToError();
    }

    // Attaches protocolAddress and adds its connected route, as Linux does.
    private SysErr? AddInterfaceAddrCore(IContext ctx, NICID nicID, ProtocolAddress protocolAddress)
    {
        if (TcpipStack.AddProtocolAddress(nicID, protocolAddress, default) is { } err)
        {
            return SyserrNetstack.TranslateNetstackError(err);
        }
        SendAddressEvent(ctx, nicID, MakeInterfaceAddr(protocolAddress), true);
        AddConnectedRoute(ctx, nicID, protocolAddress.AddressWithPrefix);
        return null;
    }

    // Adds the connected route of addr's subnet, like addrconf_prefix_route.
    private void AddConnectedRoute(IContext ctx, NICID nicID, AddressWithPrefix addr) => AddPrefixRoute(ctx, addr, nicID);

    public Errno RemoveInterfaceAddr(IContext ctx, int idx, InterfaceAddr addr)
    {
        Errno err = ConvertAddr(addr, out ProtocolAddress protocolAddress);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return RemoveInterfaceAddrCore(ctx, (NICID)idx, protocolAddress).ToError();
    }

    private SysErr? RemoveInterfaceAddrCore(IContext ctx, NICID nicID, ProtocolAddress protocolAddress)
    {
        if (TcpipStack.RemoveAddress(nicID, protocolAddress.AddressWithPrefix.Address) is { } err)
        {
            return SyserrNetstack.TranslateNetstackError(err);
        }
        SendAddressEvent(ctx, nicID, MakeInterfaceAddr(protocolAddress), false);
        RemovePrefixRoute(ctx, protocolAddress, nicID);
        return null;
    }

    public bool IPv6KeepAddrOnDown() => Volatile.Read(ref _ipv6KeepAddrOnDown) != 0;

    public Errno SetIPv6KeepAddrOnDown(bool enabled)
    {
        Volatile.Write(ref _ipv6KeepAddrOnDown, enabled ? 1 : 0);
        return Errno.NOERRNO;
    }

    public Errno TCPReceiveBufferSize(out TCPBufferSize size)
    {
        var rs = new TCPReceiveBufferSizeRangeOption();
        Error? err = TcpipStack.TransportProtocolOption(TcpProtocol.ProtocolNumber, rs);
        size = new TCPBufferSize { Min = rs.Min, Default = rs.Default, Max = rs.Max };
        return SyserrNetstack.TranslateNetstackError(err).ToError();
    }

    public Errno SetTCPReceiveBufferSize(TCPBufferSize size) =>
        SyserrNetstack.TranslateNetstackError(TcpipStack.SetTransportProtocolOption(TcpProtocol.ProtocolNumber,
            new TCPReceiveBufferSizeRangeOption { Min = size.Min, Default = size.Default, Max = size.Max })).ToError();

    public Errno TCPSendBufferSize(out TCPBufferSize size)
    {
        var ss = new TCPSendBufferSizeRangeOption();
        Error? err = TcpipStack.TransportProtocolOption(TcpProtocol.ProtocolNumber, ss);
        size = new TCPBufferSize { Min = ss.Min, Default = ss.Default, Max = ss.Max };
        return SyserrNetstack.TranslateNetstackError(err).ToError();
    }

    public Errno SetTCPSendBufferSize(TCPBufferSize size) =>
        SyserrNetstack.TranslateNetstackError(TcpipStack.SetTransportProtocolOption(TcpProtocol.ProtocolNumber,
            new TCPSendBufferSizeRangeOption { Min = size.Min, Default = size.Default, Max = size.Max })).ToError();

    public Errno TCPSACKEnabled(out bool enabled)
    {
        var sack = new Tcpip.TCPSACKEnabled();
        Error? err = TcpipStack.TransportProtocolOption(TcpProtocol.ProtocolNumber, sack);
        enabled = sack.Value;
        return SyserrNetstack.TranslateNetstackError(err).ToError();
    }

    public Errno SetTCPSACKEnabled(bool enabled) =>
        SyserrNetstack.TranslateNetstackError(TcpipStack.SetTransportProtocolOption(TcpProtocol.ProtocolNumber, new Tcpip.TCPSACKEnabled { Value = enabled })).ToError();

    public Errno TCPRecovery(out TCPLossRecovery recovery)
    {
        var opt = new Tcpip.TCPRecovery();
        if (TcpipStack.TransportProtocolOption(TcpProtocol.ProtocolNumber, opt) is { } err)
        {
            recovery = 0;
            return SyserrNetstack.TranslateNetstackError(err).ToError();
        }
        recovery = (TCPLossRecovery)opt.Value;
        return Errno.NOERRNO;
    }

    public Errno SetTCPRecovery(TCPLossRecovery recovery) =>
        SyserrNetstack.TranslateNetstackError(TcpipStack.SetTransportProtocolOption(TcpProtocol.ProtocolNumber, new Tcpip.TCPRecovery { Value = (int)recovery })).ToError();

    /// <summary>
    /// Fills stat, a StrongBox of an inet stat struct (Go passes a pointer).
    /// For StatDev, arg names the interface.
    /// </summary>
    public Errno Statistics(object? stat, string arg)
    {
        TcpipStats netStats = Stats();
        switch (stat)
        {
            case StrongBox<StatDev> dev:
                foreach (NICInfo ni in TcpipStack.NICInfo().Values)
                {
                    if (ni.Name != arg)
                    {
                        continue;
                    }
                    var v = new StatDev();
                    // Receive section: bytes, packets, then six zeros.
                    v[0] = ni.Stats.Rx.Bytes.Value();
                    v[1] = ni.Stats.Rx.Packets.Value();
                    // Transmit section: bytes, packets, then six zeros.
                    v[8] = ni.Stats.Tx.Bytes.Value();
                    v[9] = ni.Stats.Tx.Packets.Value();
                    dev.Value = v;
                    break;
                }
                return Errno.NOERRNO;
            case StrongBox<StatSNMPIP> ipBox:
            {
                IPStats ip = netStats.IP;
                var v = new StatSNMPIP();
                v[2] = ip.PacketsReceived.Value();
                v[4] = ip.InvalidDestinationAddressesReceived.Value();
                v[8] = ip.PacketsDelivered.Value();
                v[9] = ip.PacketsSent.Value();
                v[10] = ip.OutgoingPacketErrors.Value();
                ipBox.Value = v;
                return Errno.NOERRNO;
            }
            case StrongBox<StatSNMPICMP> icmpBox:
            {
                ICMPv4PacketStats @in = netStats.ICMP.V4.PacketsReceived.ICMPv4PacketStats;
                ICMPv4PacketStats @out = netStats.ICMP.V4.PacketsSent.ICMPv4PacketStats;
                TcpipStats metrics = NetstackMetrics.Metrics;
                var v = new StatSNMPICMP();
                v[1] = metrics.ICMP.V4.PacketsSent.Dropped.Value();
                v[3] = @in.DstUnreachable.Value();
                v[4] = @in.TimeExceeded.Value();
                v[5] = @in.ParamProblem.Value();
                v[6] = @in.SrcQuench.Value();
                v[7] = @in.Redirect.Value();
                v[8] = @in.EchoRequest.Value();
                v[9] = @in.EchoReply.Value();
                v[10] = @in.Timestamp.Value();
                v[11] = @in.TimestampReply.Value();
                v[12] = @in.InfoRequest.Value();
                v[13] = @in.InfoReply.Value();
                v[15] = metrics.ICMP.V4.PacketsReceived.Invalid.Value();
                v[16] = @out.DstUnreachable.Value();
                v[17] = @out.TimeExceeded.Value();
                v[18] = @out.ParamProblem.Value();
                v[19] = @out.SrcQuench.Value();
                v[20] = @out.Redirect.Value();
                v[21] = @out.EchoRequest.Value();
                v[22] = @out.EchoReply.Value();
                v[23] = @out.Timestamp.Value();
                v[24] = @out.TimestampReply.Value();
                v[25] = @out.InfoRequest.Value();
                v[26] = @out.InfoReply.Value();
                icmpBox.Value = v;
                return Errno.NOERRNO;
            }
            case StrongBox<StatSNMPTCP> tcpBox:
            {
                TCPStats tcp = netStats.TCP;
                // RFC 2012 (updates 1213): SNMPv2-MIB-TCP.
                var v = new StatSNMPTCP();
                v[0] = 1;
                v[1] = 200;
                v[2] = 120000;
                v[3] = ulong.MaxValue;
                v[4] = tcp.ActiveConnectionOpenings.Value();
                v[5] = tcp.PassiveConnectionOpenings.Value();
                v[6] = tcp.FailedConnectionAttempts.Value();
                v[7] = tcp.EstablishedResets.Value();
                v[8] = tcp.CurrentEstablished.Value();
                v[9] = tcp.ValidSegmentsReceived.Value();
                v[10] = tcp.SegmentsSent.Value();
                v[11] = tcp.Retransmits.Value();
                v[12] = tcp.InvalidSegmentsReceived.Value();
                v[13] = tcp.ResetsSent.Value();
                v[14] = tcp.ChecksumErrors.Value();
                tcpBox.Value = v;
                return Errno.NOERRNO;
            }
            case StrongBox<StatSNMPUDP> udpBox:
            {
                UDPStats udp = netStats.UDP;
                var v = new StatSNMPUDP();
                v[0] = udp.PacketsReceived.Value();
                v[1] = udp.UnknownPortErrors.Value();
                v[3] = udp.PacketsSent.Value();
                v[4] = udp.ReceiveBufferErrors.Value();
                v[6] = udp.ChecksumErrors.Value();
                udpBox.Value = v;
                return Errno.NOERRNO;
            }
            default:
                return Syserr.ErrEndpointOperation.ToError();
        }
    }

    public TcpipStats Stats() => TcpipStack.Stats();

    public InetRoute[] RouteTable()
    {
        var routeTable = new List<InetRoute>();
        foreach (TcpipRoute rt in TcpipStack.GetRouteTable())
        {
            if (MakeInetRoute(rt, out InetRoute r))
            {
                routeTable.Add(r);
            }
        }
        // netstack keeps routes in lookup order, but userspace relies on the
        // order in which Linux dumps its FIB. The sort is stable.
        return [.. routeTable.OrderBy(r => r, Comparer<InetRoute>.Create((a, b) => CompareRouteDumpOrder(a, b)))];
    }

    /// <summary>Converts a netstack route to its RTM_GETROUTE form (Go: makeInetRoute).</summary>
    internal static bool MakeInetRoute(TcpipRoute rt, out InetRoute r) => MakeInetRouteXplat(rt, out r);

    /// <summary>Orders routes as Linux dumps them (Go: compareRouteDumpOrder).</summary>
    internal static int CompareRouteDumpOrder(in InetRoute a, in InetRoute b)
    {
        if (a.Family != b.Family)
        {
            return a.Family.CompareTo(b.Family);
        }
        int bits = H.IPv4AddressSizeBits;
        if (a.Family == Linux.AF_INET6)
        {
            bits = Math.Min(a.DstLen, b.DstLen);
        }
        int c = ComparePrefix(a.DstAddr ?? [], b.DstAddr ?? [], bits);
        if (c != 0)
        {
            return c;
        }
        return b.DstLen.CompareTo(a.DstLen);
    }

    private static int ComparePrefix(byte[] a, byte[] b, int bits)
    {
        int n = bits / 8;
        int c = a.AsSpan(0, n).SequenceCompareTo(b.AsSpan(0, n));
        if (c != 0)
        {
            return Math.Sign(c);
        }
        int rem = bits % 8;
        if (rem != 0)
        {
            byte mask = (byte)(0xff << (8 - rem));
            return (a[n] & mask).CompareTo(b[n] & mask);
        }
        return 0;
    }

    public SysErr? RemoveRoute(IContext ctx, Message msg) => RemoveRouteXplat(ctx, msg);

    public SysErr? NewRoute(IContext ctx, Message msg) => NewRouteXplat(ctx, msg);

    /// <summary>
    /// Returns the nlmsg_flags of the RTM_NEWROUTE notification for rt, as
    /// fib_table_insert and fib6_add_rt2node report them (Go: newRouteFlags).
    /// </summary>
    internal static ushort NewRouteFlags(TcpipRoute rt, bool sameDst, ushort reqFlags)
    {
        ushort flags = Linux.NLM_F_CREATE;
        if (!sameDst)
        {
            flags |= Linux.NLM_F_EXCL;
        }
        bool v4 = rt.Destination.ID().Len() == H.IPv4AddressSize;
        if ((reqFlags & Linux.NLM_F_APPEND) != 0 && (sameDst || !v4))
        {
            flags |= Linux.NLM_F_APPEND;
        }
        return flags;
    }

    private SysErr? CheckGateway(Message msg, TcpipRoute route) => CheckGatewayXplat(msg, route);

    public void Pause() => TcpipStack.Pause();

    /// <summary>Save and restore of the tcpip stack are not ported.</summary>
    public void Restore() => throw new NotSupportedException("netstack restore is not ported");

    /// <summary>Save and restore of the tcpip stack are not ported.</summary>
    public void ResetConfig() => throw new NotSupportedException("netstack ResetConfig is not ported");

    public void Resume() => TcpipStack.Resume();

    public ITransportEndpoint[] RegisteredEndpoints() => [.. TcpipStack.RegisteredEndpoints()];

    public ITransportEndpoint[] CleanupEndpoints() => [.. TcpipStack.CleanupEndpoints()];

    public void RestoreCleanupEndpoints(ITransportEndpoint[] eps) => TcpipStack.RestoreCleanupEndpoints([.. eps]);

    public Errno SetForwarding(NetworkProtocolNumber protocol, bool enable)
    {
        if (TcpipStack.SetForwardingDefaultAndAllNICs(protocol, enable) is not null)
        {
            // Go returns an fmt.Errorf error without an errno.
            return Errno.EINVAL;
        }
        return Errno.NOERRNO;
    }

    public Errno GetAllowExternalLoopbackTraffic(NetworkProtocolNumber protocol, out bool allowed)
    {
        var opt = new AllowExternalLoopbackTrafficOption();
        if (TcpipStack.NetworkProtocolOption(protocol, opt) is not null)
        {
            allowed = false;
            return Errno.EINVAL;
        }
        allowed = opt.Value;
        return Errno.NOERRNO;
    }

    public Errno SetAllowExternalLoopbackTraffic(NetworkProtocolNumber protocol, bool enable) =>
        TcpipStack.SetNetworkProtocolOption(protocol, new AllowExternalLoopbackTrafficOption { Value = enable }) is null ? Errno.NOERRNO : Errno.EINVAL;

    public (ushort Start, ushort End) PortRange() => TcpipStack.PortRange();

    public Errno SetPortRange(ushort start, ushort end) => SyserrNetstack.TranslateNetstackError(TcpipStack.SetPortRange(start, end)).ToError();

    public void SetRemoveConf(bool removeConf) => TcpipStack.SetRemoveConf(removeConf);

    public bool GetRemoveConf() => TcpipStack.GetRemoveConf();
}
