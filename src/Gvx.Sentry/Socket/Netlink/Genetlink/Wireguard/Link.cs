// Port of pkg/sentry/socket/netlink/genetlink/wireguard/link.go, tun.go, and
// the registration of wireguard.go: the "wireguard" link kind, whose links
// run a wireguard-go device (Gvx.Wireguard) over a channel endpoint of the
// stack and UDP endpoints of the stack that created them.

using Gvx.Abi;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket.Netstack;
using Gvx.Sentry.Usage;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using Gvx.Wireguard;
using ChannelEP = Gvx.Tcpip.Link.Channel.Endpoint;
using ChannelPkg = Gvx.Tcpip.Link.Channel.Channel;
using NestedEndpoint = Gvx.Tcpip.Link.Nested.Endpoint;
using SysErr = Gvx.Syserr.Error;
using TcpipStack = Gvx.Tcpip.Stack.Stack;
using WgDevice = Gvx.Wireguard.Device;
using WgtunDevice = Gvx.Tcpip.Link.Wgtun.Device;
using WgtunPkg = Gvx.Tcpip.Link.Wgtun.Wgtun;

namespace Gvx.Sentry.Socket.Netlink.Genetlink.Wireguard;

public static partial class Wireguard
{
    private static int s_registered;

    // birthplaces lists the live links by the network stack that created
    // them (Go: birthplaces). The end of the stack closes their sockets.
    private static readonly Lock s_birthMu = new();
    private static readonly Dictionary<TcpipStack, HashSet<LinkEndpoint>> s_birthplaces = new(ReferenceEqualityComparer.Instance);

    /// <summary>The registered family (Go: family). Its ID is known after Register.</summary>
    internal static readonly Family Family = new()
    {
        Name = FamilyName,
        Version = FamilyVersion,
        MaxAttr = DeviceAttrPeers,
        Ops =
        [
            new Op { Cmd = CmdGetDevice, Flags = OpFlags.OpNetAdmin, Dump = GetDevice },
            new Op { Cmd = CmdSetDevice, Flags = OpFlags.OpNetAdmin, Do = SetDevice },
        ],
    };

    /// <summary>
    /// Registers the "wireguard" link kind and the generic netlink family, as
    /// Go's init does. Call it after Genetlink.Register.
    /// </summary>
    public static void Register()
    {
        if (Interlocked.Exchange(ref s_registered, 1) != 0)
        {
            return;
        }
        Gvx.Sentry.Socket.Netstack.Stack.RegisterLinkKind(Kind, new LinkKind
        {
            NamePrefix = "wg",
            New = NewLink,
            AdminState = true,
            NoLinkLayer = true,
            MTURange = _ => (MinMTU, MaxMTU),
            Flags = Linux.IFF_POINTOPOINT | Linux.IFF_NOARP,
            OperStateUnknown = true,
            StackEnded = StackEnded,
        });
        Genetlink.RegisterFamily(Family);
    }

    // newLogger: both levels go to the Sentry log.
    internal static Logger NewLogger(string name) => new()
    {
        Verbosef = s => Log.Debugf($"wireguard {name}: {s}"),
        Errorf = s => Log.Warningf($"wireguard {name}: {s}"),
        VerboseEnabled = () => Log.IsLogging(LogLevel.Debug),
    };

    internal static void RegisterBirthplace(LinkEndpoint e)
    {
        if (e.Bind?.Stack is not { } stk)
        {
            return;
        }
        lock (s_birthMu)
        {
            if (!s_birthplaces.TryGetValue(stk, out HashSet<LinkEndpoint>? set))
            {
                set = new HashSet<LinkEndpoint>(ReferenceEqualityComparer.Instance);
                s_birthplaces[stk] = set;
            }
            set.Add(e);
        }
    }

    internal static void UnregisterBirthplace(LinkEndpoint e)
    {
        if (e.Bind?.Stack is not { } stk)
        {
            return;
        }
        lock (s_birthMu)
        {
            if (s_birthplaces.TryGetValue(stk, out HashSet<LinkEndpoint>? set))
            {
                set.Remove(e);
                if (set.Count == 0)
                {
                    s_birthplaces.Remove(stk);
                }
            }
        }
    }

    // stackEnded closes the sockets of every link that stk created and that
    // still exists: the links that moved to another namespace.
    private static void StackEnded(TcpipStack stk)
    {
        LinkEndpoint[] links;
        lock (s_birthMu)
        {
            links = s_birthplaces.TryGetValue(stk, out HashSet<LinkEndpoint>? set) ? [.. set] : [];
        }
        foreach (LinkEndpoint e in links)
        {
            e.Bind.BirthplaceEnded();
        }
    }

    // newLink creates the link endpoint and the device of a new link. The
    // link starts down. The device memory counts against the kernel's
    // accounting, and a device that does not fit fails with ENOMEM.
    private static (ILinkEndpoint? Ep, SysErr? Err) NewLink(IContext ctx, NewLinkRequest req)
    {
        MemoryLocked? acct = AccountingOf(ctx);
        ulong charged = DeviceBytes();
        if (ChargeMemory(acct, charged) is { } err)
        {
            return (null, err);
        }
        ChannelEP ch = ChannelPkg.New(WgtunPkg.DefaultQueueSize, DefaultMTU, default);
        WgtunDevice tun = WgtunPkg.New(ch, req.Name);
        var bind = new NetBind(req.Stack.TcpipStack);
        var ep = new LinkEndpoint(ch, req.Name, tun, bind, req.UserNS, acct, charged);
        ep.Dev = new WgDevice(tun, bind, NewLogger(req.Name));
        RegisterBirthplace(ep);
        ep.RegisterHooks();
        return (ep, null);
    }

    /// <summary>The errno of an error from wireguard-go; a bind error keeps its own (Go: bindSyserr).</summary>
    internal static SysErr BindSyserr(Exception err)
    {
        for (Exception? e = err; e is not null; e = e.InnerException)
        {
            if (e is BindException be)
            {
                return be.Err;
            }
        }
        for (Exception? e = err; e is not null; e = e.InnerException)
        {
            if (e is IPCError ie)
            {
                switch (ie.Code)
                {
                    case Ipc.IpcErrorPortInUse:
                        return SyserrNetstack.ErrPortInUse;
                    case Ipc.IpcErrorIO:
                        return Syserr.ErrIO;
                }
                break;
            }
        }
        return Syserr.ErrInvalidArgument;
    }

    /// <summary>The error of the stack for an error from wireguard-go (Go: bindTCPIPError).</summary>
    internal static Error BindTCPIPError(Exception err)
    {
        for (Exception? e = err; e is not null; e = e.InnerException)
        {
            if (e is BindException { TErr: { } t })
            {
                return t;
            }
        }
        return ErrInvalidOptionValue.Instance;
    }
}

/// <summary>
/// The link endpoint of a wireguard link (Go: linkEndpoint). Packets that the
/// stack routes to the link wait in the channel queue, and the tun adapter
/// hands them to wireguard-go. The link starts down and owns no socket;
/// LinkUp opens the UDP endpoints and LinkDown closes them.
/// </summary>
internal sealed partial class LinkEndpoint : NestedEndpoint, ILinkStateListener, IPreservedEndpoint, IRestoredEndpoint
{
    public readonly ChannelEP Channel;
    public readonly string Name;
    public WgtunDevice? Tun;
    public readonly NetBind Bind;

    /// <summary>The user namespace of the network namespace that created the link.</summary>
    public readonly UserNamespace? UserNS;

    // updateMu serializes the requests that change the device and the
    // changes of the link state, as device_update_lock does.
    public readonly Lock UpdateMu = new();
    public bool Up;
    public bool Closed;
    public uint Fwmark;
    public bool HasKey;
    public WgKey Public;
    public readonly PeerSet Peers = new();
    public DeviceInfo? SavedConfig;
    // Go sets acct again in afterLoad.
    public MemoryLocked? Acct;
    public ulong Charged;
    private int _closeOnce;
    private bool _suspended;
    private ulong _hookID;
    public WgDevice? Dev;

    public LinkEndpoint(ChannelEP ch, string name, WgtunDevice? tun, NetBind bind, UserNamespace? userNS, MemoryLocked? acct, ulong charged)
    {
        Init(ch, this);
        Channel = ch;
        Name = name;
        Tun = tun;
        Bind = bind;
        UserNS = userNS;
        Acct = acct;
        Charged = charged;
    }

    /// <inheritdoc/>
    public override LinkEndpointCapabilities Capabilities() => base.Capabilities() | LinkEndpointCapabilities.CapabilitySaveRestore;

    /// <summary>WireGuard NICs are preserved on checkpoint and restore.</summary>
    public bool PreserveAcrossSaveRestore() => true;

    /// <summary>Tells wireguard-go about the new MTU (Go: SetMTU).</summary>
    public override void SetMTU(uint mtu)
    {
        base.SetMTU(mtu);
        WgtunDevice? tun;
        lock (UpdateMu)
        {
            tun = Tun;
        }
        tun?.NotifyMTU();
    }

    /// <summary>Stops every thread of the device and closes its UDP endpoints (Go: Close).</summary>
    public override void Close()
    {
        if (Interlocked.Exchange(ref _closeOnce, 1) != 0)
        {
            return;
        }
        if (Bind.Stack is { } stk && _hookID != 0)
        {
            stk.UnregisterLifecycleHooks(_hookID);
            _hookID = 0;
        }
        base.Close();
        WgDevice? dev;
        lock (UpdateMu)
        {
            dev = Dev;
            Closed = true;
            ReleaseMemory();
        }
        dev?.Close();
        Wireguard.UnregisterBirthplace(this);
    }

    // Go: ensureDeviceLocked.
    public void EnsureDeviceLocked()
    {
        if (Closed || Dev is not null)
        {
            return;
        }
        Tun = WgtunPkg.New(Channel, Name);
        Dev = new WgDevice(Tun, Bind, Wireguard.NewLogger(Name));
        if (SavedConfig is not null)
        {
            _ = Dev.IpcSet(Wireguard.FormatIpcSet(SavedConfig));
        }
    }

    /// <summary>Opens the UDP endpoints on the stored port (Go: LinkUp).</summary>
    public Error? LinkUp()
    {
        lock (UpdateMu)
        {
            if (Closed)
            {
                return ErrUnknownDevice.Instance;
            }
            if (Up)
            {
                return null;
            }
            EnsureDeviceLocked();
            if (Dev!.Up() is { } err)
            {
                return Wireguard.BindTCPIPError(err);
            }
            Up = true;
            return null;
        }
    }

    /// <summary>Closes the UDP endpoints and stops the peers (Go: LinkDown).</summary>
    public void LinkDown()
    {
        lock (UpdateMu)
        {
            if (!Up)
            {
                return;
            }
            Dev?.Down();
            Up = false;
        }
    }

    // Go: registerHooks. The hooks hold the endpoint weakly.
    public void RegisterHooks()
    {
        if (Bind.Stack is not { } stk || _hookID != 0)
        {
            return;
        }
        var we = new WeakReference<LinkEndpoint>(this);
        _hookID = stk.RegisterLifecycleHooks(
            () =>
            {
                if (we.TryGetTarget(out LinkEndpoint? ep))
                {
                    ep.SuspendForSave();
                }
            },
            () =>
            {
                if (we.TryGetTarget(out LinkEndpoint? ep))
                {
                    ep.ResumeAfterSave();
                }
            });
    }

    // suspendForSave captures the static configuration and wipes the
    // session keys, the handshake state, and the open sockets.
    private void SuspendForSave()
    {
        lock (UpdateMu)
        {
            if (Closed || _suspended || Dev is null)
            {
                return;
            }
            DeviceInfo? info = Wireguard.ParseIpcGet(Dev.IpcGet(), out string? perr);
            if (perr is null && info is not null)
            {
                Peers.SortPeers(info.Peers);
                foreach (PeerInfo p in info.Peers)
                {
                    p.HandshakeSec = 0;
                    p.HandshakeNsec = 0;
                    p.RxBytes = 0;
                    p.TxBytes = 0;
                }
                info.ListenPort = Bind.IncomingPort();
                info.Fwmark = Fwmark;
                SavedConfig = info;
            }
            _ = Dev.Down();
            Bind.ClosePending();
            Dev.RemoveAllPeers();
            _ = Dev.SetPrivateKey(default);
            _suspended = true;
        }
    }

    private void ResumeAfterSave()
    {
        lock (UpdateMu)
        {
            if (Closed || !_suspended || Dev is null)
            {
                return;
            }
            if (SavedConfig is not null)
            {
                _ = Dev.IpcSet(Wireguard.FormatIpcSet(SavedConfig));
            }
            _suspended = false;
            if (Up && !Bind.Gone)
            {
                _ = Dev.Up();
            }
        }
    }

    /// <summary>Changes the charge to the cost of the peers (Go: resizeCharge).</summary>
    public SysErr? ResizeCharge()
    {
        ulong want = Wireguard.DeviceBytes() + (ulong)Peers.Len * Wireguard.PeerMemory;
        if (want > Charged)
        {
            if (Wireguard.ChargeMemory(Acct, want - Charged) is { } err)
            {
                return err;
            }
        }
        else if (want < Charged)
        {
            Wireguard.RefundMemory(Acct, Charged - want);
        }
        Charged = want;
        return null;
    }

    /// <summary>Gives the whole charge back (Go: releaseMemory).</summary>
    public void ReleaseMemory()
    {
        Wireguard.RefundMemory(Acct, Charged);
        Charged = 0;
    }
}
