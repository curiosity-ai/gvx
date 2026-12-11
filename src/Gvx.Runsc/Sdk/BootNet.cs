// Port of pkg/gvx/netstack.go (initNetstack, stackOptions) and boot_net.go
// (the root network namespace, NAT and packet-link stacks, the port
// forwarder, and the netfilter log), plus guestNetnsCreator of
// state_bridge.go.
//
// The control listener of the NAT policy is absent because the control
// server is not ported.

using Gvx.Errors;
using Gvx.Netbackend;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using InetStack = Gvx.Sentry.Inet.IStack;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using NB = Gvx.Netbackend.Netbackend;
using NetfilterPkg = Gvx.Sentry.Socket.Netfilter.Netfilter;
using NetStack = Gvx.Tcpip.Stack.Stack;
using SentryNetstack = Gvx.Sentry.Socket.Netstack.Stack;
using TuningKeys = Gvx.Tuning.Tuning;

namespace Gvx.Sdk;

public sealed partial class Sandbox
{
    /// <summary>The guest network stack features that the Config selects (Go: stackOptions).</summary>
    internal StackOptions StackOptions()
    {
        var opts = new StackOptions
        {
            RawSockets = _cfg.NetRaw,
            PacketSocketWrite = _cfg.AllowPacketSocketWrite,
        };
        if (_cfg.NetRaw)
        {
            opts.IPTables = NetfilterPkg.DefaultLinuxTables;
        }
        return opts;
    }

    /// <summary>
    /// Builds the Netstack for the network mode and pre-binds every host
    /// socket that must outlive the lockdown (Go: initNetstack).
    /// </summary>
    internal void InitNetstack()
    {
        switch (_cfg.NetworkMode)
        {
            case NetworkMode.None:
                {
                    if (NB.NewLoopbackStack(StackOptions(), out NetStack? st) is { } err)
                    {
                        throw GvxErrors.Of(err);
                    }
                    _netStack = st;
                    InitPortForwarder();
                    return;
                }
            case NetworkMode.NAT:
                InitNATStack();
                return;
            case NetworkMode.WireGuard:
                InitWireGuardStack();
                InitPortForwarder();
                return;
            case NetworkMode.Link:
                InitPacketLinkStack();
                InitPortForwarder();
                return;
            default:
                throw new GvxException($"gvx: unsupported network mode {GoText.Quote(_cfg.NetworkMode)}");
        }
    }

    /// <summary>
    /// Initializes the L4 NAT stack and pre-binds the port forwarders before
    /// the lockdown (Go: initNATStack).
    /// </summary>
    private void InitNATStack()
    {
        if (_cfg.StreamInterceptor is null && _cfg.NetworkBandwidth != default)
        {
            _bandwidth = new BandwidthShaper(_cfg.NetworkBandwidth);
        }
        if (_cfg.StreamInterceptor is null && _cfg.CompiledNATPolicy is not null)
        {
            _natPolicy = new NATPolicy(_cfg.CompiledNATPolicy, default);
        }
        var natCfg = new NATConfig
        {
            IsolateLAN = _cfg.IsolateLAN,
            DNSServers = [.. _cfg.HostDNSServers ?? []],
            StreamInterceptor = _cfg.StreamInterceptor,
            Stack = StackOptions(),
            Tuning = _cfg.Tuning,
            Bandwidth = _bandwidth,
            Policy = _natPolicy,
            EgressProxy = EgressProxy(),
        };
        // The Linux lockdown allows host dials through the default dialer;
        // hostlockdown.DialContext adds nothing on Linux.
        if (NatForwarder.NewNATStack(natCfg, out NetStack? st, out NatForwarder? fwd) is { } err)
        {
            throw GvxErrors.Of(err);
        }
        _netStack = st;
        _natForwarder = fwd;
        _guestResolvConf = fwd!.GuestResolvConf();
        InitPortForwarder();
    }

    /// <summary>
    /// Initializes the L3 WireGuard tunnel stack and pre-binds its UDP socket
    /// before the lockdown (Go: initWireGuardStack).
    /// </summary>
    private void InitWireGuardStack()
    {
        WireGuardConfig? wgCfg = _cfg.WireGuardConfig;
        if (wgCfg is null)
        {
            byte[] raw;
            try
            {
                raw = Gvx.Runsc.GoOs.ReadFile(_cfg.WireGuardConfigPath);
            }
            catch (IOException e)
            {
                throw new GvxException($"gvx: read WireGuard config {GoText.Quote(_cfg.WireGuardConfigPath)}: {e.Message}", new GvxException(e.Message));
            }
            if (WireGuard.ParseWireGuardINI(System.Text.Encoding.UTF8.GetString(raw), out WireGuardConfig parsed) is { } perr)
            {
                throw GvxErrors.Of(perr);
            }
            wgCfg = parsed;
        }
        ushort peerPort = GvxSdk.WireGuardPeerPort(wgCfg.PeerEndpoint);
        if (peerPort == 0 && !_cfg.DisableHostLockdown)
        {
            throw GvxErrors.Errorf($"gvx: invalid configuration: network mode \"wg\" with host lockdown needs a peer Endpoint to pin the outbound UDP port; set the Endpoint or DisableHostLockdown", GvxErrors.ErrInvalidConfig);
        }
        WireGuardConfig wgConfig = wgCfg.Clone();
        if (_cfg.HostDNSServers is { Count: > 0 } hosts)
        {
            wgConfig.HostDNSServers = [.. hosts];
        }
        wgConfig.Stack = StackOptions();
        wgConfig.Tuning = _cfg.Tuning;
        if (WireGuardEndpoint.NewWireGuardEndpoint(wgConfig, out WireGuardEndpoint? wgEP) is { } err)
        {
            throw GvxErrors.Of(err);
        }
        if (wgEP!.PreBindUDP() is { } berr)
        {
            wgEP.Close();
            throw GvxErrors.Of(berr);
        }
        if (wgEP.Start(out NetStack? st) is { } serr)
        {
            wgEP.Close();
            throw GvxErrors.Of(serr);
        }
        _wgEndpoint = wgEP;
        _wgPeerPort = peerPort;
        _netStack = st;
        _guestResolvConf = wgEP.GuestResolvConf();
    }

    /// <summary>
    /// Pre-binds the host listeners of every port forward and enables dynamic
    /// loopback publishing for Config.AutoPublishPorts (Go: initPortForwarder).
    /// </summary>
    private void InitPortForwarder()
    {
        _forwards = EffectivePortForwards();
        bool nat = _cfg.NetworkMode == NetworkMode.NAT;
        if (_forwards.Count == 0 && (!nat || !_cfg.AutoPublishPorts) && !_cfg.DynamicPorts && (_cfg.DynamicPortAddrs is null || _cfg.DynamicPortAddrs.Count == 0) && ControlListenerOf() is null)
        {
            return;
        }
        var pf = new PortForwarder(_cfg.Tuning);
        pf.SetBandwidthShaper(_bandwidth);
        pf.SetNATPolicy(_natPolicy);
        pf.SetGuestUnixDialer(DialGuestUnix);
        if (_forwards.Count > 0)
        {
            var rules = new List<PortForwardRule>(_forwards.Count);
            try
            {
                foreach (PortForward spec in _forwards)
                {
                    rules.Add(GvxSdk.BuildPortForwardRule(spec));
                }
            }
            catch
            {
                pf.Close();
                throw;
            }
            if (pf.PreBind(rules) is { } err)
            {
                pf.Close();
                throw GvxErrors.Of(err);
            }
        }
        if (nat && _cfg.AutoPublishPorts)
        {
            string autoBindIP = _cfg.AutoPublishAddr.Length == 0 ? "127.0.0.1" : _cfg.AutoPublishAddr;
            Stream? w = _cfg.Warnings;
            var dynOpts = new DynamicForwardOptions
            {
                BindIP = autoBindIP,
                MaxPorts = _cfg.Tuning.Int(TuningKeys.ForwardMaxDynamicPorts),
                PollInterval = _cfg.Tuning.Duration(TuningKeys.ForwardDynamicPollInterval),
                ListenTCP = _cfg.DisableHostLockdown ? null : LockedListenTCP,
                ListenUDP = _cfg.DisableHostLockdown ? null : LockedListenUDP,
                OnPublish = (rule, added) =>
                {
                    EmitEvent("port", added ? "add" : "remove", new Dictionary<string, string>
                    {
                        ["source"] = NB.PortSourceAuto,
                        ["proto"] = rule.Proto,
                        ["host_ip"] = rule.HostIP,
                        ["host_port"] = rule.HostPort.ToString(System.Globalization.CultureInfo.InvariantCulture),
                        ["guest_port"] = rule.GuestPort.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    });
                    string host = GoNet.JoinHostPort(rule.HostIP, rule.HostPort.ToString(System.Globalization.CultureInfo.InvariantCulture));
                    WriteWarning(w, added
                        ? $"gvx: auto-published {host} -> {rule.GuestPort}/{rule.Proto}\n"
                        : $"gvx: unpublished {host} -> {rule.GuestPort}/{rule.Proto}\n");
                },
                OnBindError = (proto, port, err) =>
                {
                    string portText = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
                    EmitEvent("port", "bind_failed", new Dictionary<string, string>
                    {
                        ["source"] = NB.PortSourceAuto,
                        ["proto"] = proto,
                        ["host_ip"] = autoBindIP,
                        ["host_port"] = portText,
                        ["guest_port"] = portText,
                        ["error"] = err.Message,
                    });
                    WriteWarning(w, $"gvx: warning: could not auto-publish {GoNet.JoinHostPort(autoBindIP, portText)}/{proto}: {err.Message}\n");
                },
            };
            pf.EnableDynamicLoopback(dynOpts);
        }
        _portForwarder = pf;
    }

    private static void WriteWarning(Stream? w, string text)
    {
        if (w is null)
        {
            return;
        }
        try
        {
            w.Write(System.Text.Encoding.UTF8.GetBytes(text));
            w.Flush();
        }
        catch (IOException)
        {
        }
    }

    /// <summary>Attaches guest eth0 to Config.LinkConn before the lockdown (Go: initPacketLinkStack).</summary>
    private void InitPacketLinkStack()
    {
        var plCfg = new PacketLinkConfig
        {
            Conn = _cfg.LinkConn,
            MTU = _cfg.LinkMTU,
            Stack = StackOptions(),
            Tuning = _cfg.Tuning,
        };
        if (PacketLink.NewPacketLinkStack(plCfg, out NetStack? st, out PacketLink? pl) is { } err)
        {
            throw GvxErrors.Of(err);
        }
        _packetLink = pl;
        _netStack = st;
        _guestResolvConf = pl!.GuestResolvConf();
    }

    /// <summary>
    /// Wraps the network stack in the Sentry root network namespace and
    /// returns the cleanup of the netfilter log (Go: initKernelRootNetworkNamespace).
    /// </summary>
    private (InetNamespace?, Action) InitKernelRootNetworkNamespace(KernelT k, Credentials creds)
    {
        if (_netStack is null)
        {
            return (null, static () => { });
        }
        SentryNetstack inetStack = SentryNetstack.NewStack(_netStack, k.UniqueID());
        // The root network namespace is the namespace of the container, where
        // Docker and containerd set ip_unprivileged_port_start to 0.
        inetStack.SetUnprivilegedPortStart(0);
        // Linux logs the LOG target only in the initial network namespace.
        NetfilterPkg.SetStackLog(inetStack.TcpipStack, GvxSdk.KernelLogFunc(k));
        NetStack stk = inetStack.TcpipStack;
        inetStack.InitConntrackLimit(null);
        InetNamespace rootNetNS = InetNamespace.NewRootNamespace(inetStack, new GuestNetnsCreator(k, StackOptions()), creds.UserNamespace);
        return (rootNetNS, () => NetfilterPkg.SetStackLog(stk, null));
    }
}

/// <summary>Creates the loopback stack of a network namespace that the guest unshares (Go: guestNetnsCreator).</summary>
internal sealed partial class GuestNetnsCreator(KernelT? k, StackOptions opts) : Gvx.Sentry.Inet.INetworkStackCreator
{
    private readonly bool _rawSockets = opts.RawSockets;
    private readonly bool _packetSocketWrite = opts.PacketSocketWrite;

    // The saved fields (Go: k, rawSockets, packetSocketWrite).
    internal KernelT? Kernel => k;

    internal bool RawSockets => _rawSockets;

    internal bool PacketSocketWrite => _packetSocketWrite;

    private StackOptions Options()
    {
        var o = new StackOptions { RawSockets = _rawSockets, PacketSocketWrite = _packetSocketWrite };
        if (_rawSockets)
        {
            o.IPTables = NetfilterPkg.DefaultLinuxTables;
        }
        return o;
    }

    public Errno CreateStack(out InetStack? stack)
    {
        stack = null;
        if (NB.NewLoopbackStack(Options(), out NetStack? st) is not null)
        {
            return Errno.EINVAL;
        }
        if (k is null)
        {
            SentryNetstack s0 = SentryNetstack.NewStack(st!, 0);
            s0.InitConntrackLimit(null);
            stack = s0;
            return Errno.NOERRNO;
        }
        SentryNetstack s = SentryNetstack.NewStack(st!, k.UniqueID());
        // Linux copies the IPv4 forwarding switches and rp_filter from the
        // root network namespace.
        SentryNetstack? root = k.RootNetworkNamespace()?.Stack() as SentryNetstack;
        if (root is not null)
        {
            Errno err = s.InheritForwarding(root);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            NetfilterPkg.ShareRecentModule(st, root.TcpipStack);
            s.InheritRPFilter(root);
        }
        s.InitConntrackLimit(root);
        stack = s;
        return Errno.NOERRNO;
    }
}

public static partial class GvxSdk
{
    /// <summary>
    /// The log function of the LOG rules of the root network stack; it holds
    /// the kernel weakly (Go: kernelLogFunc).
    /// </summary>
    internal static Gvx.Sentry.Socket.Netfilter.LogFunc KernelLogFunc(KernelT k)
    {
        var weak = new WeakReference<KernelT>(k);
        return (level, line) =>
        {
            if (weak.TryGetTarget(out KernelT? live))
            {
                live.KernelLog().Printk(level, line);
            }
        };
    }

    // Go: cutHomePrefix.
    internal static (string Tail, bool Ok) CutHomePrefix(string socket)
    {
        if (socket.StartsWith("~/", StringComparison.Ordinal))
        {
            return (socket[2..], true);
        }
        if (OperatingSystem.IsWindows() && socket.StartsWith("~\\", StringComparison.Ordinal))
        {
            return (socket[2..], true);
        }
        return ("", false);
    }

    /// <summary>
    /// Resolves a leading ~/ and relative paths of a published host Unix
    /// socket (Go: resolvePublishedHostSocketWith).
    /// </summary>
    internal static string ResolvePublishedHostSocketWith(string socket, string workDir, string homeDir, bool allowHostLookup)
    {
        (string rest, bool ok) = CutHomePrefix(socket);
        if (ok)
        {
            string home = homeDir;
            if (home.Length == 0)
            {
                if (!allowHostLookup)
                {
                    throw new GvxException($"gvx: resolve ~ in the published socket {GoText.Quote(socket)}: home directory unavailable under host lockdown");
                }
                home = HostFiles.UserHomeDir(out string? herr) ?? throw new GvxException($"gvx: resolve ~ in the published socket {GoText.Quote(socket)}: {herr}");
            }
            socket = HostFiles.Join(home, rest);
        }
        if (HostFiles.IsAbs(socket))
        {
            return HostFiles.Clean(socket);
        }
        if (workDir.Length != 0)
        {
            return HostFiles.Clean(HostFiles.Join(workDir, socket));
        }
        if (!allowHostLookup)
        {
            throw new GvxException($"gvx: resolve relative published socket {GoText.Quote(socket)}: working directory unavailable under host lockdown");
        }
        return HostFiles.Abs(socket);
    }

    /// <summary>The netbackend rule of a port forward (Go: buildPortForwardRule).</summary>
    internal static PortForwardRule BuildPortForwardRule(PortForward spec)
    {
        string hostIP = spec.BindAddress.Length == 0 ? "127.0.0.1" : spec.BindAddress;
        string socket = spec.HostSocket;
        if (socket.Length != 0)
        {
            socket = ResolvePublishedHostSocketWith(socket, "", "", true);
        }
        string proto = spec.Protocol;
        string guestIP = NB.DefaultGuestIPv4;
        if (spec.GuestSocket.Length != 0)
        {
            if (proto.Length == 0)
            {
                proto = "unix";
            }
            guestIP = "";
        }
        return new PortForwardRule(proto, hostIP, spec.HostPort, guestIP, spec.GuestPort, socket, spec.GuestSocket);
    }
}
