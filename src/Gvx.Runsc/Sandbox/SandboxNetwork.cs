// Port of runsc/sandbox/network.go, network_unsafe.go, and no_xdp.go (xdp.go is in SandboxXdp.cs): the
// host side of the sandbox network setup. It scrapes the links, addresses,
// routes, and neighbors of the container's network namespace, opens the
// packet sockets the sentry uses, and sends them to the sandbox.

using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Runsc.Donation;
using Gvx.Specs;
using Gvx.Urpc;
using Microsoft.Win32.SafeHandles;
using LinuxAbi = Gvx.Abi.Linux;
using SU = Gvx.Runsc.Specutils.Specutils;
using UrpcClient = Gvx.Urpc.Client;

namespace Gvx.Runsc.Sandbox;

public sealed partial class Sandbox
{
    private const string DefaultPrimaryInterfaceName = "eth0";
    private const int DefaultMTU = 1500;
    private const string NoXDPMsg = "XDP support was not built into this release -- rebuild with --define=gotags=xdp";

    /// <summary>
    /// Prepares the plugin network stack of the sandbox process pid: returns
    /// the stack's init string and the host descriptors to pass. Binaries
    /// that link a plugin stack set it (Go: PluginStackPreInit).
    /// </summary>
    public static Func<long, (string InitStr, int[] Fds)>? PluginStackPreInit { get; set; }

    /// <summary>
    /// Configures the sandbox's network stack like the local network
    /// configuration (Go: setupNetwork). With --network=none it creates a
    /// loopback interface only.
    /// </summary>
    private void SetupNetwork(UrpcClient conn, long pid, Spec spec, Config conf, bool disableIPv6, bool isRestore)
    {
        Log.Infof($"Setting up network");
        GoFile? udsHost = null;
        GoFile? udsSandbox = null;
        try
        {
            if (conf.Netgofer.Enabled() && conf.Network == NetworkType.Sandbox)
            {
                int r = Posix.Socketpair(1 /* AF_UNIX */, 5 /* SOCK_SEQPACKET */ | LinuxAbi.SOCK_CLOEXEC, 0, out int fd0, out int fd1);
                if (r < 0)
                {
                    throw new RunscException($"creating socket pair: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
                }
                SetUDSBufSizes(fd0);
                SetUDSBufSizes(fd1);
                udsHost = new GoFile(fd0, "uds-host");
                udsSandbox = new GoFile(fd1, "uds-sandbox");
            }

            long primaryMTU = 0;
            switch (conf.Network)
            {
                case NetworkType.None:
                    Log.Infof($"Network is disabled, create loopback interface only");
                    try
                    {
                        CreateDefaultLoopbackInterface(conf, conn, isRestore);
                    }
                    catch (RunscException e)
                    {
                        throw new RunscException($"creating default loopback interface: {e.Message}", e);
                    }
                    break;
                case NetworkType.Sandbox:
                    string nsPath = GoPath.Join("/proc", pid.ToString(CultureInfo.InvariantCulture), "ns/net");
                    try
                    {
                        primaryMTU = CreateInterfacesAndRoutesFromNS(conn, nsPath, conf, disableIPv6, SU.RDMAEnabled(spec, conf), isRestore, udsSandbox);
                    }
                    catch (RunscException e)
                    {
                        throw new RunscException($"creating interfaces from net namespace {GoText.Quote(nsPath)}: {e.Message}", e);
                    }
                    break;
                case NetworkType.Host:
                    // Nothing to do here.
                    break;
                case NetworkType.Plugin:
                    try
                    {
                        InitPluginStack(conn, pid);
                    }
                    catch (RunscException e)
                    {
                        throw new RunscException($"failed to initialize external stack, error: {e.Message}", e);
                    }
                    break;
                default:
                    throw new RunscException($"invalid network type: {conf.Network.String()}");
            }

            if (conf.Netgofer.Enabled() && conf.Network == NetworkType.Sandbox)
            {
                try
                {
                    StartProxy(conf, spec, udsHost, pid, primaryMTU);
                }
                catch (RunscException e)
                {
                    throw new RunscException($"starting proxy: {e.Message}", e);
                }
            }
        }
        finally
        {
            udsSandbox?.Dispose();
            udsHost?.Dispose();
        }
    }

    /// <summary>Whether args has an fd-based link named name.</summary>
    private static bool HasFDBasedLink(CreateLinksAndRoutesArgs args, string name) =>
        args.FDBasedLinks?.Any(l => l.Name == name) ?? false;

    /// <summary>
    /// The interface that handles default traffic and is an fd-based link
    /// (Go: primaryInterface). Default gateways on other links, or on two
    /// different links, are errors, so default traffic cannot bypass the UDS link.
    /// </summary>
    internal static string PrimaryInterface(CreateLinksAndRoutesArgs? args)
    {
        if (args is null)
        {
            throw new RunscException("network link arguments are nil");
        }
        string v4Gw = args.Defaultv4Gateway.Name;
        string v6Gw = args.Defaultv6Gateway.Name;
        if (v4Gw.Length != 0 && !HasFDBasedLink(args, v4Gw))
        {
            throw new RunscException($"default IPv4 gateway interface {GoText.Quote(v4Gw)} is not an fd-based link");
        }
        if (v6Gw.Length != 0 && !HasFDBasedLink(args, v6Gw))
        {
            throw new RunscException($"default IPv6 gateway interface {GoText.Quote(v6Gw)} is not an fd-based link");
        }
        if (v4Gw.Length != 0 && v6Gw.Length != 0 && v4Gw != v6Gw)
        {
            throw new RunscException($"default IPv4 gateway interface {GoText.Quote(v4Gw)} and default IPv6 gateway interface {GoText.Quote(v6Gw)} differ");
        }
        if (v4Gw.Length != 0)
        {
            return v4Gw;
        }
        if (v6Gw.Length != 0)
        {
            return v6Gw;
        }
        foreach (FDBasedLink l in args.FDBasedLinks ?? [])
        {
            if (l.Name == DefaultPrimaryInterfaceName)
            {
                return l.Name;
            }
        }
        if (args.FDBasedLinks is { Length: 1 })
        {
            return args.FDBasedLinks[0].Name;
        }
        throw new RunscException("could not find a primary network interface");
    }

    private static void SetIntOpt(int fd, int level, int name, int v, out int r)
    {
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(b, v);
        r = Posix.Setsockopt(fd, level, name, b);
    }

    private static int GetIntOpt(int fd, int level, int name)
    {
        Span<byte> b = stackalloc byte[4];
        b.Clear();
        Posix.Getsockopt(fd, level, name, b, out _);
        return BinaryPrimitives.ReadInt32LittleEndian(b);
    }

    private const int SOL_SOCKET = 1;
    private const int SO_SNDBUF = 7;
    private const int SO_RCVBUF = 8;
    private const int SO_SNDBUFFORCE = 32;
    private const int SO_RCVBUFFORCE = 33;
    private const int SO_SNDTIMEO = 21;

    /// <summary>Raises the buffers of a UDS network link; failures are not fatal.</summary>
    private static void SetUDSBufSizes(int fd)
    {
        const int bufSize = 4 << 20;
        SetIntOpt(fd, SOL_SOCKET, SO_RCVBUFFORCE, bufSize, out int r);
        if (r < 0)
        {
            SetIntOpt(fd, SOL_SOCKET, SO_RCVBUF, bufSize, out r);
            if (r < 0)
            {
                Log.Warningf($"PERF: Failed to set UDS receive buffer to {bufSize}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
            }
        }
        SetIntOpt(fd, SOL_SOCKET, SO_SNDBUFFORCE, bufSize, out r);
        if (r < 0)
        {
            SetIntOpt(fd, SOL_SOCKET, SO_SNDBUF, bufSize, out r);
            if (r < 0)
            {
                Log.Warningf($"PERF: Failed to set UDS send buffer to {bufSize}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
            }
        }
    }

    private static int SetSndTimeo(int fd, long sec)
    {
        Span<byte> tv = stackalloc byte[16];
        tv.Clear();
        BinaryPrimitives.WriteInt64LittleEndian(tv, sec);
        return Posix.Setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, tv);
    }

    /// <summary>
    /// Connects to an external SOCK_SEQPACKET network proxy at path and
    /// returns the socket to donate to the sentry (Go: dialExternalUDS).
    /// </summary>
    internal static GoFile DialExternalUDS(string path)
    {
        int fd = Posix.Socket(1 /* AF_UNIX */, 5 /* SOCK_SEQPACKET */ | LinuxAbi.SOCK_CLOEXEC, 0);
        if (fd < 0)
        {
            throw new RunscException($"creating SOCK_SEQPACKET socket: {Gvx.Host.HostErrno.FromResult(fd).HostMessage()}");
        }
        const int connectTimeoutSec = 5;
        int r = SetSndTimeo(fd, connectTimeoutSec);
        if (r < 0)
        {
            Log.Warningf($"Failed to set SO_SNDTIMEO on UDS socket: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
        }
        Errno err;
        do
        {
            err = Gvx.Host.HostErrno.FromResult(UnixSocket.Connect(fd, path));
        }
        while (err == Errno.EINTR);
        if (err != Errno.NOERRNO)
        {
            Posix.Close(fd);
            if (err == Errno.EPROTOTYPE)
            {
                throw new RunscException($"connecting to {GoText.Quote(path)}: {err.HostMessage()} (the peer must listen on a SOCK_SEQPACKET socket)");
            }
            if (err == Errno.EAGAIN)
            {
                throw new RunscException($"connecting to {GoText.Quote(path)} timed out (peer accept backlog may be full): {err.HostMessage()}");
            }
            throw new RunscException($"connecting to {GoText.Quote(path)}: {err.HostMessage()}");
        }
        r = SetSndTimeo(fd, 0);
        if (r < 0)
        {
            Log.Warningf($"Failed to clear SO_SNDTIMEO on UDS socket: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
        }
        SetUDSBufSizes(fd);
        Log.Infof($"Attached sandbox network to external UDS peer {GoText.Quote(path)}");
        return new GoFile(fd, "net-uds");
    }

    /// <summary>Configures a link to run over an external UDS proxy descriptor.</summary>
    internal static void ConfigureProxyLink(FDBasedLink link)
    {
        link.IsProxy = true;
        if (link.NumChannels != 1)
        {
            Log.Warningf($"Ignoring --num-network-channels={link.NumChannels} for interface {GoText.Quote(link.Name)}: a network UDS link always uses a single channel");
            link.NumChannels = 1;
        }
        // A peer told not to verify checksums is assumed not to compute them.
        if (link.TXChecksumOffload && !link.RXChecksumOffload)
        {
            Log.Infof($"Enabling RX checksum offload on interface {GoText.Quote(link.Name)} because TX checksum offload is enabled: the network UDS peer is expected to send packets without computed L4 checksums");
            link.RXChecksumOffload = true;
        }
    }

    private static void CreateDefaultLoopbackInterface(Config conf, UrpcClient conn, bool isRestore)
    {
        LoopbackLink link = Sentryapi.DefaultLoopbackLink;
        link.GVisorGRO = conf.GVisorGRO;
        var args = new CreateLinksAndRoutesArgs
        {
            LoopbackLinks = [link],
            IsRestore = isRestore,
            LogPackets = conf.LogPackets,
        };
        try
        {
            ConnCall<CreateLinksAndRoutesArgs, Empty?>(conn, Sentryapi.ContMgrSetNetworkArgs, args, null, SentryapiJson.Default.CreateLinksAndRoutesArgs, SentryapiJson.Default.Empty!);
        }
        catch (RunscException e)
        {
            throw new RunscException($"creating loopback link and routes: {e.Message}", e);
        }
    }

    /// <summary>Whether the thread runs in the root network namespace (Go: isRootNetNS).</summary>
    private static bool IsRootNetNS()
    {
        int r = Posix.Access(GoOs.CString("/proc/sys/net/core/dev_weight"), 0);
        if (r == 0)
        {
            return true;
        }
        Errno e = Gvx.Host.HostErrno.FromResult(r);
        if (e == Errno.ENOENT)
        {
            return false;
        }
        throw new RunscException($"failed to access /proc/sys/net/core/dev_weight: {e.HostMessage()}");
    }

    /// <summary>Removes the addresses of a link from the host NIC.</summary>
    private static void RemoveLinkAddresses(string linkName, IPWithPrefix[]? addresses)
    {
        HostInterface ifaceLink;
        try
        {
            ifaceLink = HostNet.LinkByName(linkName);
        }
        catch (RunscException e)
        {
            throw new RunscException($"getting link for interface {GoText.Quote(linkName)}: {e.Message}", e);
        }
        foreach (IPWithPrefix addr in addresses ?? [])
        {
            int bits = HostNet.To4(addr.Address) is not null ? 32 : 128;
            var ipNet = new HostIPNet(addr.Address!, HostNet.CIDRMask((int)addr.PrefixLen, bits));
            try
            {
                HostNet.AddrDel(ifaceLink, ipNet);
            }
            catch (RunscException err)
            {
                // Check whether the address is still there.
                bool present;
                try
                {
                    present = IsAddressOnInterface(linkName, ipNet);
                }
                catch (RunscException e)
                {
                    throw new RunscException($"checking if address {ipNet} is on interface {GoText.Quote(linkName)}: {e.Message}", e);
                }
                if (!present)
                {
                    continue;
                }
                throw new RunscException($"removing address {ipNet} from device {GoText.Quote(linkName)}: {err.Message}", err);
            }
        }
    }

    /// <summary>
    /// Scrapes the interfaces of the current network namespace: addresses,
    /// routes, and neighbors. It changes nothing (Go: collectLinksAndRoutes).
    /// </summary>
    internal static CreateLinksAndRoutesArgs CollectLinksAndRoutes(Config conf, bool disableIPv6, bool excludeRDMADevices)
    {
        List<HostInterface> ifaces;
        try
        {
            ifaces = HostNet.Interfaces();
        }
        catch (RunscException e)
        {
            throw new RunscException($"querying interfaces: {e.Message}", e);
        }
        HashSet<string>? rdmaLinks = null;
        if (excludeRDMADevices)
        {
            rdmaLinks = RdmaNetdevs();
        }
        var args = new CreateLinksAndRoutesArgs
        {
            PauseExternalNetworking = conf.PauseExternalNetworking,
            AllowConnectedOnSave = conf.AllowConnectedOnSave,
            AllowExternalLoopbackTraffic = conf.Netgofer.AllowLoopback(),
        };
        var loopbacks = new List<LoopbackLink>();
        var fdLinks = new List<FDBasedLink>();
        foreach (HostInterface iface in ifaces)
        {
            if (rdmaLinks?.Contains(iface.Name) == true)
            {
                Log.Infof($"Excluding RDMA interface from netstack: {iface.Name}");
                continue;
            }
            if (!iface.Up)
            {
                Log.Infof($"Skipping down interface: {iface.PlusV()}");
                continue;
            }
            List<HostIPNet> allAddrs;
            try
            {
                allAddrs = HostNet.Addrs(iface);
            }
            catch (RunscException e)
            {
                throw new RunscException($"fetching interface addresses for {GoText.Quote(iface.Name)}: {e.Message}", e);
            }

            // The sandbox builds its own loopback device.
            if (iface.Loopback)
            {
                try
                {
                    loopbacks.Add(LoopbackLinkFor(conf, iface, allAddrs, disableIPv6));
                }
                catch (RunscException e)
                {
                    throw new RunscException($"getting loopback link for iface {GoText.Quote(iface.Name)}: {e.Message}", e);
                }
                continue;
            }

            var ipAddrs = new List<HostIPNet>();
            foreach (HostIPNet ipNet in allAddrs)
            {
                // IPv6 addresses stay out when IPv6 is disabled.
                if (disableIPv6 && !ipNet.Is4)
                {
                    continue;
                }
                ipAddrs.Add(ipNet);
            }
            if (ipAddrs.Count == 0)
            {
                Log.Warningf($"No usable IP addresses found for interface {GoText.Quote(iface.Name)}, skipping");
                continue;
            }

            // Copy the static entries of the ARP table. NUD_REACHABLE
            // entries are dynamic and probed again anyway.
            List<(int State, byte[]? IP, byte[]? HardwareAddr)> dump;
            try
            {
                dump = HostNet.NeighList(iface.Index);
            }
            catch (RunscException e)
            {
                throw new RunscException($"fetching ARP table for {GoText.Quote(iface.Name)}: {e.Message}", e);
            }
            List<Neighbor>? neighbors = null;
            foreach ((int state, byte[]? ip, byte[]? hw) in dump)
            {
                if (state == HostNetlink.NUD_PERMANENT)
                {
                    Log.Debugf($"Copying a static ARP entry: {Sentryapi.IPString(ip)} {HostNet.MacString(hw)}");
                    (neighbors ??= []).Add(new Neighbor { IP = ip, HardwareAddr = hw });
                }
            }

            // Scrape the routes before removing the addresses, which removes them too.
            List<Route> routes;
            Route? defv4;
            Route? defv6;
            try
            {
                (routes, defv4, defv6) = RoutesForIface(iface, disableIPv6);
            }
            catch (RunscException e)
            {
                throw new RunscException($"getting routes for interface {GoText.Quote(iface.Name)}: {e.Message}", e);
            }
            if (defv4 is not null)
            {
                if (!args.Defaultv4Gateway.Route.Empty())
                {
                    throw new RunscException($"more than one default route found, interface: {iface.Name}, route: {RouteV(defv4)}, default route: {DefaultRoutePlusV(args.Defaultv4Gateway)}");
                }
                args.Defaultv4Gateway.Route = defv4;
                args.Defaultv4Gateway.Name = iface.Name;
            }
            if (defv6 is not null)
            {
                if (!args.Defaultv6Gateway.Route.Empty())
                {
                    throw new RunscException($"more than one default route found, interface: {iface.Name}, route: {RouteV(defv6)}, default route: {DefaultRoutePlusV(args.Defaultv6Gateway)}");
                }
                args.Defaultv6Gateway.Route = defv6;
                args.Defaultv6Gateway.Name = iface.Name;
            }

            HostInterface ifaceLink;
            try
            {
                ifaceLink = HostNet.LinkByName(iface.Name);
            }
            catch (RunscException e)
            {
                throw new RunscException($"getting link for interface {GoText.Quote(iface.Name)}: {e.Message}", e);
            }
            byte[]? linkAddress = ifaceLink.HardwareAddr;
            IPWithPrefix[] addresses = [.. ipAddrs.Select(a => new IPWithPrefix { Address = a.IP, PrefixLen = a.Prefix })];

            if (conf.XDP.Mode == XDPMode.NS)
            {
                // XDP links need the xdp build (Go: no_xdp.go); creating
                // their sockets fails below, as in Go.
                var xdp = new XDPLink
                {
                    Name = iface.Name,
                    Multicast = iface.Multicast,
                    InterfaceIndex = iface.Index,
                    Routes = routes.Count == 0 ? null : [.. routes],
                    TXChecksumOffload = conf.TXChecksumOffload,
                    RXChecksumOffload = conf.RXChecksumOffload,
                    NumChannels = conf.NumNetworkChannels,
                    QDisc = conf.QDisc,
                    TBFRate = conf.TBFRate,
                    TBFBurst = (uint)conf.TBFBurst,
                    Neighbors = neighbors?.ToArray(),
                    LinkAddress = linkAddress,
                    Addresses = addresses,
                    GVisorGRO = conf.GVisorGRO,
                };
                args.XDPLinks = [.. args.XDPLinks ?? [], xdp];
            }
            else
            {
                fdLinks.Add(new FDBasedLink
                {
                    Name = iface.Name,
                    Multicast = iface.Multicast,
                    MTU = iface.MTU,
                    Routes = routes.Count == 0 ? null : [.. routes],
                    TXChecksumOffload = conf.TXChecksumOffload,
                    RXChecksumOffload = conf.RXChecksumOffload,
                    NumChannels = conf.NumNetworkChannels,
                    ProcessorsPerChannel = conf.NetworkProcessorsPerChannel,
                    QDisc = conf.QDisc,
                    TBFRate = conf.TBFRate,
                    TBFBurst = (uint)conf.TBFBurst,
                    Neighbors = neighbors?.ToArray(),
                    LinkAddress = linkAddress,
                    Addresses = addresses,
                    GVisorGRO = conf.GVisorGRO,
                });
            }
        }
        args.LoopbackLinks = loopbacks.Count == 0 ? null : [.. loopbacks];
        args.FDBasedLinks = fdLinks.Count == 0 ? null : [.. fdLinks];
        return args;
    }

    private const int NETLINK_RDMA = 20;
    private const ushort RDMA_NL_NLDEV = 5;
    private const ushort RDMA_NLDEV_CMD_GET = 1;
    private const ushort RDMA_NLDEV_CMD_PORT_GET = 5;
    private const ushort RDMA_NLDEV_ATTR_DEV_INDEX = 1;
    private const ushort RDMA_NLDEV_ATTR_DEV_NAME = 2;
    private const ushort RDMA_NLDEV_ATTR_NDEV_NAME = 51;

    /// <summary>
    /// The netdevs of RDMA ports in the current network namespace, to keep
    /// them out of netstack (Go: rdmaNetdevs). It lists the devices as
    /// vishvananda's RdmaLinkList does, then dumps the ports of each.
    /// </summary>
    internal static HashSet<string>? RdmaNetdevs()
    {
        Errno err = HostNetlink.Open(NETLINK_RDMA, out HostNetlink? nl);
        if (err is Errno.EPROTONOSUPPORT or Errno.EOPNOTSUPP)
        {
            return null;
        }
        if (err != Errno.NOERRNO)
        {
            throw new RunscException($"listing RDMA devices: {err.HostMessage()}");
        }
        using (nl)
        {
            err = nl!.Execute((RDMA_NL_NLDEV << 10) + RDMA_NLDEV_CMD_GET, HostNetlink.NLM_F_ACK | HostNetlink.NLM_F_DUMP, [], 0, out List<byte[]> devs);
            if (err is Errno.EPROTONOSUPPORT or Errno.EOPNOTSUPP)
            {
                return null;
            }
            if (err != Errno.NOERRNO)
            {
                throw new RunscException($"listing RDMA devices: {err.HostMessage()}");
            }
            var netdevs = new HashSet<string>(StringComparer.Ordinal);
            foreach (byte[] dev in devs)
            {
                uint index = 0;
                string name = "";
                foreach ((ushort type, byte[] value) in HostNetlink.ParseAttrs(dev))
                {
                    if (type == RDMA_NLDEV_ATTR_DEV_INDEX && value.Length >= 4)
                    {
                        index = BinaryPrimitives.ReadUInt32LittleEndian(value);
                    }
                    else if (type == RDMA_NLDEV_ATTR_DEV_NAME && value.Length > 0)
                    {
                        name = Encoding.UTF8.GetString(value, 0, value.Length - 1);
                    }
                }
                var body = new List<byte>();
                byte[] idx = new byte[4];
                BinaryPrimitives.WriteUInt32LittleEndian(idx, index);
                HostNetlink.AddAttr(body, RDMA_NLDEV_ATTR_DEV_INDEX, idx);
                err = nl.Execute((RDMA_NL_NLDEV << 10) + RDMA_NLDEV_CMD_PORT_GET, HostNetlink.NLM_F_ACK | HostNetlink.NLM_F_DUMP, body.ToArray(), 0, out List<byte[]> ports);
                if (err != Errno.NOERRNO)
                {
                    throw new RunscException($"listing ports for RDMA device {GoText.Quote(name)}: {err.HostMessage()}");
                }
                foreach (byte[] port in ports)
                {
                    foreach ((ushort type, byte[] value) in HostNetlink.ParseAttrs(port))
                    {
                        if (type == RDMA_NLDEV_ATTR_NDEV_NAME)
                        {
                            netdevs.Add(Encoding.UTF8.GetString(value).TrimEnd('\0'));
                        }
                    }
                }
            }
            return netdevs;
        }
    }

    // Go's %v of a *sentryapi.Route.
    private static string RouteV(Route r) =>
        $"&{{{{{Sentryapi.IPString(r.Destination.IP)} {MaskHex(r.Destination.Mask)}}} {Sentryapi.IPString(r.Gateway)} {r.MTU}}}";

    private static string DefaultRoutePlusV(DefaultRoute d) =>
        $"{{Route:{{Destination:{{IP:{Sentryapi.IPString(d.Route.Destination.IP)} Mask:{MaskHex(d.Route.Destination.Mask)}}} Gateway:{Sentryapi.IPString(d.Route.Gateway)} MTU:{d.Route.MTU}}} Name:{d.Name}}}";

    private static string MaskHex(byte[]? m) => m is null ? "<nil>" : Convert.ToHexStringLower(m);

    /// <summary>
    /// Scrapes the interfaces of nsPath, creates them in the sandbox, and
    /// removes their addresses from the host. Returns the MTU of the
    /// primary interface in proxy mode (Go: createInterfacesAndRoutesFromNS).
    /// </summary>
    private static long CreateInterfacesAndRoutesFromNS(UrpcClient conn, string nsPath, Config conf, bool disableIPv6, bool excludeRDMADevices, bool isRestore, GoFile? udsFile)
    {
        switch (conf.XDP.Mode)
        {
            case XDPMode.Off:
            case XDPMode.NS:
                break;
            case XDPMode.Redirect:
                try
                {
                    CreateRedirectInterfacesAndRoutes(conn, conf, disableIPv6);
                }
                catch (RunscException e)
                {
                    throw new RunscException($"failed to create XDP redirect interface: {e.Message}", e);
                }
                return 0;
            case XDPMode.Tunnel:
                try
                {
                    CreateXDPTunnel(conn, nsPath, conf, disableIPv6);
                }
                catch (RunscException e)
                {
                    throw new RunscException($"failed to create XDP tunnel: {e.Message}", e);
                }
                return 0;
            default:
                throw new RunscException($"unknown XDP mode: {conf.XDP.Mode}");
        }
        // setns affects only the calling thread, so the work runs on a
        // dedicated thread (Go: runtime.LockOSThread).
        long mtu = 0;
        Exception? failure = null;
        var t = new Thread(() =>
        {
            try
            {
                mtu = CreateInterfacesAndRoutesInNS(conn, nsPath, conf, disableIPv6, excludeRDMADevices, isRestore, udsFile);
            }
            catch (Exception e)
            {
                failure = e;
            }
        });
        t.Start();
        t.Join();
        if (failure is not null)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(failure);
        }
        return mtu;
    }

    private static long CreateInterfacesAndRoutesInNS(UrpcClient conn, string nsPath, Config conf, bool disableIPv6, bool excludeRDMADevices, bool isRestore, GoFile? udsFile)
    {
        Func<Exception?> restore;
        try
        {
            restore = SU.ApplyNS(new LinuxNamespace { Type = SpecsGo.NetworkNamespace, Path = nsPath });
        }
        catch (RunscException e)
        {
            throw new RunscException($"joining net namespace {GoText.Quote(nsPath)}: {e.Message}", e);
        }
        var toClose = new List<IDisposable>();
        try
        {
            if (IsRootNetNS())
            {
                throw new RunscException("cannot run with network enabled in root network namespace");
            }
            CreateLinksAndRoutesArgs args = CollectLinksAndRoutes(conf, disableIPv6, excludeRDMADevices);

            string primaryIface = "";
            if (conf.UseNetworkProxy())
            {
                try
                {
                    primaryIface = PrimaryInterface(args);
                }
                catch (RunscException e)
                {
                    throw new RunscException($"finding primary interface for network proxy: {e.Message}", e);
                }
                if (udsFile is null)
                {
                    // An external peer owns the other end of the link and
                    // enforces any egress policy.
                    try
                    {
                        udsFile = DialExternalUDS(conf.NetworkProxyPath);
                    }
                    catch (RunscException e)
                    {
                        throw new RunscException($"dialing external UDS: {e.Message}", e);
                    }
                    toClose.Add(udsFile);
                }
            }

            foreach (XDPLink l in args.XDPLinks ?? [])
            {
                try
                {
                    RemoveLinkAddresses(l.Name, l.Addresses);
                }
                catch (RunscException e)
                {
                    throw new RunscException($"removing link addresses for interface {GoText.Quote(l.Name)}: {e.Message}", e);
                }
            }
            foreach (FDBasedLink l in args.FDBasedLinks ?? [])
            {
                // In proxy mode the primary interface keeps its host addresses.
                if (conf.UseNetworkProxy() && l.Name == primaryIface)
                {
                    continue;
                }
                try
                {
                    RemoveLinkAddresses(l.Name, l.Addresses);
                }
                catch (RunscException e)
                {
                    throw new RunscException($"removing link addresses for interface {GoText.Quote(l.Name)}: {e.Message}", e);
                }
            }

            var files = new List<FileStream>();
            foreach (XDPLink link in args.XDPLinks ?? [])
            {
                HostInterface iface;
                try
                {
                    iface = HostNet.InterfaceByName(link.Name);
                }
                catch (RunscException e)
                {
                    throw new RunscException($"getting interface by name {GoText.Quote(link.Name)}: {e.Message}", e);
                }
                try
                {
                    List<GoFile> xdpSockFDs = CreateSocketXDP(iface);
                    files.AddRange(xdpSockFDs);
                    toClose.AddRange(xdpSockFDs);
                }
                catch (RunscException e)
                {
                    throw new RunscException($"failed to create XDP socket: {e.Message}", e);
                }
            }

            long primaryMTU = 0;
            foreach (FDBasedLink link in args.FDBasedLinks ?? [])
            {
                if (conf.UseNetworkProxy() && link.Name == primaryIface)
                {
                    ConfigureProxyLink(link);
                    primaryMTU = link.MTU;
                    files.Add(udsFile!);
                }
                else
                {
                    HostInterface iface;
                    try
                    {
                        iface = HostNet.InterfaceByName(link.Name);
                    }
                    catch (RunscException e)
                    {
                        throw new RunscException($"getting interface by name {GoText.Quote(link.Name)}: {e.Message}", e);
                    }
                    Log.Debugf($"Setting up network channels");
                    for (long j = 0; j < link.NumChannels; j++)
                    {
                        Log.Debugf($"Creating Channel {j}");
                        (GoFile deviceFile, uint gsoMaxSize) entry;
                        try
                        {
                            entry = CreateSocket(iface, conf.HostGSO);
                        }
                        catch (RunscException e)
                        {
                            throw new RunscException($"failed to createSocket for {link.Name} : {e.Message}", e);
                        }
                        toClose.Add(entry.deviceFile);
                        if (j == 0)
                        {
                            link.GSOMaxSize = entry.gsoMaxSize;
                        }
                        else if (link.GSOMaxSize != entry.gsoMaxSize)
                        {
                            throw new RunscException($"inconsistent gsoMaxSize {link.GSOMaxSize} and {entry.gsoMaxSize} when creating multiple channels for same interface: {link.Name}");
                        }
                        files.Add(entry.deviceFile);
                    }
                }
                if (link.GSOMaxSize == 0 && conf.GVisorGSO)
                {
                    // Host GSO is off: use gVisor GSO.
                    link.GSOMaxSize = Gvx.Tcpip.Tcpip.GVisorGSOMaxSize;
                    link.GVisorGSOEnabled = true;
                }
            }
            PcapAndNAT(args, conf, files, toClose);
            args.IsRestore = isRestore;
            args.Files = Handles(files);
            Log.Debugf($"Setting up network, config: {args}");
            try
            {
                ConnCall<CreateLinksAndRoutesArgs, Empty?>(conn, Sentryapi.ContMgrSetNetworkArgs, args, null, SentryapiJson.Default.CreateLinksAndRoutesArgs, SentryapiJson.Default.Empty!);
            }
            catch (RunscException e)
            {
                throw new RunscException($"creating links and routes: {e.Message}", e);
            }
            return primaryMTU;
        }
        finally
        {
            foreach (IDisposable d in toClose)
            {
                d.Dispose();
            }
            if (restore() is { } re)
            {
                // Go panics when it cannot restore the namespace.
                throw new InvalidOperationException(re.Message, re);
            }
        }
    }

    /// <summary>Spawns the netgofer proxy for the sandbox (Go: startProxy).</summary>
    private void StartProxy(Config conf, Spec? spec, GoFile? udsHost, long pid, long mtu)
    {
        if (udsHost is null)
        {
            throw new RunscException("UDS proxy enabled but udsHost is nil");
        }
        if (ID.Length == 0)
        {
            throw new RunscException("UDS proxy enabled but sandbox ID is empty");
        }
        if (pid <= 0)
        {
            throw new RunscException($"invalid sandbox PID {pid} for UDS proxy");
        }
        if (mtu <= 0)
        {
            mtu = DefaultMTU;
        }
        Log.Infof($"Starting UDS proxy (netgofer), sandbox PID: {pid}, sandbox ID: {GoText.Quote(ID)}, MTU: {mtu}");
        // Tear down a netgofer of a previous incarnation (Restore runs
        // setupNetwork again on a live sandbox).
        StopNetgofer();

        string netNS = $"/proc/{pid}/ns/net";
        if (GoOs.TryStat(netNS, out _) is var se && se != Errno.NOERRNO)
        {
            throw new RunscException($"sandbox network namespace {GoText.Quote(netNS)} not found: stat {netNS}: {se.HostMessage()}");
        }
        LinuxNamespace[] nss = [new LinuxNamespace { Type = SpecsGo.NetworkNamespace, Path = netNS }];

        // No descriptor may leak to the netgofer.
        SetCloExeOnAllFDs();
        var donations = new Agency();
        try
        {
            try
            {
                donations.DonateLogFile("log-fd", conf.LogFilename, LinuxAbi.O_CREAT | LinuxAbi.O_WRONLY | LinuxAbi.O_APPEND, new DefaultLogFileOpts());
            }
            catch (RunscException e)
            {
                throw new RunscException($"failed to open or donate log file {GoText.Quote(conf.LogFilename)}: {e.Message}", e);
            }
            var lfOpts = new Specutils.LogFileOpts
            {
                SandboxID = ID,
                CID = ID,
                Command = "netgofer",
                Timestamp = DateTime.UnixEpoch.AddTicks(StartTime.UnixNano() / 100).ToLocalTime(),
                Test = spec is null ? "" : SU.TestName(conf, spec),
            };
            if (SU.IsDebugCommand(conf, "netgofer"))
            {
                Wrap(() => donations.DonateDebugLogFile("debug-log-fd", conf.DebugLog, lfOpts), "donating debug log file");
            }
            string binPath;
            try
            {
                binPath = Gvisorbinaries.Gvisorbinaries.Netgofer.Path();
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                throw new RunscException($"locating netgofer binary: {e.Message}", e);
            }
            ExecCmd cmd = ExecCmd.Command(binPath, conf.ToFlags());
            cmd.Env = Gvisorbinaries.Gvisorbinaries.WithEnforceRelease([.. GoOs.Environ().Where(e => !e.StartsWith("GOMAXPROCS=", StringComparison.Ordinal))]);
            cmd.SysProcAttr = new SysProcAttr { Setsid = true };
            cmd.Args[0] = Gvisorbinaries.Gvisorbinaries.Netgofer.Name;
            int nextFD = donations.Transfer(cmd, 3);
            cmd.Args.Add("netgofer");
            cmd.Args.Add($"--mtu={mtu}");
            if (conf.Netgofer.AllowLoopback())
            {
                cmd.Args.Add("--allow-loopback");
            }
            donations.Donate("uds-fd", udsHost);
            if (Gvx.Runsc.Gofer.Net.RunscHttpProxy.ConfigFile() is { } httpCfg)
            {
                // C#-only HTTP egress proxy (docs/port/http-proxy.md).
                donations.DonateAndClose("http-proxy-fd", httpCfg);
            }
            Wrap(() => Profile.Profile.DonateProfileFDs(conf, donations, true, lfOpts), "donating netgofer profile fds");
            _ = donations.Transfer(cmd, nextFD);
            cmd.Args.Add(ID);
            cmd.Stdin = null;
            cmd.Stdout = null;
            cmd.Stderr = null;
            Agency.LogDonations(cmd);
            Log.Debugf($"Starting netgofer: {cmd.Path} [{string.Join(' ', cmd.Args)}]");
            long netgoferPid;
            try
            {
                long started = 0;
                Cgroup.Cgroup.RunInCgroup(CgroupJSON.Cgroup, cloneIntoCgroupFD =>
                {
                    if (cloneIntoCgroupFD is not null)
                    {
                        cmd.SysProcAttr.UseCgroupFD = true;
                        cmd.SysProcAttr.CgroupFD = (int)cloneIntoCgroupFD.DangerousGetHandle();
                    }
                    if (TestStartInNS is { } hook)
                    {
                        started = hook(cmd, nss);
                    }
                    else
                    {
                        SU.StartInNS(cmd, nss);
                        started = cmd.Pid;
                    }
                });
                netgoferPid = started;
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"failed to start UDS proxy {GoText.Quote(binPath)}: {e.Message}", e);
            }
            Log.Infof($"Netgofer proxy started, PID: {netgoferPid}");
            var stopped = new ManualResetEventSlim();
            SetNetgoferChild(netgoferPid, stopped);
            ReapNetgoferBackground(netgoferPid, stopped);
        }
        finally
        {
            donations.Close();
        }
    }

    /// <summary>
    /// Waits for a netgofer child on a background thread, clears
    /// NetgoferPid before the PID can be reused, then reaps it.
    /// </summary>
    private void ReapNetgoferBackground(long pid, ManualResetEventSlim stopped)
    {
        var t = new Thread(() =>
        {
            try
            {
                // waitid(P_PID, pid, &info, WEXITED|WNOWAIT, NULL) leaves the zombie.
                using (HostBuffer info = HostBuffer.Allocate(128, 8))
                {
                    long nr = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64 ? 247 : 95;
                    while (Posix.Syscall6(nr, 1 /* P_PID */, (ulong)pid, (ulong)info.Address, 4 /* WEXITED */ | 0x01000000 /* WNOWAIT */, 0, 0) is var r && r < 0 && Gvx.Host.HostErrno.FromResult(r) == Errno.EINTR)
                    {
                    }
                }
                lock (_netgoferMu)
                {
                    if (NetgoferPid.Load() == pid)
                    {
                        NetgoferPid.Store(0);
                    }
                    while (true)
                    {
                        long r = Posix.Wait4((int)pid, out int status, 0);
                        if (r < 0)
                        {
                            Errno e = Gvx.Host.HostErrno.FromResult(r);
                            if (e == Errno.EINTR)
                            {
                                continue;
                            }
                            if (e != Errno.ECHILD)
                            {
                                Log.Warningf($"error reaping netgofer process (PID={pid}) from background goroutine: {e.HostMessage()}");
                            }
                        }
                        else
                        {
                            int exit = (status & 0x7f) == 0 ? (status >> 8) & 0xff : -1;
                            Log.Infof($"Netgofer process (PID={pid}) reaped: exit code = {exit}");
                        }
                        break;
                    }
                }
            }
            finally
            {
                stopped.Set();
            }
        })
        { IsBackground = true, Name = "netgofer-reaper" };
        t.Start();
    }

    private static void InitPluginStack(UrpcClient conn, long pid)
    {
        if (PluginStackPreInit is null)
        {
            throw new RunscException("plugin stack is not registered");
        }
        (string initStr, int[] fds) = PluginStackPreInit(pid);
        var args = new InitPluginStackArgs { InitStr = initStr };
        if (fds.Length != 0)
        {
            args.Files = [.. fds.Select(fd => new SafeFileHandle(fd, ownsHandle: true))];
        }
        Log.Debugf($"Initializing plugin network stack, config: {{InitStr:{initStr}}}");
        try
        {
            ConnCall<InitPluginStackArgs, Empty?>(conn, Sentryapi.NetworkInitPluginStack, args, null, SentryapiJson.Default.InitPluginStackArgs, SentryapiJson.Default.Empty!);
        }
        catch (RunscException e)
        {
            throw new RunscException($"error initializing plugin netstack: {e.Message}", e);
        }
    }

    /// <summary>Whether addr is an address of the interface (Go: isAddressOnInterface).</summary>
    private static bool IsAddressOnInterface(string ifaceName, HostIPNet addr)
    {
        HostInterface iface;
        try
        {
            iface = HostNet.InterfaceByName(ifaceName);
        }
        catch (RunscException e)
        {
            throw new RunscException($"getting interface by name {GoText.Quote(ifaceName)}: {e.Message}", e);
        }
        List<HostIPNet> ifaceAddrs;
        try
        {
            ifaceAddrs = HostNet.Addrs(iface);
        }
        catch (RunscException e)
        {
            throw new RunscException($"fetching interface addresses for {GoText.Quote(iface.Name)}: {e.Message}", e);
        }
        string want = addr.ToString();
        return ifaceAddrs.Any(a => a.ToString() == want);
    }

    /// <summary>
    /// Creates an AF_PACKET socket bound to the interface, configured for the
    /// sentry (Go: createSocket). Returns the socket and its GSO limit.
    /// </summary>
    private static (GoFile DeviceFile, uint GsoMaxSize) CreateSocket(HostInterface iface, bool enableGSO)
    {
        const ushort protocol = 0x0300; // htons(ETH_P_ALL)
        // Protocol 0 avoids a slow bind.
        int fd = Posix.Socket(17 /* AF_PACKET */, 3 /* SOCK_RAW */, 0);
        if (fd < 0)
        {
            throw new RunscException($"unable to create raw socket: {Gvx.Host.HostErrno.FromResult(fd).HostMessage()}");
        }
        var deviceFile = new GoFile(fd, "raw-device-fd");
        try
        {
            // struct sockaddr_ll.
            Span<byte> ll = stackalloc byte[20];
            ll.Clear();
            BinaryPrimitives.WriteUInt16LittleEndian(ll, 17);
            BinaryPrimitives.WriteUInt16LittleEndian(ll[2..], protocol);
            BinaryPrimitives.WriteInt32LittleEndian(ll[4..], iface.Index);
            int r = Posix.BindRaw(fd, ll);
            if (r < 0)
            {
                throw new RunscException($"unable to bind to {GoText.Quote(iface.Name)}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
            }
            uint gsoMaxSize = 0;
            if (enableGSO)
            {
                bool gso;
                try
                {
                    gso = IsGSOEnabled(fd, iface.Name);
                }
                catch (RunscException e)
                {
                    throw new RunscException($"getting GSO for interface {GoText.Quote(iface.Name)}: {e.Message}", e);
                }
                if (gso)
                {
                    SetIntOpt(fd, 263 /* SOL_PACKET */, 15 /* PACKET_VNET_HDR */, 1, out r);
                    if (r < 0)
                    {
                        throw new RunscException($"unable to enable the PACKET_VNET_HDR option: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
                    }
                    gsoMaxSize = HostNet.LinkByName(iface.Name).GSOMaxSize;
                }
                else
                {
                    Log.Infof($"PERF: GSO not available in host.");
                }
            }
            // AF_PACKET buffers are capped by net.core.rmem_max and
            // wmem_max, which are too low to receive at high throughput.
            const int bufSize = 4 << 20;
            SetIntOpt(fd, SOL_SOCKET, SO_RCVBUFFORCE, bufSize, out r);
            if (r < 0)
            {
                SetIntOpt(fd, SOL_SOCKET, SO_RCVBUF, bufSize, out _);
                int sz = GetIntOpt(fd, SOL_SOCKET, SO_RCVBUF);
                if (sz < bufSize)
                {
                    Log.Warningf($"PERF: Failed to increase rcv buffer to {bufSize} on SOCK_RAW on {iface.Name}. Current buffer {sz}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
                }
            }
            SetIntOpt(fd, SOL_SOCKET, SO_SNDBUFFORCE, bufSize, out r);
            if (r < 0)
            {
                SetIntOpt(fd, SOL_SOCKET, SO_SNDBUF, bufSize, out _);
                int sz = GetIntOpt(fd, SOL_SOCKET, SO_SNDBUF);
                if (sz < bufSize)
                {
                    Log.Warningf($"PERF: Failed to increase snd buffer to {bufSize} on SOCK_RAW on {iface.Name}. Current buffer {sz}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
                }
            }
            return (deviceFile, gsoMaxSize);
        }
        catch
        {
            deviceFile.Dispose();
            throw;
        }
    }

    /// <summary>Whether GSO is on for the interface, through ETHTOOL_GGSO (Go: isGSOEnabled).</summary>
    private static bool IsGSOEnabled(int fd, string intf)
    {
        const ulong SIOCETHTOOL = 0x8946;
        const uint ETHTOOL_GGSO = 0x23;
        // struct ifreq (40 bytes) followed by the ethtool value it points at.
        using HostBuffer b = HostBuffer.Allocate(64, 8);
        Span<byte> ifr = b.Span(0, 64);
        ifr.Clear();
        byte[] name = System.Text.Encoding.UTF8.GetBytes(intf);
        name.AsSpan(0, Math.Min(name.Length, 16)).CopyTo(ifr);
        BinaryPrimitives.WriteUInt64LittleEndian(ifr[16..], (ulong)(b.Address + 48));
        BinaryPrimitives.WriteUInt32LittleEndian(ifr[48..], ETHTOOL_GGSO);
        int r = Posix.Ioctl(fd, SIOCETHTOOL, b.Span(0, 40));
        if (r < 0)
        {
            throw new RunscException(Gvx.Host.HostErrno.FromResult(r).HostMessage());
        }
        return BinaryPrimitives.ReadUInt32LittleEndian(b.Span(52, 4)) != 0;
    }

    /// <summary>
    /// The loopback link for an interface: its addresses, the subnet routes
    /// they imply, and its main table routes (Go: loopbackLink).
    /// </summary>
    private static LoopbackLink LoopbackLinkFor(Config conf, HostInterface iface, List<HostIPNet> addrs, bool disableIPv6)
    {
        var link = new LoopbackLink { Name = iface.Name, Multicast = iface.Multicast, GVisorGRO = conf.GVisorGRO };
        var addresses = new List<IPWithPrefix>();
        var routes = new List<Route>();
        foreach (HostIPNet ipNet in addrs)
        {
            if (disableIPv6 && !ipNet.Is4)
            {
                continue;
            }
            int prefix = ipNet.Prefix;
            byte[] dstMask = ipNet.Mask;
            if (conf.Netgofer.AllowLoopback() && ipNet.Is4 && HostNet.IsLoopback(ipNet.IP))
            {
                // Narrow the loopback address to a host route, so other
                // 127.0.0.0/8 addresses route over the UDS proxy link.
                prefix = 32;
                dstMask = HostNet.CIDRMask(prefix, 32);
            }
            addresses.Add(new IPWithPrefix { Address = ipNet.IP, PrefixLen = prefix });
            // Synthesize the subnet route, which lives in the local table.
            routes.Add(new Route { Destination = new IPNet { IP = HostNet.Mask(ipNet.IP, dstMask), Mask = dstMask } });
        }
        // Add the loopback's main table routes too.
        try
        {
            (List<Route> extra, _, _) = RoutesForIface(iface, disableIPv6);
            routes.AddRange(extra);
        }
        catch (RunscException e)
        {
            throw new RunscException($"getting routes for loopback {GoText.Quote(iface.Name)}: {e.Message}", e);
        }
        link.Addresses = addresses.Count == 0 ? null : [.. addresses];
        link.Routes = routes.Count == 0 ? null : [.. routes];
        return link;
    }

    /// <summary>
    /// The main table routes of an interface, and its default IPv4 and IPv6
    /// routes if any (Go: routesForIface).
    /// </summary>
    private static (List<Route> Routes, Route? Defv4, Route? Defv6) RoutesForIface(HostInterface iface, bool disableIPv6)
    {
        List<HostRoute> rs;
        try
        {
            rs = HostNet.RouteList(iface.Index);
        }
        catch (RunscException e)
        {
            throw new RunscException($"getting routes from {GoText.Quote(iface.Name)}: {e.Message}", e);
        }
        Route? defv4 = null;
        Route? defv6 = null;
        var routes = new List<Route>();
        foreach (HostRoute r in rs)
        {
            uint mtu = (uint)r.MTU;
            if (r.DstIP is null)
            {
                if (r.Gw is null)
                {
                    throw new RunscException($"default route with no gateway {GoText.Quote(iface.Name)}");
                }
                switch (r.Gw.Length)
                {
                    case 4:
                        if (defv4 is not null)
                        {
                            throw new RunscException($"more than one default route found {GoText.Quote(iface.Name)}");
                        }
                        defv4 = new Route
                        {
                            Destination = new IPNet { IP = HostNet.IPv4(0, 0, 0, 0), Mask = HostNet.IPv4(0, 0, 0, 0) },
                            Gateway = r.Gw,
                            MTU = mtu,
                        };
                        break;
                    case 16:
                        if (defv6 is not null)
                        {
                            throw new RunscException($"more than one default route found {GoText.Quote(iface.Name)}");
                        }
                        if (!disableIPv6)
                        {
                            defv6 = new Route
                            {
                                Destination = new IPNet { IP = new byte[16], Mask = new byte[16] },
                                Gateway = r.Gw,
                                MTU = mtu,
                            };
                        }
                        break;
                    default:
                        throw new RunscException($"unexpected address size for gateway: {Sentryapi.IPString(r.Gw)}");
                }
                continue;
            }
            byte[] mask = HostNet.CIDRMask(r.DstLen, r.DstBits);
            if (disableIPv6 && HostNet.To4(r.DstIP) is null)
            {
                continue;
            }
            routes.Add(new Route
            {
                Destination = new IPNet { IP = HostNet.Mask(r.DstIP, mask), Mask = mask },
                Gateway = r.Gw,
                MTU = mtu,
            });
        }
        return (routes, defv4, defv6);
    }

    /// <summary>Adds the PCAP log file and the host's NAT table if requested (Go: pcapAndNAT).</summary>
    private static void PcapAndNAT(CreateLinksAndRoutesArgs args, Config conf, List<FileStream> files, List<IDisposable> toClose)
    {
        args.LogPackets = conf.LogPackets;
        if (conf.PCAP.Length != 0)
        {
            args.PCAP = true;
            GoFile pcap;
            try
            {
                pcap = GoOs.OpenFile(conf.PCAP, LinuxAbi.O_WRONLY | LinuxAbi.O_CREAT | LinuxAbi.O_TRUNC, 0x1b4 /* 0664 */);
            }
            catch (GoPathError e)
            {
                throw new RunscException($"failed to open PCAP file {conf.PCAP}: {e.Message}", e);
            }
            toClose.Add(pcap);
            files.Add(pcap);
        }
        if (conf.ReproduceNftables || conf.ReproduceNAT)
        {
            GoFile? f;
            try
            {
                if (conf.ReproduceNftables)
                {
                    Log.Infof($"reproing nftables");
                    f = CheckNftables();
                }
                else
                {
                    Log.Infof($"reproing legacy tables");
                    f = WriteNATBlob();
                }
            }
            catch (RunscException e)
            {
                throw new RunscException($"failed to write NAT blob: {e.Message}", e);
            }
            if (f is not null)
            {
                args.NATBlob = true;
                toClose.Add(f);
                files.Add(f);
            }
        }
    }
}
