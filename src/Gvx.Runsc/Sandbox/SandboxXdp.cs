// Port of runsc/sandbox/xdp.go, which Go compiles only with the xdp build
// tag: XDP redirect and tunnel modes, and the AF_XDP sockets of XDP links in
// ns mode. The default build compiles no_xdp.go instead; Sandbox.XdpBuild
// selects between them. github.com/cilium/ebpf is replaced by the loader
// subset in Gvx.Host/Xdp/Ebpf, and vishvananda/netlink by HostNet.

using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Specs;
using Gvx.Urpc;
using Gvx.Xdp.Ebpf;
using Microsoft.Win32.SafeHandles;
using UrpcClient = Gvx.Urpc.Client;
using XdpPkg = Gvx.Xdp.Xdp;

namespace Gvx.Runsc.Sandbox;

public sealed partial class Sandbox
{
    /// <summary>
    /// Whether this runsc has XDP support, as a Go build with the xdp tag
    /// does (xdp.go). Off by default, as in Go's default build (no_xdp.go).
    /// </summary>
    public static bool XdpBuild { get; set; }

    // Go: unix.NUD_PERMANENT.
    private const int NudPermanent = 0x80;

    private static GoFile XdpSocket()
    {
        int fd = Posix.Socket(44 /* AF_XDP */, 3 /* SOCK_RAW */, 0);
        if (fd < 0)
        {
            throw new RunscException($"unable to create AF_XDP socket: {LinuxErr.HostMessage(Gvx.Host.HostErrno.FromResult(fd))}");
        }
        return GoFile.NewFile(fd, "xdp-fd");
    }

    private static GoFile Dup(int fd, string what, string name)
    {
        int d = Posix.Dup(fd);
        if (d < 0)
        {
            throw new RunscException($"failed to dup {what}: {LinuxErr.HostMessage(Gvx.Host.HostErrno.FromResult(d))}");
        }
        return GoFile.NewFile(d, name);
    }

    // Loads an object's program and map, as LoadAndAssign does.
    private static (EbpfProgram Program, EbpfMap Map) LoadXdpObject(ReadOnlySpan<byte> obj, string program, string map)
    {
        CollectionSpec spec;
        try
        {
            spec = CollectionSpec.Load(obj);
        }
        catch (EbpfException e)
        {
            throw new RunscException($"failed to load spec: {e.Message}");
        }
        try
        {
            using Collection c = Collection.New(spec);
            EbpfMap m = c.TakeMap(map);
            return (c.TakeProgram(program), m);
        }
        catch (EbpfException e)
        {
            throw new RunscException($"failed to load program: {e.Message}");
        }
    }

    /// <summary>
    /// Creates an AF_XDP socket for iface and redirects all its packets to it
    /// through a new XDP link. Returns the socket, program, map, and link
    /// (Go: createSocketXDP).
    /// </summary>
    internal static List<GoFile> CreateSocketXDP(HostInterface iface)
    {
        if (!XdpBuild)
        {
            throw new RunscException(NoXDPMsg);
        }
        return CreateSocketXDPImpl(iface);
    }

    /// <summary>The body of <see cref="CreateSocketXDP"/>, whatever <see cref="XdpBuild"/> says.</summary>
    internal static List<GoFile> CreateSocketXDPImpl(HostInterface iface)
    {
        GoFile sock = XdpSocket();
        try
        {
            return AttachSocketXDP(sock, iface.Index, "failed to attach BPF program");
        }
        catch
        {
            sock.Dispose();
            throw;
        }
    }

    // The shared tail of createSocketXDP and createXDPTunnel: load the AF_XDP
    // program, link it to ifindex, put the socket in its map, and dup the fds.
    private static List<GoFile> AttachSocketXDP(GoFile sock, int ifindex, string attachMessage)
    {
        (EbpfProgram prog, EbpfMap sockMap) = LoadXdpObject(Bpf.Bpf.AFXDPProgram, "xdp_prog", "sock_map");
        using (prog)
        using (sockMap)
        {
            EbpfLink rawLink;
            try
            {
                rawLink = EbpfLink.AttachRaw(prog, ifindex, Gvx.Xdp.Ebpf.Bpf.AttachXDP, 0);
            }
            catch (EbpfException e)
            {
                throw new RunscException($"{attachMessage}: {e.Message}");
            }
            using (rawLink)
            {
                try
                {
                    sockMap.Update(0, (uint)sock.SafeFileHandle.DangerousGetHandle(), 0);
                }
                catch (EbpfException e)
                {
                    throw new RunscException($"failed to insert socket into BPF map: {e.Message}");
                }
                GoFile progFD = Dup(prog.FD, "BPF program", "program-fd");
                GoFile mapFD = Dup(sockMap.FD, "BPF map", "sockmap-fd");
                GoFile linkFD = Dup(rawLink.FD, "BPF link", "link-fd");
                return [sock, progFD, mapFD, linkFD];
            }
        }
    }

    /// <summary>
    /// Collects the loopback link and the link of conf.XDP.IfaceName, with its
    /// address, static neighbors, and routes, from runsc's own network
    /// namespace (Go: prepareRedirectInterfaceArgs).
    /// </summary>
    internal static (CreateLinksAndRoutesArgs Args, HostInterface Iface) PrepareRedirectInterfaceArgs(BindOpt bind, Config conf, bool disableIPv6)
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
        var args = new CreateLinksAndRoutesArgs();
        HostInterface? netIface = null;
        var loopbacks = new List<LoopbackLink>();
        var xdpLinks = new List<XDPLink>();
        foreach (HostInterface iface in ifaces)
        {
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
            // runsc builds its own loopback device.
            if (iface.Loopback)
            {
                loopbacks.Add(LoopbackLinkFor(conf, iface, allAddrs, disableIPv6));
                continue;
            }
            if (iface.Name != conf.XDP.IfaceName)
            {
                Log.Infof($"Skipping interface {GoText.Quote(iface.Name)}");
                continue;
            }
            var ipAddrs = new List<HostIPNet>();
            foreach (HostIPNet ipNet in allAddrs)
            {
                if (!ipNet.Is4)
                {
                    Log.Infof($"Skipping non-IPv4 address {Sentryapi.IPString(ipNet.IP)}");
                    continue;
                }
                ipAddrs.Add(ipNet);
            }
            if (ipAddrs.Count != 1)
            {
                throw new RunscException($"we only handle a single IPv4 address, but interface {GoText.Quote(iface.Name)} has {ipAddrs.Count}: [{string.Join(' ', ipAddrs)}]");
            }
            var addr = new IPWithPrefix { Address = HostNet.To4(ipAddrs[0].IP) ?? ipAddrs[0].IP, PrefixLen = ipAddrs[0].Prefix };

            // Static ARP entries; reachable ones are probed again anyway.
            var neighbors = new List<Neighbor>();
            List<(int State, byte[]? IP, byte[]? HardwareAddr)> dump;
            try
            {
                dump = HostNet.NeighList(iface.Index);
            }
            catch (RunscException e)
            {
                throw new RunscException($"fetching ARP table for {GoText.Quote(iface.Name)}: {e.Message}", e);
            }
            foreach (var n in dump)
            {
                if (n.State == NudPermanent)
                {
                    neighbors.Add(new Neighbor { IP = n.IP, HardwareAddr = n.HardwareAddr });
                }
            }

            (List<Route> routes, Route? defv4, Route? defv6) = RoutesForIface(iface, disableIPv6);
            if (defv4 is not null)
            {
                if (!args.Defaultv4Gateway.Route.Empty())
                {
                    throw new RunscException($"more than one default route found, interface: {iface.Name}, route: {defv4}, default route: {args.Defaultv4Gateway}");
                }
                args.Defaultv4Gateway.Route = defv4;
                args.Defaultv4Gateway.Name = iface.Name;
            }
            if (defv6 is not null)
            {
                if (!args.Defaultv6Gateway.Route.Empty())
                {
                    throw new RunscException($"more than one default route found, interface: {iface.Name}, route: {defv6}, default route: {args.Defaultv6Gateway}");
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
            xdpLinks.Add(new XDPLink
            {
                Name = iface.Name,
                Multicast = iface.Multicast,
                InterfaceIndex = iface.Index,
                Routes = [.. routes],
                TXChecksumOffload = conf.TXChecksumOffload,
                RXChecksumOffload = conf.RXChecksumOffload,
                NumChannels = conf.NumNetworkChannels,
                QDisc = conf.QDisc,
                Neighbors = [.. neighbors],
                LinkAddress = ifaceLink.HardwareAddr,
                Addresses = [addr],
                GVisorGRO = conf.GVisorGRO,
                Bind = bind,
            });
            netIface = iface;
        }
        args.LoopbackLinks = [.. loopbacks];
        args.XDPLinks = [.. xdpLinks];
        if (xdpLinks.Count != 1)
        {
            throw new RunscException($"expected 1 XDP link, but found {xdpLinks.Count}");
        }
        return (args, netIface!);
    }

    private static void CallCreateLinksAndRoutes(UrpcClient conn, CreateLinksAndRoutesArgs args, List<FileStream> files)
    {
        args.Files = Handles(files);
        try
        {
            ConnCall<CreateLinksAndRoutesArgs, Empty?>(conn, Sentryapi.NetworkCreateLinksAndRoutes, args, null, SentryapiJson.Default.CreateLinksAndRoutesArgs, SentryapiJson.Default.Empty!);
        }
        catch (RunscException e)
        {
            throw new RunscException($"creating links and routes: {e.Message}", e);
        }
    }

    /// <summary>
    /// Takes over a host device through an AF_XDP socket that a pinned
    /// redirect map feeds (Go: createRedirectInterfacesAndRoutes).
    /// </summary>
    internal static void CreateRedirectInterfacesAndRoutes(UrpcClient conn, Config conf, bool disableIPv6)
    {
        if (!XdpBuild)
        {
            throw new RunscException(NoXDPMsg);
        }
        CreateLinksAndRoutesArgs args;
        HostInterface iface;
        try
        {
            (args, iface) = PrepareRedirectInterfaceArgs(BindOpt.BindRunsc, conf, disableIPv6);
        }
        catch (RunscException e)
        {
            throw new RunscException($"failed to generate redirect interface args: {e.Message}", e);
        }
        // The Sentry maps the rings; runsc keeps a dup to bind below.
        GoFile xdpSock = XdpSocket();
        int xdpSockFD = (int)xdpSock.SafeFileHandle.DangerousGetHandle();
        if (Posix.Dup(xdpSockFD) < 0)
        {
            throw new RunscException("failed to dup XDP sock");
        }
        var files = new List<FileStream> { xdpSock };
        var toClose = new List<IDisposable>();
        try
        {
            PcapAndNAT(args, conf, files, toClose);
            Log.Infof($"Setting up network, config: {args}");
            CallCreateLinksAndRoutes(conn, args, files);
        }
        finally
        {
            foreach (IDisposable d in toClose)
            {
                d.Dispose();
            }
        }

        // Sockets leave eBPF maps when they are released (xsk_release).
        string mapPath = XdpPkg.RedirectMapPath(iface.Name);
        try
        {
            using EbpfMap pinnedMap = EbpfMap.LoadPinned(mapPath);
            try
            {
                pinnedMap.Update(0, (uint)xdpSockFD, 0);
            }
            catch (EbpfException e)
            {
                throw new RunscException($"failed to insert socket into map {mapPath}: {e.Message}");
            }
        }
        catch (EbpfException e)
        {
            throw new RunscException($"failed to load pinned map {mapPath}: {e.Message}");
        }
        // Go assumes a single queue, as on gVNIC instances.
        Errno err = XdpPkg.Bind(xdpSockFD, (uint)iface.Index, 0, conf.AFXDPUseNeedWakeup);
        if (err != Errno.NOERRNO)
        {
            throw new RunscException($"failed to bind to interface {GoText.Quote(iface.Name)}: {LinuxErr.HostMessage(err)}");
        }
    }

    /// <summary>
    /// Tunnels packets between a host device and the container's veth
    /// through AF_XDP (Go: createXDPTunnel).
    /// </summary>
    internal static void CreateXDPTunnel(UrpcClient conn, string nsPath, Config conf, bool disableIPv6)
    {
        if (!XdpBuild)
        {
            throw new RunscException(NoXDPMsg);
        }
        CreateLinksAndRoutesArgs args;
        HostInterface hostIface;
        try
        {
            (args, hostIface) = PrepareRedirectInterfaceArgs(BindOpt.BindSentry, conf, disableIPv6);
        }
        catch (RunscException e)
        {
            throw new RunscException($"failed to generate tunnel interface args: {e.Message}", e);
        }

        // The socket and its program live in the container's namespace, which
        // only a dedicated thread enters (setns affects the calling thread).
        List<GoFile>? nsFiles = null;
        Exception? failure = null;
        var t = new Thread(() =>
        {
            try
            {
                nsFiles = CreateTunnelSocketInNS(nsPath, args);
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
            throw new RunscException($"failed to create AF_XDP socket for container: {failure.Message}", failure);
        }
        var files = new List<FileStream>(nsFiles!);

        HostInterface? vethIface = HostNet.Interfaces().FirstOrDefault(i => i.Name.StartsWith("veth", StringComparison.Ordinal))
            ?? throw new RunscException("unable to find veth interface");

        string hostMapPath = XdpPkg.TunnelHostMapPath(hostIface.Name);
        try
        {
            using EbpfMap pinnedHostMap = EbpfMap.LoadPinned(hostMapPath);
            try
            {
                pinnedHostMap.Update(0, (uint)vethIface.Index, 0);
            }
            catch (EbpfException e)
            {
                throw new RunscException($"failed to insert veth into host map {hostMapPath}: {e.Message}");
            }
        }
        catch (EbpfException e)
        {
            throw new RunscException($"failed to load pinned host map {hostMapPath}: {e.Message}");
        }

        (EbpfProgram prog, EbpfMap devMap) = LoadXdpObject(Bpf.Bpf.TunnelVethProgram, "xdp_veth_prog", "dev_map");
        using (prog)
        using (devMap)
        {
            EbpfLink attached;
            try
            {
                attached = EbpfLink.AttachXDP(prog, vethIface.Index, 0);
            }
            catch (EbpfException e)
            {
                throw new RunscException($"failed to attach: {e.Message}");
            }
            using (attached)
            {
                string vethPinDir = XdpPkg.RedirectPinDir(vethIface.Name);
                string vethMapPath = XdpPkg.TunnelVethMapPath(vethIface.Name);
                string vethProgramPath = XdpPkg.TunnelVethProgramPath(vethIface.Name);
                string vethLinkPath = XdpPkg.TunnelVethLinkPath(vethIface.Name);
                if (Posix.Mkdirat(-100 /* AT_FDCWD */, System.Text.Encoding.UTF8.GetBytes(vethPinDir + "\0"), 0x1c0 /* 0700 */) is var mr and < 0 && mr != -(long)Errno.EEXIST)
                {
                    throw new RunscException($"failed to create directory for pinning at {vethPinDir}: mkdir {vethPinDir}: {LinuxErr.HostMessage(Gvx.Host.HostErrno.FromResult(mr))}");
                }
                PinXdp(() => devMap.Pin(vethMapPath), $"failed to pin map at {vethMapPath}");
                Log.Infof($"Pinned map at {vethMapPath}");
                PinXdp(() => prog.Pin(vethProgramPath), $"failed to pin program at {vethProgramPath}");
                Log.Infof($"Pinned program at {vethProgramPath}");
                PinXdp(() => attached.Pin(vethLinkPath), $"failed to pin link at {vethLinkPath}");
                Log.Infof($"Pinned link at {vethLinkPath}");

                try
                {
                    using EbpfMap pinnedVethMap = EbpfMap.LoadPinned(vethMapPath);
                    try
                    {
                        pinnedVethMap.Update(0, (uint)hostIface.Index, 0);
                    }
                    catch (EbpfException e)
                    {
                        throw new RunscException($"failed to insert host into veth map {vethMapPath}: {e.Message}");
                    }
                }
                catch (EbpfException e)
                {
                    throw new RunscException($"failed to load pinned veth map {vethMapPath}: {e.Message}");
                }
            }
        }

        var toClose = new List<IDisposable>();
        try
        {
            PcapAndNAT(args, conf, files, toClose);
            Log.Debugf($"Setting up network, config: {args}");
            CallCreateLinksAndRoutes(conn, args, files);
        }
        finally
        {
            foreach (IDisposable d in toClose)
            {
                d.Dispose();
            }
        }
    }

    private static void PinXdp(Action pin, string message)
    {
        try
        {
            pin();
        }
        catch (EbpfException)
        {
            throw new RunscException(message);
        }
    }

    // The part of createXDPTunnel that runs in the container's namespace.
    private static List<GoFile> CreateTunnelSocketInNS(string nsPath, CreateLinksAndRoutesArgs args)
    {
        Func<Exception?> restore = Gvx.Runsc.Specutils.Specutils.ApplyNS(new LinuxNamespace { Type = SpecsGo.NetworkNamespace, Path = nsPath });
        try
        {
            GoFile sock = XdpSocket();
            try
            {
                List<HostInterface> ifaces;
                try
                {
                    ifaces = HostNet.Interfaces();
                }
                catch (RunscException e)
                {
                    throw new RunscException($"querying interfaces in ns: {e.Message}", e);
                }
                HostInterface iface = ifaces.FirstOrDefault(i => !i.Loopback)
                    ?? throw new RunscException("unable to find non-loopback interface in the ns");
                args.XDPLinks![0].InterfaceIndex = iface.Index;
                return AttachSocketXDP(sock, iface.Index, $"failed to attach BPF program to interface {GoText.Quote(iface.Name)}");
            }
            catch
            {
                sock.Dispose();
                throw;
            }
        }
        finally
        {
            restore();
        }
    }
}
