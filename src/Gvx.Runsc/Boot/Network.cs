// Port of runsc/boot/network.go: creates the NICs, addresses, neighbors, and
// routes of the sandbox network stack from the CreateLinksAndRoutes
// arguments, as the Network control handler.
//
// The NAT blob replaces the nat table through Gvx.Sentry's netfilter
// package. No plugin stack is ported (pkg/sentry/socket/plugin/stack needs
// cgo and the network_plugins build tag), so PluginStack stays null unless a
// test registers one, as in Go's default build.

using System.Globalization;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using FdbasedOptions = Gvx.Tcpip.Link.Fdbased.Options;
using FdbasedPkg = Gvx.Tcpip.Link.Fdbased.Fdbased;
using Ipv4Pkg = Gvx.Tcpip.Network.Ipv4.Ipv4;
using Ipv6Pkg = Gvx.Tcpip.Network.Ipv6.Ipv6;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using PacketDispatchMode = Gvx.Tcpip.Link.Fdbased.PacketDispatchMode;
using SentryRoute = Gvx.Runsc.Boot.Sentryapi.Route;
using TcpipRoute = Gvx.Tcpip.Route;
using TcpipStack = Gvx.Tcpip.Stack.Stack;
using XdpOptions = Gvx.Tcpip.Link.Xdp.Options;
using Gvx.Errors;

namespace Gvx.Runsc.Boot;

/// <summary>Exposes the network stack to the control server (Go: boot.Network).</summary>
public sealed class Network
{
    /// <summary>The netstack, or null with a plugin stack.</summary>
    public TcpipStack? Stack { get; init; }

    /// <summary>The kernel, for the NAT table owner.</summary>
    public KernelT? Kernel { get; init; }

    /// <summary>The plugin network stack, if the root namespace has one.</summary>
    public Gvx.Sentry.Socket.Plugin.IPluginStack? PluginStack { get; init; }

    // Go: toTcpipRoute.
    private static TcpipRoute ToTcpipRoute(SentryRoute r, NICID id)
    {
        var err = Subnet.NewSubnet(IPToAddress(r.Destination.IP), IPMaskToAddressMask(r.Destination.Mask), out Subnet subnet);
        if (err is not null)
        {
            throw new InvalidOperationException(err.Message);
        }
        return new TcpipRoute
        {
            Destination = subnet,
            Gateway = IPToAddress(r.Gateway),
            NIC = id,
            MTU = r.MTU,
        };
    }

    /// <summary>Initializes the plugin network stack with dups of the payload fds (Go: InitPluginStack).</summary>
    public void InitPluginStack(InitPluginStackArgs args)
    {
        if (PluginStack is null)
        {
            throw new InvalidOperationException("plugin stack is not registered");
        }
        var files = args.Files ?? [];
        var fds = new long[files.Length];
        for (int i = 0; i < files.Length; i++)
        {
            int newFD = Gvx.Interop.Posix.Dup((int)files[i].DangerousGetHandle());
            if (newFD < 0)
            {
                throw new InvalidOperationException("failed to dup FD");
            }
            fds[i] = newFD;
        }
        PluginStack.Init(new Gvx.Sentry.Socket.Plugin.InitStackArgs { InitStr = args.InitStr, FDs = fds });
    }

    /// <summary>
    /// Creates links and routes in the network stack (Go:
    /// CreateLinksAndRoutes). It should only be called once. Throws with Go's
    /// error text.
    /// </summary>
    public void CreateLinksAndRoutes(CreateLinksAndRoutesArgs args)
    {
        TcpipStack s = Stack ?? throw new InvalidOperationException("network stack is not a netstack");
        FDBasedLink[] fdLinks = args.FDBasedLinks ?? [];
        XDPLink[] xdpLinks = args.XDPLinks ?? [];
        if (fdLinks.Length > 0 && xdpLinks.Length > 0)
        {
            throw new InvalidOperationException("received both fdbased and XDP links, but only one can be used at a time");
        }
        long wantFDs = 0;
        foreach (FDBasedLink l in fdLinks)
        {
            wantFDs += l.NumChannels;
        }
        foreach (XDPLink link in xdpLinks)
        {
            switch (link.Bind)
            {
                case BindOpt.BindSentry:
                    wantFDs += 4;
                    break;
                case BindOpt.BindRunsc:
                    wantFDs++;
                    break;
                default:
                    throw new InvalidOperationException($"unknown bind value: {(long)link.Bind}");
            }
        }
        if (args.PCAP)
        {
            wantFDs++;
        }
        if (args.NATBlob)
        {
            wantFDs++;
        }
        var files = args.Files ?? [];
        if (files.Length != wantFDs)
        {
            throw new InvalidOperationException($"args.FilePayload.Files has {files.Length} FDs but we need {wantFDs} entries based on FDBasedLinks, XDPLinks, and PCAP");
        }

        var nicids = new Dictionary<string, NICID>(StringComparer.Ordinal);
        // Collect routes from all links.
        var routes = new List<TcpipRoute>();

        // Loopback normally appears before other interfaces.
        foreach (LoopbackLink link in args.LoopbackLinks ?? [])
        {
            NICID nicID = s.NextNICID();
            nicids[link.Name] = nicID;
            ILinkEndpoint linkEP = Gvx.Tcpip.Link.Ethernet.Ethernet.NewWithNetworkMTU(Gvx.Tcpip.Link.Loopback.Loopback.New());
            if (args.LogPackets)
            {
                linkEP = Gvx.Tcpip.Link.Sniffer.Sniffer.New(linkEP);
            }
            Log.Infof($"Enabling loopback interface {GoText.Quote(link.Name)} with id {(int)nicID} on addresses {FormatAddrs(link.Addresses)}");
            var opts = new NICOptions
            {
                Name = link.Name,
                Multicast = link.Multicast,
                DeliverLinkPackets = true,
            };
            CreateNICWithAddrs(s, nicID, linkEP, opts, link.Addresses);
            foreach (SentryRoute r in link.Routes ?? [])
            {
                routes.Add(ToTcpipRoute(r, nicID));
            }
        }

        int fdOffset = 0;
        if (fdLinks.Length > 0)
        {
            // Choose a dispatch mode.
            PacketDispatchMode dispatchMode = PacketDispatchMode.RecvMMsg;
            foreach (FDBasedLink link in fdLinks)
            {
                NICID nicID = s.NextNICID();
                nicids[link.Name] = nicID;
                var fds = new int[link.NumChannels];
                for (long j = 0; j < link.NumChannels; j++)
                {
                    // Copy the underlying FD: the file payload is closed with the urpc message.
                    long oldFD = files[fdOffset].DangerousGetHandle();
                    int newFD = Gvx.Interop.Posix.Dup((int)oldFD);
                    if (newFD < 0)
                    {
                        throw new InvalidOperationException($"failed to dup FD {oldFD}: {Gvx.Host.HostErrno.FromResult(newFD).Message()}");
                    }
                    fds[j] = newFD;
                    fdOffset++;
                }
                var mac = new LinkAddress(link.LinkAddress ?? []);
                PacketDispatchMode linkDispatchMode = link.IsProxy ? PacketDispatchMode.Readv : dispatchMode;
                ILinkEndpoint linkEP = FdbasedPkg.New(new FdbasedOptions
                {
                    FDs = fds,
                    MTU = (uint)link.MTU,
                    EthernetHeader = mac.Length != 0 && !link.IsProxy,
                    Address = mac,
                    PacketDispatchMode = linkDispatchMode,
                    GSOMaxSize = link.GSOMaxSize,
                    GVisorGSOEnabled = link.GVisorGSOEnabled,
                    TXChecksumOffload = link.TXChecksumOffload,
                    RXChecksumOffload = link.RXChecksumOffload,
                    GRO = link.GVisorGRO,
                    ProcessorsPerChannel = link.ProcessorsPerChannel,
                    IsPacketSocket = link.IsPacket,
                    PreConfigured = link.PreConfigured,
                });
                linkEP = WrapSniffer(args, files, ref fdOffset, linkEP);
                IQueueingDiscipline? qDisc = MakeQDisc(s, link.Name, link.QDisc, link.TBFRate, link.TBFBurst, linkEP);
                Log.Infof($"Enabling interface {GoText.Quote(link.Name)} with id {(int)nicID} on addresses {FormatAddrs(link.Addresses)} ({mac}) w/ {link.NumChannels} channels");
                var opts = new NICOptions
                {
                    Name = link.Name,
                    Multicast = link.Multicast,
                    QDisc = qDisc,
                    DeliverLinkPackets = true,
                    AllowExternalIPv4LoopbackTraffic = link.IsProxy && args.AllowExternalLoopbackTraffic,
                };
                CreateNICWithAddrs(s, nicID, linkEP, opts, link.Addresses);
                foreach (SentryRoute r in link.Routes ?? [])
                {
                    routes.Add(ToTcpipRoute(r, nicID));
                }
                if (!link.IsProxy)
                {
                    foreach (Neighbor neigh in link.Neighbors ?? [])
                    {
                        var (proto, addr) = IPToAddressAndProto(neigh.IP);
                        s.AddStaticNeighbor(nicID, proto, addr, new LinkAddress(neigh.HardwareAddr ?? []));
                    }
                }
            }
        }
        else if (xdpLinks.Length > 0)
        {
            if (xdpLinks.Length > 1)
            {
                throw new InvalidOperationException($"XDP only supports one link device, but got {xdpLinks.Length}");
            }
            XDPLink link = xdpLinks[0];
            NICID nicID = s.NextNICID();
            nicids[link.Name] = nicID;
            long oldFD = files[fdOffset].DangerousGetHandle();
            int fd = Gvx.Interop.Posix.Dup((int)oldFD);
            if (fd < 0)
            {
                throw new InvalidOperationException($"failed to dup AF_XDP fd {oldFD}: {Gvx.Host.HostErrno.FromResult(fd).Message()}");
            }
            fdOffset++;
            // When the sentry is bound, the eBPF program, map, and link FDs must stay open.
            if (link.Bind == BindOpt.BindSentry)
            {
                foreach (string fdName in (ReadOnlySpan<string>)["program-fd", "sockmap-fd", "link-fd"])
                {
                    long o = files[fdOffset].DangerousGetHandle();
                    if (Gvx.Interop.Posix.Dup((int)o) is var r && r < 0)
                    {
                        throw new InvalidOperationException($"failed to dup {fdName} with FD {o}: {Gvx.Host.HostErrno.FromResult(r).Message()}");
                    }
                    fdOffset++;
                }
            }
            var mac = new LinkAddress(link.LinkAddress ?? []);
            ILinkEndpoint linkEP = Gvx.Tcpip.Link.Xdp.Xdp.New(new XdpOptions
            {
                FD = fd,
                Address = mac,
                TXChecksumOffload = link.TXChecksumOffload,
                RXChecksumOffload = link.RXChecksumOffload,
                InterfaceIndex = link.InterfaceIndex,
                Bind = link.Bind == BindOpt.BindSentry,
                GRO = link.GVisorGRO,
            });
            linkEP = WrapSniffer(args, files, ref fdOffset, linkEP);
            IQueueingDiscipline? qDisc = MakeQDisc(s, link.Name, link.QDisc, link.TBFRate, link.TBFBurst, linkEP);
            Log.Infof($"Enabling interface {GoText.Quote(link.Name)} with id {(int)nicID} on addresses {FormatAddrs(link.Addresses)} ({mac}) w/ {link.NumChannels} channels");
            var opts = new NICOptions
            {
                Name = link.Name,
                Multicast = link.Multicast,
                QDisc = qDisc,
                DeliverLinkPackets = true,
            };
            CreateNICWithAddrs(s, nicID, linkEP, opts, link.Addresses);
            foreach (SentryRoute r in link.Routes ?? [])
            {
                routes.Add(ToTcpipRoute(r, nicID));
            }
            foreach (Neighbor neigh in link.Neighbors ?? [])
            {
                var (proto, addr) = IPToAddressAndProto(neigh.IP);
                s.AddStaticNeighbor(nicID, proto, addr, new LinkAddress(neigh.HardwareAddr ?? []));
            }
        }

        AddDefaultRoute(args.Defaultv4Gateway, nicids, routes);
        AddDefaultRoute(args.Defaultv6Gateway, nicids, routes);

        Log.Infof($"Setting routes {FormatRoutes(routes)}");
        s.SetRouteTable(routes);

        // Set NAT table rules if necessary.
        if (args.NATBlob)
        {
            Log.Infof($"Replacing NAT table");
            byte[] iptReplaceBlob = ReadAll(files[fdOffset]);
            // Go passes the kernel's root user namespace; a zero kernel gives a
            // nil one, which only owner matchers dereference.
            var mapper = new Gvx.Sentry.Socket.Netfilter.UserNamespaceMapper(Kernel?.RootUserNamespace()!);
            if (Gvx.Sentry.Socket.Netfilter.Netfilter.SetEntries(mapper, s, iptReplaceBlob, false) is { } serr)
            {
                throw new InvalidOperationException($"failed to SetEntries: {serr.Message}");
            }
        }

        if (args.PauseExternalNetworking)
        {
            DisableAllNonLoopbackNICs(s);
        }
    }

    /// <summary>Reads f from its offset to end of file (Go: io.ReadAll of an *os.File).</summary>
    private static byte[] ReadAll(Microsoft.Win32.SafeHandles.SafeFileHandle f)
    {
        int fd = (int)f.DangerousGetHandle();
        var buf = new byte[512];
        int n = 0;
        while (true)
        {
            if (n == buf.Length)
            {
                Array.Resize(ref buf, buf.Length * 2);
            }
            long r = Gvx.Interop.Posix.Read(fd, buf.AsSpan(n));
            if (r == -(long)Errno.EINTR)
            {
                continue;
            }
            if (r < 0)
            {
                throw new InvalidOperationException($"failed to read iptables blob: read fd {fd}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
            }
            if (r == 0)
            {
                return buf[..n];
            }
            n += (int)r;
        }
    }

    private static void AddDefaultRoute(DefaultRoute gw, Dictionary<string, NICID> nicids, List<TcpipRoute> routes)
    {
        if (gw.Route.Empty())
        {
            return;
        }
        if (!nicids.TryGetValue(gw.Name, out NICID nicID))
        {
            throw new InvalidOperationException($"invalid interface name {GoText.Quote(gw.Name)} for default route");
        }
        routes.Add(ToTcpipRoute(gw.Route, nicID));
    }

    // Go: Stack.DisableAllNonLoopbackNICs.
    private static void DisableAllNonLoopbackNICs(TcpipStack s)
    {
        foreach (var (id, info) in s.NICInfo())
        {
            if (!info.Flags.Loopback)
            {
                s.DisableNIC(id);
            }
        }
    }

    private static ILinkEndpoint WrapSniffer(CreateLinksAndRoutesArgs args, Microsoft.Win32.SafeHandles.SafeFileHandle[] files, ref int fdOffset, ILinkEndpoint linkEP)
    {
        if (args.PCAP)
        {
            long old = files[fdOffset].DangerousGetHandle();
            int newFD = Gvx.Interop.Posix.Dup((int)old);
            if (newFD < 0)
            {
                throw new InvalidOperationException($"failed to dup pcap FD: {Gvx.Host.HostErrno.FromResult(newFD).Message()}");
            }
            const uint packetTruncateSize = 4096;
            var pcap = new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(newFD, ownsHandle: true), FileAccess.Write, 1);
            linkEP = Gvx.Tcpip.Link.Sniffer.Sniffer.NewWithWriter(linkEP, pcap, packetTruncateSize);
            fdOffset++;
        }
        else if (args.LogPackets)
        {
            linkEP = Gvx.Tcpip.Link.Sniffer.Sniffer.New(linkEP);
        }
        return linkEP;
    }

    private static IQueueingDiscipline? MakeQDisc(TcpipStack s, string name, QueueingDiscipline q, ulong rate, uint burst, ILinkEndpoint linkEP)
    {
        switch (q)
        {
            case QueueingDiscipline.None:
                return null;
            case QueueingDiscipline.FIFO:
                Log.Infof($"Enabling FIFO QDisc on {GoText.Quote(name)}");
                return Gvx.Tcpip.Link.Qdisc.Fifo.Fifo.New(linkEP, Gomaxprocs.Gomaxprocs.Base(), 1000);
            case QueueingDiscipline.TBF:
                Log.Infof($"Enabling TBF QDisc on {GoText.Quote(name)} rate={rate} burst={burst}");
                try
                {
                    return Gvx.Tcpip.Link.Qdisc.Tbf.Tbf.New(linkEP, s.Clock(), rate, burst, 1000);
                }
                catch (Exception e) when (e is ArgumentException or InvalidOperationException)
                {
                    throw new InvalidOperationException($"creating TBF qdisc for {GoText.Quote(name)}: {e.Message}", e);
                }
            default:
                return null;
        }
    }

    // Go: createNICWithAddrs.
    internal static void CreateNICWithAddrs(TcpipStack s, NICID id, ILinkEndpoint ep, NICOptions opts, IPWithPrefix[]? addrs)
    {
        if (s.CreateNICWithOptions(id, ep, opts) is { } err)
        {
            throw new InvalidOperationException($"CreateNICWithOptions({(int)id}, _, {{Name:{opts.Name}}}) failed: {err}");
        }
        foreach (IPWithPrefix addr in addrs ?? [])
        {
            var (proto, tcpipAddr) = IPToAddressAndProto(addr.Address);
            var protocolAddr = new ProtocolAddress
            {
                Protocol = proto,
                AddressWithPrefix = new AddressWithPrefix(tcpipAddr, (int)addr.PrefixLen),
            };
            if (s.AddProtocolAddress(id, protocolAddr, default) is { } aerr)
            {
                throw new InvalidOperationException($"AddProtocolAddress({(int)id}, {protocolAddr}, {{}}) failed: {aerr}");
            }
        }
    }

    // Go: net.IP.To4.
    private static byte[]? To4(byte[]? ip)
    {
        if (ip is null)
        {
            return null;
        }
        if (ip.Length == 4)
        {
            return ip;
        }
        if (ip.Length == 16)
        {
            for (int i = 0; i < 10; i++)
            {
                if (ip[i] != 0)
                {
                    return null;
                }
            }
            if (ip[10] == 0xff && ip[11] == 0xff)
            {
                return ip[12..];
            }
        }
        return null;
    }

    // Go: ipToAddressAndProto.
    internal static (NetworkProtocolNumber Proto, Address Addr) IPToAddressAndProto(byte[]? ip)
    {
        if (To4(ip) is { } i4)
        {
            return (Ipv4Pkg.ProtocolNumber, Address.AddrFromSlice(i4));
        }
        return (Ipv6Pkg.ProtocolNumber, Address.AddrFromSlice(ip ?? []));
    }

    // Go: ipToAddress.
    internal static Address IPToAddress(byte[]? ip) => IPToAddressAndProto(ip).Addr;

    // Go: ipMaskToAddressMask.
    internal static AddressMask IPMaskToAddressMask(byte[]? ipMask) => AddressMask.MaskFromBytes(IPToAddress(ipMask).AsSlice());

    private static string FormatAddrs(IPWithPrefix[]? addrs) =>
        "[" + string.Join(' ', (addrs ?? []).Select(a => "{Address:" + Sentryapi.Sentryapi.IPFormat(a.Address) + " PrefixLen:" + a.PrefixLen.ToString(CultureInfo.InvariantCulture) + "}")) + "]";

    private static string FormatRoutes(List<TcpipRoute> routes) => "[" + string.Join(' ', routes.Select(r => r.ToString())) + "]";
}
