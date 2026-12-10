// The netstack of the kernelsave scenarios that have one (Go kernelLoNetNS,
// kernelLoConfigure, and kernelLoNetworkArgs in
// oracle/kernelgolden/kernel_save_test.go). The golden step runs with
// GOMAXPROCS=1, so the TCP protocol has one processor. The stack's clock is
// the fixture's fake scheduler, which stands for the synctest bubble's clock:
// it stands still while nothing sleeps, and TCP timers fire when it advances.

using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using NetstackStack = Gvx.Sentry.Socket.Netstack.Stack;
using TcpipRoute = Gvx.Tcpip.Route;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Tests;

/// <summary>The netstack of the kernelsave scenarios.</summary>
internal static class KernelSaveNet
{
    /// <summary>The scenarios whose root network namespace holds a netstack (Go kernelSaveNet).</summary>
    public static bool HasNet(string name) => name is "netlo" or "netudp" or "nettcp" or "procnet" or "neterrq" or "procsys" or "procconf" or "sysdev" or "procsysconf" or "netring" or "netwg" or "netveth" or "netneigh" or "netmcast" or "netrs";

    /// <summary>
    /// The network protocols of a scenario whose stack has other options than
    /// runsc's, or null (Go kernelSaveNetProtos): netmcast and netrs enable
    /// IGMP, MLD, router solicitation, and the handling of router
    /// advertisements (Go mcastProtos).
    /// </summary>
    public static NetworkProtocolFactory[]? Protocols(string name) => name switch
    {
        "netmcast" or "netrs" =>
        [
            Gvx.Tcpip.Network.Ipv4.Ipv4.NewProtocolWithOptions(new Gvx.Tcpip.Network.Ipv4.Options { IGMP = new Gvx.Tcpip.Network.Ipv4.IGMPOptions { Enabled = true } }),
            Gvx.Tcpip.Network.Ipv6.Ipv6.NewProtocolWithOptions(new Gvx.Tcpip.Network.Ipv6.Options
            {
                MLD = new Gvx.Tcpip.Network.Ipv6.MLDOptions { Enabled = true },
                NDPConfigs = new Gvx.Tcpip.Network.Ipv6.NDPConfigurations
                {
                    MaxRtrSolicitations = 3,
                    RtrSolicitationInterval = new Gvx.Time.Duration(4_000_000_000),
                    MaxRtrSolicitationDelay = new Gvx.Time.Duration(1_000_000_000),
                    HandleRAs = Gvx.Tcpip.Network.Ipv6.HandleRAsConfiguration.HandlingRAsEnabledWhenForwardingDisabled,
                    DiscoverDefaultRouters = true,
                    DiscoverOnLinkPrefixes = true,
                },
            }),
            Gvx.Tcpip.Network.Arp.Arp.NewProtocol,
        ],
        _ => null,
    };

    /// <summary>
    /// A root network namespace whose netstack has runsc's protocols and
    /// options and only a loopback NIC (Go kernelLoNetNS).
    /// </summary>
    public static InetNamespace LoNetNS(UserNamespace userNS, KernelFakeScheduler sched, Stream? secureRNG = null, NetworkProtocolFactory[]? protocols = null)
    {
        SockTestFixture.RegisterProviders();
        TcpipStack s = TcpipStack.New(new Options
        {
            NetworkProtocols = protocols ?? [Gvx.Tcpip.Network.Ipv4.Ipv4.NewProtocol, Gvx.Tcpip.Network.Ipv6.Ipv6.NewProtocol, Gvx.Tcpip.Network.Arp.Arp.NewProtocol],
            TransportProtocols =
            [
                Gvx.Tcpip.Transport.Tcp.Tcp.NewProtocolWithProcessors(Gvx.Tcpip.Transport.Tcp.Tcp.CcReno, null, 1),
                Gvx.Tcpip.Transport.Udp.Udp.NewProtocol,
                Gvx.Tcpip.Transport.Icmp.Icmp.NewProtocol4,
                Gvx.Tcpip.Transport.Icmp.Icmp.NewProtocol6,
            ],
            HandleLocal = true,
            RawFactory = new Gvx.Tcpip.Transport.Raw.EndpointFactory(),
            Clock = new SchedClock(sched, default),
            SecureRNG = secureRNG,
        });
        Check(s.SetTransportProtocolOption(Gvx.Tcpip.Transport.Tcp.Tcp.ProtocolNumber, new TCPSACKEnabled { Value = true }));
        Check(s.SetNetworkProtocolOption(Gvx.Tcpip.Network.Ipv4.Ipv4.ProtocolNumber, new DefaultTTLOption { Value = Gvx.Sentry.Socket.Netstack.Netstack.DefaultTTL }));
        Check(s.SetNetworkProtocolOption(Gvx.Tcpip.Network.Ipv6.Ipv6.ProtocolNumber, new DefaultTTLOption { Value = Gvx.Sentry.Socket.Netstack.Netstack.DefaultTTL }));
        Check(s.SetTransportProtocolOption(Gvx.Tcpip.Transport.Tcp.Tcp.ProtocolNumber, new TCPModerateReceiveBufferOption { Value = true }));
        LoConfigure(s);
        return InetNamespace.NewRootNamespace(NetstackStack.NewStack(s, 1), null, userNS);
    }

    /// <summary>Creates the loopback NIC of LoNetNS with its addresses and routes (Go kernelLoConfigure).</summary>
    public static void LoConfigure(TcpipStack s)
    {
        Check(s.CreateNICWithOptions((NICID)1, Gvx.Tcpip.Link.Loopback.Loopback.New(), new NICOptions { Name = "lo" }));
        var lo6 = new byte[16];
        lo6[15] = 1;
        Check(s.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = Gvx.Tcpip.Network.Ipv4.Ipv4.ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(Address.AddrFrom4([127, 0, 0, 1]), 8) }, default));
        Check(s.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = Gvx.Tcpip.Network.Ipv6.Ipv6.ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(Address.AddrFrom16(lo6), 128) }, default));
        Subnet.NewSubnet(Address.AddrFrom4([127, 0, 0, 0]), AddressMask.MaskFromBytes([255, 0, 0, 0]), out Subnet lo4);
        s.SetRouteTable(
        [
            new TcpipRoute { Destination = lo4, NIC = (NICID)1 },
            new TcpipRoute { Destination = new AddressWithPrefix(Address.AddrFrom16(lo6), 128).Subnet(), NIC = (NICID)1 },
        ]);
    }

    private static void Check(Error? err)
    {
        if (err is not null)
        {
            throw new InvalidOperationException($"stack setup: {err}");
        }
    }

    /// <summary>Creates the loopback NIC of a restored stack (Go kernelLoNetworkArgs).</summary>
    public sealed class LoNetworkArgs : Gvx.Sentry.Inet.INetworkArgs
    {
        public Errno ConfigureNetwork(Gvx.Sentry.Inet.IStack s)
        {
            // The host network stack has no configuration.
            if (s is NetstackStack ns)
            {
                LoConfigure(ns.TcpipStack);
            }
            return Errno.NOERRNO;
        }
    }

    /// <summary>
    /// A root network namespace on the host network stack, which reads
    /// nothing from the host (Go kernelHostinetNetNS).
    /// </summary>
    public static InetNamespace HostinetNetNS(UserNamespace userNS)
    {
        SockTestFixture.RegisterProviders();
        Gvx.Sentry.Socket.Hostinet.Hostinet.Register();
        var s = Gvx.Sentry.Socket.Hostinet.Stack.NewStack();
        s.ResetConfig();
        return InetNamespace.NewRootNamespace(s, null, userNS);
    }

    /// <summary>The clock of a restored stack: the restored fixture's scheduler at the saved offset.</summary>
    public static Func<MonotonicTime, IClock> RestoredClock(KernelFakeScheduler sched) => offset => new SchedClock(sched, offset);

    /// <summary>
    /// A netstack clock driven by a kernel fixture's fake scheduler, as Go's
    /// host clock is by the synctest bubble: wall time starts where a
    /// bubble's does, at 2000-01-01 00:00 UTC; monotonic time counts from the
    /// clock's creation plus offset (Go stdClock.monotonicOffset); and timers
    /// fire when the scheduler's time reaches them.
    /// </summary>
    public sealed class SchedClock(KernelFakeScheduler sched, MonotonicTime offset) : IClock
    {
        private static readonly DateTime s_start = new(2000, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        private readonly long _base = sched.Now;

        public DateTime Now() => s_start.AddTicks(sched.Now / 100);

        public MonotonicTime NowMonotonic() => offset.Add(new Gvx.Time.Duration(sched.Now - _base));

        public Gvx.Tcpip.ITimer AfterFunc(Gvx.Time.Duration d, Action f)
        {
            var t = new SchedTimer(f);
            t.Kicker = sched.NewKicker(t);
            t.Reset(d);
            return t;
        }
    }

    // A timer of SchedClock: one kicker whose tick runs the function once.
    private sealed class SchedTimer(Action f) : Gvx.Tcpip.ITimer, Gvx.Sentry.Ktime.ITimerTickTarget
    {
        private readonly System.Threading.Lock _mu = new();
        public Gvx.Sentry.Ktime.ITimerKicker Kicker = null!;
        private bool _armed;

        public void Tick()
        {
            lock (_mu)
            {
                if (!_armed)
                {
                    return;
                }
                _armed = false;
            }
            f();
        }

        public bool Stop()
        {
            lock (_mu)
            {
                bool was = _armed;
                _armed = false;
                Kicker.Stop();
                return was;
            }
        }

        public void Reset(Gvx.Time.Duration d)
        {
            lock (_mu)
            {
                _armed = true;
                Kicker.Reset(d.Nanoseconds());
            }
        }
    }
}
