// The netstack of the kernelsave scenarios that have one (Go kernelLoNetNS,
// kernelLoConfigure, and kernelLoNetworkArgs in
// oracle/kernelgolden/kernel_save_test.go). The golden step runs with
// GOMAXPROCS=1, so the TCP protocol has one processor. The stack's clock is
// a manual clock that stands still, as Go's host clock does in the synctest
// bubble while nothing sleeps.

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
    public static bool HasNet(string name) => name is "netlo" or "netudp";

    /// <summary>
    /// A root network namespace whose netstack has runsc's protocols and
    /// options and only a loopback NIC (Go kernelLoNetNS).
    /// </summary>
    public static InetNamespace LoNetNS(UserNamespace userNS)
    {
        SockTestFixture.RegisterProviders();
        TcpipStack s = TcpipStack.New(new Options
        {
            NetworkProtocols = [Gvx.Tcpip.Network.Ipv4.Ipv4.NewProtocol, Gvx.Tcpip.Network.Ipv6.Ipv6.NewProtocol, Gvx.Tcpip.Network.Arp.Arp.NewProtocol],
            TransportProtocols =
            [
                Gvx.Tcpip.Transport.Tcp.Tcp.NewProtocolWithProcessors(Gvx.Tcpip.Transport.Tcp.Tcp.CcReno, null, 1),
                Gvx.Tcpip.Transport.Udp.Udp.NewProtocol,
                Gvx.Tcpip.Transport.Icmp.Icmp.NewProtocol4,
                Gvx.Tcpip.Transport.Icmp.Icmp.NewProtocol6,
            ],
            HandleLocal = true,
            RawFactory = new Gvx.Tcpip.Transport.Raw.EndpointFactory(),
            Clock = new BubbleClock(Gvx.Tcpip.Faketime.ManualClock.NewManualClock()),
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
            LoConfigure(((NetstackStack)s).TcpipStack);
            return Errno.NOERRNO;
        }
    }

    /// <summary>The clock of a restored stack: a manual clock at the saved offset.</summary>
    public static IClock RestoredClock(MonotonicTime offset)
    {
        var c = Gvx.Tcpip.Faketime.ManualClock.NewManualClock();
        c.Advance(new Gvx.Time.Duration(offset.Nanoseconds));
        return new BubbleClock(c);
    }

    /// <summary>
    /// A manual clock whose wall time starts where a synctest bubble's does,
    /// at 2000-01-01 00:00 UTC.
    /// </summary>
    public sealed class BubbleClock(Gvx.Tcpip.Faketime.ManualClock c) : IClock
    {
        private static readonly DateTime s_start = new(2000, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        public DateTime Now() => s_start.AddTicks(c.NowNanoseconds() / 100);

        public MonotonicTime NowMonotonic() => c.NowMonotonic();

        public Gvx.Tcpip.ITimer AfterFunc(Gvx.Time.Duration d, Action f) => c.AfterFunc(d, f);
    }
}
