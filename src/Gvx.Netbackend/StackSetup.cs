// Port of pkg/netbackend/stack_options.go: the guest network stack that
// runsc gives a gvx sandbox, and NIC creation with the guest's names.

using Gvx.Errors;
using Gvx.Tcpip;
using Gvx.Tcpip.Network.Arp;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Network.Ipv6;
using Gvx.Tcpip.Nftables;
using Gvx.Tcpip.Stack;
using Gvx.Tcpip.Transport.Icmp;
using Gvx.Tcpip.Transport.Tcp;
using Gvx.Tcpip.Transport.Udp;
using GoRand = Gvx.MathRand.GoRand;
using NetStack = Gvx.Tcpip.Stack.Stack;
using RawFactory = Gvx.Tcpip.Transport.Raw.EndpointFactory;

namespace Gvx.Netbackend;

/// <summary>The optional features of a guest network stack (Go: StackOptions). The default is a plain gvx guest.</summary>
public sealed class StackOptions
{
    /// <summary>Lets the guest open raw IP sockets.</summary>
    public bool RawSockets;

    /// <summary>Builds the initial iptables tables when RawSockets is set; null uses the built-in empty tables.</summary>
    public Func<IClock, GoRand, IPTables>? IPTables;

    /// <summary>Lets the guest send packets on AF_PACKET sockets.</summary>
    public bool PacketSocketWrite;
}

/// <summary>Guest stack construction of pkg/netbackend.</summary>
public static class StackSetup
{
    /// <summary>The default IP time to live of Linux.</summary>
    public const byte DefaultTTL = 64;

    /// <summary>
    /// newStack: an empty guest stack with the protocols and options that
    /// runsc gives its sandbox stack.
    /// </summary>
    public static GoError? NewStack(StackOptions? opts, out NetStack? s)
    {
        opts ??= new StackOptions();
        var sopts = new Gvx.Tcpip.Stack.Options
        {
            NetworkProtocols = [Ipv4.NewProtocol, Ipv6.NewProtocol, Arp.NewProtocol],
            TransportProtocols = [Tcp.NewProtocol, Udp.NewProtocol, Icmp.NewProtocol4, Icmp.NewProtocol6],
            HandleLocal = true,
            AllowPacketEndpointWrite = opts.PacketSocketWrite,
        };
        if (opts.RawSockets)
        {
            sopts.RawFactory = new RawFactory();
            sopts.DefaultIPTables = opts.IPTables;
        }
        s = NetStack.New(sopts);
        if (opts.RawSockets && Nft.IsNFTablesEnabled())
        {
            s.SetNFTables(NFTables.NewNFTables(s, s.Clock(), s.SecureRNG()));
        }
        Error? err = s.SetTransportProtocolOption(Tcp.ProtocolNumber, new TCPSACKEnabled { Value = true });
        if (err is not null)
        {
            s.Close();
            s = null;
            return new GoError("netbackend: enable TCP SACK: " + err);
        }
        err = s.SetTransportProtocolOption(Tcp.ProtocolNumber, new TCPModerateReceiveBufferOption { Value = true });
        if (err is not null)
        {
            s.Close();
            s = null;
            return new GoError("netbackend: enable TCP receive buffer tuning: " + err);
        }
        foreach (NetworkProtocolNumber proto in (ReadOnlySpan<NetworkProtocolNumber>)[Ipv4.ProtocolNumber, Ipv6.ProtocolNumber])
        {
            err = s.SetNetworkProtocolOption(proto, new DefaultTTLOption { Value = DefaultTTL });
            if (err is not null)
            {
                s.Close();
                s = null;
                return new GoError($"netbackend: set the default TTL of protocol {(int)proto}: {err}");
            }
        }
        return null;
    }

    /// <summary>createNamedNIC: a NIC with the guest's interface name and the stack's next ID.</summary>
    public static GoError? CreateNamedNIC(NetStack s, NICID id, string name, ILinkEndpoint ep) =>
        CreateNamedNICWithMTURange(s, id, name, ep, 0, 0);

    /// <summary>createNamedNICWithMTURange: createNamedNIC with bounds for later MTU changes.</summary>
    public static GoError? CreateNamedNICWithMTURange(NetStack s, NICID id, string name, ILinkEndpoint ep, uint minMTU, uint maxMTU)
    {
        NICID next = s.NextNICID();
        if (next != id)
        {
            return new GoError($"netbackend: {name} NIC needs ID {(int)id}, the stack gives {(int)next}");
        }
        Error? err = s.CreateNICWithOptions(id, ep, new NICOptions { Name = name, MinMTU = minMTU, MaxMTU = maxMTU });
        if (err is not null)
        {
            return new GoError($"netbackend: create {name} NIC: {err}");
        }
        return null;
    }
}
