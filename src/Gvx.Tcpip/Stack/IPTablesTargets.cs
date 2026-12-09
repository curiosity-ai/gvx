// Port of pkg/tcpip/stack/iptables_targets.go and runTarget of
// iptables_target_xplat.go.
//
// Targets are records so that Table.DeepEqual compares them by value, as Go's
// reflect.DeepEqual compares the structs behind target pointers.

using static Gvx.Tcpip.Header.Header;

namespace Gvx.Tcpip.Stack;

/// <summary>Accepts packets (stack.AcceptTarget).</summary>
public sealed record AcceptTarget(NetworkProtocolNumber NetworkProtocol) : ITarget
{
    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, Route? r, IAddressableEndpoint? addressEP) => (RuleVerdict.RuleAccept, 0);
}

/// <summary>Drops packets (stack.DropTarget).</summary>
public sealed record DropTarget(NetworkProtocolNumber NetworkProtocol) : ITarget
{
    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, Route? r, IAddressableEndpoint? addressEP) => (RuleVerdict.RuleDrop, 0);
}

/// <summary>Sends an error packet for a rejected IPv4 packet (stack.RejectIPv4WithHandler).</summary>
public interface IRejectIPv4WithHandler
{
    Error? SendRejectionError(PacketBuffer pkt, RejectIPv4WithICMPType rejectWith, Hook hook);
}

/// <summary>The ICMP error an IPv4 REJECT sends (stack.RejectIPv4WithICMPType).</summary>
public enum RejectIPv4WithICMPType : long
{
    RejectIPv4WithICMPNetUnreachable = 1,
    RejectIPv4WithICMPHostUnreachable,
    RejectIPv4WithICMPPortUnreachable,
    RejectIPv4WithICMPProtUnreachable,
    RejectIPv4WithICMPEchoReply,
    RejectIPv4WithICMPNetProhibited,
    RejectIPv4WithICMPHostProhibited,
    RejectIPv4WithTCPReset,
    RejectIPv4WithICMPAdminProhibited,
}

/// <summary>Drops packets and sends an error back (stack.RejectIPv4Target).</summary>
public sealed record RejectIPv4Target(IRejectIPv4WithHandler Handler, RejectIPv4WithICMPType RejectWith) : ITarget
{
    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, Route? r, IAddressableEndpoint? addressEP)
    {
        switch (hook)
        {
            case Hook.Input:
            case Hook.Forward:
            case Hook.Output:
                // The packet is dropped whatever the error.
                _ = Handler.SendRejectionError(pkt, RejectWith, hook);
                return (RuleVerdict.RuleDrop, 0);
            case Hook.Prerouting:
            case Hook.Postrouting:
                IPTablesCold.Unsupported(hook, "REJECT");
                return (RuleVerdict.RuleDrop, 0);
            default:
                throw new InvalidOperationException($"unhandled hook = {hook.String()}");
        }
    }
}

/// <summary>Sends an error packet for a rejected IPv6 packet (stack.RejectIPv6WithHandler).</summary>
public interface IRejectIPv6WithHandler
{
    Error? SendRejectionError(PacketBuffer pkt, RejectIPv6WithICMPType rejectWith, Hook hook);
}

/// <summary>The ICMP error an IPv6 REJECT sends (stack.RejectIPv6WithICMPType).</summary>
public enum RejectIPv6WithICMPType : long
{
    RejectIPv6WithICMPNoRoute = 1,
    RejectIPv6WithICMPAdminProhibited,
    RejectIPv6WithICMPNotNeighbour,
    RejectIPv6WithICMPAddrUnreachable,
    RejectIPv6WithICMPPortUnreachable,
    RejectIPv6WithICMPEchoReply,
    RejectIPv6WithTCPReset,
    RejectIPv6WithICMPPolicyFail,
    RejectIPv6WithICMPRejectRoute,
}

/// <summary>Drops packets and sends an error back (stack.RejectIPv6Target).</summary>
public sealed record RejectIPv6Target(IRejectIPv6WithHandler Handler, RejectIPv6WithICMPType RejectWith) : ITarget
{
    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, Route? r, IAddressableEndpoint? addressEP)
    {
        switch (hook)
        {
            case Hook.Input:
            case Hook.Forward:
            case Hook.Output:
                _ = Handler.SendRejectionError(pkt, RejectWith, hook);
                return (RuleVerdict.RuleDrop, 0);
            case Hook.Prerouting:
            case Hook.Postrouting:
                IPTablesCold.Unsupported(hook, "REJECT");
                return (RuleVerdict.RuleDrop, 0);
            default:
                throw new InvalidOperationException($"unhandled hook = {hook.String()}");
        }
    }
}

/// <summary>Logs and drops; marks the end of a table (stack.ErrorTarget).</summary>
public sealed record ErrorTarget(NetworkProtocolNumber NetworkProtocol) : ITarget
{
    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, Route? r, IAddressableEndpoint? addressEP)
    {
        IPTablesCold.ErrorTargetTriggered();
        return (RuleVerdict.RuleDrop, 0);
    }
}

/// <summary>Marks the start of a user chain (stack.UserChainTarget).</summary>
public sealed record UserChainTarget(string Name, NetworkProtocolNumber NetworkProtocol) : ITarget
{
    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, Route? r, IAddressableEndpoint? addressEP)
    {
        IPTablesCold.Bug("UserChainTarget should never be called");
        return (RuleVerdict.RuleDrop, 0);
    }
}

/// <summary>Returns from the current chain (stack.ReturnTarget).</summary>
public sealed record ReturnTarget(NetworkProtocolNumber NetworkProtocol) : ITarget
{
    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, Route? r, IAddressableEndpoint? addressEP) => (RuleVerdict.RuleReturn, 0);
}

/// <summary>Rewrites the destination address and port (stack.DNATTarget).</summary>
public sealed partial record DNATTarget : ITarget
{
    /// <summary>The new destination address.</summary>
    public Address Addr { get; init; }

    /// <summary>The new destination port.</summary>
    public ushort Port { get; init; }

    public NetworkProtocolNumber NetworkProtocol { get; init; }

    /// <summary>Whether the address changes.</summary>
    public bool ChangeAddress { get; init; }

    /// <summary>Whether the port changes.</summary>
    public bool ChangePort { get; init; }

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, Route? r, IAddressableEndpoint? addressEP)
    {
        if (NetworkProtocol != pkt.NetworkProtocolNumber)
        {
            IPTablesCold.ProtocolMismatch("DNATTarget", NetworkProtocol, pkt.NetworkProtocolNumber);
        }
        switch (hook)
        {
            case Hook.Prerouting:
            case Hook.Output:
                break;
            case Hook.Input:
            case Hook.Forward:
            case Hook.Postrouting:
                IPTablesCold.Unsupported(hook, "DNAT");
                return (RuleVerdict.RuleDrop, 0);
            default:
                throw new InvalidOperationException($"{hook.String()} unrecognized");
        }
        return IPTablesNat.DnatAction(pkt, hook, r, Port, Addr, ChangePort, ChangeAddress);
    }
}

/// <summary>Redirects the packet to this machine (stack.RedirectTarget).</summary>
public sealed record RedirectTarget(ushort Port, NetworkProtocolNumber NetworkProtocol) : ITarget
{
    private static readonly Address Loopback4 = Address.AddrFrom4(127, 0, 0, 1);

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, Route? r, IAddressableEndpoint? addressEP)
    {
        if (NetworkProtocol != pkt.NetworkProtocolNumber)
        {
            IPTablesCold.ProtocolMismatch("RedirectTarget", NetworkProtocol, pkt.NetworkProtocolNumber);
        }

        // Output redirects to loopback; Prerouting to the primary address of
        // the incoming interface.
        Address address;
        switch (hook)
        {
            case Hook.Output:
                address = pkt.NetworkProtocolNumber == IPv4ProtocolNumber ? Loopback4 : IPv6Loopback;
                break;
            case Hook.Prerouting:
                address = addressEP!.MainAddress().Address;
                break;
            case Hook.Input:
            case Hook.Forward:
            case Hook.Postrouting:
                IPTablesCold.Unsupported(hook, "REDIRECT");
                return (RuleVerdict.RuleDrop, 0);
            default:
                throw new InvalidOperationException($"{hook.String()} unrecognized");
        }
        return IPTablesNat.DnatAction(pkt, hook, r, Port, address, changePort: true, changeAddress: true);
    }
}

/// <summary>Rewrites the source address and port (stack.SNATTarget).</summary>
public sealed record SNATTarget : ITarget
{
    public Address Addr { get; init; }

    public ushort Port { get; init; }

    public NetworkProtocolNumber NetworkProtocol { get; init; }

    public bool ChangeAddress { get; init; }

    public bool ChangePort { get; init; }

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, Route? r, IAddressableEndpoint? addressEP)
    {
        if (NetworkProtocol != pkt.NetworkProtocolNumber)
        {
            IPTablesCold.ProtocolMismatch("SNATTarget", NetworkProtocol, pkt.NetworkProtocolNumber);
        }
        switch (hook)
        {
            case Hook.Postrouting:
            case Hook.Input:
                break;
            case Hook.Prerouting:
            case Hook.Output:
            case Hook.Forward:
                IPTablesCold.Unsupported(hook, "SNAT");
                return (RuleVerdict.RuleDrop, 0);
            default:
                throw new InvalidOperationException($"{hook.String()} unrecognized");
        }
        return IPTablesNat.SnatAction(pkt, hook, r, Port, Addr, ChangePort, ChangeAddress);
    }
}

/// <summary>Rewrites the source to an address of the outgoing interface (stack.MasqueradeTarget).</summary>
public sealed record MasqueradeTarget : ITarget
{
    public NetworkProtocolNumber NetworkProtocol { get; init; }

    /// <summary>The source ports or ICMP idents to map to; a zero Size selects the default range.</summary>
    public PortOrIdentRange Ports { get; init; }

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, Route? r, IAddressableEndpoint? addressEP)
    {
        if (NetworkProtocol != pkt.NetworkProtocolNumber)
        {
            IPTablesCold.ProtocolMismatch("MasqueradeTarget", NetworkProtocol, pkt.NetworkProtocolNumber);
        }
        switch (hook)
        {
            case Hook.Postrouting:
                break;
            case Hook.Prerouting:
            case Hook.Input:
            case Hook.Forward:
            case Hook.Output:
                IPTablesCold.Unsupported(hook, "MASQUERADE");
                return (RuleVerdict.RuleDrop, 0);
            default:
                throw new InvalidOperationException($"{hook.String()} unrecognized");
        }

        // addressEP is set for the postrouting hook.
        IAddressEndpoint? ep = addressEP!.AcquireOutgoingPrimaryAddress(IPTablesNat.NetworkDestination(pkt), default, false);
        if (ep is null)
        {
            // No address can serve as the source address.
            return (RuleVerdict.RuleDrop, 0);
        }
        Address address = ep.AddressWithPrefix().Address;
        ep.DecRef();
        if (Ports.Size != 0)
        {
            return IPTablesNat.NatAction(pkt, hook, r, Ports, address, dnat: false, changePort: true, changeAddress: true);
        }
        return IPTablesNat.SnatAction(pkt, hook, r, 0, address, changePort: true, changeAddress: true);
    }
}

/// <summary>A no-op CT target for the raw table; conntrack zones are not supported (stack.CTTarget).</summary>
public sealed record CTTarget(NetworkProtocolNumber NetworkProtocol, ushort Zone) : ITarget
{
    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, Route? r, IAddressableEndpoint? addressEP) => (RuleVerdict.RuleAccept, 0);
}

/// <summary>Cold logging and panic helpers of the iptables code.</summary>
internal static class IPTablesCold
{
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    internal static void Unsupported(Hook hook, string what) =>
        Log.BugTracebackOnce(new InvalidOperationException($"{hook.String()} not supported for {what}"));

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    internal static void Bug(string msg) => Log.BugTracebackOnce(new InvalidOperationException(msg));

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    internal static void ErrorTargetTriggered() => Log.Debugf($"ErrorTarget triggered.");

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    internal static void JumpDepthExceeded(int max) => Log.Warningf($"iptables: jump depth exceeded max {max}");

    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    internal static void ProtocolMismatch(string target, NetworkProtocolNumber want, NetworkProtocolNumber got) =>
        throw new InvalidOperationException($"{target}.Action with NetworkProtocol {(ulong)want} called on packet with NetworkProtocolNumber {(ulong)got}");

    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    internal static void Panic(string msg) => throw new InvalidOperationException(msg);
}
