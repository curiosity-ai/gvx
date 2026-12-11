// Port of pkg/tcpip/transport/icmp/protocol.go.

using System.Buffers.Binary;
using Gvx.Tcpip.Stack;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using StackT = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Tcpip.Transport.Icmp;

/// <summary>The package-level constants and constructors of pkg/tcpip/transport/icmp.</summary>
public static class Icmp
{
    /// <summary>The ICMP protocol number.</summary>
    public const TransportProtocolNumber ProtocolNumber4 = H.ICMPv4ProtocolNumber;

    /// <summary>The IPv6-ICMP protocol number.</summary>
    public const TransportProtocolNumber ProtocolNumber6 = H.ICMPv6ProtocolNumber;

    /// <summary>Returns an ICMPv4 transport protocol (NewProtocol4).</summary>
    public static ITransportProtocol NewProtocol4(StackT s) => new Protocol(s, ProtocolNumber4);

    /// <summary>Returns an ICMPv6 transport protocol (NewProtocol6).</summary>
    public static ITransportProtocol NewProtocol6(StackT s) => new Protocol(s, ProtocolNumber6);
}

/// <summary>The ICMP echo transport protocol (icmp.protocol).</summary>
internal sealed class Protocol(StackT stack, TransportProtocolNumber number) : ITransportProtocol
{
    public TransportProtocolNumber Number() => number;

    private NetworkProtocolNumber NetProto() => number switch
    {
        Icmp.ProtocolNumber4 => H.IPv4ProtocolNumber,
        Icmp.ProtocolNumber6 => H.IPv6ProtocolNumber,
        _ => throw new InvalidOperationException($"unknown protocol number: {(ulong)number}"),
    };

    public Error? NewEndpoint(NetworkProtocolNumber netProto, Queue waitQueue, out IEndpoint? ep)
    {
        if (netProto != NetProto())
        {
            ep = null;
            return ErrUnknownProtocol.Instance;
        }
        ep = new Endpoint(stack, netProto, number, waitQueue);
        return null;
    }

    public Error? NewRawEndpoint(NetworkProtocolNumber netProto, Queue waitQueue, out IEndpoint? ep)
    {
        if (netProto != NetProto())
        {
            ep = null;
            return ErrUnknownProtocol.Instance;
        }
        return Raw.Raw.NewEndpoint(stack, netProto, number, waitQueue, out ep);
    }

    public Error? ParsePorts(ReadOnlySpan<byte> b, out ushort src, out ushort dst)
    {
        switch (number)
        {
            case Icmp.ProtocolNumber4:
            case Icmp.ProtocolNumber6:
                // Both headers keep the ident at offset 4.
                src = 0;
                dst = BinaryPrimitives.ReadUInt16BigEndian(b[4..]);
                return null;
            default:
                throw new InvalidOperationException($"unknown protocol number: {(ulong)number}");
        }
    }

    public UnknownDestinationPacketDisposition HandleUnknownDestinationPacket(TransportEndpointID id, PacketBuffer pkt) =>
        UnknownDestinationPacketDisposition.UnknownDestinationPacketHandled;

    public Error? SetOption(ISettableTransportProtocolOption option) => ErrUnknownProtocolOption.Instance;

    public Error? Option(IGettableTransportProtocolOption option) => ErrUnknownProtocolOption.Instance;

    public void Close()
    {
    }

    public void Wait()
    {
    }

    public void Pause()
    {
    }

    public void Resume()
    {
    }

    public void Restore()
    {
    }

    /// <summary>
    /// Always false: Parse is tied to the protocols passed to the stack, but
    /// the stack handles ICMP even when users do not pass it (Parse).
    /// </summary>
    public bool Parse(PacketBuffer pkt) => false;
}
