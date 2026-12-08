// Port of pkg/tcpip/transport/udp/protocol.go.

using Gvx.Tcpip.Stack;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using HeaderParse = Gvx.Tcpip.Header.Parse.Parse;
using StackT = Gvx.Tcpip.Stack.Stack;
using UDPView = Gvx.Tcpip.Header.UDP;

namespace Gvx.Tcpip.Transport.Udp;

/// <summary>The package-level constants and constructors of pkg/tcpip/transport/udp.</summary>
public static class Udp
{
    /// <summary>The UDP protocol number.</summary>
    public const TransportProtocolNumber ProtocolNumber = H.UDPProtocolNumber;

    /// <summary>The smallest size of a receive or send buffer.</summary>
    public const int MinBufferSize = 4 << 10;

    /// <summary>The default size of the send buffer of an endpoint.</summary>
    public const int DefaultSendBufferSize = 32 << 10;

    /// <summary>The default size of the receive buffer of an endpoint.</summary>
    public const int DefaultReceiveBufferSize = 32 << 10;

    /// <summary>The largest size a receive or send buffer can grow to.</summary>
    public const int MaxBufferSize = 4 << 20;

    /// <summary>Returns a UDP transport protocol (NewProtocol).</summary>
    public static ITransportProtocol NewProtocol(StackT s) => new Protocol(s);
}

/// <summary>The UDP transport protocol (udp.protocol).</summary>
internal sealed class Protocol(StackT stack) : ITransportProtocol
{
    public TransportProtocolNumber Number() => Udp.ProtocolNumber;

    public Error? NewEndpoint(NetworkProtocolNumber netProto, Queue waitQueue, out IEndpoint? ep)
    {
        ep = new Endpoint(stack, netProto, waitQueue);
        return null;
    }

    public Error? NewRawEndpoint(NetworkProtocolNumber netProto, Queue waitQueue, out IEndpoint? ep) =>
        Raw.Raw.NewEndpoint(stack, netProto, H.UDPProtocolNumber, waitQueue, out ep);

    public Error? ParsePorts(ReadOnlySpan<byte> b, out ushort src, out ushort dst)
    {
        src = System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian(b);
        dst = System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian(b[2..]);
        return null;
    }

    public UnknownDestinationPacketDisposition HandleUnknownDestinationPacket(TransportEndpointID id, PacketBuffer pkt)
    {
        UDPView hdr = pkt.TransportHeader().Slice();
        (bool lengthValid, bool csumValid) = Endpoint.Valid(pkt, hdr);
        if (!lengthValid)
        {
            stack.Stats().UDP.MalformedPacketsReceived.Increment();
            return UnknownDestinationPacketDisposition.UnknownDestinationPacketMalformed;
        }

        if (!csumValid)
        {
            stack.Stats().UDP.ChecksumErrors.Increment();
            return UnknownDestinationPacketDisposition.UnknownDestinationPacketMalformed;
        }

        return UnknownDestinationPacketDisposition.UnknownDestinationPacketUnhandled;
    }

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

    public bool Parse(PacketBuffer pkt) => HeaderParse.UDP(pkt);
}
