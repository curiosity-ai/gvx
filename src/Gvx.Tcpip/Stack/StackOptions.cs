// Port of pkg/tcpip/stack/stack_options.go, TransportEndpointInfo and
// GetNICByID of stack.go, and the GSOEndpoint and InjectableLinkEndpoint
// interfaces of registration.go.

using Gvx.Time;
using static Gvx.Tcpip.Header.Header;

namespace Gvx.Tcpip.Stack;

/// <summary>A link endpoint that supports segmentation offload (stack.GSOEndpoint).</summary>
public interface IGSOEndpoint
{
    /// <summary>The maximum GSO packet size.</summary>
    uint GSOMaxSize();

    /// <summary>The supported segmentation offloading.</summary>
    SupportedGSO SupportedGSO();
}

/// <summary>A link endpoint that accepts injected packets (stack.InjectableLinkEndpoint).</summary>
public interface IInjectableLinkEndpoint : ILinkEndpoint
{
    /// <summary>Injects an inbound packet.</summary>
    void InjectInbound(NetworkProtocolNumber protocol, PacketBuffer pkt);

    /// <summary>Writes a fully formed outbound packet to the link; dest selects among raw destinations.</summary>
    Error? InjectOutbound(Address dest, View packet);
}

/// <summary>The interval between replies to invalid TCP segments (stack.TCPInvalidRateLimitOption).</summary>
public readonly record struct TCPInvalidRateLimitOption(Duration Value);

/// <summary>Information about a transport endpoint (stack.TransportEndpointInfo).</summary>
public struct TransportEndpointInfo : IEndpointInfo
{
    public NetworkProtocolNumber NetProto;
    public TransportProtocolNumber TransProto;

    /// <summary>The endpoint's identifier.</summary>
    public TransportEndpointID ID;

    /// <summary>The NIC bound to; 0 for none.</summary>
    public NICID BindNICID;

    /// <summary>The address bound to.</summary>
    public Address BindAddr;

    /// <summary>The NIC the endpoint registered on.</summary>
    public NICID RegisterNICID;

    /// <summary>Marks the type as endpoint info (IsEndpointInfo).</summary>
    public readonly void IsEndpointInfo()
    {
    }

    /// <summary>
    /// Unwraps a v4-mapped address and picks the network protocol, checking
    /// it against the endpoint's (AddrNetProtoLocked).
    /// </summary>
    public readonly Error? AddrNetProtoLocked(FullAddress addr, bool v6only, bool bind, out FullAddress result, out NetworkProtocolNumber netProto)
    {
        result = default;
        netProto = NetProto;
        switch (addr.Addr.BitLen())
        {
            case IPv4AddressSizeBits:
                netProto = IPv4ProtocolNumber;
                break;
            case IPv6AddressSizeBits:
                if (IsV4MappedAddress(addr.Addr))
                {
                    netProto = IPv4ProtocolNumber;
                    addr.Addr = Address.AddrFrom4Slice(addr.Addr.AsSlice()[(IPv6AddressSize - IPv4AddressSize)..]);
                    if (addr.Addr == IPv4Any)
                    {
                        addr.Addr = default;
                    }
                }
                break;
        }

        switch (ID.LocalAddress.BitLen())
        {
            case IPv4AddressSizeBits:
                if (addr.Addr.BitLen() == IPv6AddressSizeBits)
                {
                    netProto = 0;
                    return ErrInvalidEndpointState.Instance;
                }
                break;
            case IPv6AddressSizeBits:
                if (addr.Addr.BitLen() == IPv4AddressSizeBits)
                {
                    netProto = 0;
                    return ErrNetworkUnreachable.Instance;
                }
                break;
        }

        if (!bind && addr.Addr.Unspecified())
        {
            // Linux sends to the source address, or to loopback without one.
            if (ID.LocalAddress.Unspecified())
            {
                if (netProto == IPv4ProtocolNumber)
                {
                    addr.Addr = IPv4Loopback;
                }
                else if (netProto == IPv6ProtocolNumber)
                {
                    addr.Addr = IPv6Loopback;
                }
            }
            else
            {
                addr.Addr = ID.LocalAddress;
            }
        }

        if (netProto == NetProto)
        {
        }
        else if (netProto == IPv4ProtocolNumber && NetProto == IPv6ProtocolNumber)
        {
            if (v6only)
            {
                netProto = 0;
                return ErrHostUnreachable.Instance;
            }
        }
        else
        {
            netProto = 0;
            return ErrInvalidEndpointState.Instance;
        }

        result = addr;
        return null;
    }
}

public sealed partial class Stack : IStackHandler
{
    /// <summary>The smallest send or receive buffer size (MinBufferSize).</summary>
    public const long MinBufferSize = 4 << 10;

    /// <summary>The default buffer size (DefaultBufferSize).</summary>
    public const long DefaultBufferSize = 212 << 10;

    /// <summary>The default maximum buffer size (DefaultMaxBufferSize).</summary>
    public const long DefaultMaxBufferSize = 4 << 20;

    private static readonly Duration DefaultTCPInvalidRateLimit = 500 * Duration.Millisecond;

    // Guarded by _optMu, which stands in for the stack mutex of Go.
    internal readonly Lock _optMu = new();
    internal (long Min, long Default, long Max) _sendBufferSize = (MinBufferSize, DefaultBufferSize, DefaultMaxBufferSize);
    internal (long Min, long Default, long Max) _receiveBufferSize = (MinBufferSize, DefaultBufferSize, DefaultMaxBufferSize);
    internal Duration _tcpInvalidRateLimit = DefaultTCPInvalidRateLimit;

    /// <summary>
    /// Sets a stack option: a SendBufferSizeOption, ReceiveBufferSizeOption,
    /// or TCPInvalidRateLimitOption (SetOption). Go takes them by value.
    /// </summary>
    public Error? SetOption(object option)
    {
        switch (option)
        {
            case SendBufferSizeOption v:
                if (v.Min < MinBufferSize || v.Default < v.Min || v.Default > v.Max)
                {
                    return ErrInvalidOptionValue.Instance;
                }
                lock (_optMu)
                {
                    _sendBufferSize = (v.Min, v.Default, v.Max);
                }
                return null;
            case ReceiveBufferSizeOption v:
                if (v.Min < MinBufferSize || v.Default < v.Min || v.Default > v.Max)
                {
                    return ErrInvalidOptionValue.Instance;
                }
                lock (_optMu)
                {
                    _receiveBufferSize = (v.Min, v.Default, v.Max);
                }
                return null;
            case TCPInvalidRateLimitOption v:
                if (v.Value.Nanoseconds() < 0)
                {
                    return ErrInvalidOptionValue.Instance;
                }
                lock (_optMu)
                {
                    _tcpInvalidRateLimit = v.Value;
                }
                return null;
            default:
                return ErrUnknownProtocolOption.Instance;
        }
    }

    /// <summary>The TCP invalid segment rate limit, without boxing (Option of TCPInvalidRateLimitOption).</summary>
    internal Duration TCPInvalidRateLimit()
    {
        lock (_optMu)
        {
            return _tcpInvalidRateLimit;
        }
    }

    /// <summary>The TCP send buffer limits of the stack (TCPSendBufferLimits).</summary>
    public (long Min, long Default, long Max) TCPSendBufferLimits() =>
        ((ISendBufSizeProto)TransportProtocols[TCPProtocolNumber].Proto).SendBufferSize();

    /// <summary>
    /// Fills a stack option: a SendBufferSizeOption or ReceiveBufferSizeOption
    /// to fill, or a StrongBox of TCPInvalidRateLimitOption (Option).
    /// </summary>
    public Error? Option(object option)
    {
        lock (_optMu)
        {
            switch (option)
            {
                case SendBufferSizeOption v:
                    (v.Min, v.Default, v.Max) = _sendBufferSize;
                    return null;
                case ReceiveBufferSizeOption v:
                    (v.Min, v.Default, v.Max) = _receiveBufferSize;
                    return null;
                case System.Runtime.CompilerServices.StrongBox<TCPInvalidRateLimitOption> v:
                    v.Value = new TCPInvalidRateLimitOption(_tcpInvalidRateLimit);
                    return null;
                default:
                    return ErrUnknownProtocolOption.Instance;
            }
        }
    }

    /// <summary>The NIC with the id (GetNICByID). Go returns the unexported nic type.</summary>
    internal Error? GetNICByID(NICID id, out Nic? nic)
    {
        nic = GetNIC(id);
        return nic is null ? ErrNoSuchFile.Instance : null;
    }
}
