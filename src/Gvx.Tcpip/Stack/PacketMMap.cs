// Port of the MappablePacketEndpoint, PacketMMapOpts, and PacketMMapEndpoint
// declarations of pkg/tcpip/stack/registration.go.

using Gvx.Waiter;

namespace Gvx.Tcpip.Stack;

/// <summary>A packet endpoint that can forward its packets to a PACKET_MMAP ring (stack.MappablePacketEndpoint).</summary>
public interface IMappablePacketEndpoint : IPacketEndpoint
{
    /// <summary>The options for initializing a ring for this endpoint.</summary>
    PacketMMapOpts GetPacketMMapOpts(TpacketReq req, bool isRx);

    /// <summary>Sets the ring that receives every packet of this endpoint.</summary>
    void SetPacketMMapEndpoint(IPacketMMapEndpoint? ep);

    /// <summary>The ring of this endpoint, or null.</summary>
    IPacketMMapEndpoint? GetPacketMMapEndpoint();

    /// <summary>Receives a packet too large for the ring, as a copy.</summary>
    void HandlePacketMMapCopy(NICID nicID, NetworkProtocolNumber netProto, PacketBuffer pkt);
}

/// <summary>The options for initializing a PACKET_MMAP ring (stack.PacketMMapOpts).</summary>
public struct PacketMMapOpts
{
    public TpacketReq? Req;
    public bool IsRx;
    public bool Cooked;
    public Stack? Stack;
    public Queue? Wq;
    public IMappablePacketEndpoint? PacketEndpoint;
    public long Version;
    public uint Reserve;
}

/// <summary>A PACKET_MMAP ring that handles packets of a packet endpoint (stack.PacketMMapEndpoint).</summary>
public interface IPacketMMapEndpoint
{
    /// <summary>Handles a new packet; returns false when the endpoint did not take it.</summary>
    bool HandlePacket(NICID nicID, NetworkProtocolNumber netProto, PacketBuffer pkt);

    /// <summary>Releases the ring.</summary>
    void Close();

    /// <summary>The events in mask that are ready.</summary>
    EventMask Readiness(EventMask mask);

    /// <summary>The PACKET_STATISTICS counters.</summary>
    TpacketStats Stats();
}
