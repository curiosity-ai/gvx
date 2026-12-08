// Port of the NFTablesInterface of pkg/tcpip/stack/nftables_types.go and the
// GetNICByID/IsLoopback pair of stack.go, which pkg/tcpip/nftables uses. The
// network layers do not call nftables hooks yet.

namespace Gvx.Tcpip.Stack;

/// <summary>Evaluates nftables chains at the hooks of the stack (stack.NFTablesInterface).</summary>
public interface INFTablesInterface
{
    bool CheckPrerouting(PacketBuffer pkt, Route? route, AddressFamily af);

    bool CheckInput(PacketBuffer pkt, Route? route, AddressFamily af);

    bool CheckForward(PacketBuffer pkt, Route? route, NICID outNICID, AddressFamily af);

    bool CheckOutput(PacketBuffer pkt, Route? route, NICID outNICID, AddressFamily af);

    bool CheckPostrouting(PacketBuffer pkt, Route? route, NICID outNICID, AddressFamily af);

    bool CheckIngress(PacketBuffer pkt, Route? route, AddressFamily af);

    bool CheckEgress(PacketBuffer pkt, Route? route, NICID outNICID, AddressFamily af);
}

public sealed partial class Stack
{
    /// <summary>
    /// Reports whether the NIC exists and is a loopback NIC. Go callers use
    /// GetNICByID and then IsLoopback on the unexported nic type.
    /// </summary>
    public bool IsLoopbackNIC(NICID id) => GetNIC(id) is { } nic && nic.IsLoopback();
}
