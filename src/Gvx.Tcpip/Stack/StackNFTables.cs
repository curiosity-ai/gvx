// Port of the NFTablesInterface of pkg/tcpip/stack/nftables_types.go, the
// nftables accessors of stack.go (NFTables, SetNFTables, the update lock, and
// the configured flag), and the GetNICByID/IsLoopback pair that
// pkg/tcpip/nftables uses. Gvx.Sentry's NFTables implements the interface.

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

    internal INFTablesInterface? _nftables;
    internal readonly Lock _nftablesUpdateMu = new();
    internal Gvx.AtomicBitops.Bool _nftablesConfigured;

    /// <summary>The stack's nftables, or null (NFTables).</summary>
    public INFTablesInterface? NFTables() => Volatile.Read(ref _nftables);

    /// <summary>Sets the stack's nftables (SetNFTables).</summary>
    public void SetNFTables(INFTablesInterface? nft) => Volatile.Write(ref _nftables, nft);

    /// <summary>Locks the nftables update mutex for a netlink batch (LockNFTablesUpdate).</summary>
    public void LockNFTablesUpdate() => _nftablesUpdateMu.Enter();

    /// <summary>Unlocks the nftables update mutex (UnlockNFTablesUpdate).</summary>
    public void UnlockNFTablesUpdate() => _nftablesUpdateMu.Exit();

    /// <summary>Reports whether nftables has rules configured (IsNFTablesConfigured).</summary>
    public bool IsNFTablesConfigured() => _nftablesConfigured.Load();

    /// <summary>Sets whether nftables has rules configured (SetNFTablesConfigured).</summary>
    public void SetNFTablesConfigured(bool configured) => _nftablesConfigured.Store(configured);
}
