// The neighbor API of pkg/tcpip/stack/stack.go, neighbor_xplat.go, and
// neighbor_gc_xplat.go.

namespace Gvx.Tcpip.Stack;

public sealed partial class Stack
{
    internal readonly NeighborTables NeighborTables = new();

    /// <summary>Resolves addr on a NIC; onResolve runs when the result is known (GetLinkAddress).</summary>
    public Error? GetLinkAddress(NICID nicID, Address addr, Address localAddr, NetworkProtocolNumber protocol, Action<LinkResolutionResult> onResolve) =>
        GetNIC(nicID) is { } n ? n.GetLinkAddress(addr, localAddr, protocol, onResolve) : ErrUnknownNICID.Instance;

    /// <summary>The neighbor entries of a NIC, in no particular order.</summary>
    public Error? Neighbors(NICID nicID, NetworkProtocolNumber protocol, out List<NeighborEntry>? entries)
    {
        entries = null;
        return GetNIC(nicID) is { } n ? n.Neighbors(protocol, out entries) : ErrUnknownNICID.Instance;
    }

    /// <summary>The entry for addr, if the cache has one (NeighborLookup).</summary>
    public Error? NeighborLookup(NICID nicID, NetworkProtocolNumber protocol, Address addr, out NeighborEntry entry, out bool found)
    {
        entry = default;
        found = false;
        return GetNIC(nicID) is { } n ? n.NeighborLookup(protocol, addr, out entry, out found) : ErrUnknownNICID.Instance;
    }

    public Error? AddStaticNeighbor(NICID nicID, NetworkProtocolNumber protocol, Address addr, LinkAddress linkAddr) =>
        GetNIC(nicID) is { } n ? n.AddStaticNeighbor(addr, protocol, linkAddr) : ErrUnknownNICID.Instance;

    public Error? RemoveNeighbor(NICID nicID, NetworkProtocolNumber protocol, Address addr) =>
        GetNIC(nicID) is { } n ? n.RemoveNeighbor(protocol, addr) : ErrUnknownNICID.Instance;

    public Error? ClearNeighbors(NICID nicID, NetworkProtocolNumber protocol) =>
        GetNIC(nicID) is { } n ? n.ClearNeighbors(protocol) : ErrUnknownNICID.Instance;

    public Error? NUDConfigurations(NICID id, NetworkProtocolNumber proto, out NUDConfigurations c)
    {
        c = default;
        return GetNIC(id) is { } n ? n.NudConfigs(proto, out c) : ErrUnknownNICID.Instance;
    }

    public Error? SetNUDConfigurations(NICID id, NetworkProtocolNumber proto, NUDConfigurations c) =>
        GetNIC(id) is { } n ? n.SetNudConfigs(proto, c) : ErrUnknownNICID.Instance;

    public Error? NeighborGCThresholds(NetworkProtocolNumber protocol, out NeighborGCThresholds th)
    {
        th = default;
        if (NeighborTables.Of(protocol) is not { } t)
        {
            return ErrNotSupported.Instance;
        }
        lock (t.AllocMu)
        {
            th = t.ThresholdsLocked();
        }
        return null;
    }

    public Error? SetNeighborGCThresholds(NetworkProtocolNumber protocol, NeighborGCThresholds th)
    {
        if (NeighborTables.Of(protocol) is not { } t)
        {
            return ErrNotSupported.Instance;
        }
        lock (t.AllocMu)
        {
            t.Thresholds = th;
        }
        return null;
    }
}
