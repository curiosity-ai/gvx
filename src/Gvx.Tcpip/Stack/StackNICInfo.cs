// Port of the NIC settings of pkg/tcpip/stack/stack.go (NICInfo,
// SingleNICInfo, SetNICMTU, SetNICName, SetNICAddress, and the coordinator
// accessors), the coordinator functions of bridge_forward_xplat.go, and
// CoordinatorNIC of nic.go.

using Gvx.Tcpip.Header;

namespace Gvx.Tcpip.Stack;

/// <summary>
/// A link endpoint that joins other NICs, such as a bridge (stack.CoordinatorNIC).
/// Go passes the *nic; here the NIC comes as its <see cref="INetworkInterface"/>.
/// </summary>
public interface ICoordinatorNIC
{
    /// <summary>Adds the NIC.</summary>
    Error? AddNIC(INetworkInterface n);

    /// <summary>Removes the NIC.</summary>
    Error? DelNIC(INetworkInterface n);

    /// <summary>Called after the link address of the NIC changed.</summary>
    void NICAddressChanged(INetworkInterface n);
}

/// <summary>The state flags of a NIC (stack.NICStateFlags).</summary>
public struct NICStateFlags
{
    /// <summary>The NIC is administratively up.</summary>
    public bool Up;

    /// <summary>The NIC is enabled.</summary>
    public bool Running;

    public bool Promiscuous;
    public bool Loopback;
    public bool Multicast;
}

/// <summary>A snapshot of a NIC (stack.NICInfo).</summary>
public struct NICInfo
{
    public string Name;
    public LinkAddress LinkAddress;
    public List<ProtocolAddress> ProtocolAddresses;
    public NICStateFlags Flags;
    public uint MTU;
    public NICStats Stats;
    public Dictionary<NetworkProtocolNumber, INetworkEndpointStats> NetworkStats;
    public object? Context;
    public ARPHardwareType ARPHardwareType;
    public Dictionary<NetworkProtocolNumber, bool> Forwarding;
    public Dictionary<NetworkProtocolNumber, bool> MulticastForwarding;

    /// <summary>The coordinator NIC, or 0.</summary>
    public NICID Primary;

    public string Kind;
}

public sealed partial class Stack
{
    private delegate Error? ForwardingFn(NetworkProtocolNumber proto, out bool forwarding);

    private static bool ForwardingValue(ForwardingFn fn, NetworkProtocolNumber proto, NICID nicID, string fnName, out bool forward)
    {
        Error? err = fn(proto, out forward);
        switch (err)
        {
            case null:
                return true;
            case ErrUnknownProtocol:
                throw new InvalidOperationException($"expected network protocol {(uint)proto} to be available on NIC {(int)nicID}");
            case ErrNotSupported:
                forward = false;
                return false;
            default:
                throw new InvalidOperationException($"nic(id={(int)nicID}).{fnName}({(uint)proto}): {err}");
        }
    }

    private NICInfo NicInfoRLocked(Nic nic, NICID id)
    {
        var netStats = new Dictionary<NetworkProtocolNumber, INetworkEndpointStats>();
        foreach ((NetworkProtocolNumber proto, INetworkEndpoint netEP) in nic.NetworkEndpoints)
        {
            netStats[proto] = netEP.Stats();
        }
        var info = new NICInfo
        {
            Name = nic.Name(),
            LinkAddress = nic.Link.LinkAddress(),
            ProtocolAddresses = nic.PrimaryAddresses(),
            Flags = new NICStateFlags
            {
                Up = !nic.AdminDown.Load(),
                Running = nic.Enabled(),
                Promiscuous = nic.Promiscuous(),
                Loopback = nic.IsLoopback(),
                Multicast = nic.Multicast,
            },
            MTU = nic.Link.MTU(),
            Stats = nic.LocalStats,
            NetworkStats = netStats,
            Context = nic.Context,
            ARPHardwareType = nic.Link.ARPHardwareType(),
            Forwarding = [],
            MulticastForwarding = [],
            Kind = nic.Kind,
        };
        foreach (NetworkProtocolNumber proto in NetworkProtocols.Keys)
        {
            if (ForwardingValue(nic.Forwarding, proto, id, "forwarding", out bool forwarding))
            {
                info.Forwarding[proto] = forwarding;
            }
            if (ForwardingValue(nic.MulticastForwarding, proto, id, "multicastForwarding", out bool multicastForwarding))
            {
                info.MulticastForwarding[proto] = multicastForwarding;
            }
        }
        if (nic.Primary is not null)
        {
            info.Primary = nic.Primary.ID();
        }
        return info;
    }

    /// <summary>Returns the link endpoint of the NIC named name, or null (GetLinkEndpointByName).</summary>
    public ILinkEndpoint? GetLinkEndpointByName(string name)
    {
        _mu.RLock();
        try
        {
            foreach (Nic nic in _nics.Values)
            {
                if (nic.Name() == name)
                {
                    return nic.Link;
                }
            }
            return null;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>A snapshot of one NIC (SingleNICInfo).</summary>
    public bool SingleNICInfo(NICID id, out NICInfo info)
    {
        _mu.RLock();
        try
        {
            if (!_nics.TryGetValue(id, out Nic? nic))
            {
                info = default;
                return false;
            }
            info = NicInfoRLocked(nic, id);
            return true;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Snapshots of every NIC (NICInfo).</summary>
    public Dictionary<NICID, NICInfo> NICInfo()
    {
        _mu.RLock();
        try
        {
            var nics = new Dictionary<NICID, NICInfo>();
            foreach ((NICID id, Nic nic) in _nics)
            {
                nics[id] = NicInfoRLocked(nic, id);
            }
            return nics;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>The coordinator of a NIC (GetNICCoordinatorID).</summary>
    public bool GetNICCoordinatorID(NICID id, out NICID coordinator)
    {
        coordinator = 0;
        _mu.RLock();
        try
        {
            if (_nics.TryGetValue(id, out Nic? nic) && nic.Primary is not null)
            {
                coordinator = nic.Primary.ID();
                return true;
            }
            return false;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Enslaves NIC id to the coordinator mid (SetNICCoordinator).</summary>
    public Error? SetNICCoordinator(NICID id, NICID mid) => EnsureNICCoordinator(id, mid, out _);

    /// <summary>Reports whether NIC id exists and is a coordinator (IsCoordinatorNIC).</summary>
    public bool IsCoordinatorNIC(NICID id)
    {
        _mu.RLock();
        try
        {
            return _nics.TryGetValue(id, out Nic? nic) && nic.Link is ICoordinatorNIC;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Checks that mid can coordinate NICs and reports whether it is a bridge (ValidateCoordinatorTarget).</summary>
    public Error? ValidateCoordinatorTarget(NICID mid, out bool isBridge)
    {
        isBridge = false;
        _mu.RLock();
        try
        {
            if (!_nics.TryGetValue(mid, out Nic? m))
            {
                return ErrUnknownNICID.Instance;
            }
            if (m.Link is not ICoordinatorNIC)
            {
                return ErrNotSupported.Instance;
            }
            isBridge = m.Link is BridgeEndpoint;
            return null;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Checks without change whether NIC id can join mid (ValidateNICCoordinator).</summary>
    public Error? ValidateNICCoordinator(NICID id, NICID mid, out bool isBridge)
    {
        isBridge = false;
        _mu.RLock();
        try
        {
            if (CheckCoordinatorRLocked(id, mid, out Nic? nic, out ICoordinatorNIC? m) is { } err)
            {
                return err;
            }
            if (nic!.Primary is not null && nic.Primary.ID() != mid)
            {
                return ErrEndpointBusy.Instance;
            }
            isBridge = m is BridgeEndpoint;
            return null;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    private Error? CheckCoordinatorRLocked(NICID id, NICID mid, out Nic? nic, out ICoordinatorNIC? coordinator)
    {
        coordinator = null;
        if (!_nics.TryGetValue(id, out nic))
        {
            return ErrUnknownNICID.Instance;
        }
        if (id == mid)
        {
            return ErrInvalidEndpointState.Instance;
        }
        if (nic.Link is ICoordinatorNIC)
        {
            return ErrNoSuchFile.Instance;
        }
        if (!_nics.TryGetValue(mid, out Nic? m))
        {
            return ErrUnknownNICID.Instance;
        }
        coordinator = m.Link as ICoordinatorNIC;
        return coordinator is null ? ErrNotSupported.Instance : null;
    }

    /// <summary>Enslaves NIC id to mid; changed is false when it already was (EnsureNICCoordinator).</summary>
    public Error? EnsureNICCoordinator(NICID id, NICID mid, out bool changed)
    {
        changed = false;
        _mu.Lock();
        try
        {
            if (CheckCoordinatorRLocked(id, mid, out Nic? nic, out ICoordinatorNIC? b) is { } err)
            {
                return err;
            }
            if (nic!.Primary is not null)
            {
                return nic.Primary.ID() == mid ? null : ErrEndpointBusy.Instance;
            }
            if (b!.AddNIC(nic) is { } addErr)
            {
                return addErr;
            }
            nic.Primary = _nics[mid];
            changed = true;
            return null;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Detaches NIC id from its coordinator; changed is false when it had none (ClearNICCoordinator).</summary>
    public Error? ClearNICCoordinator(NICID id, out bool changed)
    {
        changed = false;
        _mu.Lock();
        try
        {
            if (!_nics.TryGetValue(id, out Nic? nic))
            {
                return ErrUnknownNICID.Instance;
            }
            if (nic.Primary is null)
            {
                return null;
            }
            if (nic.Primary.Link is not ICoordinatorNIC b)
            {
                return ErrNotSupported.Instance;
            }
            if (b.DelNIC(nic) is { } err)
            {
                return err;
            }
            nic.Primary = null;
            changed = true;
            return null;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Sets the link address of a NIC and tells its coordinator (SetNICAddress).</summary>
    public Error? SetNICAddress(NICID id, LinkAddress addr)
    {
        _mu.Lock();
        try
        {
            if (!_nics.TryGetValue(id, out Nic? nic))
            {
                return ErrUnknownNICID.Instance;
            }
            nic.Link.SetLinkAddress(addr);
            if (nic.Primary is not null)
            {
                ((ICoordinatorNIC)nic.Primary.Link).NICAddressChanged(nic);
            }
            return null;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Renames a NIC (SetNICName). Go does not check that the name is unique.</summary>
    public Error? SetNICName(NICID id, string name)
    {
        _mu.Lock();
        try
        {
            if (!_nics.TryGetValue(id, out Nic? nic))
            {
                return ErrUnknownNICID.Instance;
            }
            nic.SetName(name);
            return null;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Checks without change whether mtu is valid for NIC id (ValidateNICMTU).</summary>
    public Error? ValidateNICMTU(NICID id, uint mtu)
    {
        _mu.RLock();
        try
        {
            if (!_nics.TryGetValue(id, out Nic? nic))
            {
                return ErrUnknownNICID.Instance;
            }
            return mtu < nic.MinMTU || (nic.MaxMTU != 0 && mtu > nic.MaxMTU) ? ErrInvalidOptionValue.Instance : null;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Sets the MTU of a NIC; IPv6 stops below 1280 bytes when the NIC has a minimum MTU (SetNICMTU).</summary>
    public Error? SetNICMTU(NICID id, uint mtu)
    {
        _mu.Lock();
        try
        {
            if (!_nics.TryGetValue(id, out Nic? nic))
            {
                return ErrUnknownNICID.Instance;
            }
            if (mtu < nic.MinMTU || (nic.MaxMTU != 0 && mtu > nic.MaxMTU))
            {
                return ErrInvalidOptionValue.Instance;
            }
            uint oldMTU = nic.Link.MTU();
            nic.Link.SetMTU(mtu);
            nic.Ipv6MTUChanged(oldMTU);
            return null;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Starts duplicate address detection for addr on a NIC (CheckDuplicateAddress).</summary>
    public Error? CheckDuplicateAddress(NICID nicID, NetworkProtocolNumber protocol, Address addr, DADCompletionHandler h, out DADCheckAddressDisposition disposition)
    {
        disposition = 0;
        return GetNIC(nicID) is { } nic ? nic.CheckDuplicateAddress(protocol, addr, h, out disposition) : ErrUnknownNICID.Instance;
    }

    /// <summary>The multicast forwarding of a protocol on a NIC (NICMulticastForwarding).</summary>
    public Error? NICMulticastForwarding(NICID id, NetworkProtocolNumber protocol, out bool forwarding)
    {
        forwarding = false;
        return GetNIC(id) is { } n ? n.MulticastForwarding(protocol, out forwarding) : ErrUnknownNICID.Instance;
    }

    /// <summary>Sets the multicast forwarding of a protocol on a NIC (SetNICMulticastForwarding).</summary>
    public Error? SetNICMulticastForwarding(NICID id, NetworkProtocolNumber protocol, bool enable, out bool prev)
    {
        prev = false;
        return GetNIC(id) is { } n ? n.SetMulticastForwarding(protocol, enable, out prev) : ErrUnknownNICID.Instance;
    }
}
