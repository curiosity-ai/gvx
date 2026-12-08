// Port of pkg/tcpip/stack/addrtype_xplat.go: the NIC lookups of the
// iptables "addrtype" and "rpfilter" matches.

namespace Gvx.Tcpip.Stack;

public sealed partial class Stack
{
    /// <summary>The ID of the NIC with the name, or 0 (NICIDByName).</summary>
    public NICID NICIDByName(string name)
    {
        _mu.RLock();
        try
        {
            foreach ((NICID id, Nic nic) in _nics)
            {
                if (nic.Name() == name)
                {
                    return id;
                }
            }
            return 0;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Reports whether the NIC with the ID is a loopback NIC (NICIsLoopback).</summary>
    public bool NICIsLoopback(NICID id)
    {
        _mu.RLock();
        try
        {
            return _nics.TryGetValue(id, out Nic? nic) && nic.IsLoopback();
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>
    /// Reports whether addr is assigned to the NIC; with nicID 0, to any NIC
    /// (AddressAssignedOnNIC). Unlike CheckLocalAddress, it tests the address
    /// itself for IPv4 when a NIC is named.
    /// </summary>
    public bool AddressAssignedOnNIC(NICID nicID, NetworkProtocolNumber protocol, Address addr)
    {
        _mu.RLock();
        try
        {
            if (nicID != 0)
            {
                return _nics.TryGetValue(nicID, out Nic? nic) && nic.CheckLocalAddress(protocol, addr);
            }
            foreach (Nic nic in _nics.Values)
            {
                if (nic.CheckLocalAddress(protocol, addr))
                {
                    return true;
                }
            }
            return false;
        }
        finally
        {
            _mu.RUnlock();
        }
    }
}
