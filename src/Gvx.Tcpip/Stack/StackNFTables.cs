// Port of the NFTablesInterface of pkg/tcpip/stack/nftables_types.go, of
// FindNICNameFromID and the GetNICByID/IsLoopback pair of stack.go, which
// pkg/tcpip/nftables uses. The network layers do not call nftables hooks yet.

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
    /// <summary>Returns the name of the NIC, or "" if it does not exist (FindNICNameFromID).</summary>
    public string FindNICNameFromID(NICID id)
    {
        Nic? nic = GetNIC(id);
        return nic is null ? "" : nic.Name();
    }

    /// <summary>
    /// Reports whether the NIC exists and is a loopback NIC. Go callers use
    /// GetNICByID and then IsLoopback on the unexported nic type.
    /// </summary>
    public bool IsLoopbackNIC(NICID id) => GetNIC(id) is { } nic && nic.IsLoopback();
}

// Port of the extension values of pkg/tcpip/stack/ext_state_xplat.go
// (ExtensionState, SetExtensionState, LoadOrStoreExtensionState), which
// pkg/ipset uses. The save and load hooks of that file are not ported.
public sealed partial class Stack
{
    private readonly Lock _extMu = new();
    private Dictionary<string, object>? _extValues;

    /// <summary>Returns the extension value stored under key (ExtensionState).</summary>
    public bool ExtensionState(string key, out object? value)
    {
        lock (_extMu)
        {
            value = null;
            return _extValues is not null && _extValues.TryGetValue(key, out value);
        }
    }

    /// <summary>Stores val under key (SetExtensionState).</summary>
    public void SetExtensionState(string key, object val)
    {
        lock (_extMu)
        {
            (_extValues ??= [])[key] = val;
        }
    }

    /// <summary>Returns the value under key, or stores and returns init() (LoadOrStoreExtensionState).</summary>
    public object LoadOrStoreExtensionState(string key, Func<object> init)
    {
        lock (_extMu)
        {
            _extValues ??= [];
            if (!_extValues.TryGetValue(key, out object? v))
            {
                v = init();
                _extValues[key] = v;
            }
            return v;
        }
    }
}
