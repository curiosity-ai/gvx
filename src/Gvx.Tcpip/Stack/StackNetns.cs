// Port of HasNICName and SetNICStackWithName (pkg/tcpip/stack/
// bridge_forward_xplat.go) and of PortRange, SetPortRange, SetNICStack,
// SetRemoveConf, GetRemoveConf, Pause, and Resume (pkg/tcpip/stack/
// stack.go). The preserved NICs are in StackSaveRestore.cs.

using Gvx.Tcpip.Ports;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Tcpip.Stack;

public sealed partial class Stack
{
    internal bool _removeConf;

    /// <summary>Reports whether the stack has a NIC named name (HasNICName).</summary>
    public bool HasNICName(string name)
    {
        if (string.IsNullOrEmpty(name))
        {
            return false;
        }
        _mu.RLock();
        try
        {
            foreach (Nic n in _nics.Values)
            {
                if (n.Name() == name)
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

    // Removes NIC id without closing its link endpoint (removeNICLocked with
    // closeLinkEndpoint false). Preconditions: _mu is locked.
    private Error? RemoveNICLockedKeepLink(NICID id)
    {
        if (!_nics.Remove(id, out Nic? n))
        {
            return ErrUnknownNICID.Instance;
        }
        NicsChanged();
        PreservedNICs.Remove(id);
        if (n.Primary is not null && ((ICoordinatorNIC)n.Primary.Link).DelNIC(n) is { } delErr)
        {
            return delErr;
        }
        _routeMu.Lock();
        RoutesChanged();
        for (TcpipRoute? r = _routeTable.Front(); r is not null;)
        {
            TcpipRoute? next = r.Next();
            if (r.NIC == id)
            {
                _routeTable.Remove(r);
            }
            r = next;
        }
        _routeMu.Unlock();
        if (_loopbackNIC == n)
        {
            _loopbackNIC = null;
        }
        n.Remove(closeLinkEndpoint: false);
        return null;
    }

    /// <summary>
    /// Moves NIC id to peer, renamed to newName when it is not empty
    /// (SetNICStackWithName). On failure the NIC stays in this stack.
    /// </summary>
    public Error? SetNICStackWithName(NICID id, Stack peer, string newName, out NICID newID)
    {
        newID = 0;
        if (ReferenceEquals(this, peer))
        {
            _mu.RLock();
            bool ok = _nics.ContainsKey(id);
            _mu.RUnlock();
            if (!ok)
            {
                return ErrUnknownNICID.Instance;
            }
            newID = id;
            return null;
        }
        while (true)
        {
            string targetName;
            _mu.RLock();
            try
            {
                if (!_nics.TryGetValue(id, out Nic? nic0))
                {
                    return ErrUnknownNICID.Instance;
                }
                targetName = newName != "" ? newName : nic0.Name();
            }
            finally
            {
                _mu.RUnlock();
            }
            if (peer.HasNICName(targetName))
            {
                return ErrDuplicateNICID.Instance;
            }
            ILinkEndpoint linkEp;
            NICOptions origOpts;
            _mu.Lock();
            try
            {
                if (!_nics.TryGetValue(id, out Nic? nic))
                {
                    return ErrUnknownNICID.Instance;
                }
                if (newName == "" && nic.Name() != targetName)
                {
                    continue;
                }
                linkEp = nic.Link;
                origOpts = new NICOptions
                {
                    Name = nic.Name(),
                    Kind = nic.Kind,
                    Multicast = nic.Multicast,
                    MinMTU = nic.MinMTU,
                    MaxMTU = nic.MaxMTU,
                    Disabled = !nic.Enabled(),
                };
                if (RemoveNICLockedKeepLink(id) is { } err)
                {
                    return err;
                }
            }
            finally
            {
                _mu.Unlock();
            }
            NICOptions dstOpts = origOpts;
            dstOpts.Name = targetName;
            dstOpts.Disabled = false;
            NICID nid = peer.NextNICID();
            if (peer.CreateNICWithOptions(nid, linkEp, dstOpts) is { } cerr)
            {
                if (CreateNICWithOptions(id, linkEp, origOpts) is not null)
                {
                    linkEp.Close();
                }
                return cerr;
            }
            newID = nid;
            return null;
        }
    }

    /// <summary>Moves NIC id to peer (SetNICStack).</summary>
    public Error? SetNICStack(NICID id, Stack peer, out NICID newID) => SetNICStackWithName(id, peer, "", out newID);

    /// <summary>The inclusive ephemeral port range of TCP and UDP (PortRange).</summary>
    public (ushort Start, ushort End) PortRange() => PortManager.PortRange();

    /// <summary>Sets the inclusive ephemeral port range (SetPortRange).</summary>
    public Error? SetPortRange(ushort start, ushort end) => PortManager.SetPortRange(start, end);

    /// <summary>Records whether NIC configuration is dropped on save (SetRemoveConf).</summary>
    public void SetRemoveConf(bool removeConf)
    {
        _mu.Lock();
        _removeConf = removeConf;
        if (removeConf)
        {
            ResetPreservedConfigLocked();
        }
        _mu.Unlock();
    }

    /// <summary>Reports the removeConf flag (GetRemoveConf).</summary>
    public bool GetRemoveConf()
    {
        _mu.RLock();
        try
        {
            return _removeConf;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Adds endpoints to the cleanup set (RestoreCleanupEndpoints).</summary>
    public void RestoreCleanupEndpoints(List<ITransportEndpoint> es)
    {
        lock (_cleanupEndpointsMu)
        {
            foreach (ITransportEndpoint e in es)
            {
                _cleanupEndpoints.Add(e);
            }
        }
    }

    /// <summary>Pauses the transport protocols (Pause). Child stacks are not tracked.</summary>
    public void Pause()
    {
        foreach (TransportProtocolState p in TransportProtocols.Values)
        {
            p.Proto.Pause();
        }
    }

    /// <summary>
    /// Resumes the stack after a save (Resume): the endpoints that their
    /// save registered, the resume hooks, and the transport protocols.
    /// </summary>
    public void Resume()
    {
        IResumableEndpoint[] eps;
        lock (_resumableMu)
        {
            eps = [.. ResumableEndpoints, .. _pendingResumable];
            ResumableEndpoints.Clear();
            _pendingResumable.Clear();
        }
        foreach (IResumableEndpoint e in eps)
        {
            e.Resume();
        }
        RunResumeHooks();
        foreach (TransportProtocolState p in TransportProtocols.Values)
        {
            p.Proto.Resume();
        }
    }
}
