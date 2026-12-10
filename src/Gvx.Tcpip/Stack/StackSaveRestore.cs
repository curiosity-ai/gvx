// Port of the save and restore parts of pkg/tcpip/stack: beforeSave and
// afterLoad (save_restore.go), ResetConfig and Restore (stack.go), the
// preserved NICs and routes (preserve_restore_xplat.go), and the route and
// NIC generations of fibState (fib_xplat.go, tablecount_xplat.go,
// route_xplat.go). Gvx.Sentry converts the stack to the checkpoint state
// model (Socket/Netstack/TcpipStateSave.cs).
//
// The neighbor entries of preserved NICs are saved and restored, except
// incomplete ones, whose waiting packets the port does not save.

using Gvx.MathRand;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Tcpip.Stack;

/// <summary>A link endpoint that keeps its NIC across save and restore (stack.preservedEndpoint).</summary>
public interface IPreservedEndpoint
{
    /// <summary>Reports whether the NIC of the endpoint is preserved.</summary>
    bool PreserveAcrossSaveRestore();
}

public sealed partial class Stack
{
    // Go: fibState.routeGen and nicGen; hostAddrGen is _hostAddrGen.
    internal long RouteGen;
    internal long NicGen;

    // Go: fibState.protocolsStarted. A restored stack restarts its protocols
    // in Restore; a running stack never does.
    internal bool ProtocolsStarted = true;

    // Go: fibState.restoredNICs.
    private Dictionary<NICID, Nic>? _restoredNICs;

    /// <summary>The virtual and loopback NICs kept across save and restore (Go: preservedNICs).</summary>
    internal readonly Dictionary<NICID, Nic> PreservedNICs = [];

    /// <summary>The loaded endpoints that Restore restarts (Go: restoredEndpoints).</summary>
    internal readonly List<IRestoredEndpoint> RestoredEndpoints = [];

    /// <summary>The routes kept across save and restore (Go: preservedRoutes).</summary>
    internal List<TcpipRoute>? PreservedRoutes;

    // Go: externalNetworkingDisabled and allowConnectedOnSave, which the port
    // keeps for checkpoints only.
    internal bool ExternalNetworkingDisabled;
    internal bool AllowConnectedOnSave;

    // Go: allowLiveTCPMigration.
    private bool _allowLiveTCPMigration;

    private readonly Lock _resumableMu = new();

    /// <summary>
    /// The endpoints that Resume resumes, as a checkpoint saves them (Go:
    /// resumableEndpoints). Go's encoder saves this list when it reaches the
    /// stack, which holds the endpoints registered so far; see
    /// SavedResumableEndpoints.
    /// </summary>
    internal readonly List<IResumableEndpoint> ResumableEndpoints = [];

    // The endpoints that the current save registered (Go appends them to
    // resumableEndpoints too).
    private readonly List<IResumableEndpoint> _pendingResumable = [];

    // The restores that Go runs on goroutines, by the order in which they
    // wait for each other (tcpip.AsyncLoading).
    private readonly List<(int Phase, Action Run)> _asyncRestores = [];

    /// <summary>Reports whether TCP connections can be migrated (AllowLiveTCPMigration).</summary>
    public bool AllowLiveTCPMigration()
    {
        _mu.RLock();
        try
        {
            return _allowLiveTCPMigration;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Sets whether TCP connections can be migrated (SetAllowLiveTCPMigration).</summary>
    public void SetAllowLiveTCPMigration(bool allow)
    {
        _mu.Lock();
        _allowLiveTCPMigration = allow;
        _mu.Unlock();
    }

    /// <summary>Records e as an endpoint that Resume resumes (RegisterResumableEndpoint).</summary>
    public void RegisterResumableEndpoint(IResumableEndpoint e)
    {
        lock (_resumableMu)
        {
            _pendingResumable.Add(e);
        }
    }

    /// <summary>Records e as a loaded endpoint that Restore restarts (RegisterRestoredEndpoint).</summary>
    public void RegisterRestoredEndpoint(IRestoredEndpoint e)
    {
        lock (RestoredEndpoints)
        {
            RestoredEndpoints.Add(e);
        }
    }

    /// <summary>
    /// The resumable endpoints a checkpoint of the stack saves: those of the
    /// previous checkpoint not resumed yet, then extra, the endpoints that Go's
    /// encoder saves before it reaches the stack.
    /// </summary>
    internal IResumableEndpoint[] SavedResumableEndpoints(IEnumerable<IResumableEndpoint> extra)
    {
        lock (_resumableMu)
        {
            return [.. ResumableEndpoints, .. extra];
        }
    }

    /// <summary>
    /// Queues a restore step that Restore runs after every endpoint's
    /// Restore, ordered by phase (Go: the goroutines that wait on
    /// tcpip.AsyncLoading).
    /// </summary>
    internal void AddAsyncRestore(int phase, Action run)
    {
        lock (_asyncRestores)
        {
            _asyncRestores.Add((phase, run));
        }
    }

    // Go: fibState.routesChanged. The caller holds _routeMu for writing.
    internal void RoutesChanged() => Interlocked.Increment(ref RouteGen);

    // Go: nicsChanged. The caller holds _mu for writing.
    internal void NicsChanged()
    {
        Interlocked.Increment(ref NicGen);
        InvalidateHostAddrs();
    }

    internal static bool IsVirtualPreservedNIC(Nic? n)
    {
        if (n is null)
        {
            return false;
        }
        if (n.Kind != "")
        {
            return true;
        }
        if (n.Link is IPreservedEndpoint p && p.PreserveAcrossSaveRestore())
        {
            return true;
        }
        return n.Link is BridgeEndpoint;
    }

    private static bool IsPreservableNIC(Nic? n) => IsVirtualPreservedNIC(n) || (n is not null && n.IsLoopback());

    // Go: maybePreserveNICLocked. The caller holds _mu for writing.
    private void MaybePreserveNICLocked(NICID id, Nic n)
    {
        if (IsPreservableNIC(n))
        {
            PreservedNICs[id] = n;
        }
    }

    // Go: resetPreservedConfigLocked. The caller holds _mu for writing.
    private void ResetPreservedConfigLocked()
    {
        _restoredNICs = null;
        foreach (NICID id in PreservedNICs.Keys.ToArray())
        {
            if (!IsVirtualPreservedNIC(PreservedNICs[id]))
            {
                PreservedNICs.Remove(id);
            }
        }
        FilterPreservedRoutesLocked();
    }

    // Go: filterPreservedRoutesLocked.
    private void FilterPreservedRoutesLocked()
    {
        if (PreservedRoutes is not { Count: > 0 })
        {
            return;
        }
        PreservedRoutes.RemoveAll(r => !PreservedNICs.ContainsKey(r.NIC) && r.RouteAttrs.TableID() == Tcpip.RouteTableMain
            && r.RouteAttrs.RouteType() == global::Gvx.Tcpip.RouteType.RouteTypeUnicast);
    }

    /// <summary>
    /// Records the preserved routes and, when removeConf is set, removes the
    /// NICs that are not preserved (Go: beforeSave).
    /// </summary>
    public void BeforeSave()
    {
        RunPreSaveHooks();
        var deferred = new List<Nic>();
        _mu.Lock();
        try
        {
            _routeMu.RLock();
            try
            {
                PreservedRoutes = null;
                for (TcpipRoute? r = _routeTable.Front(); r is not null; r = r.Next())
                {
                    if (PreservedNICs.ContainsKey(r.NIC) || r.RouteAttrs.TableID() != Tcpip.RouteTableMain
                        || r.RouteAttrs.RouteType() != global::Gvx.Tcpip.RouteType.RouteTypeUnicast)
                    {
                        TcpipRoute c = r.Copy();
                        c.RouteEntry = default;
                        (PreservedRoutes ??= []).Add(c);
                    }
                }
            }
            finally
            {
                _routeMu.RUnlock();
            }
            // Go moves the packets that wait for a resolution into their
            // entries; the port saves no entry that waits for one.
            foreach (Nic nic in PreservedNICs.Values)
            {
                foreach (LinkResolver r in nic.LinkAddrResolvers.Values)
                {
                    r.Neigh.Mu.RLock();
                    try
                    {
                        foreach (NeighborCacheEntry e in r.Neigh.Cache.Values)
                        {
                            if (e.Neigh.State == NeighborState.Incomplete)
                            {
                                throw new NotSupportedException("incomplete neighbor entries of preserved NICs are not saved by the port");
                            }
                        }
                    }
                    finally
                    {
                        r.Neigh.Mu.RUnlock();
                    }
                }
            }
            if (!_removeConf)
            {
                return;
            }
            foreach (NICID id in _nics.Keys.ToArray())
            {
                if (PreservedNICs.ContainsKey(id))
                {
                    continue;
                }
                Nic n = _nics[id];
                if (RemoveNICLockedKeepLink(id) is null)
                {
                    deferred.Add(n);
                }
            }
        }
        finally
        {
            _mu.Unlock();
        }
        foreach (Nic n in deferred)
        {
            n.Link.Close();
        }
    }

    /// <summary>
    /// Finishes the load of a stack (Go: afterLoad): a new insecure random
    /// source, seeded from the secure one, as Go's ensureRNG makes.
    /// </summary>
    internal void AfterLoad()
    {
        _insecureRNG = new GoRand(new LockedSource(new GoSource((long)new Rand.RNG(Rand.Reader).Uint64())));
        ProtocolsStarted = false;
    }

    /// <summary>
    /// Runs f, which builds a loaded object, with a throwaway insecure random
    /// source: Go decodes loaded NICs and draws nothing, so the stack's source
    /// must give later NICs the values Go's gives them. Restore hands the
    /// stack's source to the loaded endpoints again.
    /// </summary>
    internal T WithoutRandomDraws<T>(Func<T> f)
    {
        GoRand rng = _insecureRNG;
        _insecureRNG = new GoRand(new GoSource(0));
        try
        {
            return f();
        }
        finally
        {
            _insecureRNG = rng;
        }
    }

    /// <summary>Resets the stack's NICs and ID generator (ResetConfig).</summary>
    public void ResetConfig()
    {
        _mu.Lock();
        try
        {
            _nics.Clear();
            _loopbackNIC = null;
            _nicIDGen = 0;
            ResetPreservedConfigLocked();
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>
    /// Restarts the stack after a restore, once the whole system is restored
    /// (Restore): the preserved NICs and routes, and the protocols.
    /// </summary>
    public void Restore()
    {
        List<TcpipRoute>? preservedRoutes;
        _mu.Lock();
        try
        {
            foreach ((NICID id, Nic nic) in PreservedNICs.ToArray())
            {
                if (!RestorePreservedNICLocked(id, nic))
                {
                    continue;
                }
                _nics[id] = nic;
                NicsChanged();
                NICID closedID = id;
                nic.Link.SetOnCloseAction(() => RemoveNIC(closedID));
                nic.ClearPacketEndpoints();
                foreach (INetworkEndpoint ep in nic.NetworkEndpoints.Values)
                {
                    if (ep is IRestorableNetworkEndpoint r)
                    {
                        r.Restore();
                    }
                }
            }
            preservedRoutes = PreservedRoutes;
            PreservedRoutes = null;
            // Go: the neighbor caches get the stack's random source, and the
            // entries whose state runs a timer start it again.
            foreach (Nic nic in _nics.Values)
            {
                foreach (LinkResolver r in nic.LinkAddrResolvers.Values)
                {
                    r.Neigh.State.SetRNG(_insecureRNG);
                    r.Neigh.Mu.Lock();
                    try
                    {
                        foreach (NeighborCacheEntry e in r.Neigh.Cache.Values)
                        {
                            e.Mu.Lock();
                            try
                            {
                                switch (e.Neigh.State)
                                {
                                    case NeighborState.Reachable or NeighborState.Delay or NeighborState.Probe:
                                        e.SetStateLocked(e.Neigh.State);
                                        break;
                                    case NeighborState.Incomplete:
                                        throw new NotSupportedException("incomplete neighbor entries of preserved NICs are not restored by the port");
                                }
                            }
                            finally
                            {
                                e.Mu.Unlock();
                            }
                        }
                    }
                    finally
                    {
                        r.Neigh.Mu.Unlock();
                    }
                }
            }
        }
        finally
        {
            _mu.Unlock();
        }
        if (preservedRoutes is not null)
        {
            foreach (TcpipRoute r in preservedRoutes)
            {
                AddRoute(r);
            }
        }
        IRestoredEndpoint[] eps;
        lock (RestoredEndpoints)
        {
            eps = [.. RestoredEndpoints];
            RestoredEndpoints.Clear();
        }
        foreach (IRestoredEndpoint e in eps)
        {
            e.Restore(this);
        }
        // Go: tcpip.AsyncLoading.Wait.
        (int Phase, Action Run)[] asyncs;
        lock (_asyncRestores)
        {
            asyncs = [.. _asyncRestores.OrderBy(a => a.Phase)];
            _asyncRestores.Clear();
        }
        foreach ((int _, Action run) in asyncs)
        {
            run();
        }
        if (!ProtocolsStarted)
        {
            ProtocolsStarted = true;
            foreach (TransportProtocolState p in TransportProtocols.Values)
            {
                p.Proto.Restore();
            }
        }
    }

    // Go: restorePreservedNICLocked. The caller holds _mu for writing.
    private bool RestorePreservedNICLocked(NICID id, Nic n)
    {
        if (_nics.TryGetValue(id, out Nic? existing) && existing != n)
        {
            PreservedNICs.Remove(id);
            FilterPreservedRoutesLocked();
            return false;
        }
        if (_restoredNICs is not null && _restoredNICs.TryGetValue(id, out Nic? r) && r == n)
        {
            if (!_nics.ContainsKey(id))
            {
                _nics[id] = n;
                NicsChanged();
                n.Link.SetOnCloseAction(() => RemoveNIC(id));
            }
            return false;
        }
        (_restoredNICs ??= [])[id] = n;
        if (n.Link is IRestorableLinkEndpoint rl)
        {
            rl.Restore();
        }
        if (n.IsLoopback())
        {
            _loopbackNIC = n;
        }
        else if (ExternalNetworkingDisabled)
        {
            n.Disable();
        }
        while (_nicIDGen < (int)id)
        {
            _nicIDGen++;
        }
        return true;
    }
}

/// <summary>An endpoint that restarts on a restored stack (stack.RestoredEndpoint).</summary>
public interface IRestoredEndpoint
{
    /// <summary>Restarts the endpoint on s.</summary>
    void Restore(Stack s);
}

/// <summary>An endpoint that resumes after a save (stack.ResumableEndpoint).</summary>
public interface IResumableEndpoint
{
    /// <summary>Resumes the endpoint.</summary>
    void Resume();
}

/// <summary>A transport endpoint that the stack prepares before a save (stack.preSaveTransportEndpoint).</summary>
public interface IPreSaveTransportEndpoint
{
    /// <summary>Stops queueing incoming packets.</summary>
    void FreezeSave();

    /// <summary>Terminates connections that cannot be saved.</summary>
    void PrepareSave();
}

/// <summary>A link endpoint that restarts after a restore (stack.restorableLinkEndpoint).</summary>
public interface IRestorableLinkEndpoint
{
    /// <summary>Restarts the endpoint.</summary>
    void Restore();
}
