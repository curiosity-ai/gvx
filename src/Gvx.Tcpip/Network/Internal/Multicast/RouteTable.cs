// Port of pkg/tcpip/network/internal/multicast/route_table.go.

using Gvx.Errors;
using Gvx.Sync;
using Gvx.Tcpip.Stack;
using Gvx.Time;

namespace Gvx.Tcpip.Network.Internal.Multicast;

/// <summary>An installed multicast route with its last use time (multicast.InstalledRoute).</summary>
public sealed class InstalledRoute
{
    /// <summary>The embedded Go MulticastRoute.</summary>
    public MulticastRoute MulticastRoute;

    internal RWMutex _lastUsedTimestampMu;
    internal MonotonicTime _lastUsedTimestamp;

    internal InstalledRoute(MulticastRoute route, MonotonicTime now)
    {
        MulticastRoute = route;
        _lastUsedTimestamp = now;
    }

    /// <summary>The last time the route forwarded a packet (LastUsedTimestamp).</summary>
    public MonotonicTime LastUsedTimestamp()
    {
        _lastUsedTimestampMu.RLock();
        try
        {
            return _lastUsedTimestamp;
        }
        finally
        {
            _lastUsedTimestampMu.RUnlock();
        }
    }

    /// <summary>Moves the last use time forward to t; earlier times are ignored (SetLastUsedTimestamp).</summary>
    public void SetLastUsedTimestamp(MonotonicTime t)
    {
        _lastUsedTimestampMu.Lock();
        try
        {
            if (t.After(_lastUsedTimestamp))
            {
                _lastUsedTimestamp = t;
            }
        }
        finally
        {
            _lastUsedTimestampMu.Unlock();
        }
    }
}

/// <summary>Packets that wait for a route to be installed (multicast.PendingRoute).</summary>
public struct PendingRoute
{
    internal List<PacketBuffer> Packets;
    internal MonotonicTime Expiration;

    internal readonly void ReleasePackets()
    {
        if (Packets is null)
        {
            return;
        }
        foreach (PacketBuffer pkt in Packets)
        {
            pkt.DecRef();
        }
    }

    internal readonly bool IsExpired(MonotonicTime currentTime) => currentTime.After(Expiration);
}

/// <summary>Settings of a <see cref="RouteTable"/> (multicast.Config).</summary>
public struct Config
{
    /// <summary>The most packets a pending route holds.</summary>
    public byte MaxPendingQueueSize;

    public IClock? Clock;
}

/// <summary>What <see cref="RouteTable.GetRouteOrInsertPending"/> did (multicast.GetRouteResultState).</summary>
public enum GetRouteResultState : byte
{
    InstalledRouteFound,
    PacketQueuedInPendingRoute,
    NoRouteFoundAndPendingInserted,
}

/// <summary>The result of <see cref="RouteTable.GetRouteOrInsertPending"/> (multicast.GetRouteResult).</summary>
public struct GetRouteResult
{
    public GetRouteResultState GetRouteResultState;

    /// <summary>The route, when the state is InstalledRouteFound.</summary>
    public InstalledRoute? InstalledRoute;
}

/// <summary>A multicast routing table with pending routes (multicast.RouteTable).</summary>
public sealed class RouteTable
{
    /// <summary>The default queue length of a pending route.</summary>
    public const byte DefaultMaxPendingQueueSize = 3;

    /// <summary>How long a pending route lives.</summary>
    public static readonly Duration DefaultPendingRouteExpiration = Duration.FromSeconds(10);

    /// <summary>The period of the pending route cleanup.</summary>
    public static readonly Duration DefaultCleanupInterval = Duration.FromSeconds(10);

    public static readonly GoError ErrNoBufferSpace = new("unable to queue packet, no buffer space available");
    public static readonly GoError ErrMissingClock = new("clock must not be nil");
    public static readonly GoError ErrAlreadyInitialized = new("table is already initialized");

    internal RWMutex _installedMu;
    internal Dictionary<UnicastSourceAndMulticastDestination, InstalledRoute>? _installedRoutes;
    internal RWMutex _pendingMu;
    internal Dictionary<UnicastSourceAndMulticastDestination, PendingRoute>? _pendingRoutes;
    internal ITimer? _cleanupPendingRoutesTimer;
    internal bool _isCleanupRoutineRunning;
    internal Config _config;

    /// <summary>The default settings with clock (DefaultConfig).</summary>
    public static Config DefaultConfig(IClock clock) => new() { MaxPendingQueueSize = DefaultMaxPendingQueueSize, Clock = clock };

    /// <summary>Initializes the table (Init).</summary>
    public GoError? Init(Config config)
    {
        _installedMu.Lock();
        try
        {
            _pendingMu.Lock();
            try
            {
                if (_installedRoutes is not null)
                {
                    return ErrAlreadyInitialized;
                }
                if (config.Clock is null)
                {
                    return ErrMissingClock;
                }
                _config = config;
                _installedRoutes = [];
                _pendingRoutes = [];
                return null;
            }
            finally
            {
                _pendingMu.Unlock();
            }
        }
        finally
        {
            _installedMu.Unlock();
        }
    }

    /// <summary>Stops the cleanup and drops the pending packets (Close).</summary>
    public void Close()
    {
        _pendingMu.Lock();
        try
        {
            _cleanupPendingRoutesTimer?.Stop();
            if (_pendingRoutes is null)
            {
                return;
            }
            foreach (PendingRoute route in _pendingRoutes.Values)
            {
                route.ReleasePackets();
            }
            _pendingRoutes.Clear();
        }
        finally
        {
            _pendingMu.Unlock();
        }
    }

    // Stops the cleanup when no pending route is left. Reports whether the
    // cleanup is stopped (maybeStopCleanupRoutineLocked).
    private bool MaybeStopCleanupRoutineLocked()
    {
        if (!_isCleanupRoutineRunning)
        {
            return true;
        }
        if (_pendingRoutes!.Count == 0)
        {
            _cleanupPendingRoutesTimer!.Stop();
            _isCleanupRoutineRunning = false;
            return true;
        }
        return false;
    }

    private void CleanupPendingRoutes()
    {
        MonotonicTime currentTime = _config.Clock!.NowMonotonic();
        _pendingMu.Lock();
        try
        {
            List<UnicastSourceAndMulticastDestination>? expired = null;
            foreach ((UnicastSourceAndMulticastDestination key, PendingRoute route) in _pendingRoutes!)
            {
                if (route.IsExpired(currentTime))
                {
                    (expired ??= []).Add(key);
                    route.ReleasePackets();
                }
            }
            if (expired is not null)
            {
                foreach (UnicastSourceAndMulticastDestination key in expired)
                {
                    _pendingRoutes.Remove(key);
                }
            }
            if (!MaybeStopCleanupRoutineLocked())
            {
                _cleanupPendingRoutesTimer!.Reset(DefaultCleanupInterval);
            }
        }
        finally
        {
            _pendingMu.Unlock();
        }
    }

    private PendingRoute NewPendingRoute() => new()
    {
        Packets = new List<PacketBuffer>(_config.MaxPendingQueueSize),
        Expiration = _config.Clock!.NowMonotonic().Add(DefaultPendingRouteExpiration),
    };

    /// <summary>A route to install, last used now (NewInstalledRoute).</summary>
    public InstalledRoute NewInstalledRoute(MulticastRoute route) => new(route, _config.Clock!.NowMonotonic());

    /// <summary>
    /// The installed route for key, or else queues a clone of pkt in its pending
    /// route. Returns false when the pending queue is full (GetRouteOrInsertPending).
    /// </summary>
    public bool GetRouteOrInsertPending(UnicastSourceAndMulticastDestination key, PacketBuffer pkt, out GetRouteResult result)
    {
        result = default;
        _installedMu.RLock();
        try
        {
            if (_installedRoutes!.TryGetValue(key, out InstalledRoute? route))
            {
                result = new GetRouteResult { GetRouteResultState = GetRouteResultState.InstalledRouteFound, InstalledRoute = route };
                return true;
            }
            _pendingMu.Lock();
            try
            {
                GetRouteResultState state;
                if (_pendingRoutes!.TryGetValue(key, out PendingRoute pendingRoute))
                {
                    state = GetRouteResultState.PacketQueuedInPendingRoute;
                }
                else
                {
                    pendingRoute = NewPendingRoute();
                    state = GetRouteResultState.NoRouteFoundAndPendingInserted;
                }
                if (pendingRoute.Packets.Count >= _config.MaxPendingQueueSize)
                {
                    // The incoming packet is rejected.
                    return false;
                }
                pendingRoute.Packets.Add(pkt.Clone());
                _pendingRoutes[key] = pendingRoute;
                if (!_isCleanupRoutineRunning)
                {
                    // The cleanup is only needed while pending routes exist.
                    if (_cleanupPendingRoutesTimer is null)
                    {
                        _cleanupPendingRoutesTimer = _config.Clock!.AfterFunc(DefaultCleanupInterval, CleanupPendingRoutes);
                    }
                    else
                    {
                        _cleanupPendingRoutesTimer.Reset(DefaultCleanupInterval);
                    }
                    _isCleanupRoutineRunning = true;
                }
                result = new GetRouteResult { GetRouteResultState = state };
                return true;
            }
            finally
            {
                _pendingMu.Unlock();
            }
        }
        finally
        {
            _installedMu.RUnlock();
        }
    }

    /// <summary>
    /// Installs route for key and returns the packets of its pending route,
    /// unless the pending route expired (AddInstalledRoute).
    /// </summary>
    public List<PacketBuffer>? AddInstalledRoute(UnicastSourceAndMulticastDestination key, InstalledRoute route)
    {
        _installedMu.Lock();
        try
        {
            _installedRoutes![key] = route;
            bool ok;
            PendingRoute pendingRoute;
            _pendingMu.Lock();
            try
            {
                ok = _pendingRoutes!.Remove(key, out pendingRoute);
                _ = MaybeStopCleanupRoutineLocked();
            }
            finally
            {
                _pendingMu.Unlock();
            }
            // The expiration is checked here because the cleanup runs only
            // periodically.
            if (!ok || pendingRoute.IsExpired(_config.Clock!.NowMonotonic()))
            {
                pendingRoute.ReleasePackets();
                return null;
            }
            return pendingRoute.Packets;
        }
        finally
        {
            _installedMu.Unlock();
        }
    }

    /// <summary>Removes the installed route for key (RemoveInstalledRoute).</summary>
    public bool RemoveInstalledRoute(UnicastSourceAndMulticastDestination key)
    {
        _installedMu.Lock();
        try
        {
            return _installedRoutes!.Remove(key);
        }
        finally
        {
            _installedMu.Unlock();
        }
    }

    /// <summary>Removes every installed route (RemoveAllInstalledRoutes).</summary>
    public void RemoveAllInstalledRoutes()
    {
        _installedMu.Lock();
        try
        {
            _installedRoutes!.Clear();
        }
        finally
        {
            _installedMu.Unlock();
        }
    }

    /// <summary>The last use time of the installed route for key (GetLastUsedTimestamp).</summary>
    public bool GetLastUsedTimestamp(UnicastSourceAndMulticastDestination key, out MonotonicTime t)
    {
        _installedMu.RLock();
        try
        {
            if (_installedRoutes!.TryGetValue(key, out InstalledRoute? route))
            {
                t = route.LastUsedTimestamp();
                return true;
            }
            t = default;
            return false;
        }
        finally
        {
            _installedMu.RUnlock();
        }
    }
}
