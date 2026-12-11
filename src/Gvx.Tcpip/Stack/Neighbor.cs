// Port of pkg/tcpip/stack/neighbor_cache.go, neighbor_entry.go,
// neighbor_entry_list.go, neighbor_gc_xplat.go, neighbor_xplat.go, and
// pending_packets.go.
//
// Go signals resolution with a channel that it closes and also uses as a map
// key for pending packets. Here a ResolutionToken object plays both roles:
// Done is set when resolution completes, and the token keys the queue.

using Gvx.Ilist;
using Gvx.Sync;
using Gvx.Time;

namespace Gvx.Tcpip.Stack;

/// <summary>The result of link address resolution (stack.LinkResolutionResult).</summary>
public readonly record struct LinkResolutionResult(LinkAddress LinkAddress, Error? Err);

/// <summary>Neighbor table GC thresholds (stack.NeighborGCThresholds).</summary>
public struct NeighborGCThresholds
{
    public int Thresh1;
    public int Thresh2;
    public int Thresh3;

    public static NeighborGCThresholds DefaultNeighborGCThresholds() => new() { Thresh1 = 128, Thresh2 = 512, Thresh3 = 1024 };
}

/// <summary>Completion signal of one resolution attempt (the Go done channel).</summary>
internal sealed class ResolutionToken
{
    private volatile bool _done;

    public bool Done => _done;

    public void Close() => _done = true;
}

/// <summary>A network protocol's resolver with its neighbor cache (stack.linkResolver).</summary>
internal sealed class LinkResolver(ILinkAddressResolver resolver)
{
    public readonly ILinkAddressResolver Resolver = resolver;
    public NeighborCache Neigh = null!;
}

/// <summary>The NUD timer of an entry (stack.timer). Done replaces Go's shared *bool.</summary>
internal sealed class NudTimer
{
    public bool Done;
    public ITimer? Timer;
}

internal struct NeighborEntryLinker : ILinker<NeighborCacheEntry>
{
    public static ref Entry<NeighborCacheEntry> Links(NeighborCacheEntry elem) => ref elem.Links;
}

/// <summary>A neighbor cache entry and its NUD state machine (stack.neighborEntry).</summary>
internal sealed class NeighborCacheEntry
{
    private static readonly Duration ImmediateDuration = Duration.Zero;

    internal Entry<NeighborCacheEntry> Links;
    internal readonly NeighborCache Cache;
    private readonly NUDState _nudState;
    internal RWMutex Mu;

    /// <summary>The NUD state of the entry's cache, for checkpoints.</summary>
    internal NUDState NudStateValue => _nudState;

    // Guarded by Mu.
    internal NeighborEntry Neigh;
    internal ResolutionToken? DoneToken;
    internal List<Action<LinkResolutionResult>>? OnResolve;
    internal bool IsRouter;
    internal NudTimer? Timer;
    internal Address LocalAddr;

    /// <summary>
    /// The packets that wait for the entry's resolution, which a checkpoint
    /// saves and Stack.Restore queues again (Go: pendingPackets). Set only
    /// on a loaded entry, until Restore.
    /// </summary>
    internal List<(RouteInfo RouteInfo, PacketBuffer Pkt)>? PendingPackets;

    internal NeighborCacheEntry(NeighborCache cache, NeighborEntry neigh, NUDState nudState)
    {
        Cache = cache;
        _nudState = nudState;
        Neigh = neigh;
    }

    private Stack Stack => Cache.Nic.Stack;

    private MonotonicTime Now() => Stack.Clock().NowMonotonic();

    internal void NotifyCompletionLocked(Error? err)
    {
        var res = new LinkResolutionResult(Neigh.LinkAddr, err);
        if (OnResolve is { } callbacks)
        {
            OnResolve = null;
            foreach (Action<LinkResolutionResult> callback in callbacks)
            {
                callback(res);
            }
        }
        if (DoneToken is { } ch)
        {
            ch.Close();
            DoneToken = null;
            Nic nic = Cache.Nic;
            Stack.Clock().AfterFunc(Duration.Zero, () => nic.LinkResQueue.Dequeue(ch, res.LinkAddress, err));
        }
    }

    internal void DispatchAddEventLocked() => Stack.NUDDispatcher()?.OnNeighborAdded(Cache.Nic.ID(), Neigh);

    internal void DispatchChangeEventLocked() => Stack.NUDDispatcher()?.OnNeighborChanged(Cache.Nic.ID(), Neigh);

    internal void DispatchRemoveEventLocked() => Stack.NUDDispatcher()?.OnNeighborRemoved(Cache.Nic.ID(), Neigh);

    private void CancelTimerLocked()
    {
        if (Timer is { } t)
        {
            t.Timer?.Stop();
            t.Done = true;
            Timer = null;
        }
    }

    internal void RemoveLocked()
    {
        Neigh = Neigh with { UpdatedAt = Now() };
        DispatchRemoveEventLocked();
        SetStateLocked(NeighborState.Unknown);
        CancelTimerLocked();
        NotifyCompletionLocked(ErrAborted.Instance);
    }

    internal void SetStateLocked(NeighborState next)
    {
        CancelTimerLocked();
        NeighborState prev = Neigh.State;
        Neigh = Neigh with { State = next, UpdatedAt = Now() };
        NUDConfigurations config = _nudState.Config();
        switch (next)
        {
            case NeighborState.Incomplete:
                throw new InvalidOperationException($"should never transition to Incomplete with setStateLocked; prev state = {prev.String()}");
            case NeighborState.Reachable:
            {
                var t = new NudTimer();
                Timer = t;
                t.Timer = Stack.Clock().AfterFunc(_nudState.ReachableTime(), () =>
                {
                    Mu.Lock();
                    try
                    {
                        if (t.Done)
                        {
                            return;
                        }
                        SetStateLocked(NeighborState.Stale);
                        DispatchChangeEventLocked();
                    }
                    finally
                    {
                        Mu.Unlock();
                    }
                });
                break;
            }
            case NeighborState.Delay:
            {
                var t = new NudTimer();
                Timer = t;
                t.Timer = Stack.Clock().AfterFunc(config.DelayFirstProbeTime, () =>
                {
                    Mu.Lock();
                    try
                    {
                        if (t.Done)
                        {
                            return;
                        }
                        SetStateLocked(NeighborState.Probe);
                        DispatchChangeEventLocked();
                    }
                    finally
                    {
                        Mu.Unlock();
                    }
                });
                break;
            }
            case NeighborState.Probe:
                ScheduleProbeLocked(config.MaxUnicastProbes, Neigh.Addr, default, Neigh.LinkAddr, config.RetransmitTimer);
                break;
            case NeighborState.Unreachable:
            case NeighborState.Unknown:
            case NeighborState.Stale:
            case NeighborState.Static:
                break;
            default:
                throw new InvalidOperationException($"Invalid state transition from \"{prev.String()}\" to \"{next.String()}\"");
        }
    }

    /// <summary>Sends up to remaining probes, RetransmitTimer apart, then marks the entry Unreachable.</summary>
    private void ScheduleProbeLocked(uint remaining, Address addr, Address localAddr, LinkAddress linkAddr, Duration retransmit)
    {
        var t = new NudTimer();
        Timer = t;
        t.Timer = Stack.Clock().AfterFunc(ImmediateDuration, () =>
        {
            Error? err = ErrTimeout.Instance;
            if (remaining != 0)
            {
                err = Cache.LinkRes.LinkAddressRequest(addr, localAddr, linkAddr);
            }
            Mu.Lock();
            try
            {
                if (t.Done)
                {
                    return;
                }
                if (err is not null)
                {
                    SetStateLocked(NeighborState.Unreachable);
                    NotifyCompletionLocked(err);
                    DispatchChangeEventLocked();
                    return;
                }
                remaining--;
                t.Timer!.Reset(retransmit);
            }
            finally
            {
                Mu.Unlock();
            }
        });
    }

    /// <summary>Starts the multicast probes of an Incomplete entry (Go: scheduleMulticastProbeLocked).</summary>
    internal void ScheduleMulticastProbeLocked()
    {
        NUDConfigurations config = _nudState.Config();
        ScheduleProbeLocked(config.MaxMulticastProbes, Neigh.Addr, LocalAddr, default, config.RetransmitTimer);
    }

    internal void HandlePacketQueuedLocked(Address localAddr)
    {
        switch (Neigh.State)
        {
            case NeighborState.Unknown:
            case NeighborState.Unreachable:
            {
                NeighborState prev = Neigh.State;
                Neigh = Neigh with { State = NeighborState.Incomplete, UpdatedAt = Now() };
                LocalAddr = localAddr;
                if (prev == NeighborState.Unknown)
                {
                    DispatchAddEventLocked();
                }
                else
                {
                    DispatchChangeEventLocked();
                    Cache.Nic.IncNeighborUnreachableEntryLookups();
                }
                ScheduleMulticastProbeLocked();
                break;
            }
            case NeighborState.Stale:
                SetStateLocked(NeighborState.Delay);
                DispatchChangeEventLocked();
                break;
            case NeighborState.Incomplete:
            case NeighborState.Reachable:
            case NeighborState.Delay:
            case NeighborState.Probe:
            case NeighborState.Static:
                break;
            default:
                throw new InvalidOperationException($"Invalid cache entry state: {Neigh.State.String()}");
        }
    }

    internal void HandleProbeLocked(LinkAddress remoteLinkAddr)
    {
        switch (Neigh.State)
        {
            case NeighborState.Unknown:
                Neigh = Neigh with { LinkAddr = remoteLinkAddr };
                SetStateLocked(NeighborState.Stale);
                DispatchAddEventLocked();
                break;
            case NeighborState.Incomplete:
                Neigh = Neigh with { LinkAddr = remoteLinkAddr };
                SetStateLocked(NeighborState.Stale);
                NotifyCompletionLocked(null);
                DispatchChangeEventLocked();
                break;
            case NeighborState.Reachable:
            case NeighborState.Delay:
            case NeighborState.Probe:
                if (Neigh.LinkAddr != remoteLinkAddr)
                {
                    Neigh = Neigh with { LinkAddr = remoteLinkAddr };
                    SetStateLocked(NeighborState.Stale);
                    DispatchChangeEventLocked();
                }
                break;
            case NeighborState.Stale:
                if (Neigh.LinkAddr != remoteLinkAddr)
                {
                    Neigh = Neigh with { LinkAddr = remoteLinkAddr };
                    DispatchChangeEventLocked();
                }
                break;
            case NeighborState.Unreachable:
                Neigh = Neigh with { LinkAddr = remoteLinkAddr };
                SetStateLocked(NeighborState.Stale);
                DispatchChangeEventLocked();
                break;
            case NeighborState.Static:
                break;
            default:
                throw new InvalidOperationException($"Invalid cache entry state: {Neigh.State.String()}");
        }
    }

    internal void HandleConfirmationLocked(LinkAddress linkAddr, ReachabilityConfirmationFlags flags)
    {
        switch (Neigh.State)
        {
            case NeighborState.Incomplete:
                if (linkAddr.Length == 0)
                {
                    Cache.Nic.IncNeighborDroppedInvalidLinkAddressConfirmations();
                    break;
                }
                Neigh = Neigh with { LinkAddr = linkAddr };
                SetStateLocked(flags.Solicited ? NeighborState.Reachable : NeighborState.Stale);
                DispatchChangeEventLocked();
                IsRouter = flags.IsRouter;
                NotifyCompletionLocked(null);
                break;
            case NeighborState.Reachable:
            case NeighborState.Stale:
            case NeighborState.Delay:
            case NeighborState.Probe:
            {
                bool isLinkAddrDifferent = linkAddr.Length != 0 && Neigh.LinkAddr != linkAddr;
                if (isLinkAddrDifferent)
                {
                    if (!flags.Override)
                    {
                        if (Neigh.State == NeighborState.Reachable)
                        {
                            SetStateLocked(NeighborState.Stale);
                            DispatchChangeEventLocked();
                        }
                        break;
                    }
                    Neigh = Neigh with { LinkAddr = linkAddr };
                    if (!flags.Solicited)
                    {
                        if (Neigh.State != NeighborState.Stale)
                        {
                            SetStateLocked(NeighborState.Stale);
                        }
                        DispatchChangeEventLocked();
                        break;
                    }
                }
                if (flags.Solicited && (flags.Override || !isLinkAddrDifferent))
                {
                    bool wasReachable = Neigh.State == NeighborState.Reachable;
                    SetStateLocked(NeighborState.Reachable);
                    NotifyCompletionLocked(null);
                    if (!wasReachable)
                    {
                        DispatchChangeEventLocked();
                    }
                }
                if (IsRouter && !flags.IsRouter && Header.Header.IsV6UnicastAddress(Neigh.Addr))
                {
                    INetworkEndpoint ep = Cache.Nic.GetNetworkEndpoint(Header.Header.IPv6ProtocolNumber)
                        ?? throw new InvalidOperationException("have a neighbor entry for an IPv6 router but no IPv6 network endpoint");
                    (ep as INDPEndpoint)?.InvalidateDefaultRouter(Neigh.Addr);
                }
                IsRouter = flags.IsRouter;
                break;
            }
            case NeighborState.Unknown:
            case NeighborState.Unreachable:
            case NeighborState.Static:
                break;
            default:
                throw new InvalidOperationException($"Invalid cache entry state: {Neigh.State.String()}");
        }
    }

    internal void HandleUpperLevelConfirmation()
    {
        bool TryHandleConfirmation()
        {
            switch (Neigh.State)
            {
                case NeighborState.Stale:
                case NeighborState.Delay:
                case NeighborState.Probe:
                    return true;
                case NeighborState.Reachable:
                    Timer!.Timer!.Reset(_nudState.ReachableTime());
                    return false;
                case NeighborState.Unknown:
                case NeighborState.Incomplete:
                case NeighborState.Unreachable:
                case NeighborState.Static:
                    return false;
                default:
                    throw new InvalidOperationException($"Invalid cache entry state: {Neigh.State.String()}");
            }
        }

        Mu.RLock();
        bool needsTransition;
        try
        {
            needsTransition = TryHandleConfirmation();
        }
        finally
        {
            Mu.RUnlock();
        }
        if (!needsTransition)
        {
            return;
        }
        Mu.Lock();
        try
        {
            if (TryHandleConfirmation())
            {
                SetStateLocked(NeighborState.Reachable);
                DispatchChangeEventLocked();
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }

    internal bool GetRemoteLinkAddress(out LinkAddress addr)
    {
        Mu.RLock();
        try
        {
            switch (Neigh.State)
            {
                case NeighborState.Reachable:
                case NeighborState.Static:
                case NeighborState.Delay:
                case NeighborState.Probe:
                    addr = Neigh.LinkAddr;
                    return true;
                case NeighborState.Unknown:
                case NeighborState.Incomplete:
                case NeighborState.Unreachable:
                case NeighborState.Stale:
                    addr = default;
                    return false;
                default:
                    throw new InvalidOperationException($"invalid state for neighbor entry: {Neigh.State.String()}");
            }
        }
        finally
        {
            Mu.RUnlock();
        }
    }
}

/// <summary>An NDP endpoint that can drop a default router (stack.NDPEndpoint).</summary>
public interface INDPEndpoint
{
    void InvalidateDefaultRouter(Address rtr);
}

/// <summary>The neighbor cache of one NIC and protocol (stack.neighborCache).</summary>
internal sealed class NeighborCache
{
    /// <summary>The maximum number of entries per interface (NeighborCacheSize).</summary>
    public const int NeighborCacheSize = 512;

    internal readonly Nic Nic;
    internal readonly NUDState State;
    internal readonly ILinkAddressResolver LinkRes;
    internal RWMutex Mu;

    // Guarded by Mu.
    internal readonly Dictionary<Address, NeighborCacheEntry> Cache = [];
    internal List<NeighborCacheEntry, NeighborEntryLinker> Lru;
    internal ushort DynamicCount;

    internal NeighborCache(Nic nic, ILinkAddressResolver r)
    {
        Nic = nic;
        State = NUDState.NewNUDState(nic.Stack.DefaultNUDConfigurations(), nic.Stack.Clock(), nic.Stack.InsecureRNG());
        LinkRes = r;
    }

    /// <summary>The entry for remoteAddr, starting resolution as needed (entry). Returns ErrWouldBlock while resolving.</summary>
    internal Error? Entry(Address remoteAddr, Address localAddr, Action<LinkResolutionResult>? onResolve, out NeighborCacheEntry? entry, out ResolutionToken? done)
    {
        done = null;
        entry = GetOrCreateDynamicEntry(remoteAddr);
        if (entry is null)
        {
            return ErrNoBufferSpace.Instance;
        }
        entry.Mu.Lock();
        try
        {
            NeighborState s = entry.Neigh.State;
            switch (s)
            {
                case NeighborState.Stale:
                    entry.HandlePacketQueuedLocked(localAddr);
                    onResolve?.Invoke(new LinkResolutionResult(entry.Neigh.LinkAddr, null));
                    return null;
                case NeighborState.Reachable:
                case NeighborState.Static:
                case NeighborState.Delay:
                case NeighborState.Probe:
                    onResolve?.Invoke(new LinkResolutionResult(entry.Neigh.LinkAddr, null));
                    return null;
                case NeighborState.Unknown:
                case NeighborState.Incomplete:
                case NeighborState.Unreachable:
                    if (onResolve is not null)
                    {
                        (entry.OnResolve ??= []).Add(onResolve);
                    }
                    entry.DoneToken ??= new ResolutionToken();
                    entry.HandlePacketQueuedLocked(localAddr);
                    done = entry.DoneToken;
                    return ErrWouldBlock.Instance;
                default:
                    throw new InvalidOperationException($"Invalid cache entry state: {s.String()}");
            }
        }
        finally
        {
            entry.Mu.Unlock();
        }
    }

    /// <summary>The entries, in no particular order (Go map order).</summary>
    internal List<NeighborEntry> Entries()
    {
        Mu.RLock();
        try
        {
            var entries = new List<NeighborEntry>(Cache.Count);
            foreach (NeighborCacheEntry e in Cache.Values)
            {
                e.Mu.RLock();
                entries.Add(e.Neigh);
                e.Mu.RUnlock();
            }
            return entries;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    internal bool Lookup(Address addr, out NeighborEntry neigh)
    {
        Mu.RLock();
        try
        {
            if (!Cache.TryGetValue(addr, out NeighborCacheEntry? e))
            {
                neigh = default;
                return false;
            }
            e.Mu.RLock();
            neigh = e.Neigh;
            e.Mu.RUnlock();
            return true;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    internal void AddStaticEntry(Address addr, LinkAddress linkAddr)
    {
        Mu.Lock();
        try
        {
            if (Cache.TryGetValue(addr, out NeighborCacheEntry? existing))
            {
                existing.Mu.Lock();
                try
                {
                    if (existing.Neigh.State != NeighborState.Static)
                    {
                        Lru.Remove(existing);
                        DynamicCount--;
                    }
                    else if (existing.Neigh.LinkAddr == linkAddr)
                    {
                        return;
                    }
                    else
                    {
                        existing.Neigh = existing.Neigh with { LinkAddr = linkAddr };
                        existing.DispatchChangeEventLocked();
                        return;
                    }
                    existing.RemoveLocked();
                }
                finally
                {
                    existing.Mu.Unlock();
                }
            }
            var entry = new NeighborCacheEntry(this, new NeighborEntry(addr, linkAddr, NeighborState.Static, Nic.Stack.Clock().NowMonotonic()), State);
            Cache[addr] = entry;
            entry.Mu.Lock();
            try
            {
                entry.DispatchAddEventLocked();
            }
            finally
            {
                entry.Mu.Unlock();
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }

    internal bool RemoveEntry(Address addr)
    {
        Mu.Lock();
        try
        {
            if (!Cache.TryGetValue(addr, out NeighborCacheEntry? entry))
            {
                return false;
            }
            entry.Mu.Lock();
            try
            {
                if (entry.Neigh.State != NeighborState.Static)
                {
                    Lru.Remove(entry);
                    DynamicCount--;
                }
                entry.RemoveLocked();
                Cache.Remove(entry.Neigh.Addr);
                return true;
            }
            finally
            {
                entry.Mu.Unlock();
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }

    internal void Clear()
    {
        Mu.Lock();
        try
        {
            foreach (NeighborCacheEntry entry in Cache.Values)
            {
                entry.Mu.Lock();
                entry.RemoveLocked();
                entry.Mu.Unlock();
            }
            Lru = default;
            Cache.Clear();
            DynamicCount = 0;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    internal NUDConfigurations Config() => State.Config();

    internal void SetConfig(NUDConfigurations config)
    {
        config.ResetInvalidFields();
        State.SetConfig(config);
    }

    internal void HandleProbe(Address remoteAddr, LinkAddress remoteLinkAddr)
    {
        NeighborCacheEntry? entry = GetOrCreateDynamicEntry(remoteAddr);
        if (entry is null)
        {
            return;
        }
        entry.Mu.Lock();
        try
        {
            entry.HandleProbeLocked(remoteLinkAddr);
        }
        finally
        {
            entry.Mu.Unlock();
        }
    }

    internal void HandleConfirmation(Address addr, LinkAddress linkAddr, ReachabilityConfirmationFlags flags)
    {
        Mu.RLock();
        bool ok = Cache.TryGetValue(addr, out NeighborCacheEntry? entry);
        Mu.RUnlock();
        if (!ok)
        {
            Nic.IncNeighborDroppedConfirmationForNoninitiatedNeighbor();
            return;
        }
        entry!.Mu.Lock();
        try
        {
            entry.HandleConfirmationLocked(linkAddr, flags);
        }
        finally
        {
            entry.Mu.Unlock();
        }
    }

    private void BumpLocked(NeighborCacheEntry entry)
    {
        entry.Mu.RLock();
        try
        {
            if (entry.Neigh.State != NeighborState.Static)
            {
                Lru.Remove(entry);
                Lru.PushFront(entry);
            }
        }
        finally
        {
            entry.Mu.RUnlock();
        }
    }

    internal NeighborCacheEntry? GetOrCreateDynamicEntry(Address remoteAddr)
    {
        Mu.Lock();
        bool ok = Cache.TryGetValue(remoteAddr, out NeighborCacheEntry? entry);
        if (ok)
        {
            BumpLocked(entry!);
        }
        Mu.Unlock();
        if (ok)
        {
            return entry;
        }

        NeighborTable? table = Nic.Stack.NeighborTables.Of(LinkRes.LinkAddressProtocol());
        if (table is not null)
        {
            lock (table.AllocMu)
            {
                NeighborCacheSlot slot = table.Register(this);
                if (!table.AdmitLocked(Nic.Stack.Clock()))
                {
                    return null;
                }
                return CreateLocked(remoteAddr, slot);
            }
        }
        return CreateLocked(remoteAddr, null);
    }

    private NeighborCacheEntry CreateLocked(Address remoteAddr, NeighborCacheSlot? slot)
    {
        Mu.Lock();
        try
        {
            if (Cache.TryGetValue(remoteAddr, out NeighborCacheEntry? existing))
            {
                BumpLocked(existing);
                return existing;
            }
            if (slot is not null && slot.WideCount && Lru.Empty())
            {
                slot.WideCount = false;
            }
            var entry = new NeighborCacheEntry(this, new NeighborEntry(remoteAddr, default, NeighborState.Unknown, default), State);
            Cache[remoteAddr] = entry;
            Lru.PushFront(entry);
            if (slot is not null && DynamicCount == ushort.MaxValue)
            {
                slot.WideCount = true;
            }
            DynamicCount++;
            return entry;
        }
        finally
        {
            Mu.Unlock();
        }
    }
}

internal sealed class NeighborCacheSlot(NeighborCache cache, bool wideCount)
{
    public readonly NeighborCache Cache = cache;
    public bool WideCount = wideCount;

    public long DynamicEntries()
    {
        Cache.Mu.RLock();
        try
        {
            return WideCount ? Cache.Lru.Len() : Cache.DynamicCount;
        }
        finally
        {
            Cache.Mu.RUnlock();
        }
    }
}

/// <summary>The neighbor caches of one protocol across NICs, for GC (stack.neighborTable).</summary>
internal sealed class NeighborTable
{
    private static readonly Duration NeighborGCRecent = 5 * Duration.Second;
    private static readonly Duration NeighborGCBudget = Duration.Millisecond;
    private const int NeighborGCBudgetStep = 16;

    internal readonly Lock AllocMu = new();
    internal NeighborGCThresholds? Thresholds;
    internal MonotonicTime _lastFlush;
    private readonly Lock _regMu = new();
    private readonly List<NeighborCacheSlot> _caches = [];

    internal NeighborGCThresholds ThresholdsLocked() => Thresholds ?? NeighborGCThresholds.DefaultNeighborGCThresholds();

    internal NeighborCacheSlot Register(NeighborCache n)
    {
        lock (_regMu)
        {
            foreach (NeighborCacheSlot s in _caches)
            {
                if (s.Cache == n)
                {
                    return s;
                }
            }
        }
        n.Mu.RLock();
        bool wide = n.Lru.Len() > ushort.MaxValue;
        n.Mu.RUnlock();
        lock (_regMu)
        {
            foreach (NeighborCacheSlot s in _caches)
            {
                if (s.Cache == n)
                {
                    return s;
                }
            }
            var slot = new NeighborCacheSlot(n, wide);
            _caches.Add(slot);
            return slot;
        }
    }

    internal void Unregister(NeighborCache n)
    {
        lock (_regMu)
        {
            int i = _caches.FindIndex(s => s.Cache == n);
            if (i >= 0)
            {
                _caches.RemoveAt(i);
            }
        }
    }

    private NeighborCacheSlot[] Snapshot()
    {
        lock (_regMu)
        {
            return [.. _caches];
        }
    }

    internal long Entries()
    {
        long total = 0;
        foreach (NeighborCacheSlot s in Snapshot())
        {
            total += s.DynamicEntries();
        }
        return total;
    }

    internal bool AdmitLocked(IClock clock)
    {
        NeighborGCThresholds th = ThresholdsLocked();
        long entries = Entries();
        long thresh2 = th.Thresh2;
        long thresh3 = th.Thresh3;
        MonotonicTime now = clock.NowMonotonic();
        if (entries < thresh3 && (entries < thresh2 || now.Sub(_lastFlush) <= NeighborGCRecent))
        {
            return true;
        }
        return ForcedGCLocked(clock, entries + 1 - thresh2) > 0 || entries < thresh3;
    }

    private static bool IsMulticastNeighbor(Address addr) =>
        addr.Len() == Header.Header.IPv4AddressSize ? Header.Header.IsV4MulticastAddress(addr) : Header.Header.IsV6MulticastAddress(addr);

    internal long ForcedGCLocked(IClock clock, long maxClean)
    {
        MonotonicTime now = clock.NowMonotonic();
        MonotonicTime deadline = now.Add(NeighborGCBudget);
        MonotonicTime tref = now.Add(-NeighborGCRecent);
        long shrunk = 0;
        int loop = 0;
        foreach (NeighborCacheSlot s in Snapshot())
        {
            NeighborCache c = s.Cache;
            c.Mu.Lock();
            for (NeighborCacheEntry? e = c.Lru.Back(); e is not null;)
            {
                NeighborCacheEntry? prev = e.Links.Prev;
                e.Mu.Lock();
                NeighborState st = e.Neigh.State;
                if (st is NeighborState.Stale or NeighborState.Unreachable)
                {
                    if (st == NeighborState.Unreachable || IsMulticastNeighbor(e.Neigh.Addr) || e.Neigh.UpdatedAt.Before(tref) || e.Neigh.UpdatedAt.After(now))
                    {
                        c.Lru.Remove(e);
                        c.Cache.Remove(e.Neigh.Addr);
                        c.DynamicCount--;
                        e.RemoveLocked();
                        shrunk++;
                    }
                    e.Mu.Unlock();
                    if (shrunk >= maxClean)
                    {
                        c.Mu.Unlock();
                        _lastFlush = clock.NowMonotonic();
                        return shrunk;
                    }
                    loop++;
                    if (loop == NeighborGCBudgetStep)
                    {
                        if (clock.NowMonotonic().After(deadline))
                        {
                            c.Mu.Unlock();
                            return shrunk;
                        }
                        loop = 0;
                    }
                }
                else
                {
                    e.Mu.Unlock();
                }
                e = prev;
            }
            c.Mu.Unlock();
        }
        _lastFlush = clock.NowMonotonic();
        return shrunk;
    }
}

/// <summary>The IPv4 and IPv6 neighbor tables of a stack (stack.neighborTables).</summary>
internal sealed class NeighborTables
{
    internal readonly NeighborTable _ipv4 = new();
    internal readonly NeighborTable _ipv6 = new();

    internal NeighborTable? Of(NetworkProtocolNumber protocol) => protocol switch
    {
        Header.Header.IPv4ProtocolNumber => _ipv4,
        Header.Header.IPv6ProtocolNumber => _ipv6,
        _ => null,
    };
}

/// <summary>Packets waiting for link resolution on a NIC (stack.packetsPendingLinkResolution).</summary>
internal sealed class PacketsPendingLinkResolution(Nic nic)
{
    private const int MaxPendingResolutions = 64;
    private const int MaxPendingPacketsPerResolution = 256;

    private readonly Lock _mu = new();
    private readonly Dictionary<ResolutionToken, List<(RouteInfo RouteInfo, PacketBuffer Pkt)>> _packets = new(ReferenceEqualityComparer.Instance);
    private readonly List<ResolutionToken> _cancelChans = [];

    private void IncrementOutgoingPacketErrors(PacketBuffer pkt)
    {
        nic.Stack.StatsValue.IP.OutgoingPacketErrors.Increment();
        if (nic.GetNetworkEndpoint(pkt.NetworkProtocolNumber)!.Stats() is IIPNetworkEndpointStats ipEndpointStats)
        {
            ipEndpointStats.IPStats().OutgoingPacketErrors.Increment();
        }
    }

    /// <summary>
    /// The packets that wait for the resolution ch signals, in queue order,
    /// or null (Go: packets[ch], which beforeSave hands the entry).
    /// </summary>
    internal List<(RouteInfo RouteInfo, PacketBuffer Pkt)>? PacketsOf(ResolutionToken ch)
    {
        lock (_mu)
        {
            return _packets.TryGetValue(ch, out List<(RouteInfo, PacketBuffer)>? l) ? [.. l] : null;
        }
    }

    /// <summary>
    /// Queues the loaded packets of an entry for the resolution ch signals
    /// (Go: Stack.Restore sets packets[ch] and appends ch to cancelChans).
    /// </summary>
    internal void RestorePending(ResolutionToken ch, List<(RouteInfo RouteInfo, PacketBuffer Pkt)> packets)
    {
        lock (_mu)
        {
            _packets[ch] = packets;
            _cancelChans.Add(ch);
        }
    }

    internal void Cancel()
    {
        lock (_mu)
        {
            foreach (List<(RouteInfo, PacketBuffer Pkt)> pending in _packets.Values)
            {
                foreach ((RouteInfo _, PacketBuffer pkt) in pending)
                {
                    pkt.DecRef();
                }
            }
            _packets.Clear();
            _cancelChans.Clear();
        }
    }

    internal void Dequeue(ResolutionToken ch, LinkAddress linkAddr, Error? err)
    {
        List<(RouteInfo, PacketBuffer)>? packets;
        lock (_mu)
        {
            if (_packets.Remove(ch, out packets))
            {
                _cancelChans.Remove(ch);
            }
        }
        if (packets is not null)
        {
            DequeuePackets(packets, linkAddr, err);
        }
    }

    internal Error? Enqueue(Route r, PacketBuffer pkt)
    {
        _mu.Enter();
        Error? err = r.ResolvedFieldsInternal(null, out RouteInfo routeInfo, out ResolutionToken? ch);
        if (err is null)
        {
            _mu.Exit();
            pkt.EgressRoute = routeInfo;
            return nic.WritePacketInner(pkt);
        }
        if (err is not ErrWouldBlock)
        {
            _mu.Exit();
            return err;
        }
        List<(RouteInfo, PacketBuffer)>? cancelled = null;
        try
        {
            bool ok = _packets.TryGetValue(ch!, out List<(RouteInfo, PacketBuffer)>? packets);
            packets ??= [];
            packets.Add((routeInfo, pkt.Clone()));
            if (packets.Count > MaxPendingPacketsPerResolution)
            {
                IncrementOutgoingPacketErrors(packets[0].Item2);
                packets[0].Item2.DecRef();
                packets.RemoveAt(0);
            }
            _packets[ch!] = packets;
            if (ok)
            {
                return null;
            }
            cancelled = NewCancelChannelLocked(ch!);
            return null;
        }
        finally
        {
            _mu.Exit();
            if (cancelled is { Count: > 0 } c)
            {
                ThreadPool.UnsafeQueueUserWorkItem(_ => DequeuePackets(c, default, ErrAborted.Instance), null);
            }
        }
    }

    private List<(RouteInfo, PacketBuffer)>? NewCancelChannelLocked(ResolutionToken newCH)
    {
        _cancelChans.Add(newCH);
        if (_cancelChans.Count <= MaxPendingResolutions)
        {
            return null;
        }
        ResolutionToken ch = _cancelChans[0];
        _cancelChans.RemoveAt(0);
        if (!_packets.Remove(ch, out List<(RouteInfo, PacketBuffer)>? packets))
        {
            throw new InvalidOperationException("must have a packet queue for an uncancelled channel");
        }
        return packets;
    }

    private void DequeuePackets(List<(RouteInfo RouteInfo, PacketBuffer Pkt)> packets, LinkAddress linkAddr, Error? err)
    {
        foreach ((RouteInfo routeInfo, PacketBuffer pkt) in packets)
        {
            if (err is null)
            {
                RouteInfo ri = routeInfo;
                ri.RemoteLinkAddress = linkAddr;
                pkt.EgressRoute = ri;
                _ = nic.WritePacketInner(pkt);
            }
            else
            {
                IncrementOutgoingPacketErrors(pkt);
                (nic.GetNetworkEndpoint(pkt.NetworkProtocolNumber) as ILinkResolvableNetworkEndpoint)?.HandleLinkResolutionFailure(pkt);
            }
            pkt.DecRef();
        }
    }
}
