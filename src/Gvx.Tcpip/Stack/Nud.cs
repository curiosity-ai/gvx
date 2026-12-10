// Port of pkg/tcpip/stack/nud.go, neighborstate_string.go, and the
// NeighborEntry and NeighborState types of neighbor_entry.go.

using Gvx.MathRand;
using Gvx.Sync;
using Gvx.Time;

namespace Gvx.Tcpip.Stack;

/// <summary>The state of a neighbor entry in the NUD state machine (stack.NeighborState).</summary>
public enum NeighborState : byte
{
    Unknown,
    Incomplete,
    Reachable,
    Stale,
    Delay,
    Probe,
    Static,
    Unreachable,
}

/// <summary>Go String for <see cref="NeighborState"/> (stringer output).</summary>
public static class NeighborStateExtensions
{
    public static string String(this NeighborState s) => s switch
    {
        NeighborState.Unknown => "Unknown",
        NeighborState.Incomplete => "Incomplete",
        NeighborState.Reachable => "Reachable",
        NeighborState.Stale => "Stale",
        NeighborState.Delay => "Delay",
        NeighborState.Probe => "Probe",
        NeighborState.Static => "Static",
        NeighborState.Unreachable => "Unreachable",
        _ => $"NeighborState({(byte)s})",
    };
}

/// <summary>A neighbor cache entry as reported to users (stack.NeighborEntry).</summary>
public readonly record struct NeighborEntry(Address Addr, LinkAddress LinkAddr, NeighborState State, MonotonicTime UpdatedAt);

/// <summary>Receives neighbor cache events (stack.NUDDispatcher).</summary>
public interface INUDDispatcher
{
    void OnNeighborAdded(NICID nicID, NeighborEntry entry);

    void OnNeighborChanged(NICID nicID, NeighborEntry entry);

    void OnNeighborRemoved(NICID nicID, NeighborEntry entry);
}

/// <summary>Flags of a reachability confirmation (stack.ReachabilityConfirmationFlags).</summary>
public struct ReachabilityConfirmationFlags
{
    /// <summary>The confirmation answers a solicitation.</summary>
    public bool Solicited;

    /// <summary>The confirmation overrides the cached link address.</summary>
    public bool Override;

    /// <summary>The neighbor is a router.</summary>
    public bool IsRouter;
}

/// <summary>Neighbor Unreachability Detection parameters (stack.NUDConfigurations).</summary>
public struct NUDConfigurations : IEquatable<NUDConfigurations>
{
    internal static readonly Duration DefaultBaseReachableTime = 30 * Duration.Second;
    internal static readonly Duration MinimumBaseReachableTime = Duration.Millisecond;
    internal const float DefaultMinRandomFactor = 0.5f;
    internal const float DefaultMaxRandomFactor = 1.5f;
    internal static readonly Duration DefaultRetransmitTimer = Duration.Second;
    internal static readonly Duration MinimumRetransmitTimer = Duration.Millisecond;
    internal static readonly Duration DefaultDelayFirstProbeTime = 5 * Duration.Second;
    internal const uint DefaultMaxMulticastProbes = 3;
    internal const uint DefaultMaxUnicastProbes = 3;
    internal static readonly Duration DefaultMaxAnycastDelayTime = Duration.Second;
    internal const uint DefaultMaxReachabilityConfirmations = 3;

    public Duration BaseReachableTime;
    public bool LearnBaseReachableTime;
    public float MinRandomFactor;
    public float MaxRandomFactor;
    public Duration RetransmitTimer;
    public bool LearnRetransmitTimer;
    public Duration DelayFirstProbeTime;
    public uint MaxMulticastProbes;
    public uint MaxUnicastProbes;
    public Duration MaxAnycastDelayTime;
    public uint MaxReachabilityConfirmations;

    /// <summary>The RFC 4861 defaults (DefaultNUDConfigurations).</summary>
    public static NUDConfigurations DefaultNUDConfigurations() => new()
    {
        BaseReachableTime = DefaultBaseReachableTime,
        LearnBaseReachableTime = true,
        MinRandomFactor = DefaultMinRandomFactor,
        MaxRandomFactor = DefaultMaxRandomFactor,
        RetransmitTimer = DefaultRetransmitTimer,
        LearnRetransmitTimer = true,
        DelayFirstProbeTime = DefaultDelayFirstProbeTime,
        MaxMulticastProbes = DefaultMaxMulticastProbes,
        MaxUnicastProbes = DefaultMaxUnicastProbes,
        MaxAnycastDelayTime = DefaultMaxAnycastDelayTime,
        MaxReachabilityConfirmations = DefaultMaxReachabilityConfirmations,
    };

    /// <summary>Replaces invalid fields with defaults (resetInvalidFields).</summary>
    public void ResetInvalidFields()
    {
        if (BaseReachableTime < MinimumBaseReachableTime)
        {
            BaseReachableTime = DefaultBaseReachableTime;
        }
        if (MinRandomFactor <= 0)
        {
            MinRandomFactor = DefaultMinRandomFactor;
        }
        if (MaxRandomFactor < MinRandomFactor)
        {
            MaxRandomFactor = CalcMaxRandomFactor(MinRandomFactor);
        }
        if (RetransmitTimer < MinimumRetransmitTimer)
        {
            RetransmitTimer = DefaultRetransmitTimer;
        }
        if (DelayFirstProbeTime == Duration.Zero)
        {
            DelayFirstProbeTime = DefaultDelayFirstProbeTime;
        }
        if (MaxMulticastProbes == 0)
        {
            MaxMulticastProbes = DefaultMaxMulticastProbes;
        }
        if (MaxUnicastProbes == 0)
        {
            MaxUnicastProbes = DefaultMaxUnicastProbes;
        }
    }

    internal static float CalcMaxRandomFactor(float minRandomFactor) =>
        minRandomFactor > DefaultMaxRandomFactor ? minRandomFactor * 3 : DefaultMaxRandomFactor;

    public readonly bool Equals(NUDConfigurations o) =>
        BaseReachableTime == o.BaseReachableTime && LearnBaseReachableTime == o.LearnBaseReachableTime
        && MinRandomFactor.Equals(o.MinRandomFactor) && MaxRandomFactor.Equals(o.MaxRandomFactor)
        && RetransmitTimer == o.RetransmitTimer && LearnRetransmitTimer == o.LearnRetransmitTimer
        && DelayFirstProbeTime == o.DelayFirstProbeTime && MaxMulticastProbes == o.MaxMulticastProbes
        && MaxUnicastProbes == o.MaxUnicastProbes && MaxAnycastDelayTime == o.MaxAnycastDelayTime
        && MaxReachabilityConfirmations == o.MaxReachabilityConfirmations;

    public override readonly bool Equals(object? obj) => obj is NUDConfigurations o && Equals(o);

    public override readonly int GetHashCode() => HashCode.Combine(BaseReachableTime, MinRandomFactor, MaxRandomFactor, RetransmitTimer, DelayFirstProbeTime);

    public static bool operator ==(NUDConfigurations a, NUDConfigurations b) => a.Equals(b);

    public static bool operator !=(NUDConfigurations a, NUDConfigurations b) => !a.Equals(b);
}

/// <summary>NUD configuration and the randomized reachable time of a NIC (stack.NUDState).</summary>
public sealed class NUDState
{
    private readonly IClock _clock;
    // Go's Stack.Restore hands a restored state the stack's source.
    private GoRand _rng;
    private RWMutex _mu;

    // Guarded by _mu.
    private NUDConfigurations _config;
    private Duration _reachableTime;
    private MonotonicTime _expiration;
    private Duration _prevBaseReachableTime;
    private float _prevMinRandomFactor;
    private float _prevMaxRandomFactor;

    private NUDState(NUDConfigurations c, IClock clock, GoRand rng)
    {
        _clock = clock;
        _rng = rng;
        _config = c;
    }

    /// <summary>The clock of the state, for checkpoints.</summary>
    internal IClock Clock() => _clock;

    /// <summary>The saved fields of the state, for checkpoints.</summary>
    internal (NUDConfigurations Config, Duration ReachableTime, MonotonicTime Expiration, Duration PrevBaseReachableTime, float PrevMinRandomFactor, float PrevMaxRandomFactor) SaveFields()
    {
        _mu.RLock();
        try
        {
            return (_config, _reachableTime, _expiration, _prevBaseReachableTime, _prevMinRandomFactor, _prevMaxRandomFactor);
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Sets the saved fields of a loaded state.</summary>
    internal void LoadFields(NUDConfigurations config, Duration reachableTime, MonotonicTime expiration, Duration prevBase, float prevMin, float prevMax)
    {
        _mu.Lock();
        _config = config;
        _reachableTime = reachableTime;
        _expiration = expiration;
        _prevBaseReachableTime = prevBase;
        _prevMinRandomFactor = prevMin;
        _prevMaxRandomFactor = prevMax;
        _mu.Unlock();
    }

    /// <summary>Gives a restored state the stack's random source (Go: Stack.Restore).</summary>
    internal void SetRNG(GoRand rng)
    {
        _mu.Lock();
        _rng = rng;
        _mu.Unlock();
    }

    /// <summary>Creates a NUD state (NewNUDState).</summary>
    public static NUDState NewNUDState(NUDConfigurations c, IClock clock, GoRand rng) => new(c, clock, rng);

    /// <summary>The current configuration.</summary>
    public NUDConfigurations Config()
    {
        _mu.RLock();
        try
        {
            return _config;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Replaces the configuration.</summary>
    public void SetConfig(NUDConfigurations c)
    {
        _mu.Lock();
        _config = c;
        _mu.Unlock();
    }

    /// <summary>
    /// The randomized reachable time. It is recomputed every two hours and
    /// whenever the base time or the random factors change.
    /// </summary>
    public Duration ReachableTime()
    {
        _mu.Lock();
        try
        {
            if (_clock.NowMonotonic().After(_expiration)
                || _config.BaseReachableTime != _prevBaseReachableTime
                || !_config.MinRandomFactor.Equals(_prevMinRandomFactor)
                || !_config.MaxRandomFactor.Equals(_prevMaxRandomFactor))
            {
                RecomputeReachableTimeLocked();
            }
            return _reachableTime;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    private void RecomputeReachableTimeLocked()
    {
        _prevBaseReachableTime = _config.BaseReachableTime;
        _prevMinRandomFactor = _config.MinRandomFactor;
        _prevMaxRandomFactor = _config.MaxRandomFactor;

        float randomFactor = _config.MinRandomFactor + (_rng.Float32() * (_config.MaxRandomFactor - _config.MinRandomFactor));

        // Go evaluates this in float32: MaxInt64 rounds to 2^63.
        if ((float)long.MaxValue / randomFactor < (float)_config.BaseReachableTime.Nanoseconds())
        {
            _reachableTime = new Duration(long.MaxValue);
        }
        else if (randomFactor == 1)
        {
            _reachableTime = _config.BaseReachableTime;
        }
        else
        {
            _reachableTime = new Duration(GoFloat32ToInt64((float)_config.BaseReachableTime.Nanoseconds() * randomFactor));
        }
        _expiration = _clock.NowMonotonic().Add(2 * Duration.Hour);
    }

    /// <summary>Go int64(float32) on amd64: truncates; out-of-range values give MinInt64.</summary>
    private static long GoFloat32ToInt64(float f) =>
        f >= 9.223372E18f || f < -9.223372E18f || float.IsNaN(f) ? long.MinValue : (long)f;
}
