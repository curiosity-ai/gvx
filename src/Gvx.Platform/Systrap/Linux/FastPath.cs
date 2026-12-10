// Port of pkg/sentry/platform/systrap/metrics.go and
// systrap_profiling_fake.go: the latency metrics and the state machine that
// turns the stub and Sentry fast paths on and off. Go builds the profiling
// metrics only with the systrap_profiling tag; the default build, which the
// port follows, has no metrics.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Interop;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>Latency counts by bucket (Go: latencyBuckets).</summary>
internal sealed class LatencyBuckets
{
    /// <summary>The number of buckets (Go: numLatencyBuckets).</summary>
    public const int NumBuckets = 80;

    /// <summary>The width of a bucket in cputicks (Go: bucketIncrements).</summary>
    public const ulong BucketIncrements = 2048;

    /// <summary>The fewest recordings that give a median (Go: minNecessaryRecordings).</summary>
    public const ulong MinNecessaryRecordings = 5;

    private readonly ulong[] _b = new ulong[NumBuckets];

    /// <summary>Counts one latency (Go: record).</summary>
    public void Record(ulong l)
    {
        ulong bucket = l / BucketIncrements;
        if (bucket >= NumBuckets)
        {
            bucket = NumBuckets - 1;
        }
        Interlocked.Increment(ref _b[bucket]);
    }

    /// <summary>
    /// Returns a latency in [BucketIncrements, NumBuckets * BucketIncrements],
    /// or 0 without enough recordings (Go: getMedian).
    /// </summary>
    public ulong GetMedian()
    {
        int i = 0;
        int j = NumBuckets - 1;
        ulong forwards = 0, backwards = 0;
        while (i <= j)
        {
            if (forwards < backwards)
            {
                forwards += Volatile.Read(ref _b[i]);
                i++;
            }
            else
            {
                backwards += Volatile.Read(ref _b[j]);
                j--;
            }
        }
        if (forwards + backwards < MinNecessaryRecordings)
        {
            return 0;
        }
        return (ulong)Math.Max(i, 1) * BucketIncrements;
    }

    /// <summary>Adds the counts of other (Go: merge).</summary>
    public void Merge(LatencyBuckets other)
    {
        for (int i = 0; i < NumBuckets; i++)
        {
            Interlocked.Add(ref _b[i], Volatile.Read(ref other._b[i]));
        }
    }

    /// <summary>Zeroes all buckets (Go: reset).</summary>
    public void Reset()
    {
        for (int i = 0; i < NumBuckets; i++)
        {
            Volatile.Write(ref _b[i], 0);
        }
    }
}

/// <summary>A boolean on its own cache line.</summary>
[StructLayout(LayoutKind.Explicit, Size = 128)]
internal struct PaddedFlag
{
    [FieldOffset(64)] public int Value;
}

/// <summary>The long-term fast path state (Go: fastPathState).</summary>
internal sealed class FastPath
{
    private const long RecordingPeriodNs = 400_000;
    private const int FastPathBackoffMin = 2;
    private const int MaxRecentFPFailures = 9;
    private const int NumConsecutiveFailsToDisableFP = 2;

    /// <summary>The process-wide state (Go: fastpath).</summary>
    public static readonly FastPath State = new();

    /// <summary>The latencies of the current period (Go: latencies).</summary>
    public static readonly LatencyBuckets StubBound = new();

    /// <summary>The Sentry-bound latencies of the current period.</summary>
    public static readonly LatencyBuckets SentryBound = new();

    /// <summary>Whether the fast path never turns on (Go: neverEnableFastPath).</summary>
    public static bool NeverEnable;

    /// <summary>The number of contexts above which stub fast path is off (Go: fastPathContextLimit).</summary>
    public static uint ContextLimit;

    private readonly LatencyBuckets _stubBoundBaseline = new();
    private readonly LatencyBuckets _sentryBoundBaseline = new();
    private int _stubFPBackoff = FastPathBackoffMin;
    private int _sentryFPBackoff = FastPathBackoffMin;
    private int _stubFPRecentFailures;
    private int _sentryFPRecentFailures;
    private int _consecutiveStubFPFailures;
    private int _consecutiveSentryFPFailures;

    private PaddedFlag _stubFastPathEnabled;
    private PaddedFlag _sentryFastPathEnabled;
    private PaddedFlag _nrMaxAwakeStubThreads;
    private PaddedFlag _usedStubFastPath;
    private PaddedFlag _usedSentryFastPath;
    private PaddedFlag _recentActivity;

    // The parked flag of the monitor (Go: monitorParked) is also the futex
    // word it sleeps on, so it lives in pinned memory, alone on its cache
    // line. Go parks the monitor goroutine on a one-slot channel; a waker
    // clears the flag and wakes the futex instead. The monitor does not
    // spin before it sleeps: the wakeup comes from new guest work after an
    // idle recording period, not from a partner thread about to answer.
    private readonly int[] _monitorParkedWord = GC.AllocateArray<int>(32, pinned: true);
    private const int ParkedIndex = 16;

    private Action<FastPath> _curState = SentryOffStubOff;

    /// <summary>Whether the stub fast path is on.</summary>
    public bool StubFastPathEnabled
    {
        get => Volatile.Read(ref _stubFastPathEnabled.Value) != 0;
        set => Volatile.Write(ref _stubFastPathEnabled.Value, value ? 1 : 0);
    }

    /// <summary>Whether the Sentry fast path is on.</summary>
    public bool SentryFastPathEnabled
    {
        get => Volatile.Read(ref _sentryFastPathEnabled.Value) != 0;
        set => Volatile.Write(ref _sentryFastPathEnabled.Value, value ? 1 : 0);
    }

    /// <summary>Whether a stub thread spun without work this period.</summary>
    public bool UsedStubFastPath
    {
        get => Volatile.Read(ref _usedStubFastPath.Value) != 0;
        set => Volatile.Write(ref _usedStubFastPath.Value, value ? 1 : 0);
    }

    /// <summary>Whether the dispatcher spun without work this period.</summary>
    public bool UsedSentryFastPath
    {
        get => Volatile.Read(ref _usedSentryFastPath.Value) != 0;
        set => Volatile.Write(ref _usedSentryFastPath.Value, value ? 1 : 0);
    }

    /// <summary>Adds delta to the count of awake stub threads over all subprocesses.</summary>
    public void AddMaxAwakeStubThreads(int delta) => Interlocked.Add(ref _nrMaxAwakeStubThreads.Value, delta);

    /// <summary>
    /// Records work in this period and wakes a parked monitor (Go:
    /// recordActivity). Two loads and no stores in the common case.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void RecordActivity()
    {
        if (Volatile.Read(ref _recentActivity.Value) == 0)
        {
            Interlocked.Exchange(ref _recentActivity.Value, 1);
        }
        if (Volatile.Read(ref _monitorParkedWord[ParkedIndex]) != 0)
        {
            WakeMonitor();
        }
    }

    // Only the waker that clears the flag makes the system call, as only one
    // send fits Go's channel.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void WakeMonitor()
    {
        // The engine runs on Linux only.
        if (Interlocked.CompareExchange(ref _monitorParkedWord[ParkedIndex], 0, 1) == 1 && OperatingSystem.IsLinux())
        {
            FutexHost.WakePrivate(ParkedAddr(), 1);
        }
    }

    private nint ParkedAddr() => Marshal.UnsafeAddrOfPinnedArrayElement(_monitorParkedWord, ParkedIndex);

    /// <summary>Blocks the monitor until RecordActivity signals (Go: park).</summary>
    private void Park()
    {
        // Idle for a whole period: turn the fast paths off directly; idleness
        // is not a failure of the fast path.
        if (SentryFastPathEnabled)
        {
            SentryFastPathEnabled = false;
        }
        if (StubFastPathEnabled)
        {
            StubFastPathEnabled = false;
        }
        _curState = SentryOffStubOff;

        // Announce the park, then recheck against a concurrent
        // RecordActivity: either it sees the flag and wakes the futex, or
        // this load sees its activity. A waker that cleared the flag makes
        // the wait return at once (EAGAIN).
        Interlocked.Exchange(ref _monitorParkedWord[ParkedIndex], 1);
        while (OperatingSystem.IsLinux() && Volatile.Read(ref _recentActivity.Value) == 0 && Volatile.Read(ref _monitorParkedWord[ParkedIndex]) != 0)
        {
            FutexHost.WaitPrivate(ParkedAddr(), 1, -1);
        }
        Volatile.Write(ref _monitorParkedWord[ParkedIndex], 0);
    }

    /// <summary>The monitor loop (Go: controlFastPath).</summary>
    public static void Control(long maxSysmsgThreads)
    {
        ContextLimit = (uint)(maxSysmsgThreads * 2);
        FastPath s = State;
        while (true)
        {
            SleepNs(RecordingPeriodNs);
            s._curState(s);
            s.UsedStubFastPath = false;
            s.UsedSentryFastPath = false;
            // Park while the platform did nothing, so an idle sandbox sleeps.
            if (Interlocked.Exchange(ref s._recentActivity.Value, 0) == 0)
            {
                s.Park();
            }
        }
    }

    // The timespec of the monitor's nanosleep; only the monitor thread uses it.
    private static readonly long[] s_sleepTs = GC.AllocateArray<long>(2, pinned: true);

    private static void SleepNs(long ns)
    {
        // Thread.Sleep has millisecond granularity; nanosleep keeps Go's period.
        s_sleepTs[0] = ns / 1_000_000_000;
        s_sleepTs[1] = ns % 1_000_000_000;
        ulong ts = (ulong)Marshal.UnsafeAddrOfPinnedArrayElement(s_sleepTs, 0);
        if (LinuxArch.IsArm64)
        {
            // arm64 has no nanosleep; Linux nanosleep is a relative
            // clock_nanosleep on CLOCK_MONOTONIC.
            Gvx.Interop.Posix.Syscall6(NrArm64.ClockNanosleep, 1, 0, ts, 0, 0, 0);
        }
        else
        {
            Gvx.Interop.Posix.Syscall6(NrAmd64.Nanosleep, ts, 0, 0, 0, 0, 0);
        }
    }

    private static int GetBackoff(int recentFailures) => 1 << recentFailures;

    /// <summary>Whether the Sentry fast path is on (Go: sentryFastPath).</summary>
    public bool SentryFastPath() => SentryFastPathEnabled;

    /// <summary>Whether the stub fast path is on and few enough threads are awake (Go: stubFastPath).</summary>
    public bool StubFastPath() => StubFastPathEnabled && (uint)Volatile.Read(ref _nrMaxAwakeStubThreads.Value) <= ContextLimit;

    private void EnableSentryFP() => SentryFastPathEnabled = true;

    private bool DisableSentryFP()
    {
        _consecutiveSentryFPFailures++;
        if (_consecutiveSentryFPFailures < NumConsecutiveFailsToDisableFP)
        {
            return false;
        }
        _consecutiveSentryFPFailures = 0;
        SentryFastPathEnabled = false;
        _sentryFPBackoff = GetBackoff(_sentryFPRecentFailures);
        _sentryFPRecentFailures = Math.Min(MaxRecentFPFailures, _sentryFPRecentFailures + 1);
        return true;
    }

    private void EnableStubFP() => StubFastPathEnabled = true;

    private bool DisableStubFP()
    {
        _consecutiveStubFPFailures++;
        if (_consecutiveStubFPFailures < NumConsecutiveFailsToDisableFP)
        {
            return false;
        }
        _consecutiveStubFPFailures = 0;
        StubFastPathEnabled = false;
        _stubFPBackoff = GetBackoff(_stubFPRecentFailures);
        _stubFPRecentFailures = Math.Min(MaxRecentFPFailures, _stubFPRecentFailures + 1);
        return true;
    }

    private void SentryFPSuccess()
    {
        _sentryFPRecentFailures = Math.Max(0, _sentryFPRecentFailures - 1);
        _consecutiveSentryFPFailures = 0;
    }

    private void StubFPSuccess()
    {
        _stubFPRecentFailures = Math.Max(0, _stubFPRecentFailures - 1);
        _consecutiveStubFPFailures = 0;
    }

    private bool ShouldDisableSentryFP(ulong stubMedian, ulong sentryMedian)
    {
        if (!UsedSentryFastPath)
        {
            return false;
        }
        ulong stubBaseline = _stubBoundBaseline.GetMedian();
        ulong sentryBaseline = _sentryBoundBaseline.GetMedian();
        if (sentryMedian < sentryBaseline)
        {
            // Assume as many productive stubs as cores, less the dispatcher's.
            ulong n = (ulong)(SystrapPlatform.MaxSysmsgThreads - 1);
            ulong diff = (sentryBaseline - sentryMedian) * n;
            ulong errorMargin = stubBaseline / 8;
            return stubMedian > stubBaseline && (stubMedian - stubBaseline) > (diff + errorMargin);
        }
        return stubMedian > stubBaseline + (stubBaseline / 2);
    }

    private bool ShouldDisableStubFP(ulong stubMedian, ulong sentryMedian)
    {
        if (!UsedStubFastPath)
        {
            return false;
        }
        ulong stubBaseline = _stubBoundBaseline.GetMedian();
        ulong sentryBaseline = _sentryBoundBaseline.GetMedian();
        if (stubMedian < stubBaseline)
        {
            ulong diff = stubBaseline - stubMedian;
            ulong errorMargin = sentryBaseline / 8;
            return sentryMedian > sentryBaseline && (sentryMedian - sentryBaseline) > (diff + errorMargin);
        }
        return sentryMedian > sentryBaseline + (sentryBaseline / 2);
    }

    private static void SentryOffStubOff(FastPath s)
    {
        if (NeverEnable)
        {
            return;
        }
        ulong periodStub = StubBound.GetMedian();
        s._stubBoundBaseline.Merge(StubBound);
        StubBound.Reset();
        if (periodStub != 0)
        {
            s._stubFPBackoff = Math.Max(s._stubFPBackoff - 1, 0);
        }

        ulong periodSentry = SentryBound.GetMedian();
        s._sentryBoundBaseline.Merge(SentryBound);
        SentryBound.Reset();
        if (periodSentry != 0)
        {
            s._sentryFPBackoff = Math.Max(s._sentryFPBackoff - 1, 0);
        }

        if (s._sentryFPBackoff == 0)
        {
            s.EnableSentryFP();
            s._curState = SentryOnStubOff;
        }
        else if (s._stubFPBackoff == 0)
        {
            s.EnableStubFP();
            s._curState = SentryOffStubOn;
        }
    }

    private static void SentryOnStubOff(FastPath s)
    {
        ulong periodStub = StubBound.GetMedian();
        ulong periodSentry = SentryBound.GetMedian();
        if (periodStub == 0 || periodSentry == 0)
        {
            return;
        }
        if (s.ShouldDisableSentryFP(periodStub, periodSentry))
        {
            if (s.DisableSentryFP())
            {
                s._curState = SentryOffStubOff;
            }
        }
        else
        {
            s.SentryFPSuccess();
            // Stub latency was fine with the Sentry fast path; update the baseline.
            s._stubBoundBaseline.Merge(StubBound);
            StubBound.Reset();
            s._stubFPBackoff = Math.Max(s._stubFPBackoff - 1, 0);
            if (s._stubFPBackoff == 0)
            {
                s.EnableStubFP();
                s._curState = SentryOnStubOnLastEnabledStub;
            }
        }
        SentryBound.Reset();
    }

    private static void SentryOffStubOn(FastPath s)
    {
        ulong periodStub = StubBound.GetMedian();
        ulong periodSentry = SentryBound.GetMedian();
        if (periodStub == 0 || periodSentry == 0)
        {
            return;
        }
        if (s.ShouldDisableStubFP(periodStub, periodSentry))
        {
            if (s.DisableStubFP())
            {
                s._curState = SentryOffStubOff;
            }
        }
        else
        {
            s.StubFPSuccess();
            s._sentryBoundBaseline.Merge(SentryBound);
            SentryBound.Reset();
            s._sentryFPBackoff = Math.Max(s._sentryFPBackoff - 1, 0);
            if (s._sentryFPBackoff == 0)
            {
                s.EnableSentryFP();
                s._curState = SentryOnStubOnLastEnabledSentry;
            }
        }
        StubBound.Reset();
    }

    private static void SentryOnStubOnLastEnabledSentry(FastPath s)
    {
        ulong periodStub = StubBound.GetMedian();
        ulong periodSentry = SentryBound.GetMedian();
        if (periodStub == 0 || periodSentry == 0)
        {
            return;
        }
        StubBound.Reset();
        SentryBound.Reset();
        if (s.ShouldDisableSentryFP(periodStub, periodSentry))
        {
            if (s.DisableSentryFP())
            {
                s._curState = SentryOffStubOn;
            }
        }
        else
        {
            s._curState = SentryOnStubOn;
            s.SentryFPSuccess();
            s.StubFPSuccess();
        }
    }

    private static void SentryOnStubOnLastEnabledStub(FastPath s)
    {
        ulong periodStub = StubBound.GetMedian();
        ulong periodSentry = SentryBound.GetMedian();
        if (periodStub == 0 || periodSentry == 0)
        {
            return;
        }
        StubBound.Reset();
        SentryBound.Reset();
        if (s.ShouldDisableStubFP(periodStub, periodSentry))
        {
            if (s.DisableStubFP())
            {
                s._curState = SentryOnStubOff;
            }
        }
        else
        {
            s._curState = SentryOnStubOn;
            s.SentryFPSuccess();
            s.StubFPSuccess();
        }
    }

    private static void SentryOnStubOn(FastPath s)
    {
        ulong periodStub = StubBound.GetMedian();
        ulong periodSentry = SentryBound.GetMedian();
        if (periodStub == 0 || periodSentry == 0)
        {
            return;
        }
        StubBound.Reset();
        SentryBound.Reset();
        // Prefer turning off the stub fast path; the Sentry spins with one thread only.
        if (s.ShouldDisableStubFP(periodStub, periodSentry))
        {
            if (s.DisableStubFP())
            {
                s._curState = SentryOnStubOff;
            }
        }
        else if (s.ShouldDisableSentryFP(periodStub, periodSentry))
        {
            if (s.DisableSentryFP())
            {
                s._curState = SentryOffStubOn;
            }
        }
        else
        {
            s.SentryFPSuccess();
            s.StubFPSuccess();
        }
    }
}
