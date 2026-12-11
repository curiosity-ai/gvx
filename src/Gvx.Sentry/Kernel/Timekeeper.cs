// Port of pkg/sentry/kernel/timekeeper.go, timekeeper_state.go, and
// vdso.go. The AfterFunc scheduler (tcpip.Clock) and save/restore are stage
// 2.

using System.Buffers.Binary;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Ktime;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Time;
using Gvx.Waiter;
using AtomicBool = Gvx.AtomicBitops.Bool;
using AtomicInt32 = Gvx.AtomicBitops.Int32;
using AtomicInt64 = Gvx.AtomicBitops.Int64;
using KTime = Gvx.Sentry.Ktime.Time;
using ITimer = Gvx.Sentry.Ktime.ITimer;

namespace Gvx.Sentry.Kernel;

/// <summary>The parameters the vDSO reads (Go: vdsoParams).</summary>
public struct VdsoParams
{
    public ulong MonotonicReady;
    public long MonotonicBaseCycles;
    public long MonotonicBaseRef;
    public ulong MonotonicFrequency;
    public ulong RealtimeReady;
    public long RealtimeBaseCycles;
    public long RealtimeBaseRef;
    public ulong RealtimeFrequency;
    public ulong MonotonicRawAlias;
    public ulong MonotonicRawReady;
    public long MonotonicRawBaseCycles;
    public long MonotonicRawBaseRef;
    public ulong MonotonicRawFrequency;
    public long BoottimeOffset;

    /// <summary>The marshalled size.</summary>
    public const int SizeBytes = 14 * 8;

    /// <summary>Writes the little-endian layout (Go: MarshalUnsafe).</summary>
    public readonly void Marshal(Span<byte> b)
    {
        BinaryPrimitives.WriteUInt64LittleEndian(b, MonotonicReady);
        BinaryPrimitives.WriteInt64LittleEndian(b[8..], MonotonicBaseCycles);
        BinaryPrimitives.WriteInt64LittleEndian(b[16..], MonotonicBaseRef);
        BinaryPrimitives.WriteUInt64LittleEndian(b[24..], MonotonicFrequency);
        BinaryPrimitives.WriteUInt64LittleEndian(b[32..], RealtimeReady);
        BinaryPrimitives.WriteInt64LittleEndian(b[40..], RealtimeBaseCycles);
        BinaryPrimitives.WriteInt64LittleEndian(b[48..], RealtimeBaseRef);
        BinaryPrimitives.WriteUInt64LittleEndian(b[56..], RealtimeFrequency);
        BinaryPrimitives.WriteUInt64LittleEndian(b[64..], MonotonicRawAlias);
        BinaryPrimitives.WriteUInt64LittleEndian(b[72..], MonotonicRawReady);
        BinaryPrimitives.WriteInt64LittleEndian(b[80..], MonotonicRawBaseCycles);
        BinaryPrimitives.WriteInt64LittleEndian(b[88..], MonotonicRawBaseRef);
        BinaryPrimitives.WriteUInt64LittleEndian(b[96..], MonotonicRawFrequency);
        BinaryPrimitives.WriteInt64LittleEndian(b[104..], BoottimeOffset);
    }
}

/// <summary>The vDSO parameter page (Go: VDSOParamPage).</summary>
public sealed partial class VDSOParamPage
{
    private readonly MemoryFile _mf;
    private readonly FileRange _fr;
    private ulong _seq;
    private readonly byte[] _copyScratchBuffer = new byte[VdsoParams.SizeBytes];

    /// <summary>Returns a page over fr of mf (Go: NewVDSOParamPage).</summary>
    public VDSOParamPage(MemoryFile mf, FileRange fr)
    {
        _mf = mf;
        _fr = fr;
    }

    private Errno Access(out Block b)
    {
        var err = _mf.MapInternal(_fr, AccessType.ReadWrite, out var bs);
        if (err != Errno.NOERRNO)
        {
            b = default;
            return err;
        }
        if (bs.NumBlocks() != 1)
        {
            throw new InvalidOperationException($"Multiple blocks ({bs.NumBlocks()}) in VDSO param BlockSeq");
        }
        b = bs.Head();
        return Errno.NOERRNO;
    }

    private Exception? IncrementSeq(Block paramPage)
    {
        ulong next = _seq + 1;
        var err = Block.SwapUint64(paramPage, next, out ulong old);
        if (err != Errno.NOERRNO)
        {
            return new LinuxErrorException(err);
        }
        if (old != _seq)
        {
            return new InvalidOperationException($"unexpected VDSOParamPage seq value: got {old} expected {_seq}; application may hang or get incorrect time from the VDSO");
        }
        _seq = next;
        return null;
    }

    /// <summary>Writes the parameters f returns inside a seqlock write (Go: Write).</summary>
    public Exception? Write(Func<VdsoParams> f)
    {
        var aerr = Access(out var paramPage);
        if (aerr != Errno.NOERRNO)
        {
            return new LinuxErrorException(aerr);
        }
        ulong next = _seq + 1;
        if (next % 2 != 1)
        {
            throw new InvalidOperationException("Out-of-order sequence count");
        }
        var err = IncrementSeq(paramPage);
        if (err is not null)
        {
            return err;
        }
        var p = f();
        p.Marshal(_copyScratchBuffer);
        if (Block.Copy(paramPage.DropFirst(8), Block.FromSafeSlice(_copyScratchBuffer), out _) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("Unable to get set VDSO parameters");
        }
        return IncrementSeq(paramPage);
    }
}

/// <summary>Time state of the kernel and the vDSO (Go: Timekeeper).</summary>
public sealed partial class Timekeeper
{
    private const int UpdaterStopped = 0;
    private const int UpdaterParked = 1;
    private const int UpdaterIdle = 2;
    private const int UpdaterActive = 3;

    private IClocks? _clocks;
    private readonly TimekeeperClock _realtimeClock;
    private readonly TimekeeperClock _monotonicClock;
    private readonly TimekeeperClock _boottimeClock;
    private TimekeeperClock? _monotonicRawClock;
    private KTime _bootTime;
    private long _monotonicOffset;
    private long _boottimeOffset = 0;
    private AtomicInt64 _monotonicLowerBound;

    private readonly Lock _mu = new();
    // Set when the updater goroutine returns (Go: wg).
    private ManualResetEventSlim? _updaterDone;
    private CancellationTokenSource? _stop;
    private AtomicInt32 _updaterState;
    private AtomicInt64 _refs;
    private readonly Lock _updateMu = new();
    private readonly AutoResetEvent _timerReset = new(false);
    private long _timerDeadline = long.MaxValue;
    // The deadline the updater thread waits for; ResetTimer wakes it only
    // for an earlier one.
    private long _waitDeadline = long.MaxValue;
    private VDSOParamPage? _params;
    // The updater's timer on a test scheduler (TimerScheduler), which runs
    // the updater's steps instead of a thread on host time, as Go's
    // updater goroutine waits on a bubble's fake timer.
    private ITimerKicker? _kicker;
    // True while Pause keeps the updater thread waiting, so that Resume
    // need not start another one. Protected by _updateMu.
    private bool _paused;

    // Restore state (Go: restored, restoring, saveMonotonic, saveRealtime,
    // saveBoottime). _restored is true in a Timekeeper loaded from a
    // checkpoint; _restoring is true from SetClocks until Resume, while
    // monotonic and boot time stay at their values at save time.
    private bool _restored;
    private AtomicBool _restoring;
    private long _saveMonotonic;
    private long _saveRealtime;
    private long _saveBoottime;

    /// <summary>Returns a timekeeper; call SetClocks before use (Go: NewTimekeeper).</summary>
    public Timekeeper()
    {
        _realtimeClock = new TimekeeperClock(this, ClockID.Realtime);
        _monotonicClock = new TimekeeperClock(this, ClockID.Monotonic);
        _boottimeClock = new TimekeeperClock(this, ClockID.Boottime);
    }

    internal bool HasClocks => _clocks is not null;

    /// <summary>
    /// Schedules the wakeups of timers on the Timekeeper's clocks and of the
    /// kernel's CPU clock ticker. Tests install a deterministic scheduler, the
    /// counterpart of Go's synctest bubble. Set it before Kernel.Init.
    /// </summary>
    public ITimerScheduler TimerScheduler { get; set; } = ThreadPoolTimerScheduler.Instance;

    internal ISampledClock RealtimeClock => _realtimeClock;

    internal ISampledClock MonotonicClock => _monotonicClock;

    internal ISampledClock BoottimeClock => _boottimeClock;

    internal ISampledClock? MonotonicRawClock => _monotonicRawClock;

    /// <summary>Sets the clocks and starts the vDSO updater (Go: SetClocks).</summary>
    public void SetClocks(IClocks c, VDSOParamPage parameters)
    {
        // Update the params, marking them "not ready", as calibration may
        // restart on this new machine.
        if (_restored)
        {
            var werr = parameters.Write(static () => default);
            if (werr is not null)
            {
                throw new InvalidOperationException("unable to reset VDSO params: " + werr.Message);
            }
        }
        if (_clocks is not null)
        {
            throw new InvalidOperationException("SetClocks called on previously-initialized Timekeeper");
        }
        // In a restored sentry, monotonic and boot time stay at their values
        // at save time until the kernel resumes; see Resume.
        if (_restored)
        {
            _saveBoottime = _saveMonotonic + _boottimeOffset;
            _monotonicLowerBound.Store(_saveMonotonic);
            _restoring.Store(true);
        }
        _clocks = c;
        if (c.MonotonicRawEnabled())
        {
            _monotonicRawClock = new TimekeeperClock(this, ClockID.MonotonicRaw);
        }
        if (!_restored)
        {
            // In a fresh sentry, monotonic time starts at zero.
            if (_clocks.GetTime(ClockID.Monotonic, out long nowMonotonic) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("Unable to get current monotonic time");
            }
            _monotonicOffset = -nowMonotonic;
            if (_clocks.GetTime(ClockID.Realtime, out long nowRealtime) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("Unable to get current realtime");
            }
            _bootTime = KTime.FromNanoseconds(nowRealtime);
        }
        lock (_mu)
        {
            StartUpdater(parameters);
            StorePausableClock();
        }
    }

    // The clock of the AfterFunc scheduler (stage 2); Go stores monotonic time in it here.
    private readonly SyntheticClock _pausableClock = new();

    private void StorePausableClock()
    {
        if (GetTime(ClockID.Monotonic, out long nsec) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("Unable to get current monotonic time");
        }
        _pausableClock.Store(KTime.FromNanoseconds(nsec));
    }

    private void Update(bool parked)
    {
        var err = _params!.Write(() => VdsoParamsLocked(_clocks!.Update(parked)));
        if (err is not null)
        {
            Log.Warningf($"Unable to update VDSO parameter page: {err.Message}");
        }
    }

    private VdsoParams VdsoParamsLocked(UpdateResult res)
    {
        var p = default(VdsoParams);
        if (res.MonotonicOk && !_restoring.Load())
        {
            p.MonotonicReady = 1;
            p.MonotonicBaseCycles = res.Monotonic.BaseCycles;
            p.MonotonicBaseRef = res.Monotonic.BaseRef + _monotonicOffset;
            p.MonotonicFrequency = res.Monotonic.Frequency;
            p.BoottimeOffset = _boottimeOffset;
        }
        if (res.RealtimeOk)
        {
            p.RealtimeReady = 1;
            p.RealtimeBaseCycles = res.Realtime.BaseCycles;
            p.RealtimeBaseRef = res.Realtime.BaseRef;
            p.RealtimeFrequency = res.Realtime.Frequency;
        }
        if (_monotonicRawClock is null)
        {
            p.MonotonicRawAlias = 1;
        }
        else if (res.MonotonicRawOk)
        {
            p.MonotonicRawReady = 1;
            p.MonotonicRawBaseCycles = res.MonotonicRaw.BaseCycles;
            p.MonotonicRawBaseRef = res.MonotonicRaw.BaseRef;
            p.MonotonicRawFrequency = res.MonotonicRaw.Frequency;
        }
        return p;
    }

    private void ResetTimer(long ns)
    {
        if (_kicker is { } k)
        {
            k.Reset(ns);
            return;
        }
        long deadline = Environment.TickCount64 + ns / 1_000_000;
        Interlocked.Exchange(ref _timerDeadline, deadline);
        // The thread publishes its wait deadline before it rereads ours, so
        // one of the two sees the other's write.
        if (deadline < Interlocked.Read(ref _waitDeadline))
        {
            _timerReset.Set();
        }
    }

    private void StopTimer()
    {
        if (_kicker is { } k)
        {
            k.Stop();
            return;
        }
        Volatile.Write(ref _timerDeadline, long.MaxValue);
        _timerReset.Set();
    }

    // Runs the updater's steps when its timer fires on a test scheduler.
    private sealed class UpdaterTick(Timekeeper tk) : ITimerTickTarget
    {
        public void Tick() => tk.UpdaterStep();
    }

    private void StartUpdater(VDSOParamPage parameters)
    {
        if (_stop is not null)
        {
            lock (_updateMu)
            {
                if (!_paused)
                {
                    return;
                }
                // Wake the thread that Pause kept (Go starts a new goroutine).
                _paused = false;
                _params = parameters;
                _updaterState.Store(UpdaterParked);
                if (_refs.Load() != 0)
                {
                    ResetTimer(TimeMath.ApproxUpdateInterval);
                    Update(true);
                    _updaterState.Store(UpdaterActive);
                }
            }
            return;
        }
        var stop = new CancellationTokenSource();
        _stop = stop;
        _params = parameters;
        if (TimerScheduler is not ThreadPoolTimerScheduler)
        {
            _kicker = TimerScheduler.NewKicker(new UpdaterTick(this));
        }
        StopTimer();
        lock (_updateMu)
        {
            _updaterState.Store(UpdaterParked);
            if (_refs.Load() != 0)
            {
                ResetTimer(TimeMath.ApproxUpdateInterval);
                Update(true);
                _updaterState.Store(UpdaterActive);
            }
        }
        if (_kicker is not null)
        {
            _updaterDone = new ManualResetEventSlim(true);
            return;
        }
        // A pooled thread, as Go runs a goroutine: a restore starts an updater
        // and a host thread start would dominate its cost.
        var done = new ManualResetEventSlim();
        _updaterDone = done;
        GoroutineThreads.Go(() =>
        {
            try
            {
                UpdaterLoop(stop.Token);
            }
            finally
            {
                done.Set();
            }
        }, "timekeeper");
    }

    private void UpdaterLoop(CancellationToken stop)
    {
        while (true)
        {
            // Wait for the timer to fire or for a stop.
            while (true)
            {
                if (stop.IsCancellationRequested)
                {
                    return;
                }
                long deadline = Volatile.Read(ref _timerDeadline);
                Interlocked.Exchange(ref _waitDeadline, deadline);
                if (Interlocked.Read(ref _timerDeadline) != deadline)
                {
                    continue;
                }
                long left = deadline == long.MaxValue ? Timeout.Infinite : deadline - Environment.TickCount64;
                if (deadline != long.MaxValue && left <= 0)
                {
                    Interlocked.CompareExchange(ref _timerDeadline, long.MaxValue, deadline);
                    break;
                }
                WaitHandle.WaitAny([_timerReset, stop.WaitHandle], left > int.MaxValue ? int.MaxValue : (int)left);
            }
            if (!UpdaterStep())
            {
                return;
            }
        }
    }

    // One step of the updater after its timer fires; false when it stopped.
    private bool UpdaterStep()
    {
        lock (_updateMu)
        {
            switch (_updaterState.Load())
            {
                case UpdaterStopped:
                    // A paused updater keeps its thread for Resume.
                    return _paused;
                case UpdaterActive:
                    _updaterState.Store(UpdaterIdle);
                    if (_refs.Load() != 0)
                    {
                        _updaterState.Store(UpdaterActive);
                    }
                    break;
                case UpdaterIdle:
                    _updaterState.Store(UpdaterParked);
                    if (_refs.Load() != 0)
                    {
                        _updaterState.Store(UpdaterActive);
                    }
                    else
                    {
                        return true;
                    }
                    break;
            }
            ResetTimer(TimeMath.ApproxUpdateInterval);
            Update(false);
            return true;
        }
    }

    internal void AddRef()
    {
        _refs.Add(1);
        switch (_updaterState.Load())
        {
            case UpdaterActive:
                break;
            case UpdaterIdle:
                _updaterState.CompareAndSwap(UpdaterIdle, UpdaterActive);
                break;
            case UpdaterParked:
                lock (_updateMu)
                {
                    int cur = _updaterState.Load();
                    if (cur == UpdaterParked)
                    {
                        ResetTimer(TimeMath.ApproxUpdateInterval);
                        Update(true);
                    }
                    if (cur != UpdaterStopped)
                    {
                        _updaterState.Store(UpdaterActive);
                    }
                }
                break;
        }
    }

    internal void Release()
    {
        if (_refs.Add(-1) < 0)
        {
            throw new InvalidOperationException("Timekeeper.release called with no reference held");
        }
    }

    private void StopUpdater(bool keepThread = false)
    {
        if (_stop is null)
        {
            return;
        }
        lock (_updateMu)
        {
            _updaterState.Store(UpdaterStopped);
            if (keepThread && _kicker is null)
            {
                // The thread sees UpdaterStopped under _updateMu and makes no
                // update until Resume, so it need not exit. Its timer stays
                // armed: a firing while paused does nothing.
                _paused = true;
                return;
            }
            _paused = false;
        }
        _stop.Cancel();
        _kicker?.Close();
        _kicker = null;
        _updaterDone!.Wait();
        _updaterDone.Dispose();
        _stop = null;
        _updaterDone = null;
        _params = null;
    }

    /// <summary>Stops the updater (Go: Destroy).</summary>
    public void Destroy()
    {
        lock (_mu)
        {
            StopUpdater();
        }
    }

    /// <summary>
    /// Pauses vDSO updates (Go: Pause). The updater's thread waits for
    /// Resume instead of exiting, as a checkpoint pauses and resumes it.
    /// </summary>
    public void Pause()
    {
        lock (_mu)
        {
            StopUpdater(keepThread: true);
        }
    }

    /// <summary>Resumes vDSO updates (Go: Resume).</summary>
    public void Resume(VDSOParamPage parameters)
    {
        lock (_mu)
        {
            StartUpdater(parameters);
            if (_restoring.Load())
            {
                EndRestore();
            }
            StorePausableClock();
        }
    }

    // Computes the offsets of monotonic and boot time from the clocks after
    // restore, when the restored kernel resumes (Go: endRestore). Monotonic
    // time continues from its value at save time; boot time counts the time
    // the sandbox spent checkpointed, as CLOCK_BOOTTIME does across suspend.
    private void EndRestore()
    {
        lock (_updateMu)
        {
            var err = _params!.Write(() =>
            {
                UpdateResult res = _clocks!.Update(_updaterState.Load() == UpdaterParked);
                long nowMonotonic = res.Monotonic.BaseRef, nowRealtime = res.Realtime.BaseRef;
                if (!res.MonotonicOk && _clocks.GetTime(ClockID.Monotonic, out nowMonotonic) != Errno.NOERRNO)
                {
                    throw new InvalidOperationException("Unable to get current monotonic time");
                }
                if (!res.RealtimeOk && _clocks.GetTime(ClockID.Realtime, out nowRealtime) != Errno.NOERRNO)
                {
                    throw new InvalidOperationException("Unable to get current realtime");
                }
                _monotonicOffset = _saveMonotonic - nowMonotonic;
                long elapsed = nowRealtime - _saveRealtime;
                if (elapsed > 0)
                {
                    _boottimeOffset += elapsed;
                }
                _restoring.Store(false);
                return VdsoParamsLocked(res);
            });
            if (err is not null)
            {
                throw new InvalidOperationException("Unable to update VDSO parameter page: " + err.Message);
            }
        }
    }

    /// <summary>The TSC snapshot of the clocks (Go: TSCSnapshot).</summary>
    public bool TSCSnapshot(out TSCSnapshot snap)
    {
        if (_clocks is null)
        {
            snap = default;
            return false;
        }
        return _clocks.TSCSnapshot(out snap);
    }

    /// <summary>Returns the time of clock c (Go: GetTime).</summary>
    public Errno GetTime(ClockID c, out long now)
    {
        if (_clocks is null)
        {
            throw new InvalidOperationException("Timekeeper used before initialized with SetClocks");
        }
        if (c == ClockID.MonotonicRaw && _monotonicRawClock is null)
        {
            c = ClockID.Monotonic;
        }
        bool boottime = c == ClockID.Boottime;
        if (boottime)
        {
            c = ClockID.Monotonic;
        }
        if (c == ClockID.Monotonic && _restoring.Load())
        {
            now = boottime ? _saveBoottime : _saveMonotonic;
            return Errno.NOERRNO;
        }
        AddRef();
        try
        {
            var err = _clocks.GetTime(c, out now);
            if (err == Errno.NOERRNO && c == ClockID.Monotonic)
            {
                now += _monotonicOffset;
                while (true)
                {
                    long oldLowerBound = _monotonicLowerBound.Load();
                    if (now < oldLowerBound)
                    {
                        now = oldLowerBound;
                        break;
                    }
                    if (_monotonicLowerBound.CompareAndSwap(oldLowerBound, now))
                    {
                        break;
                    }
                }
                if (boottime)
                {
                    now += _boottimeOffset;
                }
            }
            return err;
        }
        finally
        {
            Release();
        }
    }

    /// <summary>The boot time (Go: BootTime).</summary>
    public KTime BootTime() => _bootTime;

    private sealed partial class TimekeeperClock(Timekeeper tk, ClockID c) : ISampledClock
    {
        public KTime Now()
        {
            var err = tk.GetTime(c, out long now);
            if (err != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"timekeeperClock(ClockID={c.String()})).Now: {err}");
            }
            return KTime.FromNanoseconds(now);
        }

        public ITimer NewTimer(IListener listener) => new SampledTimer(this, listener, tk.TimerScheduler);

        public long WallTimeUntil(KTime t, KTime now) => t.Sub(now);

        public EventMask Readiness(EventMask mask) => 0;

        public Errno EventRegister(Entry e) => Errno.NOERRNO;

        public void EventUnregister(Entry e)
        {
        }
    }
}
