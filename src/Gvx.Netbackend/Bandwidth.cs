// Port of pkg/netbackend/bandwidth.go: two token buckets that pace a
// sandbox's NAT handoffs, with ordered asynchronous queues.
//
// Go reads time.Now and sleeps on time.Timer in one worker goroutine per
// direction; the port reads an injectable IBandwidthClock and runs one
// worker thread per direction. Callbacks return (n, error) as Go's do.

using System.Buffers;
using Gvx.Errors;

namespace Gvx.Netbackend;

/// <summary>The clock of a BandwidthShaper: monotonic nanoseconds and timed waits.</summary>
public interface IBandwidthClock
{
    /// <summary>The current time in nanoseconds.</summary>
    long Now();

    /// <summary>Waits until wake is set or ns nanoseconds pass (ns &lt;= 0 waits for wake only).</summary>
    void Wait(AutoResetEvent wake, long ns);
}

/// <summary>The host's monotonic clock.</summary>
public sealed class HostBandwidthClock : IBandwidthClock
{
    /// <summary>The shared instance.</summary>
    public static readonly HostBandwidthClock Instance = new();

    private static readonly long s_start = System.Diagnostics.Stopwatch.GetTimestamp();

    /// <inheritdoc/>
    public long Now() => (long)(System.Diagnostics.Stopwatch.GetElapsedTime(s_start).Ticks * 100L);

    /// <inheritdoc/>
    public void Wait(AutoResetEvent wake, long ns)
    {
        if (ns <= 0)
        {
            wake.WaitOne();
            return;
        }
        long ms = (ns + 999_999) / 1_000_000;
        wake.WaitOne(TimeSpan.FromMilliseconds(Math.Min(ms, int.MaxValue)));
    }
}

/// <summary>Guest-relative rates in bits per second; zero is unlimited (Go: BandwidthRates).</summary>
public record struct BandwidthRates(ulong TXBPS, ulong RXBPS)
{
    /// <summary>Reports whether both rates are supported (Validate).</summary>
    public readonly GoError? Validate()
    {
        if (TXBPS > Bandwidth.MaxBandwidthBPS)
        {
            return new GoError($"TX bandwidth {TXBPS} exceeds {Bandwidth.MaxBandwidthBPS} bits per second");
        }
        if (RXBPS > Bandwidth.MaxBandwidthBPS)
        {
            return new GoError($"RX bandwidth {RXBPS} exceeds {Bandwidth.MaxBandwidthBPS} bits per second");
        }
        return null;
    }
}

/// <summary>A direction relative to the guest (Go: BandwidthDirection).</summary>
public enum BandwidthDirection : byte
{
    /// <summary>Guest traffic toward the host.</summary>
    TX = 0,

    /// <summary>Host traffic toward the guest.</summary>
    RX = 1,
}

/// <summary>Package values of the bandwidth shaper.</summary>
public static class Bandwidth
{
    /// <summary>The largest supported rate, in bits per second.</summary>
    public const ulong MaxBandwidthBPS = 1_000_000_000_000;

    internal const int MaxUnit = 256 << 10;
    internal const int QueueBytes = 4 << 20;
    internal const int QueueItems = 1024;
    internal const int StreamChunk = 16 << 10;
    internal const ulong CreditPerByte = 8UL * 1_000_000_000; // bit-nanoseconds per byte
    internal const ulong BurstCredit = MaxUnit * CreditPerByte;
    internal const uint ClosedFlag = 1 << 2;

    internal static readonly GoError ErrUnit = new("netbackend: invalid bandwidth unit size");
    internal static readonly GoError ErrQueueFull = new("netbackend: bandwidth datagram queue full");

    /// <summary>net.ErrClosed.</summary>
    public static readonly GoError ErrClosed = new("use of closed network connection");

    internal static ulong Cost(int n) => (ulong)n * CreditPerByte;

    // ceil(credit / rate) for positive credit, in nanoseconds.
    internal static long Wait(ulong credit, ulong rate) => (long)(1 + ((credit - 1) / rate));
}

/// <summary>
/// Keeps a UDP session live while accepted traffic is delayed or in flight
/// (Go: BandwidthIdleHold).
/// </summary>
public sealed class BandwidthIdleHold
{
    private readonly Lock _mu = new();
    private int _pending;
    private ManualResetEventSlim? _idle;

    /// <summary>Reports whether any handoff holds the session open.</summary>
    public bool Pending()
    {
        lock (_mu)
        {
            return _pending != 0;
        }
    }

    /// <summary>Waits until no handoff is pending, or ctx ends. Returns ctx's cause in that case.</summary>
    public GoError? Wait(GoContext ctx)
    {
        ManualResetEventSlim idle;
        lock (_mu)
        {
            if (_pending == 0)
            {
                return ctx.Cause();
            }
            idle = _idle ??= new ManualResetEventSlim(false);
        }
        try
        {
            idle.Wait(ctx.Done);
            return null;
        }
        catch (OperationCanceledException)
        {
            return ctx.Cause();
        }
    }

    internal static void Change(BandwidthIdleHold?[]? holds, int delta)
    {
        if (holds is null)
        {
            return;
        }
        foreach (BandwidthIdleHold? h in holds)
        {
            if (h is null)
            {
                continue;
            }
            lock (h._mu)
            {
                h._pending += delta;
                if (h._pending == 0 && h._idle is not null)
                {
                    h._idle.Set();
                    h._idle = null;
                }
            }
        }
    }
}

/// <summary>Orders asynchronous handoffs within one direction (Go: BandwidthFlow).</summary>
public sealed class BandwidthFlow
{
    internal int PendingCount;

    // Guarded by the owning shaper's lock.
    internal bool Running;

    /// <summary>Reports whether a queued or running handoff still owns the flow.</summary>
    public bool Pending() => Volatile.Read(ref PendingCount) != 0;
}

/// <summary>
/// Two token buckets shared across a sandbox's NAT handoffs (Go:
/// BandwidthShaper). A null shaper passes traffic through; use the
/// extension methods for Go's nil-receiver calls.
/// </summary>
public sealed class BandwidthShaper
{
    internal readonly IBandwidthClock Clock;
    private uint _flags;
    internal readonly Lock Mu = new();
    private readonly Queue[] _queues = [new(), new()];

    /// <summary>A shaper for prevalidated rates (NewBandwidthShaper). Neither direction starts with credit.</summary>
    public BandwidthShaper(BandwidthRates rates, IBandwidthClock? clock = null)
    {
        Clock = clock ?? HostBandwidthClock.Instance;
        SetRates(rates);
    }

    private uint Flags => Volatile.Read(ref _flags);

    /// <summary>The installed rates (Rates).</summary>
    public BandwidthRates Rates()
    {
        lock (Mu)
        {
            return new BandwidthRates(_queues[0].Rate, _queues[1].Rate);
        }
    }

    /// <summary>Replaces both rates. Queued traffic uses the new rates (SetRates).</summary>
    public void SetRates(BandwidthRates rates)
    {
        lock (Mu)
        {
            if ((Flags & Bandwidth.ClosedFlag) != 0 || (rates.TXBPS == _queues[0].Rate && rates.RXBPS == _queues[1].Rate))
            {
                return;
            }
            long now = Clock.Now();
            _queues[0].SetRate(rates.TXBPS, now);
            _queues[1].SetRate(rates.RXBPS, now);
            uint flags = 0;
            if (rates.TXBPS != 0)
            {
                flags |= 1u << (int)BandwidthDirection.TX;
            }
            if (rates.RXBPS != 0)
            {
                flags |= 1u << (int)BandwidthDirection.RX;
            }
            Volatile.Write(ref _flags, flags);
        }
    }

    /// <summary>Reports whether the direction needs the shaper's handoff path, including after Close.</summary>
    internal bool EnabledCore(BandwidthDirection dir) => (Flags & (Bandwidth.ClosedFlag | (1u << (int)dir))) != 0;

    internal (int, GoError?) ShapeCore(GoContext ctx, BandwidthDirection dir, int n, Func<(int, GoError?)> write, BandwidthIdleHold?[]? holds, bool waitForSpace)
    {
        if (n < 0 || n > Bandwidth.MaxUnit)
        {
            return (0, Bandwidth.ErrUnit);
        }
        if (holds is { Length: > 0 })
        {
            BandwidthIdleHold.Change(holds, 1);
        }
        try
        {
            if (!EnabledCore(dir))
            {
                return Write(ctx, dir, n, default, write);
            }
            GoError? err = Acquire(ctx, dir, n, waitForSpace, out Reservation reservation);
            if (err is not null)
            {
                return (0, err);
            }
            return Write(ctx, dir, n, reservation, write);
        }
        finally
        {
            if (holds is { Length: > 0 })
            {
                BandwidthIdleHold.Change(holds, -1);
            }
        }
    }

    internal bool EnqueueCore(GoContext ctx, BandwidthDirection dir, BandwidthFlow? flow, int retainedBytes, int wireBytes, Func<(int, GoError?)> send, Action? release, BandwidthIdleHold?[]? holds)
    {
        if (ctx.Cause() is not null || retainedBytes < 0 || wireBytes < 0)
        {
            release?.Invoke();
            return false;
        }
        if (flow is null && !EnabledCore(dir))
        {
            return BandwidthShaperExtensions.EnqueueInline(ctx, send, release, holds);
        }
        Work w;
        lock (Mu)
        {
            Queue q = _queues[(int)dir];
            if ((Flags & Bandwidth.ClosedFlag) != 0)
            {
                Mu.Exit();
                try
                {
                    release?.Invoke();
                }
                finally
                {
                    Mu.Enter();
                }
                return false;
            }
            if (q.Rate == 0 && flow is null)
            {
                goto inline;
            }
            if (!q.Fits(retainedBytes))
            {
                goto reject;
            }
            w = new Work
            {
                N = retainedBytes,
                WireBytes = wireBytes,
                Remaining = wireBytes,
                Ctx = ctx,
                Flow = flow,
                Send = send,
                Release = release,
                Holds = holds,
            };
            if (flow is not null)
            {
                Interlocked.Increment(ref flow.PendingCount);
            }
            BandwidthIdleHold.Change(holds, 1);
            q.Append(w);
            if (ctx.CanEnd)
            {
                w.Stop = ctx.AfterFunc(() => CancelAsync(dir, w));
            }
            Wake(dir);
            return true;
        }
    inline:
        return BandwidthShaperExtensions.EnqueueInline(ctx, send, release, holds);
    reject:
        release?.Invoke();
        return false;
    }

    /// <summary>Rejects new work, cancels queued work, and stops the workers (Close).</summary>
    internal void CloseCore()
    {
        var abandoned = new List<Work>[2] { [], [] };
        var stopped = new Thread?[2];
        lock (Mu)
        {
            uint flags = Flags;
            if ((flags & Bandwidth.ClosedFlag) != 0)
            {
                return;
            }
            Volatile.Write(ref _flags, flags | Bandwidth.ClosedFlag);
            for (int dir = 0; dir < 2; dir++)
            {
                Queue q = _queues[dir];
                while (q.Head is not null)
                {
                    Work w = q.Head;
                    q.Unlink(w);
                    if (w.Ready is not null)
                    {
                        w.Err = Bandwidth.ErrClosed;
                        q.Free(w.N);
                        w.Ready.Set();
                        continue;
                    }
                    w.Stop?.Invoke();
                    abandoned[dir].Add(w);
                }
                q.SignalSpace();
                q.SignalWorker();
                stopped[dir] = q.Worker;
            }
        }
        for (int dir = 0; dir < 2; dir++)
        {
            foreach (Work w in abandoned[dir])
            {
                FinishAsync((BandwidthDirection)dir, w, false);
            }
            if (stopped[dir] is { } t && t != Thread.CurrentThread)
            {
                t.Join();
            }
        }
    }

    private GoError? Acquire(GoContext ctx, BandwidthDirection dir, int n, bool waitForSpace, out Reservation reservation)
    {
        reservation = default;
        Queue q = _queues[(int)dir];
        while (true)
        {
            GoError? cause = ctx.Cause();
            if (cause is not null)
            {
                return cause;
            }
            ManualResetEventSlim space;
            Work w;
            lock (Mu)
            {
                if ((Flags & Bandwidth.ClosedFlag) != 0)
                {
                    return Bandwidth.ErrClosed;
                }
                if (q.Rate == 0)
                {
                    return null;
                }
                if (q.FirstReady() is null)
                {
                    long wait = q.Take(n, Clock.Now(), out reservation);
                    if (wait == 0)
                    {
                        return null;
                    }
                }
                if (q.Fits(n))
                {
                    w = new Work { N = n, WireBytes = n, Remaining = n, Ready = new ManualResetEventSlim(false) };
                    q.Append(w);
                    Wake(dir);
                    goto waitReady;
                }
                if (!waitForSpace)
                {
                    return Bandwidth.ErrQueueFull;
                }
                space = q.Space ??= new ManualResetEventSlim(false);
            }
            try
            {
                space.Wait(ctx.Done);
            }
            catch (OperationCanceledException)
            {
                return ctx.Cause();
            }
            continue;
        waitReady:
            return WaitReady(ctx, dir, w, out reservation);
        }
    }

    private GoError? WaitReady(GoContext ctx, BandwidthDirection dir, Work w, out Reservation reservation)
    {
        try
        {
            w.Ready!.Wait(ctx.Done);
        }
        catch (OperationCanceledException)
        {
            if (Unlink(dir, w))
            {
                reservation = default;
                return ctx.Cause();
            }
            // If dispatch won, return the reservation so write can refund it.
            w.Ready!.Wait();
        }
        reservation = w.Reservation;
        return w.Err;
    }

    private bool Unlink(BandwidthDirection dir, Work w)
    {
        lock (Mu)
        {
            if (!w.Queued)
            {
                return false;
            }
            Queue q = _queues[(int)dir];
            q.Unlink(w);
            if (w.Ready is not null)
            {
                q.Free(w.N);
            }
            q.SignalWorker();
            return true;
        }
    }

    private void CancelAsync(BandwidthDirection dir, Work w)
    {
        if (Unlink(dir, w))
        {
            FinishAsync(dir, w, false);
        }
    }

    private void FinishAsync(BandwidthDirection dir, Work w, bool dispatched)
    {
        w.Release?.Invoke();
        BandwidthIdleHold.Change(w.Holds, -1);
        lock (Mu)
        {
            Queue q = _queues[(int)dir];
            if (w.Flow is not null)
            {
                if (dispatched)
                {
                    w.Flow.Running = false;
                    q.SignalWorker();
                }
                Interlocked.Decrement(ref w.Flow.PendingCount);
            }
            q.Free(w.N);
        }
    }

    private (int, GoError?) Write(GoContext ctx, BandwidthDirection dir, int n, Reservation reservation, Func<(int, GoError?)> send)
    {
        int written = 0;
        GoError? err = ctx.Cause();
        if (err is null)
        {
            (written, err) = send();
        }
        if (reservation.Epoch != 0 && written < n)
        {
            lock (Mu)
            {
                if ((Flags & Bandwidth.ClosedFlag) == 0)
                {
                    _queues[(int)dir].Refund(reservation, Bandwidth.Cost(n - Math.Max(0, written)), Clock.Now());
                }
            }
        }
        return (written, err);
    }

    // wake: starts the direction's worker on its first queued handoff. Mu is held.
    private void Wake(BandwidthDirection dir)
    {
        Queue q = _queues[(int)dir];
        if (q.WakeEvent is null)
        {
            q.WakeEvent = new AutoResetEvent(false);
            q.Worker = new Thread(() => Run(dir, q)) { IsBackground = true, Name = "netbe-bandwidth-" + dir };
            q.Worker.Start();
            return;
        }
        q.SignalWorker();
    }

    private void Run(BandwidthDirection dir, Queue q)
    {
        while (true)
        {
            long wait = 0;
            lock (Mu)
            {
                if ((Flags & Bandwidth.ClosedFlag) != 0)
                {
                    return;
                }
                Work? w = q.FirstReady();
                if (w is not null)
                {
                    int cost = w.Remaining;
                    if (cost > Bandwidth.MaxUnit && q.Rate != 0)
                    {
                        cost = Bandwidth.MaxUnit;
                    }
                    wait = q.Take(cost, Clock.Now(), out Reservation reservation);
                    if (wait == 0)
                    {
                        if (cost < w.Remaining)
                        {
                            w.Remaining -= cost;
                            // Other queued units can use the bucket between quanta.
                            if (w != q.Tail)
                            {
                                q.Unlink(w);
                                q.Link(w);
                            }
                            continue;
                        }
                        q.Unlink(w);
                        w.Reservation = reservation;
                        if (w.Ready is not null)
                        {
                            q.Free(w.N);
                            w.Ready.Set();
                            continue;
                        }
                        w.Stop?.Invoke();
                        if (w.Flow is not null)
                        {
                            w.Flow.Running = true;
                        }
                        int c = cost;
                        ThreadPool.UnsafeQueueUserWorkItem(_ =>
                        {
                            try
                            {
                                Write(w.Ctx!, dir, c, w.Reservation, w.Send!);
                            }
                            finally
                            {
                                FinishAsync(dir, w, true);
                            }
                        }, null);
                        continue;
                    }
                }
            }
            Clock.Wait(q.WakeEvent!, wait);
        }
    }

    internal sealed class Work
    {
        public Work? Prev;
        public Work? Next;
        public bool Queued;
        public int N;
        public int WireBytes;
        public int Remaining;
        public Reservation Reservation;
        public ManualResetEventSlim? Ready;
        public GoError? Err;
        public GoContext? Ctx;
        public BandwidthFlow? Flow;
        public Func<(int, GoError?)>? Send;
        public Action? Release;
        public BandwidthIdleHold?[]? Holds;
        public Func<bool>? Stop;
    }

    internal readonly record struct Reservation(ulong Epoch, ulong RefundUntil);

    // All queue mutations and token arithmetic run under the shaper lock.
    internal sealed class Queue
    {
        public ulong Rate;
        public ulong Credit;
        public ulong Epoch;
        public ulong AddedCredit;
        public long Last;
        public Work? Head;
        public Work? Tail;
        public int Items;
        public int Bytes;
        public ManualResetEventSlim? Space;
        public AutoResetEvent? WakeEvent;
        public Thread? Worker;

        public bool Fits(int n) => Items < Bandwidth.QueueItems && n <= Bandwidth.QueueBytes - Bytes;

        public Work? FirstReady()
        {
            for (Work? w = Head; w is not null; w = w.Next)
            {
                if (w.Flow is null || !w.Flow.Running)
                {
                    return w;
                }
            }
            return null;
        }

        public void Append(Work w)
        {
            Link(w);
            Items++;
            Bytes += w.N;
        }

        public void Link(Work w)
        {
            w.Prev = Tail;
            w.Queued = true;
            if (Tail is null)
            {
                Head = w;
            }
            else
            {
                Tail.Next = w;
            }
            Tail = w;
        }

        public void Unlink(Work w)
        {
            if (w.Prev is null)
            {
                Head = w.Next;
            }
            else
            {
                w.Prev.Next = w.Next;
            }
            if (w.Next is null)
            {
                Tail = w.Prev;
            }
            else
            {
                w.Next.Prev = w.Prev;
            }
            w.Prev = w.Next = null;
            w.Queued = false;
        }

        public void Free(int n)
        {
            Items--;
            Bytes -= n;
            SignalSpace();
        }

        public void SignalSpace()
        {
            if (Space is not null)
            {
                Space.Set();
                Space = null;
            }
        }

        public void SignalWorker() => WakeEvent?.Set();

        public void SetRate(ulong rate, long now)
        {
            if (rate == Rate)
            {
                return;
            }
            if (Rate == 0)
            {
                Epoch++; // Outstanding writes from a prior limited interval cannot refund into this one.
                AddedCredit = 0;
            }
            else
            {
                Refill(now);
            }
            if (rate == 0)
            {
                Credit = 0;
                // A later re-enable starts empty, including payments on queued packets.
                for (Work? w = Head; w is not null; w = w.Next)
                {
                    w.Remaining = w.WireBytes;
                }
                SignalSpace();
            }
            Rate = rate;
            Last = now;
            SignalWorker();
        }

        public long Take(int n, long now, out Reservation reservation)
        {
            reservation = default;
            if (Rate == 0 || n == 0)
            {
                return 0;
            }
            Refill(now);
            ulong cost = Bandwidth.Cost(n);
            if (cost > Credit)
            {
                return Bandwidth.Wait(cost - Credit, Rate);
            }
            Credit -= cost;
            ulong headroom = Bandwidth.BurstCredit - Credit;
            ulong refundUntil = AddedCredit + Math.Min(headroom, ulong.MaxValue - AddedCredit);
            reservation = new Reservation(Epoch, refundUntil);
            return 0;
        }

        public void Refund(Reservation reservation, ulong credit, long now)
        {
            if (Rate == 0 || reservation.Epoch != Epoch)
            {
                return;
            }
            Refill(now);
            // Only refund what could still fit had there been no spending since.
            if (reservation.Epoch == Epoch && reservation.RefundUntil > AddedCredit)
            {
                AddCredit(Math.Min(credit, reservation.RefundUntil - AddedCredit));
                SignalWorker();
            }
        }

        public void AddCredit(ulong credit)
        {
            Credit += credit;
            AddedCredit += credit;
            if (AddedCredit < credit)
            {
                Epoch++; // Expire outstanding refunds when the watermark wraps.
            }
        }

        public void Refill(long now)
        {
            long elapsed = now - Last;
            if (elapsed <= 0)
            {
                return;
            }
            Last = now;
            ulong remaining = Bandwidth.BurstCredit - Credit;
            // Compare before multiplying to avoid overflow after long idle intervals.
            if (remaining == 0 || elapsed >= Bandwidth.Wait(remaining, Rate))
            {
                AddCredit(remaining);
                return;
            }
            AddCredit((ulong)elapsed * Rate);
        }
    }
}

/// <summary>BandwidthShaper methods that Go also defines on a nil receiver.</summary>
public static class BandwidthShaperExtensions
{
    /// <summary>The rates of s, or zero rates for a null shaper (Rates).</summary>
    public static BandwidthRates RatesOrZero(this BandwidthShaper? s) => s is null ? default : s.Rates();

    /// <summary>Reports whether the direction needs the handoff path (Enabled).</summary>
    public static bool Enabled(this BandwidthShaper? s, BandwidthDirection dir) => s is not null && s.EnabledCore(dir);

    /// <summary>Waits for a reservation, then runs write on the caller's thread (Shape).</summary>
    public static (int N, GoError? Err) Shape(this BandwidthShaper? s, GoContext ctx, BandwidthDirection dir, int n, Func<(int, GoError?)> write, params BandwidthIdleHold?[] holds) =>
        s is null ? NilShape(ctx, write, holds) : s.ShapeCore(ctx, dir, n, write, holds, true);

    /// <summary>Waits for a whole datagram reservation; a full queue rejects it (ShapeDatagram).</summary>
    public static (int N, GoError? Err) ShapeDatagram(this BandwidthShaper? s, GoContext ctx, BandwidthDirection dir, int n, Func<(int, GoError?)> write, params BandwidthIdleHold?[] holds) =>
        s is null ? NilShape(ctx, write, holds) : s.ShapeCore(ctx, dir, n, write, holds, false);

    private static (int, GoError?) NilShape(GoContext ctx, Func<(int, GoError?)> write, BandwidthIdleHold?[]? holds)
    {
        BandwidthIdleHold.Change(holds, 1);
        try
        {
            GoError? err = ctx.Cause();
            return err is null ? write() : (0, err);
        }
        finally
        {
            BandwidthIdleHold.Change(holds, -1);
        }
    }

    /// <summary>Copies a stream in chunks so relays see live rate changes (Copy).</summary>
    public static (long N, GoError? Err) Copy(this BandwidthShaper? s, GoContext ctx, BandwidthDirection dir, Stream dst, Stream src)
    {
        byte[] buf = ArrayPool<byte>.Shared.Rent(Bandwidth.StreamChunk);
        try
        {
            long total = 0;
            while (true)
            {
                GoError? cause = ctx.Cause();
                if (cause is not null)
                {
                    return (total, cause);
                }
                int n;
                try
                {
                    n = src.Read(buf, 0, Bandwidth.StreamChunk);
                }
                catch (Exception e) when (e is IOException or ObjectDisposedException)
                {
                    return (total, new GoError(e.Message));
                }
                if (n == 0)
                {
                    return (total, null);
                }
                int count = n;
                (int written, GoError? err) = s.Shape(ctx, dir, count, () =>
                {
                    try
                    {
                        dst.Write(buf, 0, count);
                        return (count, null);
                    }
                    catch (Exception e) when (e is IOException or ObjectDisposedException)
                    {
                        return (0, new GoError(e.Message));
                    }
                });
                if (written < 0 || written > n)
                {
                    written = 0;
                }
                total += written;
                if (err is not null)
                {
                    return (total, err);
                }
                if (written != n)
                {
                    return (total, GoError.ErrShortWrite);
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    /// <summary>Admits a whole unit without waiting; release runs even on rejection (Enqueue).</summary>
    public static bool Enqueue(this BandwidthShaper? s, GoContext ctx, BandwidthDirection dir, int n, Func<(int, GoError?)> send, Action? release, params BandwidthIdleHold?[] holds) =>
        s.EnqueueOrdered(ctx, dir, null, n, send, release, holds);

    /// <summary>Enqueue, serialized within flow (EnqueueOrdered).</summary>
    public static bool EnqueueOrdered(this BandwidthShaper? s, GoContext ctx, BandwidthDirection dir, BandwidthFlow? flow, int n, Func<(int, GoError?)> send, Action? release, params BandwidthIdleHold?[] holds)
    {
        if (n > Bandwidth.MaxUnit)
        {
            release?.Invoke();
            return false;
        }
        return Enqueue(s, ctx, dir, flow, n, n, send, release, holds);
    }

    /// <summary>Bounds the queue by retainedBytes but paces by wireBytes (EnqueuePacket).</summary>
    public static bool EnqueuePacket(this BandwidthShaper? s, GoContext ctx, BandwidthDirection dir, int retainedBytes, int wireBytes, Func<(int, GoError?)> send, Action? release) =>
        Enqueue(s, ctx, dir, null, retainedBytes, wireBytes, send, release, null);

    private static bool Enqueue(BandwidthShaper? s, GoContext ctx, BandwidthDirection dir, BandwidthFlow? flow, int retained, int wire, Func<(int, GoError?)> send, Action? release, BandwidthIdleHold?[]? holds)
    {
        if (s is null)
        {
            if (ctx.Cause() is not null || retained < 0 || wire < 0)
            {
                release?.Invoke();
                return false;
            }
            return EnqueueInline(ctx, send, release, holds);
        }
        return s.EnqueueCore(ctx, dir, flow, retained, wire, send, release, holds);
    }

    internal static bool EnqueueInline(GoContext ctx, Func<(int, GoError?)> send, Action? release, BandwidthIdleHold?[]? holds)
    {
        BandwidthIdleHold.Change(holds, 1);
        if (ctx.Cause() is null)
        {
            send();
        }
        release?.Invoke();
        BandwidthIdleHold.Change(holds, -1);
        return true;
    }

    /// <summary>Rejects new work, cancels queued work, and stops the workers (Close).</summary>
    public static void Close(this BandwidthShaper? s) => s?.CloseCore();
}
