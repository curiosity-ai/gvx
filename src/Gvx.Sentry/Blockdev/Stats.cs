// Port of pkg/sentry/blockdev/stats_xplat.go.
//
// blockdev_state_autogen.go is not ported; see docs/port/divergences.md.

using System.Diagnostics;
using System.Runtime.CompilerServices;

namespace Gvx.Sentry.Blockdev;

/// <summary>The kind of a request (Go: blockdev.Op).</summary>
public enum Op : long
{
    /// <summary>A request that reads data from the disk.</summary>
    Read,

    /// <summary>A request that writes data to the disk.</summary>
    Write,

    /// <summary>A request that releases a range of the disk.</summary>
    Discard,

    /// <summary>A request that makes the earlier writes durable.</summary>
    Flush,
}

/// <summary>Returns a monotonic time in nanoseconds. Only differences have a meaning (Go: blockdev.Clock).</summary>
public delegate long Clock();

/// <summary>Package-level declarations of pkg/sentry/blockdev.</summary>
public static partial class Blockdev
{
    /// <summary>The size of the sector in all counters. Linux counts sectors of 512 bytes.</summary>
    public const long SectorSize = 512;

    /// <summary>The number of counters in a Snapshot, as Linux 5.5 and later print.</summary>
    public const int NumFields = 17;

    internal const int NumOps = 4;

    internal const ulong NsPerMilli = 1_000_000;

    private static readonly long s_processStart = Stopwatch.GetTimestamp();

    /// <summary>The monotonic clock of the process, in nanoseconds since the first use of the package.</summary>
    public static readonly Clock MonotonicClock = Monotonic;

    private static long Monotonic()
    {
        long elapsed = Stopwatch.GetTimestamp() - s_processStart;
        if (Stopwatch.Frequency == 1_000_000_000)
        {
            return elapsed;
        }
        return (long)((Int128)elapsed * 1_000_000_000 / Stopwatch.Frequency);
    }
}

/// <summary>A request between Begin and End (Go: blockdev.Request).</summary>
public readonly struct Request
{
    internal readonly long Start;

    internal Request(long start) => Start = start;
}

/// <summary>
/// The counters of a disk at one time, in the units of /proc/diskstats (Go:
/// blockdev.Snapshot). Comments give the fields of iostats.rst.
/// </summary>
public record struct Snapshot
{
    /// <summary>Fields 1 to 4.</summary>
    public ulong ReadsCompleted, ReadsMerged, SectorsRead, ReadMillis;

    /// <summary>Fields 5 to 8.</summary>
    public ulong WritesCompleted, WritesMerged, SectorsWritten, WriteMillis;

    /// <summary>Field 9.</summary>
    public ulong InFlight;

    /// <summary>Field 10: the time in which the disk had a request.</summary>
    public ulong IOMillis;

    /// <summary>Field 11: the time of each request, added up.</summary>
    public ulong WeightedMillis;

    /// <summary>Fields 12 to 15.</summary>
    public ulong DiscardsCompleted, DiscardsMerged, SectorsDiscarded, DiscardMillis;

    /// <summary>Fields 16 and 17.</summary>
    public ulong FlushesCompleted, FlushMillis;

    /// <summary>Writes the counters into dst in the order of the Linux statistics files.</summary>
    public readonly void Fields(Span<ulong> dst)
    {
        dst = dst[..Blockdev.NumFields];
        dst[0] = ReadsCompleted;
        dst[1] = ReadsMerged;
        dst[2] = SectorsRead;
        dst[3] = ReadMillis;
        dst[4] = WritesCompleted;
        dst[5] = WritesMerged;
        dst[6] = SectorsWritten;
        dst[7] = WriteMillis;
        dst[8] = InFlight;
        dst[9] = IOMillis;
        dst[10] = WeightedMillis;
        dst[11] = DiscardsCompleted;
        dst[12] = DiscardsMerged;
        dst[13] = SectorsDiscarded;
        dst[14] = DiscardMillis;
        dst[15] = FlushesCompleted;
        dst[16] = FlushMillis;
    }

    /// <summary>Returns the counters in the order of the Linux statistics files (fields 1 to 17).</summary>
    public readonly ulong[] Fields()
    {
        ulong[] f = new ulong[Blockdev.NumFields];
        Fields(f);
        return f;
    }
}

/// <summary>
/// The counters of one disk (Go: blockdev.Stats). All methods are safe for
/// concurrent use and take no lock: each counter is an atomic word.
/// </summary>
public sealed partial class Stats
{
    private struct OpCounters
    {
        public ulong Completed;
        public ulong Sectors;

        // The total time of the requests, in nanoseconds.
        public ulong Ticks;
    }

    private Clock _clock;
    private readonly OpCounters[] _ops = new OpCounters[Blockdev.NumOps];
    private long _inFlight;
    private ulong _ioTicks;
    private ulong _weighted;

    // The time of the latest update of _ioTicks and _weighted, in
    // milliseconds of the clock.
    private long _last;

    // The owning Device once Registry.TryAdd registers it.
    private Device? _dev;

    private Stats(Clock clock) => _clock = clock;

    /// <summary>Returns counters that read time from clock. A null clock selects the process clock.</summary>
    public static Stats NewStats(Clock? clock) => new(clock ?? Blockdev.MonotonicClock);

    internal Device? Dev
    {
        get => Volatile.Read(ref _dev);
        set => Volatile.Write(ref _dev, value);
    }

    /// <summary>Forwards a per-task I/O event on the owning disk to its registry's accountant.</summary>
    public void AccountIO(IContext? ctx, Op op, ulong bytes, ulong ios)
    {
        if (ctx is null || (bytes == 0 && ios == 0))
        {
            return;
        }
        Dev?.AccountIO(ctx, op, bytes, ios);
    }

    /// <summary>Binds clock as the time source and rebases the tick stamp. Null selects the process clock.</summary>
    public void SetClock(Clock? clock)
    {
        clock ??= Blockdev.MonotonicClock;
        _clock = clock;
        Interlocked.Exchange(ref _last, clock() / (long)Blockdev.NsPerMilli);
    }

    // update adds the time since the last update to _ioTicks and _weighted,
    // as update_io_ticks of Linux does. The thread that moves the stamp
    // forward owns the interval before it.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void Update(long now)
    {
        long tick = now / (long)Blockdev.NsPerMilli;
        while (true)
        {
            long stamp = Volatile.Read(ref _last);
            if (tick <= stamp)
            {
                return;
            }
            if (Interlocked.CompareExchange(ref _last, tick, stamp) != stamp)
            {
                continue;
            }
            long n = Volatile.Read(ref _inFlight);
            if (n > 0)
            {
                ulong dt = (ulong)(tick - stamp) * Blockdev.NsPerMilli;
                Interlocked.Add(ref _ioTicks, dt);
                Interlocked.Add(ref _weighted, dt * (ulong)n);
            }
            return;
        }
    }

    /// <summary>Starts a request. Call End with the result when the host call returns.</summary>
    public Request Begin()
    {
        long now = _clock();
        Update(now);
        Interlocked.Increment(ref _inFlight);
        return new Request(now);
    }

    /// <summary>
    /// Completes the request r of the kind op, which moved n bytes. Sectors
    /// round up; a Flush moves no sectors. Failed requests count too.
    /// </summary>
    public void End(Op op, Request r, long n)
    {
        long now = _clock();
        Update(now);
        Interlocked.Decrement(ref _inFlight);
        ref OpCounters c = ref _ops[(int)op];
        Interlocked.Increment(ref c.Completed);
        if (op != Op.Flush && n > 0)
        {
            Interlocked.Add(ref c.Sectors, (ulong)((n + Blockdev.SectorSize - 1) / Blockdev.SectorSize));
        }
        long dt = now - r.Start;
        if (dt > 0)
        {
            Interlocked.Add(ref c.Ticks, (ulong)dt);
        }
    }

    /// <summary>Counts one completed request of the kind op that moved n bytes and took no measurable time.</summary>
    public void Add(Op op, long n)
    {
        ref OpCounters c = ref _ops[(int)op];
        Interlocked.Increment(ref c.Completed);
        if (op != Op.Flush && n > 0)
        {
            Interlocked.Add(ref c.Sectors, (ulong)((n + Blockdev.SectorSize - 1) / Blockdev.SectorSize));
        }
    }

    /// <summary>Returns the counters. Merged counts are always 0.</summary>
    public Snapshot Snapshot()
    {
        Update(_clock());
        ref OpCounters r = ref _ops[(int)Op.Read];
        ref OpCounters w = ref _ops[(int)Op.Write];
        ref OpCounters d = ref _ops[(int)Op.Discard];
        ref OpCounters f = ref _ops[(int)Op.Flush];
        return new Snapshot
        {
            ReadsCompleted = Volatile.Read(ref r.Completed),
            SectorsRead = Volatile.Read(ref r.Sectors),
            ReadMillis = Volatile.Read(ref r.Ticks) / Blockdev.NsPerMilli,
            WritesCompleted = Volatile.Read(ref w.Completed),
            SectorsWritten = Volatile.Read(ref w.Sectors),
            WriteMillis = Volatile.Read(ref w.Ticks) / Blockdev.NsPerMilli,
            InFlight = (ulong)Math.Max(Volatile.Read(ref _inFlight), 0),
            IOMillis = Volatile.Read(ref _ioTicks) / Blockdev.NsPerMilli,
            WeightedMillis = Volatile.Read(ref _weighted) / Blockdev.NsPerMilli,
            DiscardsCompleted = Volatile.Read(ref d.Completed),
            SectorsDiscarded = Volatile.Read(ref d.Sectors),
            DiscardMillis = Volatile.Read(ref d.Ticks) / Blockdev.NsPerMilli,
            FlushesCompleted = Volatile.Read(ref f.Completed),
            FlushMillis = Volatile.Read(ref f.Ticks) / Blockdev.NsPerMilli,
        };
    }
}
