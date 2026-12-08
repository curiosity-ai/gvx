// Port of pkg/timing/timing.go.
//
// Go methods on *Timeline, *Lease, and *Timer accept nil receivers and do
// nothing. The port keeps that with extension methods on nullable
// references, so `timeline.Reached("x")` works when timeline is null.
//
// Go reads time.Now. Each Timeline here reads the clock its Timer or
// OrphanTimeline call was given, which defaults to GoTime.Now.

using System.Globalization;
using System.Text;
using System.Text.Json;
using AtomicInt64 = Gvx.AtomicBitops.Int64;
using GoLog = Gvx.Log;

namespace Gvx.Timing;

/// <summary>A series of points in time with forked children (Go: timing.Timeline).</summary>
public sealed class Timeline
{
    internal string Name = "";
    internal string FullName = "";
    internal Timer? Timer;
    internal GoTime StartTime;
    internal readonly List<MidPoint> Midpoints = [];
    internal GoTime EndTime;
    internal readonly List<Timeline> Children = [];
    internal string InvalidReason = "";
    internal Func<GoTime> Clock = GoTime.Now;
}

/// <summary>A named point in time on a Timeline (Go: timing.MidPoint).</summary>
public readonly struct MidPoint(GoTime when, string name)
{
    /// <summary>When the midpoint was reached.</summary>
    public GoTime When { get; } = when;

    /// <summary>The midpoint's name.</summary>
    public string Name { get; } = name;
}

/// <summary>A reference to a Timeline that is valid until ended or transferred (Go: timing.Lease).</summary>
public sealed class Lease
{
    internal Timeline? TimelineRef;
    internal bool Valid;
}

/// <summary>A root Timeline that tracks running child Timelines (Go: timing.Timer).</summary>
public sealed class Timer
{
    internal Timeline Root = null!;
    internal AtomicInt64 RunningTimelines;
}

/// <summary>The JSON form of a Timeline and its children (Go: timing.ExportedTimeline).</summary>
public sealed class ExportedTimeline
{
    /// <summary>The timeline name (JSON "name").</summary>
    public string Name { get; set; } = "";

    /// <summary>The start time (JSON "start").</summary>
    public GoTime Start { get; set; }

    /// <summary>Midpoints in recording order (JSON "midpoints", omitted when empty).</summary>
    public ExportedMidPoint[]? MidPoints { get; set; }

    /// <summary>The end time (JSON "end").</summary>
    public GoTime End { get; set; }

    /// <summary>The children (JSON "children", omitted when empty).</summary>
    public ExportedTimeline[]? Children { get; set; }

    /// <summary>Non-empty if the timeline was invalidated (JSON "invalidReason", omitted when empty).</summary>
    public string InvalidReason { get; set; } = "";

    /// <summary>
    /// Returns when the midpoint named name was reached. Throws
    /// <see cref="InvalidOperationException"/> with Go's error text if it was not.
    /// </summary>
    public GoTime Reached(string name)
    {
        foreach (ExportedMidPoint mid in MidPoints ?? [])
        {
            if (mid.Name == name)
            {
                return mid.When;
            }
        }
        throw new InvalidOperationException($"timeline {GoFormat.Quote(Name)} did not reach midpoint {GoFormat.Quote(name)}");
    }

    /// <summary>Encodes the timeline as Go's json.Marshal does.</summary>
    public string ToJson()
    {
        var sb = new StringBuilder();
        AppendJson(sb);
        return sb.ToString();
    }

    internal void AppendJson(StringBuilder sb)
    {
        sb.Append("{\"name\":");
        GoFormat.AppendJsonString(sb, Name);
        sb.Append(",\"start\":").Append(Start.MarshalJson());
        if (MidPoints is { Length: > 0 })
        {
            sb.Append(",\"midpoints\":[");
            for (int i = 0; i < MidPoints.Length; i++)
            {
                if (i > 0)
                {
                    sb.Append(',');
                }
                sb.Append("{\"name\":");
                GoFormat.AppendJsonString(sb, MidPoints[i].Name);
                sb.Append(",\"when\":").Append(MidPoints[i].When.MarshalJson()).Append('}');
            }
            sb.Append(']');
        }
        sb.Append(",\"end\":").Append(End.MarshalJson());
        if (Children is { Length: > 0 })
        {
            sb.Append(",\"children\":[");
            for (int i = 0; i < Children.Length; i++)
            {
                if (i > 0)
                {
                    sb.Append(',');
                }
                Children[i].AppendJson(sb);
            }
            sb.Append(']');
        }
        if (InvalidReason.Length > 0)
        {
            sb.Append(",\"invalidReason\":");
            GoFormat.AppendJsonString(sb, InvalidReason);
        }
        sb.Append('}');
    }

    /// <summary>
    /// Decodes JSON as Go's json.Unmarshal does for this type: keys match
    /// case-insensitively, unknown keys and nulls are ignored.
    /// </summary>
    public static ExportedTimeline FromJson(ReadOnlySpan<byte> json)
    {
        using JsonDocument doc = JsonDocument.Parse(json.ToArray());
        var e = new ExportedTimeline();
        e.Read(doc.RootElement);
        return e;
    }

    private void Read(JsonElement obj)
    {
        if (obj.ValueKind == JsonValueKind.Null)
        {
            return;
        }
        Expect(obj, JsonValueKind.Object);
        foreach (JsonProperty p in obj.EnumerateObject())
        {
            if (p.Value.ValueKind == JsonValueKind.Null)
            {
                continue;
            }
            switch (p.Name.ToLowerInvariant())
            {
                case "name":
                    Name = ReadString(p.Value);
                    break;
                case "start":
                    Start = ReadTime(p.Value);
                    break;
                case "end":
                    End = ReadTime(p.Value);
                    break;
                case "invalidreason":
                    InvalidReason = ReadString(p.Value);
                    break;
                case "midpoints":
                    {
                        Expect(p.Value, JsonValueKind.Array);
                        var mids = new List<ExportedMidPoint>();
                        foreach (JsonElement m in p.Value.EnumerateArray())
                        {
                            var mp = new ExportedMidPoint();
                            if (m.ValueKind != JsonValueKind.Null)
                            {
                                Expect(m, JsonValueKind.Object);
                                foreach (JsonProperty q in m.EnumerateObject())
                                {
                                    if (q.Value.ValueKind == JsonValueKind.Null)
                                    {
                                        continue;
                                    }
                                    switch (q.Name.ToLowerInvariant())
                                    {
                                        case "name":
                                            mp.Name = ReadString(q.Value);
                                            break;
                                        case "when":
                                            mp.When = ReadTime(q.Value);
                                            break;
                                    }
                                }
                            }
                            mids.Add(mp);
                        }
                        MidPoints = [.. mids];
                        break;
                    }
                case "children":
                    {
                        Expect(p.Value, JsonValueKind.Array);
                        var kids = new List<ExportedTimeline>();
                        foreach (JsonElement c in p.Value.EnumerateArray())
                        {
                            var child = new ExportedTimeline();
                            child.Read(c);
                            kids.Add(child);
                        }
                        Children = [.. kids];
                        break;
                    }
            }
        }
    }

    private static void Expect(JsonElement e, JsonValueKind kind)
    {
        if (e.ValueKind != kind)
        {
            throw new JsonException($"cannot unmarshal {e.ValueKind} into {kind}");
        }
    }

    private static string ReadString(JsonElement e)
    {
        Expect(e, JsonValueKind.String);
        return e.GetString()!;
    }

    private static GoTime ReadTime(JsonElement e)
    {
        Expect(e, JsonValueKind.String);
        if (!GoTime.TryParseRfc3339(e.GetString(), out GoTime t))
        {
            throw new JsonException($"parsing time {GoFormat.Quote(e.GetRawText())} as RFC 3339");
        }
        return t;
    }
}

/// <summary>The JSON form of a MidPoint (Go: timing.ExportedMidPoint).</summary>
public struct ExportedMidPoint
{
    /// <summary>The midpoint name (JSON "name").</summary>
    public string Name { get; set; }

    /// <summary>When it was reached (JSON "when").</summary>
    public GoTime When { get; set; }
}

/// <summary>Package-level functions and nil-safe methods of pkg/timing.</summary>
public static class Timing
{
    // Go: fullTimestampFormat and microsTimestampFormat.
    private const int FullDigits = 9;
    private const int MicrosDigits = 6;

    private static string Full(GoTime t) => t.FormatClock(FullDigits);

    // ---------------------------------------------------------- Timeline

    /// <summary>Records a midpoint at the current time.</summary>
    public static void Reached(this Timeline? s, string name)
    {
        if (s is null)
        {
            return;
        }
        s.ReachedAt(name, s.Clock());
    }

    /// <summary>Records a midpoint at when.</summary>
    public static void ReachedAt(this Timeline? s, string name, GoTime when)
    {
        if (s is null)
        {
            return;
        }
        s.Midpoints.Add(new MidPoint(when, name));
        if (GoLog.IsLogging(LogLevel.Debug))
        {
            if (s.Timer is not null)
            {
                GoLog.Debugf($"Timer for {s.Timer.Root.Name}: Timeline {s.FullName} reached midpoint {name} at {Full(when)} (unix nanos: {when.UnixNano()})");
            }
            else
            {
                GoLog.Debugf($"Orphaned timeline {s.Name} reached midpoint {name} at {Full(when)} (unix nanos: {when.UnixNano()})");
            }
        }
    }

    /// <summary>Creates a child Timeline and records a "forked" midpoint.</summary>
    public static Timeline? Fork(this Timeline? s, string name)
    {
        if (s is null)
        {
            return null;
        }
        GoTime now = s.Clock();
        Timer timer = s.Timer ?? throw new InvalidOperationException("timing.Timeline.Fork called on Timeline that has no parent; must call Timer.Adopt first");
        timer.RunningTimelines.Add(1);
        var sub = new Timeline
        {
            Name = name,
            FullName = $"{s.FullName}/{name}",
            Timer = timer,
            StartTime = now,
            Clock = s.Clock,
        };
        s.Children.Add(sub);
        s.Midpoints.Add(new MidPoint(now, "forked"));
        if (GoLog.IsLogging(LogLevel.Debug))
        {
            GoLog.Debugf($"Timer for {timer.Root.Name}: Timeline {s.FullName} forked into child timeline {sub.FullName} at {Full(now)} (unix nanos: {now.UnixNano()})");
        }
        return sub;
    }

    /// <summary>Creates one child per name, all starting now, and records a "forked" midpoint.</summary>
    public static Timeline?[]? MultiFork(this Timeline? s, string[] names)
    {
        if (names.Length == 0)
        {
            return null;
        }
        if (s is null)
        {
            return new Timeline?[names.Length];
        }
        GoTime now = s.Clock();
        Timer timer = s.Timer ?? throw new InvalidOperationException("timing.Timeline.MultiFork called on Timeline that has no parent; must call Timer.Adopt first");
        timer.RunningTimelines.Add(names.Length);
        var children = new Timeline?[names.Length];
        for (int i = 0; i < names.Length; i++)
        {
            children[i] = new Timeline
            {
                Name = names[i],
                FullName = $"{s.FullName}/{names[i]}",
                Timer = timer,
                StartTime = now,
                Clock = s.Clock,
            };
        }
        s.Children.AddRange(children!);
        s.Midpoints.Add(new MidPoint(now, "forked"));
        if (GoLog.IsLogging(LogLevel.Debug))
        {
            GoLog.Debugf($"Timer for {timer.Root.Name}: Timeline {s.FullName} forked {names.Length}-way into child timelines {GoFormat.StringSlice(names)} at {Full(now)} (unix nanos: {now.UnixNano()})");
        }
        return children;
    }

    private static void Traverse(Timeline? s, Timeline? parent, Action<Timeline?, Timeline> fn)
    {
        if (s is null)
        {
            return;
        }
        fn(parent, s);
        foreach (Timeline child in s.Children)
        {
            Traverse(child, s, fn);
        }
    }

    /// <summary>Marks the Timeline as ended. Ownership moves to the Timer's owner.</summary>
    public static void End(this Timeline? s)
    {
        if (s is null)
        {
            return;
        }
        GoTime end = s.Clock();
        if (s.Timer is null)
        {
            GoLog.Debugf($"Orphaned timeline {s.Name} ended without having been adopted. This is possibly unintended.");
            return;
        }
        if (!s.EndTime.IsZero())
        {
            GoLog.Debugf($"Timer for {s.Timer.Root.Name}: Timeline {s.FullName} ended twice. This is possibly unintended.");
            return;
        }
        s.EndTime = end;
        s.Timer.RunningTimelines.Add(-1);
        if (GoLog.IsLogging(LogLevel.Debug))
        {
            GoLog.Debugf($"Timer for {s.Timer.Root.Name}: Timeline {s.FullName} ended at {Full(s.EndTime)} (unix nanos: {s.EndTime.UnixNano()})");
        }
    }

    /// <summary>Marks the Timeline as invalid.</summary>
    public static void Invalidate(this Timeline? s, string reason)
    {
        if (s is null)
        {
            return;
        }
        if (s.InvalidReason.Length != 0)
        {
            // Go dereferences s.timer here, so an orphan panics.
            GoLog.Warningf($"Timer for {s.Timer!.Root.Name}: Timeline {s.FullName} was already invalid ({s.InvalidReason}), but tried to invalidate again ({reason})");
            return;
        }
        s.InvalidReason = reason;
    }

    /// <summary>Returns a valid Lease on the Timeline.</summary>
    public static Lease? Lease(this Timeline? s) => s is null ? null : new Lease { TimelineRef = s, Valid = true };

    /// <summary>Creates a Timeline that no Timer owns yet (Go: OrphanTimeline).</summary>
    public static Timeline OrphanTimeline(string name, GoTime startTime) => OrphanTimeline(name, startTime, GoTime.Now);

    /// <summary>Like OrphanTimeline, reading the current time from clock.</summary>
    public static Timeline OrphanTimeline(string name, GoTime startTime, Func<GoTime> clock)
    {
        if (GoLog.IsLogging(LogLevel.Debug))
        {
            GoLog.Debugf($"Orphaned timeline {name} started at {Full(startTime)} (unix nanos: {startTime.UnixNano()})");
        }
        return new Timeline { Name = name, FullName = "_ORPHANED_", StartTime = startTime, Clock = clock };
    }

    // ------------------------------------------------------------- Lease

    /// <summary>Records a midpoint if the Lease is valid.</summary>
    public static void Reached(this Lease? l, string name)
    {
        if (l is null || !l.Valid)
        {
            return;
        }
        l.TimelineRef.Reached(name);
    }

    /// <summary>Forks the Timeline if the Lease is valid.</summary>
    public static Timeline? Fork(this Lease? l, string name) => l is null || !l.Valid ? null : l.TimelineRef.Fork(name);

    /// <summary>Multi-forks the Timeline if the Lease is valid.</summary>
    public static Timeline?[]? MultiFork(this Lease? l, string[] names) => l is null || !l.Valid ? null : l.TimelineRef.MultiFork(names);

    /// <summary>Ends the Timeline and invalidates the Lease, if it is valid.</summary>
    public static void End(this Lease? l)
    {
        if (l is null || !l.Valid)
        {
            return;
        }
        l.Valid = false;
        l.TimelineRef.End();
    }

    /// <summary>Invalidates the Timeline if the Lease is valid.</summary>
    public static void Invalidate(this Lease? l, string reason)
    {
        if (l is null || !l.Valid)
        {
            return;
        }
        l.TimelineRef.Invalidate(reason);
    }

    /// <summary>Invalidates the Lease and returns its Timeline. Throws if the Lease is already invalid.</summary>
    public static Timeline? Transfer(this Lease? l)
    {
        if (l is null)
        {
            return null;
        }
        if (!l.Valid)
        {
            throw new InvalidOperationException("timing.Lease.Transfer called on invalid Lease");
        }
        l.Valid = false;
        return l.TimelineRef;
    }

    // ------------------------------------------------------------- Timer

    /// <summary>Creates a Timer whose root Timeline starts at startTime (Go: New).</summary>
    public static Timer New(string name, GoTime startTime) => New(name, startTime, GoTime.Now);

    /// <summary>Like New, reading the current time from clock.</summary>
    public static Timer New(string name, GoTime startTime, Func<GoTime> clock)
    {
        GoLog.Infof($"Timer for {name}: Starting.");
        var timer = new Timer();
        timer.RunningTimelines.Store(1);
        timer.Root = new Timeline { Name = name, FullName = name, Timer = timer, StartTime = startTime, Clock = clock };
        return timer;
    }

    /// <summary>The start time of the root Timeline, or the zero time for null.</summary>
    public static GoTime StartTime(this Timer? t) => t is null ? default : t.Root.StartTime;

    /// <summary>Records a midpoint on the root Timeline.</summary>
    public static void Reached(this Timer? t, string name)
    {
        if (t is null)
        {
            return;
        }
        t.Root.Reached(name);
    }

    /// <summary>Records a midpoint at when on the root Timeline.</summary>
    public static void ReachedAt(this Timer? t, string name, GoTime when)
    {
        if (t is null)
        {
            return;
        }
        t.Root.ReachedAt(name, when);
    }

    /// <summary>Forks the root Timeline.</summary>
    public static Timeline? Fork(this Timer? t, string name) => t?.Root.Fork(name);

    /// <summary>Multi-forks the root Timeline.</summary>
    public static Timeline?[]? MultiFork(this Timer? t, string[] names)
    {
        if (names.Length == 0)
        {
            return null;
        }
        if (t is null)
        {
            return new Timeline?[names.Length];
        }
        return t.Root.MultiFork(names);
    }

    /// <summary>Adopts an orphaned Timeline as a child of the root.</summary>
    public static void Adopt(this Timer? t, Timeline? child)
    {
        if (t is null || child is null)
        {
            return;
        }
        if (child.Timer is not null)
        {
            throw new InvalidOperationException("timing.Timeline.Adopt called on Timeline that already has a parent");
        }
        if (child.EndTime.IsZero())
        {
            t.RunningTimelines.Add(1);
        }
        t.Root.Children.Add(child);
        t.Root.Midpoints.Add(new MidPoint(child.StartTime, "new orphan"));
        child.Timer = t;
        child.FullName = $"{t.Root.FullName}/{child.Name}";
        GoLog.Debugf($"Timer for {t.Root.Name}: Timeline {child.FullName} adopted.");
    }

    /// <summary>Ends the root Timeline, then waits for every Timeline to end.</summary>
    public static void End(this Timer? t)
    {
        if (t is null)
        {
            return;
        }
        long peakRunningChildren = 0;
        if (t.Root.EndTime.IsZero())
        {
            t.Root.End();
            if ((peakRunningChildren = t.RunningTimelines.Load()) > 0)
            {
                GoLog.Infof($"Timer for {t.Root.Name}: Root timeline ended, but {peakRunningChildren} child timelines are still running...");
            }
            else
            {
                GoLog.Infof($"Timer for {t.Root.Name}: Ended.");
            }
        }
        const long stillWaitingLogThresholdMs = 10_000;
        const long stillWaitingLogIntervalNs = 1_000_000_000;
        long startedWaiting = Environment.TickCount64;
        ILogger? rlLogger = null;
        for (long running = t.RunningTimelines.Load(); running != 0; running = t.RunningTimelines.Load())
        {
            if (running < 0)
            {
                throw new InvalidOperationException("timing.Timeline.End called too many times in aggregate");
            }
            peakRunningChildren = Math.Max(peakRunningChildren, running);
            Thread.Sleep(1);
            if (rlLogger is null && Environment.TickCount64 - startedWaiting > stillWaitingLogThresholdMs)
            {
                rlLogger = GoLog.BasicRateLimitedLogger(stillWaitingLogIntervalNs);
            }
            rlLogger?.Infof($"Timer for {t.Root.Name}: Still waiting for {running} child timelines to finish... (If you are not expecting this, flip `debugStrandedTimers` to debug.)");
        }
        if (peakRunningChildren > 0)
        {
            GoLog.Infof($"Timer for {t.Root.Name}: All child timelines have ended.");
        }
    }

    private static ExportedTimeline Export(Timeline s)
    {
        var e = new ExportedTimeline
        {
            Name = s.Name,
            Start = s.StartTime,
            End = s.EndTime,
            InvalidReason = s.InvalidReason,
        };
        if (s.Midpoints.Count > 0)
        {
            e.MidPoints = new ExportedMidPoint[s.Midpoints.Count];
            for (int i = 0; i < s.Midpoints.Count; i++)
            {
                e.MidPoints[i] = new ExportedMidPoint { Name = s.Midpoints[i].Name, When = s.Midpoints[i].When };
            }
        }
        if (s.Children.Count > 0)
        {
            e.Children = new ExportedTimeline[s.Children.Count];
            for (int i = 0; i < s.Children.Count; i++)
            {
                e.Children[i] = Export(s.Children[i]);
            }
        }
        return e;
    }

    /// <summary>Ends the Timer and returns its Timelines in JSON-encodable form, including invalid ones.</summary>
    public static ExportedTimeline? Export(this Timer? t)
    {
        if (t is null)
        {
            return null;
        }
        t.End();
        return Export(t.Root);
    }

    /// <summary>
    /// Reads an ExportedTimeline encoded as JSON from path. Throws the I/O
    /// exception, or <see cref="FormatException"/> "decoding timeline in &lt;path&gt;: ...".
    /// </summary>
    public static ExportedTimeline ReadExportedTimeline(string path)
    {
        byte[] data = File.ReadAllBytes(path);
        try
        {
            return ExportedTimeline.FromJson(data);
        }
        catch (JsonException ex)
        {
            throw new FormatException($"decoding timeline in {path}: {ex.Message}", ex);
        }
    }

    // --------------------------------------------------------------- Log

    private enum PointType
    {
        Start,
        Mid,
        End,
    }

    private readonly record struct Point(Timeline Timeline, PointType Type, string MidpointName);

    private readonly record struct Event(GoTime When, Point Point);

    /// <summary>
    /// Ends the Timer, then logs a table of its timing at Info level, and the
    /// raw events at Debug level.
    /// </summary>
    public static void Log(this Timer? t)
    {
        string? table = t.FormatTable(out List<Event>? events);
        if (table is null || t is null)
        {
            return;
        }
        GoLog.Infof($"{table}");
        if (GoLog.IsLogging(LogLevel.Debug))
        {
            string root = t.Root.Name;
            foreach (Event e in events!)
            {
                switch (e.Point.Type)
                {
                    case PointType.Start:
                        GoLog.Debugf($"Timer for {root}: time {e.When.UnixNano()} {Full(e.When)} start {e.Point.Timeline.FullName}");
                        break;
                    case PointType.Mid:
                        GoLog.Debugf($"Timer for {root}: time {e.When.UnixNano()} {Full(e.When)} mid {e.Point.Timeline.FullName} = {e.Point.MidpointName}");
                        break;
                    case PointType.End:
                        GoLog.Debugf($"Timer for {root}: time {e.When.UnixNano()} {Full(e.When)} end {e.Point.Timeline.FullName}");
                        break;
                }
            }
        }
    }

    private static string? FormatTable(this Timer? t, out List<Event>? events)
    {
        events = null;
        if (t is null)
        {
            return null;
        }
        t.End();
        long totalDuration = t.Root.EndTime.Sub(t.Root.StartTime);
        string FormatDuration(long d)
        {
            if (totalDuration < 1_000_000_000)
            {
                long us = d / 1000;
                if (us >= 1000)
                {
                    return $"{us / 1000} {(us % 1000).ToString("D3", CultureInfo.InvariantCulture)}µs";
                }
                return $"{us}µs";
            }
            if (totalDuration < 180_000_000_000)
            {
                return (d / 1_000_000 / 1000.0).ToString("F3", CultureInfo.InvariantCulture) + "s";
            }
            return new Gvx.Time.Duration(d - (d % 1_000_000_000)).ToString();
        }

        var flatTimelines = new List<Timeline>();
        Traverse(t.Root, null, (_, child) => flatTimelines.Add(child));
        var invalidReasons = new List<string>();
        foreach (Timeline tl in flatTimelines)
        {
            if (tl.InvalidReason.Length != 0)
            {
                invalidReasons.Add(tl.InvalidReason);
            }
        }
        if (invalidReasons.Count > 0)
        {
            GoLog.Warningf($"Timer for {t.Root.Name}: Timeline was invalidated, so not displaying timing data: {GoFormat.StringSlice(invalidReasons)}");
            return null;
        }
        var evs = new List<Event>();
        foreach (Timeline tl in flatTimelines)
        {
            evs.Add(new Event(tl.StartTime, new Point(tl, PointType.Start, "")));
            foreach (MidPoint mid in tl.Midpoints)
            {
                evs.Add(new Event(mid.When, new Point(tl, PointType.Mid, mid.Name)));
            }
            evs.Add(new Event(tl.EndTime, new Point(tl, PointType.End, "")));
        }
        GoSort.Slice(evs, static (a, b) => a.When.Before(b.When));
        events = evs;

        var dedupWhen = new List<GoTime>();
        var dedupPoints = new List<List<Point>>();
        foreach (Event e in evs)
        {
            if (dedupWhen.Count == 0 || !dedupWhen[^1].Equal(e.When))
            {
                dedupWhen.Add(e.When);
                dedupPoints.Add([e.Point]);
            }
            else
            {
                dedupPoints[^1].Add(e.Point);
            }
        }
        if (dedupWhen.Count == 0)
        {
            return null;
        }
        long largestInterval = 0;
        for (int i = 1; i < dedupWhen.Count; i++)
        {
            long interval = dedupWhen[i].Sub(dedupWhen[i - 1]);
            if (interval > largestInterval)
            {
                largestInterval = interval;
            }
        }

        var rows = new List<string>[dedupWhen.Count];
        int[] colWidths = new int[flatTimelines.Count + 3];
        var lastTimestampPerTimeline = new Dictionary<Timeline, GoTime>(ReferenceEqualityComparer.Instance);
        for (int i = 0; i < dedupWhen.Count; i++)
        {
            GoTime when = dedupWhen[i];
            var colData = new List<string>(flatTimelines.Count + 3) { when.FormatClock(MicrosDigits) };
            if (i == 0)
            {
                colData.Add("");
                colData.Add("");
            }
            else
            {
                long sincePrevious = when.Sub(dedupWhen[i - 1]);
                colData.Add("+" + FormatDuration(sincePrevious));
                colData.Add(BarChart((double)sincePrevious / (double)largestInterval, 12));
            }
            foreach (Timeline timeline in flatTimelines)
            {
                if (!lastTimestampPerTimeline.TryGetValue(timeline, out GoTime lastTimestamp))
                {
                    lastTimestamp = timeline.StartTime;
                }
                bool timelineChanged = false;
                foreach (Point p in dedupPoints[i])
                {
                    if (p.Timeline == timeline)
                    {
                        switch (p.Type)
                        {
                            case PointType.Start:
                                colData.Add($"╭─ {timeline.Name}");
                                break;
                            case PointType.Mid:
                                colData.Add($"├─ {p.MidpointName}: {FormatDuration(when.Sub(lastTimestamp))}");
                                break;
                            case PointType.End:
                                colData.Add($"╰─ END {FormatDuration(timeline.EndTime.Sub(lastTimestamp))}, total {FormatDuration(timeline.EndTime.Sub(timeline.StartTime))}");
                                break;
                        }
                        timelineChanged = true;
                        break;
                    }
                }
                if (timelineChanged)
                {
                    lastTimestampPerTimeline[timeline] = when;
                    continue;
                }
                if (when.Before(timeline.StartTime) || when.After(timeline.EndTime))
                {
                    colData.Add("");
                }
                else
                {
                    colData.Add($"│ ... {FormatDuration(when.Sub(lastTimestamp))} ...");
                }
            }
            rows[i] = colData;
        }

        // Best-effort minimization of the number of columns.
        for (bool collapsed = true; collapsed;)
        {
            collapsed = false;
            for (int col = 4; col < rows[0].Count; col++)
            {
                var ranges = new List<(int Start, int End)>();
                int rangeStart = -1;
                for (int i = 0; i < rows.Length; i++)
                {
                    bool isBlank = rows[i][col].Length == 0;
                    if (rangeStart == -1 && !isBlank)
                    {
                        rangeStart = i;
                    }
                    else if (rangeStart != -1 && isBlank)
                    {
                        ranges.Add((rangeStart, i));
                        rangeStart = -1;
                    }
                }
                if (rangeStart != -1)
                {
                    ranges.Add((rangeStart, rows.Length - 1));
                }
                int rangIndex = -1;
                for (int k = 0; k < ranges.Count; k++)
                {
                    bool allClear = true;
                    for (int i = ranges[k].Start; i <= ranges[k].End; i++)
                    {
                        if (rows[i][col - 1].Length != 0)
                        {
                            allClear = false;
                            break;
                        }
                    }
                    if (allClear)
                    {
                        rangIndex = k;
                        break;
                    }
                }
                if (rangIndex != -1)
                {
                    for (int i = ranges[rangIndex].Start; i <= ranges[rangIndex].End; i++)
                    {
                        (rows[i][col - 1], rows[i][col]) = (rows[i][col], rows[i][col - 1]);
                    }
                    collapsed = true;
                }
            }
        }

        // Trim empty columns from the right.
        int largestNonEmptyCol = rows[0].Count - 1;
        for (int col = rows[0].Count - 1; col >= 4; col--)
        {
            bool allEmpty = true;
            foreach (List<string> row in rows)
            {
                if (row[col].Length != 0)
                {
                    allEmpty = false;
                    break;
                }
            }
            if (!allEmpty)
            {
                largestNonEmptyCol = col;
                break;
            }
        }
        for (int i = 0; i < rows.Length; i++)
        {
            rows[i] = rows[i].GetRange(0, largestNonEmptyCol + 1);
        }

        // Measure column widths.
        foreach (List<string> row in rows)
        {
            for (int i = 0; i < row.Count - 1; i++)
            {
                bool restEmpty = true;
                for (int j = i + 1; j < row.Count; j++)
                {
                    if (row[j].Length != 0)
                    {
                        restEmpty = false;
                        break;
                    }
                }
                if (!restEmpty)
                {
                    colWidths[i] = Math.Max(colWidths[i], GoFormat.RuneCount(row[i]));
                }
            }
        }

        // Build the table.
        var sb = new StringBuilder();
        sb.Append("---- ").Append(t.Root.Name).Append(" timing information ----\n");
        foreach (List<string> row in rows)
        {
            for (int j = 0; j < row.Count; j++)
            {
                bool emptyRest = true;
                for (int k = j; k < row.Count; k++)
                {
                    if (row[k].Length != 0)
                    {
                        emptyRest = false;
                        break;
                    }
                }
                if (emptyRest)
                {
                    break;
                }
                string cell = row[j];
                int pad = colWidths[j] - GoFormat.RuneCount(cell);
                switch (j)
                {
                    case 0:
                        sb.Append('[');
                        sb.Append(' ', Math.Max(pad, 0));
                        sb.Append(cell).Append(']');
                        break;
                    case 1:
                        sb.Append('\t');
                        sb.Append(' ', Math.Max(pad, 0));
                        sb.Append(cell);
                        break;
                    case 2:
                        sb.Append(' ').Append(cell);
                        sb.Append(' ', Math.Max(pad, 0));
                        break;
                    default:
                        sb.Append('\t').Append(cell);
                        if (j < row.Count - 1)
                        {
                            sb.Append(' ', Math.Max(pad, 0));
                        }
                        break;
                }
            }
            sb.Append('\n');
        }
        sb.Append("---- End of ").Append(t.Root.Name).Append(" timing information ----\n");
        return sb.ToString();
    }

    /// <summary>Returns width characters drawing fraction of the width as a bar.</summary>
    internal static string BarChart(double fraction, int width)
    {
        const string chars = " ▏▎▍▌▋▊█▉";
        int numChars = chars.Length;
        int pivotIndex = GoInt(fraction * width);
        int pivotRuneIndex = Math.Max(0, Math.Min(numChars - 1, GoInt((fraction - ((double)pivotIndex / width)) * (width * numChars))));
        var runes = new char[width];
        for (int i = 0; i < width; i++)
        {
            if (i < pivotIndex)
            {
                runes[i] = chars[numChars - 1];
            }
            else if (i == pivotIndex)
            {
                runes[i] = chars[pivotRuneIndex];
            }
            else
            {
                runes[i] = chars[0];
            }
        }
        return new string(runes);
    }

    // Go's int(float64) on amd64 yields math.MinInt64 for NaN and out of
    // range values; C# saturates. Callers only pass values in [0, 108].
    private static int GoInt(double v) => double.IsNaN(v) || v >= long.MaxValue || v < long.MinValue ? int.MinValue : (int)(long)v;
}
