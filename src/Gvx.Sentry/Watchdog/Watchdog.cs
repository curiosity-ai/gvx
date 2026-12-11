// Port of pkg/sentry/watchdog/watchdog.go: detects tasks stuck in the
// sentry and a Start that never comes.
//
// Go reports offenders in map order; the port reports them by thread ID,
// one of Go's possible orders. .NET cannot dump the stacks of other
// threads, so stack dumps hold the current thread only (Log.Stacks).

using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Gvx.Sentry.Kernel;
using Duration = Gvx.Time.Duration;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KtimeTime = Gvx.Sentry.Ktime.Time;
using MetricPkg = Gvx.Metric.Metric;
using Task = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry;

/// <summary>
/// Monitors a kernel for stuck tasks (Go watchdog.Watchdog). A task stuck in
/// the sentry for longer than TaskTimeout triggers TaskTimeoutAction.
/// </summary>
public sealed partial class Watchdog
{
    /// <summary>What happens when the watchdog fires (Go Action).</summary>
    public enum Action
    {
        /// <summary>Logs a warning with a stack dump.</summary>
        LogWarning,

        /// <summary>Logs the stacks, emits metrics, and panics.</summary>
        Panic,
    }

    /// <summary>Configures the watchdog (Go Opts).</summary>
    public struct Opts
    {
        /// <summary>The time a task may stay in the sentry, in ns. 0 disables the watchdog.</summary>
        public long TaskTimeout;

        /// <summary>What happens when a task times out.</summary>
        public Action TaskTimeoutAction;

        /// <summary>The time Start may take to be called, in ns. 0 disables the check.</summary>
        public long StartupTimeout;

        /// <summary>What happens when Start is late.</summary>
        public Action StartupTimeoutAction;
    }

    /// <summary>The default options (Go DefaultOpts).</summary>
    public static readonly Opts DefaultOpts = new()
    {
        TaskTimeout = 3 * 60 * Duration.SecondNs,
        TaskTimeoutAction = Action.LogWarning,
        StartupTimeout = 30 * Duration.SecondNs,
        StartupTimeoutAction = Action.LogWarning,
    };

    // A sleep longer than this is a descheduled watchdog; the interval is
    // discounted (Go descheduleThreshold).
    private const long DescheduleThreshold = Duration.SecondNs;

    // The least time between stack dumps of the same stuck tasks (Go
    // stackDumpSameTaskPeriod).
    internal static long StackDumpSameTaskPeriod = 60 * Duration.SecondNs;

    private const int MaxStuckGoroutineSectionBytes = 64 * 1024;

    /// <summary>The options. Immutable.</summary>
    public readonly Opts Options;

    // How often the loop runs.
    private readonly long _period;

    private readonly KernelT _k;

    private readonly ManualResetEvent _stop = new(false);
    private readonly ManualResetEvent _done = new(false);

    // Tasks found stuck in the last turn.
    private Dictionary<Task, Offender> _offenders = new(ReferenceEqualityComparer.Instance);

    // When stacks were last dumped, from Environment.TickCount64.
    private long? _lastStackDump;

    private KtimeTime _lastRun;

    private readonly System.Threading.Lock _mu = new();
    private bool _running;
    private bool _startCalled;

    private sealed class Offender(KtimeTime lastUpdateTime)
    {
        public readonly KtimeTime LastUpdateTime = lastUpdateTime;
    }

    private Watchdog(KernelT k, Opts opts)
    {
        _k = k;
        Options = opts;
        _period = opts.TaskTimeout / 4;
    }

    /// <summary>Creates a watchdog (Go New). It checks the startup timeout at once.</summary>
    public static Watchdog New(KernelT k, Opts opts)
    {
        var w = new Watchdog(k, opts);
        if (opts.StartupTimeout > 0)
        {
            Log.Infof($"Watchdog waiting {new Duration(opts.StartupTimeout)} for startup");
            new Thread(w.WaitForStart) { IsBackground = true, Name = "watchdog startup" }.Start();
        }
        return w;
    }

    /// <summary>Parses an action name (Go Action.Set).</summary>
    public static Action ParseAction(string v) => v switch
    {
        "log" or "logwarning" => Action.LogWarning,
        "panic" => Action.Panic,
        _ => throw new FormatException($"invalid watchdog action {GoText.Quote(v)}"),
    };

    /// <summary>Formats an action as Go does (Go Action.String).</summary>
    public static string ActionString(Action a) => a switch
    {
        Action.LogWarning => "logWarning",
        Action.Panic => "panic",
        _ => throw new InvalidOperationException($"Invalid watchdog action: {(int)a}"),
    };

    /// <summary>Starts the watchdog (Go Start).</summary>
    public void Start()
    {
        lock (_mu)
        {
            _startCalled = true;
            if (_running)
            {
                return;
            }
            if (Options.TaskTimeout == 0)
            {
                Log.Infof($"Watchdog task timeout disabled");
                return;
            }
            _lastRun = _k.CPUClockNow();
            Log.Infof($"Starting watchdog, period: {new Duration(_period)}, timeout: {new Duration(Options.TaskTimeout)}, action: {ActionString(Options.TaskTimeoutAction)}");
            _stop.Reset();
            _done.Reset();
            new Thread(Loop) { IsBackground = true, Name = "watchdog" }.Start();
            _running = true;
        }
    }

    /// <summary>Stops the watchdog (Go Stop).</summary>
    public void Stop()
    {
        if (Options.TaskTimeout == 0)
        {
            return;
        }
        lock (_mu)
        {
            if (!_running)
            {
                return;
            }
            Log.Infof($"Stopping watchdog");
            _stop.Set();
            _done.WaitOne();
            _running = false;
            Log.Infof($"Watchdog stopped");
        }
    }

    // Reports a Start that does not come within StartupTimeout (Go waitForStart).
    private void WaitForStart()
    {
        Thread.Sleep(TimeSpan.FromTicks(Options.StartupTimeout / 100));
        lock (_mu)
        {
            if (_startCalled)
            {
                return;
            }
            MetricPkg.WeirdnessMetric.Increment(MetricPkg.WeirdnessTypeWatchdogStuckStartup);
            var buf = new StringBuilder();
            buf.Append(CultureInfo.InvariantCulture, $"Watchdog.Start() not called within {new Duration(Options.StartupTimeout)}");
            DoAction(Options.StartupTimeoutAction, false, null, buf);
        }
    }

    // Waits for task activity, then runs a turn each period (Go loop).
    private void Loop()
    {
        while (true)
        {
            if (!_k.WaitForTaskActivity(_stop))
            {
                _done.Set();
                return;
            }
            if (_stop.WaitOne(TimeSpan.FromTicks(_period / 100)))
            {
                _done.Set();
                return;
            }
            RunTurn();
        }
    }

    // Looks for stuck tasks (Go runTurn).
    private void RunTurn()
    {
        // Listing tasks takes the TaskSet lock, which a stuck task may hold.
        List<Task>? tasks = null;
        var list = System.Threading.Tasks.Task.Run(() => tasks = _k.TaskSet()!.Root.TasksList());
        if (!list.Wait(TimeSpan.FromTicks(Options.TaskTimeout / 100)))
        {
            ReportStuckWatchdog();
            list.Wait();
        }

        var newOffenders = new Dictionary<Task, Offender>(ReferenceEqualityComparer.Instance);
        bool newTaskFound = false;
        KtimeTime now = _k.CPUClockNow();

        // A watchdog descheduled for long, as when the machine sleeps, does
        // not count that time.
        long discount = 0;
        if (now.Sub(_lastRun.Add(_period)) > DescheduleThreshold)
        {
            discount = now.Sub(_lastRun);
        }
        _lastRun = now;

        Log.Debugf($"Watchdog starting loop, tasks: {tasks!.Count}, discount: {new Duration(discount)}");
        foreach (var t in tasks!)
        {
            var (tstate, lastUpdateTime) = t.TaskGoroutineStateTime();
            if (tstate == TaskGoroutineState.TaskGoroutineRunningSys)
            {
                long elapsed = now.Sub(lastUpdateTime) - discount;
                if (elapsed > Options.TaskTimeout)
                {
                    if (!_offenders.TryGetValue(t, out var tc))
                    {
                        tc = new Offender(lastUpdateTime);
                        MetricPkg.WeirdnessMetric.Increment(MetricPkg.WeirdnessTypeWatchdogStuckTasks);
                        newTaskFound = true;
                    }
                    newOffenders[t] = tc;
                }
            }
        }
        if (newOffenders.Count > 0)
        {
            Report(newOffenders, newTaskFound, now);
        }
        _offenders = newOffenders;
    }

    // Reports the offenders (Go report).
    private void Report(Dictionary<Task, Offender> offenders, bool newTaskFound, KtimeTime now)
    {
        var root = _k.TaskSet()!.Root;
        var buf = new StringBuilder();
        buf.Append(CultureInfo.InvariantCulture, $"Sentry detected {offenders.Count} stuck task(s):\n");
        var stuckTasks = new HashSet<long>();
        var sorted = offenders.ToList();
        sorted.Sort((a, b) => root.IDOfTask(a.Key).Value.CompareTo(root.IDOfTask(b.Key).Value));
        foreach (var (t, o) in sorted)
        {
            var tid = root.IDOfTask(t);
            buf.Append(CultureInfo.InvariantCulture, $"\tTask tid: {tid.Value} (goroutine {t.GoroutineID()}), entered RunSys state {new Duration(now.Sub(o.LastUpdateTime))} ago.\n");
            stuckTasks.Add(t.GoroutineID());
        }
        buf.Append("Search for 'goroutine <id>' in the stack dump to find the offending goroutine(s)");
        DoAction(Options.TaskTimeoutAction, newTaskFound, stuckTasks, buf);
    }

    // Go reportStuckWatchdog.
    private void ReportStuckWatchdog()
    {
        var buf = new StringBuilder("Watchdog goroutine is stuck");
        DoAction(Options.TaskTimeoutAction, false, null, buf);
    }

    // Takes the action (Go doAction). Without forceStack, stacks are dumped
    // at most once per StackDumpSameTaskPeriod.
    private void DoAction(Action action, bool forceStack, HashSet<long>? stuckTasks, StringBuilder msg)
    {
        switch (action)
        {
            case Action.LogWarning:
                if (!forceStack && _lastStackDump is { } last && (Environment.TickCount64 - last) * 1_000_000 < StackDumpSameTaskPeriod)
                {
                    msg.Append("\n...[stack dump skipped]...");
                    Log.Warningf($"{msg}");
                    return;
                }
                Log.TracebackAll(msg.ToString());
                _lastStackDump = Environment.TickCount64;
                break;
            case Action.Panic:
                // The stuck goroutines go at the end, where log tails show them.
                TracebackAllWithStuckSuffix(stuckTasks, msg.ToString());
                // Emit metrics before the panic, to see them in the log.
                MetricPkg.EmitMetricUpdateWithTimeout(Duration.SecondNs);
                throw new InvalidOperationException($"{msg}\nStack for running G's are skipped while panicking.");
            default:
                throw new InvalidOperationException($"Unknown watchdog action {(int)action}");
        }
    }

    // Go tracebackAllWithStuckSuffix.
    private static void TracebackAllWithStuckSuffix(HashSet<long>? stuckTasks, string msg)
    {
        string stacks = Log.Stacks(true);
        const string stuckHeader = "***** BEGIN STUCK GOROUTINES (there may be more, read the preceding full dump) *****";
        string stuckStacks = StuckGoroutineStacks(stacks, stuckTasks);
        const string stuckFooter = "***** END STUCK GOROUTINES *****\n";
        Log.Warningf($"{msg}\n{stacks}\n\n{stuckHeader}\n{stuckStacks}\n{stuckFooter}");
    }

    [GeneratedRegex(@"^[\t\n\f\r ]*goroutine[\t\n\f\r ](\d+).*[\t\n\f\r ]\[(.*)\]:", RegexOptions.CultureInvariant)]
    private static partial Regex AnyHdrRegex();

    [GeneratedRegex(@"semacquire|sync\.(RW)?Mutex\.R?Lock", RegexOptions.CultureInvariant)]
    private static partial Regex StuckStateRegex();

    /// <summary>
    /// Returns the stacks of stuck goroutines: those in stuckTasks, and those
    /// waiting on a semaphore or mutex, up to 64 KiB (Go stuckGoroutineStacks).
    /// </summary>
    internal static string StuckGoroutineStacks(string stacks, HashSet<long>? stuckTasks)
    {
        var result = new StringBuilder();
        bool inStuckStack = false;
        result.Append('\n');
        int pos = 0;
        while (pos < stacks.Length)
        {
            int lineEnd = stacks.IndexOf('\n', pos);
            string line;
            if (lineEnd == -1)
            {
                line = stacks[pos..];
                pos = stacks.Length;
            }
            else
            {
                line = stacks[pos..lineEnd];
                pos = lineEnd + 1;
            }
            var match = AnyHdrRegex().Match(line);
            if (match.Success)
            {
                bool isStuckHdr = false;
                if (long.TryParse(match.Groups[1].ValueSpan, NumberStyles.None, CultureInfo.InvariantCulture, out long goroutineID) &&
                    stuckTasks is not null && stuckTasks.Contains(goroutineID))
                {
                    isStuckHdr = true;
                }
                isStuckHdr = isStuckHdr || StuckStateRegex().IsMatch(match.Groups[2].Value);
                inStuckStack = isStuckHdr;
            }
            if (inStuckStack)
            {
                if (Encoding.UTF8.GetByteCount(result.ToString()) >= MaxStuckGoroutineSectionBytes)
                {
                    result.Append(CultureInfo.InvariantCulture, $"... stuck section truncated, hit the limit of {MaxStuckGoroutineSectionBytes} bytes\n");
                    break;
                }
                result.Append(line).Append('\n');
            }
        }
        return result.ToString();
    }
}
