// Port of pkg/gomaxprocs/gomaxprocs.go.

namespace Gvx.Gomaxprocs;

/// <summary>
/// Tracks a base processor count plus temporary additions, and applies the
/// sum to the runtime (Go package <c>gomaxprocs</c>). .NET has no
/// GOMAXPROCS; <see cref="Runtime"/> models it as a stored value.
/// </summary>
public static class Gomaxprocs
{
    private static readonly Lock s_mu = new();
    private static long s_base;
    private static long s_temp;
    private static long s_runtime = Environment.ProcessorCount;

    /// <summary>
    /// The runtime setter, with the contract of Go's runtime.GOMAXPROCS: it
    /// returns the previous value and changes nothing when n &lt; 1.
    /// </summary>
    public static Func<long, long> Runtime { get; set; } = DefaultRuntime;

    private static long DefaultRuntime(long n)
    {
        if (n < 1)
        {
            return Interlocked.Read(ref s_runtime);
        }
        return Interlocked.Exchange(ref s_runtime, n);
    }

    /// <summary>Sets the base value. n must be at least 1.</summary>
    public static void SetBase(long n)
    {
        if (n < 1)
        {
            Traceback($"Invalid base GOMAXPROCS: {n}");
            return;
        }
        lock (s_mu)
        {
            long oldBase = s_base;
            s_base = n;
            UpdateRuntime(oldBase, s_temp);
        }
    }

    /// <summary>Returns the base value, or the runtime value if no base is set.</summary>
    public static long Base()
    {
        lock (s_mu)
        {
            return s_base == 0 ? Runtime(0) : s_base;
        }
    }

    /// <summary>
    /// Adds n, which may be negative, to the temporary value. The runtime
    /// changes only once a base is set.
    /// </summary>
    public static void Add(long n)
    {
        lock (s_mu)
        {
            long t = s_temp + n;
            if (t < 0)
            {
                Traceback($"gomaxprocs.Add({n}) would cause temp to become {t}");
                return;
            }
            long oldTemp = s_temp;
            s_temp = t;
            if (s_base != 0)
            {
                UpdateRuntime(s_base, oldTemp);
            }
        }
    }

    private static void UpdateRuntime(long oldBase, long oldTemp)
    {
        long n = s_base + s_temp;
        Log.Debugf($"Setting GOMAXPROCS to {n}");
        long got = Runtime(n);
        long want = oldBase + oldTemp;
        if (oldBase != 0 && got != want)
        {
            Log.Warningf($"Previous GOMAXPROCS was {got}, expected {want} = {oldBase} + {oldTemp}");
        }
    }

    /// <summary>Go log.Traceback: a warning followed by the current stack.</summary>
    private static void Traceback(string msg) => Log.Warningf($"{msg}:\n{Environment.StackTrace}");

    /// <summary>Clears the state, for tests.</summary>
    internal static void Reset()
    {
        lock (s_mu)
        {
            s_base = 0;
            s_temp = 0;
        }
    }
}
