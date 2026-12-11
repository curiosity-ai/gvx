// Port of pkg/log/rate_limited.go and the parts of golang.org/x/time/rate
// it uses (a limiter with burst 1 and Allow).

using System.Diagnostics;

namespace Gvx;

/// <summary>
/// Token bucket with Go's x/time/rate arithmetic for Allow (Go: rate.Limiter).
/// Times are nanoseconds on any monotonic clock.
/// </summary>
public sealed class RateLimiter
{
    private readonly Lock _mu = new();
    private double _limit;
    private bool _inf;
    private int _burst;
    private double _tokens;
    private long _last;
    private bool _hasLast;

    /// <summary>Allows one event per every nanoseconds; every &lt;= 0 allows all (Go: rate.Every).</summary>
    public RateLimiter(long everyNs, int burst)
    {
        _inf = everyNs <= 0;
        _limit = _inf ? double.PositiveInfinity : 1 / Seconds(everyNs);
        _burst = burst;
    }

    private RateLimiter(double limit, int burst)
    {
        // Go's rate.Inf is math.MaxFloat64, not +Inf.
        _inf = limit == double.MaxValue;
        _limit = limit;
        _burst = burst;
        _tokens = burst;
    }

    /// <summary>Allows limit events per second with the given burst (Go: rate.NewLimiter).</summary>
    public static RateLimiter FromLimit(double limit, int burst) => new(limit, burst);

    /// <summary>Go: time.Duration.Seconds.</summary>
    private static double Seconds(long d)
    {
        long sec = d / 1_000_000_000;
        long nsec = d % 1_000_000_000;
        return sec + nsec / 1e9;
    }

    /// <summary>Allows one event now.</summary>
    public bool Allow() => AllowAt(NowNs());

    internal static long NowNs() => (long)(Stopwatch.GetTimestamp() * (1e9 / Stopwatch.Frequency));

    /// <summary>The maximum overall event rate (Go: Limiter.Limit).</summary>
    public double Limit
    {
        get
        {
            lock (_mu)
            {
                return _limit;
            }
        }
    }

    /// <summary>The maximum burst size (Go: Limiter.Burst).</summary>
    public int Burst
    {
        get
        {
            lock (_mu)
            {
                return _burst;
            }
        }
    }

    /// <summary>Go: Limiter.SetLimitAt.</summary>
    public void SetLimitAt(long t, double newLimit)
    {
        lock (_mu)
        {
            _tokens = Advance(t);
            _last = t;
            _hasLast = true;
            _limit = newLimit;
            _inf = newLimit == double.MaxValue;
        }
    }

    /// <summary>Go: Limiter.SetBurstAt.</summary>
    public void SetBurstAt(long t, int newBurst)
    {
        lock (_mu)
        {
            _tokens = Advance(t);
            _last = t;
            _hasLast = true;
            _burst = newBurst;
        }
    }

    // Go: Limiter.advance. Go starts from the zero time, so the first elapsed
    // time saturates.
    private double Advance(long t)
    {
        long elapsed;
        if (!_hasLast)
        {
            elapsed = long.MaxValue;
        }
        else
        {
            long last = t < _last ? t : _last;
            elapsed = t - last;
        }
        double tokens = _tokens + (_limit <= 0 ? 0 : Seconds(elapsed) * _limit);
        if (tokens > _burst)
        {
            tokens = _burst;
        }
        return tokens;
    }

    /// <summary>Go: Limiter.AllowN(t, 1).</summary>
    public bool AllowAt(long t)
    {
        lock (_mu)
        {
            if (_inf)
            {
                return true;
            }
            double tokens = Advance(t) - 1;
            long wait = 0;
            if (tokens < 0)
            {
                double d = _limit <= 0 ? double.PositiveInfinity : -tokens / _limit * 1e9;
                wait = d > long.MaxValue ? long.MaxValue : (long)d;
            }
            bool ok = 1 <= _burst && wait <= 0;
            if (ok)
            {
                _last = t;
                _hasLast = true;
                _tokens = tokens;
            }
            return ok;
        }
    }
}

/// <summary>Drops messages beyond one per interval (Go: log.rateLimitedLogger).</summary>
public sealed class RateLimitedLogger(ILogger logger, long everyNs) : ILogger
{
    private readonly RateLimiter _limit = new(everyNs, 1);

    public bool IsLogging(LogLevel level) => logger.IsLogging(level);

    /// <summary>Consumes a token first, then asks the wrapped logger, as Go does.</summary>
    public bool ShouldEmit(LogLevel level) => _limit.Allow() && logger.ShouldEmit(level);

    public void Emit(LogLevel level, string message, string? file, int line) => logger.Emit(level, message, file, line);
}

public static partial class Log
{
    /// <summary>Go: log.BasicRateLimitedLogger.</summary>
    public static ILogger BasicRateLimitedLogger(long everyNs) => new RateLimitedLogger(Current, everyNs);

    /// <summary>Go: log.RateLimitedLogger.</summary>
    public static ILogger RateLimited(ILogger logger, long everyNs) => new RateLimitedLogger(logger, everyNs);
}
