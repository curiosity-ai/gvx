// Port of runsc/checkpointgofer/gcs/errors.go, plus the ExponentialBackOff of
// github.com/cenkalti/backoff v2.2.1 that parallelwriter.go uses.
//
// Go returns error values; this port carries them as exceptions inside the
// package and converts them to Errno at the stateio boundary. An error that
// is not an errno keeps its text through GoErr.FromMessage.

using System.Net.Sockets;
using Gvx.Errors;

namespace Gvx.Runsc.Checkpointgofer.Gcs;

/// <summary>Error helpers of package gcs.</summary>
internal static class GcsErrors
{
    // HTTP status codes returned by GCS.
    internal const int StatusForbidden = 403;
    internal const int StatusNotFound = 404;
    internal const int StatusRangeNotSatisfiable = 416;
    internal const int StatusRequestTimeout = 408;
    internal const int StatusTooManyRequests = 429;
    internal const int StatusUnauthorized = 401;

    /// <summary>Go: httpCodeFromError. Wrapped errors do not count.</summary>
    internal static bool HttpCodeFromError(Exception? err, out int code)
    {
        if (err is GoogleApiException g)
        {
            code = g.Code;
            return true;
        }
        code = 0;
        return false;
    }

    internal static bool IsPermissionDeniedCode(int code) => code is StatusForbidden or StatusUnauthorized;

    internal static bool IsNotFoundCode(int code) => code == StatusNotFound;

    /// <summary>Returns err as an Errno that keeps its Go text.</summary>
    internal static Errno ToErrno(Exception err) => err switch
    {
        ContextCanceledException => GoErr.ContextCanceled,
        LinuxErrorException l => l.Errno,
        _ => GoErr.FromMessage(err.Message),
    };

    /// <summary>
    /// Go: mapGCSError. Converts a GCS error to EACCES or ENOENT, logging
    /// the GCS URI and HTTP code; other errors keep their text.
    /// </summary>
    internal static Errno MapGCSError(Exception? err, string op, string bucket, string obj)
    {
        if (err is null)
        {
            return Errno.NOERRNO;
        }
        if (HttpCodeFromError(err, out int code))
        {
            if (IsPermissionDeniedCode(code))
            {
                Log.Debugf($"gcs.{op} on gs://{bucket}/{obj} failed with permission denied (HTTP {code}): {err.Message}");
                return Errno.EACCES;
            }
            if (IsNotFoundCode(code))
            {
                Log.Debugf($"gcs.{op} on gs://{bucket}/{obj} failed: bucket or object not found (HTTP 404): {err.Message}");
                return Errno.ENOENT;
            }
            Log.Debugf($"gcs.{op} on gs://{bucket}/{obj} failed with HTTP {code}: {err.Message}");
        }
        else
        {
            Log.Debugf($"gcs.{op} on gs://{bucket}/{obj} failed: {err.Message}");
        }
        return ToErrno(err);
    }

    /// <summary>
    /// Go: shouldRetry. Like Go, every HTTP status is retried, because the
    /// range test "500 &lt;= code || code &lt;= 599" is always true.
    /// </summary>
    internal static bool ShouldRetry(Exception? err)
    {
        if (err is null)
        {
            return false;
        }
        if (HttpCodeFromError(err, out int code))
        {
            if (500 <= code || code <= 599)
            {
                return true;
            }
        }
        if (err is EndOfStreamException { Message: "unexpected EOF" })
        {
            return true;
        }
        if (err is ObjectDisposedException)
        {
            return true;
        }
        if (err is HttpRequestException or IOException)
        {
            string es = err.Message;
            foreach (string s in (string[])["connection refused", "connection reset", "broken pipe"])
            {
                if (es.Contains(s, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }
        if (err is SocketException { SocketErrorCode: SocketError.ConnectionRefused or SocketError.ConnectionReset or SocketError.Shutdown })
        {
            return true;
        }
        return ShouldRetry(err.InnerException);
    }
}

/// <summary>github.com/cenkalti/backoff v2.2.1 ExponentialBackOff with the system clock.</summary>
internal sealed class ExponentialBackOff
{
    /// <summary>backoff.Stop.</summary>
    internal const long Stop = -1;

    public long InitialInterval;
    public double RandomizationFactor;
    public double Multiplier;
    public long MaxInterval;
    public long MaxElapsedTime;

    private long _currentInterval;
    private long _startTicks;

    /// <summary>Restarts the interval and the elapsed time (Go: Reset).</summary>
    public void Reset()
    {
        _currentInterval = InitialInterval;
        _startTicks = Environment.TickCount64;
    }

    /// <summary>Returns the next pause in nanoseconds, or Stop (Go: NextBackOff).</summary>
    public long NextBackOff()
    {
        long elapsed = (Environment.TickCount64 - _startTicks) * 1_000_000;
        if (MaxElapsedTime != 0 && elapsed > MaxElapsedTime)
        {
            return Stop;
        }
        double delta = RandomizationFactor * _currentInterval;
        double min = _currentInterval - delta;
        double max = _currentInterval + delta;
        long d = (long)(min + (Random.Shared.NextDouble() * (max - min + 1)));
        if (_currentInterval >= MaxInterval / Multiplier)
        {
            _currentInterval = MaxInterval;
        }
        else
        {
            _currentInterval = (long)(_currentInterval * Multiplier);
        }
        return d;
    }
}
