// The *os.File sink that runsc/cmd/sentry/sentrycmd/boot.go hands to
// metric.StartProfilingMetrics for --profiling-metrics-fd.

using Gvx.Errors;
using Gvx.Interop;
using Gvx.Metric;

namespace Gvx.Runsc.Cmd.Sentry.Sentrycmd;

/// <summary>
/// A profiling metrics sink over a file descriptor, with os.File's write,
/// truncate, and close semantics (Go: *os.File as ProfilingMetricsWriter).
/// </summary>
internal sealed class FdProfilingMetricsWriter(int fd) : IProfilingMetricsWriter
{
    // Go: os.NewFile(fd, "metrics file").
    private const string Name = "metrics file";
    private int _fd = fd;

    public void Write(ReadOnlySpan<byte> s)
    {
        // os.File.Write retries short writes and EINTR; the profiling writer
        // ignores its error.
        while (!s.IsEmpty && _fd >= 0)
        {
            long n = Posix.Write(_fd, s);
            if (n == -(long)Errno.EINTR)
            {
                continue;
            }
            if (n <= 0)
            {
                return;
            }
            s = s[(int)n..];
        }
    }

    public void WriteString(string s) => Write(System.Text.Encoding.UTF8.GetBytes(s));

    public GoError? Truncate(long size)
    {
        if (_fd < 0)
        {
            return new GoError($"truncate {Name}: file already closed");
        }
        int r = Posix.Ftruncate(_fd, size);
        return r < 0 ? new GoError($"truncate {Name}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}") : null;
    }

    public GoError? Close()
    {
        if (_fd < 0)
        {
            return new GoError($"close {Name}: file already closed");
        }
        int r = Posix.Close(_fd);
        _fd = -1;
        return r < 0 ? new GoError($"close {Name}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}") : null;
    }
}
