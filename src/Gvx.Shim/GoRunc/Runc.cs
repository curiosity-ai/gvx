// The subset of github.com/containerd/go-runc v1.1.0 that
// pkg/shim/v1/runsccmd uses: the process monitor (monitor.go), the IO and
// console interfaces (io.go, console.go), the container and event records
// (container.go, events.go), and ParsePSOutput (utils.go, runc.go).

using System.Threading.Channels;
using Gvx.Runsc;
using Gvx.Specs;

namespace Gvx.Shim.GoRunc;

/// <summary>The exit of a process (Go: runc.Exit).</summary>
public readonly record struct Exit(Gvx.Time.GoTime Timestamp, long Pid, long Status);

/// <summary>Starts and waits for commands (Go: runc.ProcessMonitor, without StartLocked).</summary>
public interface IProcessMonitor
{
    /// <summary>Starts cmd; the channel receives its exit once. Throws on a start failure.</summary>
    ChannelReader<Exit> Start(ExecCommand cmd);

    /// <summary>Waits for the exit that Start announced and returns its status.</summary>
    long Wait(ExecCommand cmd, ChannelReader<Exit> ec);
}

/// <summary>
/// The default monitor (Go: runc.Monitor): a background waiter reaps the
/// process and reports its exit status, 255 when Wait fails for another
/// reason, or -1 for a signaled process.
/// </summary>
public sealed class DefaultMonitor : IProcessMonitor
{
    public static readonly DefaultMonitor Instance = new();

    public ChannelReader<Exit> Start(ExecCommand cmd)
    {
        cmd.Start();
        var ch = Channel.CreateBounded<Exit>(1);
        var t = new Thread(() =>
        {
            ExecWaitResult r;
            int ws;
            try
            {
                r = cmd.Wait(out ws);
            }
            catch (RunscException)
            {
                // Go: a Wait error other than an exit error gives 255.
                r = ExecWaitResult.Other;
                ws = 0;
            }
            long status = r switch
            {
                ExecWaitResult.Ok => 0,
                ExecWaitResult.ExitError => ExecCommand.ExitStatus(ws),
                _ => 255,
            };
            ch.Writer.TryWrite(new Exit(Gvx.Time.GoTime.Now(), cmd.Pid, status));
            ch.Writer.Complete();
        })
        {
            IsBackground = true,
            Name = "runc-monitor",
        };
        t.Start();
        return ch.Reader;
    }

    public long Wait(ExecCommand cmd, ChannelReader<Exit> ec)
    {
        // Go: e := <-ec; a closed channel yields the zero Exit.
        while (true)
        {
            if (ec.TryRead(out Exit e))
            {
                return e.Status;
            }
            if (!ec.WaitToReadAsync().AsTask().GetAwaiter().GetResult())
            {
                return 0;
            }
        }
    }
}

/// <summary>The standard streams of a runc process (Go: runc.IO).</summary>
public interface IIO : IDisposable
{
    Stream? Stdin();

    Stream? Stdout();

    Stream? Stderr();

    /// <summary>Attaches the streams to cmd.</summary>
    void Set(ExecCommand cmd);
}

/// <summary>Closes the child's ends after start (Go: runc.StartCloser). Throws on failure.</summary>
public interface IStartCloser
{
    void CloseAfterStart();
}

/// <summary>A socket that receives the pty master (Go: runc.ConsoleSocket).</summary>
public interface IConsoleSocket
{
    string Path();
}

/// <summary>Go: runc.Format.</summary>
public static class Format
{
    public const string JSON = "json";
    public const string Text = "text";
}

/// <summary>Go: runc.Container.</summary>
[GoName("runc.Container")]
public sealed class Container : GoStruct
{
    [Json("id")] public string ID = "";
    [Json("pid"), GoType("int")] public long Pid;
    [Json("status")] public string Status = "";
    [Json("bundle")] public string Bundle = "";
    [Json("rootfs")] public string Rootfs = "";
    [Json("created")] public Gvx.Time.GoTime Created;
    [Json("annotations")] public Dictionary<string, string>? Annotations;
}

/// <summary>Go: runc.Event. Err is not encoded.</summary>
[GoName("runc.Event")]
public sealed class Event : GoStruct
{
    [Json("type")] public string Type = "";
    [Json("id")] public string ID = "";
    [Json("data", true)] public Stats? Stats;

    /// <summary>A read error when the event could not be decoded (Go: Err, json:"-").</summary>
    public string? Err;
}

/// <summary>Go: runc.Stats.</summary>
[GoName("runc.Stats")]
public sealed class Stats : GoStruct
{
    [Json("cpu")] public Cpu Cpu = new();
    [Json("memory")] public Memory Memory = new();
    [Json("pids")] public Pids Pids = new();
    [Json("blkio")] public Blkio Blkio = new();
    [Json("hugetlb")] public Dictionary<string, Hugetlb>? Hugetlb;
}

[GoName("runc.Hugetlb")]
public sealed class Hugetlb : GoStruct
{
    [Json("usage", true)] public ulong Usage;
    [Json("max", true)] public ulong Max;
    [Json("failcnt")] public ulong Failcnt;
}

[GoName("runc.BlkioEntry")]
public sealed class BlkioEntry : GoStruct
{
    [Json("major", true)] public ulong Major;
    [Json("minor", true)] public ulong Minor;
    [Json("op", true)] public string Op = "";
    [Json("value", true)] public ulong Value;
}

[GoName("runc.Blkio")]
public sealed class Blkio : GoStruct
{
    [Json("ioServiceBytesRecursive", true)] public List<BlkioEntry>? IoServiceBytesRecursive;
    [Json("ioServicedRecursive", true)] public List<BlkioEntry>? IoServicedRecursive;
    [Json("ioQueueRecursive", true)] public List<BlkioEntry>? IoQueuedRecursive;
    [Json("ioServiceTimeRecursive", true)] public List<BlkioEntry>? IoServiceTimeRecursive;
    [Json("ioWaitTimeRecursive", true)] public List<BlkioEntry>? IoWaitTimeRecursive;
    [Json("ioMergedRecursive", true)] public List<BlkioEntry>? IoMergedRecursive;
    [Json("ioTimeRecursive", true)] public List<BlkioEntry>? IoTimeRecursive;
    [Json("sectorsRecursive", true)] public List<BlkioEntry>? SectorsRecursive;
}

[GoName("runc.Pids")]
public sealed class Pids : GoStruct
{
    [Json("current", true)] public ulong Current;
    [Json("limit", true)] public ulong Limit;
}

[GoName("runc.Throttling")]
public sealed class Throttling : GoStruct
{
    [Json("periods", true)] public ulong Periods;
    [Json("throttledPeriods", true)] public ulong ThrottledPeriods;
    [Json("throttledTime", true)] public ulong ThrottledTime;
}

[GoName("runc.CpuUsage")]
public sealed class CpuUsage : GoStruct
{
    [Json("total", true)] public ulong Total;
    [Json("percpu", true)] public List<ulong>? Percpu;
    [Json("kernel")] public ulong Kernel;
    [Json("user")] public ulong User;
}

[GoName("runc.Cpu")]
public sealed class Cpu : GoStruct
{
    [Json("usage", true)] public CpuUsage Usage = new();
    [Json("throttling", true)] public Throttling Throttling = new();
}

[GoName("runc.MemoryEntry")]
public sealed class MemoryEntry : GoStruct
{
    [Json("limit")] public ulong Limit;
    [Json("usage", true)] public ulong Usage;
    [Json("max", true)] public ulong Max;
    [Json("failcnt")] public ulong Failcnt;
}

[GoName("runc.Memory")]
public sealed class Memory : GoStruct
{
    [Json("cache", true)] public ulong Cache;
    [Json("usage", true)] public MemoryEntry Usage = new();
    [Json("swap", true)] public MemoryEntry Swap = new();
    [Json("kernel", true)] public MemoryEntry Kernel = new();
    [Json("kernelTCP", true)] public MemoryEntry KernelTCP = new();
    [Json("raw", true)] public Dictionary<string, ulong>? Raw;
}

/// <summary>Go: runc.TopResults.</summary>
public sealed class TopResults
{
    /// <summary>One row per process, with one value per header.</summary>
    public List<List<string>>? Processes;

    /// <summary>The column names.</summary>
    public List<string>? Headers;
}

/// <summary>Package-level functions of go-runc.</summary>
public static class Runc
{
    static Runc()
    {
        SpecJson.RegisterCollection(static () => new List<ulong>());
        SpecJson.RegisterCollection(static () => new List<BlkioEntry>());
        SpecJson.RegisterCollection(static () => new Dictionary<string, Hugetlb>(StringComparer.Ordinal));
        SpecJson.RegisterCollection(static () => new Dictionary<string, ulong>(StringComparer.Ordinal));
    }

    /// <summary>Registers the collection types of the records with the spec codec; runs once.</summary>
    public static void RegisterTypes()
    {
    }

    /// <summary>
    /// Parses ps output into a TopResults (Go: runc.ParsePSOutput). As in Go,
    /// output without a PID column, or a row with fewer fields than headers,
    /// throws IndexOutOfRangeException or ArgumentOutOfRangeException.
    /// </summary>
    public static TopResults ParsePSOutput(ReadOnlySpan<byte> output)
    {
        var top = new TopResults();
        int nl = output.IndexOf((byte)'\n');
        ReadOnlySpan<byte> first = nl < 0 ? output : output[..nl];
        List<string> headers = [];
        Span<Range> spans = stackalloc Range[64];
        Span<char> scratch = stackalloc char[256];
        int nh = Fields(first, ref spans);
        for (int i = 0; i < nh; i++)
        {
            headers.Add(Str(first[spans[i]]));
        }
        top.Headers = headers;
        int pidIndex = -1;
        for (int i = 0; i < headers.Count; i++)
        {
            if (headers[i] == "PID")
            {
                pidIndex = i;
            }
        }
        ReadOnlySpan<byte> rest = nl < 0 ? [] : output[(nl + 1)..];
        bool more = nl >= 0;
        while (more)
        {
            nl = rest.IndexOf((byte)'\n');
            ReadOnlySpan<byte> line = nl < 0 ? rest : rest[..nl];
            more = nl >= 0;
            rest = more ? rest[(nl + 1)..] : [];
            if (line.IsEmpty)
            {
                continue;
            }
            int nf = Fields(line, ref spans);
            if (pidIndex < 0 || pidIndex >= nf)
            {
                throw new IndexOutOfRangeException();
            }
            if (line[spans[pidIndex]] is [(byte)'-'])
            {
                continue;
            }
            int n = headers.Count - 1;
            if (n < 0 || n > nf)
            {
                throw new IndexOutOfRangeException();
            }
            var process = new List<string>(n + 1);
            for (int i = 0; i < n; i++)
            {
                process.Add(Str(line[spans[i]]));
            }
            // Go: strings.Join(fields[n:], " ").
            int len = nf > n ? nf - n - 1 : 0;
            for (int i = n; i < nf; i++)
            {
                len += spans[i].GetOffsetAndLength(line.Length).Length;
            }
            string tail = "";
            if (len != 0)
            {
                char[]? rented = len > 256 ? System.Buffers.ArrayPool<char>.Shared.Rent(len) : null;
                Span<char> dst = rented is null ? scratch : rented;
                int at = 0;
                for (int i = n; i < nf; i++)
                {
                    if (i > n)
                    {
                        dst[at++] = ' ';
                    }
                    at += System.Text.Encoding.UTF8.GetChars(line[spans[i]], dst[at..]);
                }
                tail = new string(dst[..at]);
                if (rented is not null)
                {
                    System.Buffers.ArrayPool<char>.Shared.Return(rented);
                }
            }
            process.Add(tail);
            (top.Processes ??= []).Add(process);
        }
        return top;
    }

    private static string Str(ReadOnlySpan<byte> b) => System.Text.Encoding.UTF8.GetString(b);

    // Go: fieldsASCII, strings.Fields over ASCII white space only. Grows
    // spans when a line has more fields than it holds.
    private static int Fields(ReadOnlySpan<byte> s, ref Span<Range> spans)
    {
        int n = 0;
        int start = -1;
        for (int i = 0; i <= s.Length; i++)
        {
            bool sep = i == s.Length || s[i] is (byte)'\t' or (byte)'\n' or (byte)'\f' or (byte)'\r' or (byte)' ';
            if (sep)
            {
                if (start >= 0)
                {
                    if (n == spans.Length)
                    {
                        var bigger = new Range[spans.Length * 2];
                        spans.CopyTo(bigger);
                        spans = bigger;
                    }
                    spans[n++] = start..i;
                    start = -1;
                }
            }
            else if (start < 0)
            {
                start = i;
            }
        }
        return n;
    }
}
