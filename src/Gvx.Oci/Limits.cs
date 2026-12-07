// Port of pkg/oci/limits.go.

namespace Gvx.Oci;

/// <summary>
/// An error of the layer compiler. The message is the Go error text. The
/// inner exception is the wrapped Go error (%w), if any.
/// </summary>
public class OciException : Exception
{
    public OciException(string message) : base(message)
    {
    }

    public OciException(string message, Exception? inner) : base(message, inner)
    {
    }

    /// <summary>errors.Is(err, ErrLimitExceeded): reports whether e or an error it wraps is a LimitException.</summary>
    public static bool IsLimitExceeded(Exception? e)
    {
        for (; e is not null; e = e.InnerException)
        {
            if (e is LimitException)
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Reports whether e or an error it wraps is a layer diff ID mismatch.</summary>
    public static bool IsDigestMismatch(Exception? e)
    {
        for (; e is not null; e = e.InnerException)
        {
            if (e is DigestMismatchException)
            {
                return true;
            }
        }
        return false;
    }
}

/// <summary>LimitError: reports which budget an input exceeded. It matches ErrLimitExceeded.</summary>
public sealed class LimitException(string what, long limit) : OciException($"oci: {what} exceeds the limit of {limit}")
{
    /// <summary>Names the budgeted quantity.</summary>
    public string What { get; } = what;

    /// <summary>The budget in bytes, or in entries for entry counts.</summary>
    public long Limit { get; } = limit;
}

/// <summary>ErrDigestMismatch ("oci: content digest mismatch") with its wrapping text.</summary>
public sealed class DigestMismatchException(string message) : OciException(message)
{
}

/// <summary>
/// Bounds the memory, disk, and network volume that untrusted image content
/// can consume. Every field must be positive.
/// </summary>
public record struct Limits
{
    /// <summary>Bounds each index, manifest, and config body.</summary>
    public long MaxJSONBytes { get; set; }

    /// <summary>Bounds one compressed layer blob.</summary>
    public long MaxBlobBytes { get; set; }

    /// <summary>Bounds the decompressed tar stream of one layer. Sparse holes count as stream bytes.</summary>
    public long MaxLayerBytes { get; set; }

    /// <summary>Bounds the decompressed tar streams of all layers of one image.</summary>
    public long MaxImageBytes { get; set; }

    /// <summary>Bounds the content of one regular file.</summary>
    public long MaxEntryBytes { get; set; }

    /// <summary>Bounds the tar entries of one layer. An implied directory counts as one entry.</summary>
    public long MaxEntries { get; set; }

    /// <summary>Bounds the number of members of an image archive.</summary>
    public long MaxArchiveEntries { get; set; }

    /// <summary>Bounds the zstd window, and so the decoder memory.</summary>
    public ulong MaxZstdWindowBytes { get; set; }

    /// <summary>How long a registry request may go without data. Zero selects the default.</summary>
    public TimeSpan RegistryIdleTimeout { get; set; }

    /// <summary>The registry idle timeout of DefaultLimits (registry.go defaultIdleTimeout).</summary>
    public static readonly TimeSpan DefaultIdleTimeout = TimeSpan.FromSeconds(60);

    /// <summary>Returns the limits that production pulls use.</summary>
    public static Limits Default()
    {
        const long mib = 1L << 20;
        const long gib = 1L << 30;
        return new Limits
        {
            MaxJSONBytes = 8 * mib,
            MaxBlobBytes = 32 * gib,
            MaxLayerBytes = 64 * gib,
            MaxImageBytes = 128 * gib,
            MaxEntryBytes = 32 * gib,
            MaxEntries = 2_000_000,
            MaxArchiveEntries = 1_000_000,
            MaxZstdWindowBytes = 128 * (ulong)mib,
            RegistryIdleTimeout = DefaultIdleTimeout,
        };
    }

    /// <summary>Throws OciException with the Go message when a field is out of range.</summary>
    internal readonly void Validate()
    {
        // Go iterates a map here, so the field it reports first is random when
        // several are invalid. The port reports the first in declaration order.
        (string, long)[] fields =
        [
            ("MaxJSONBytes", MaxJSONBytes),
            ("MaxBlobBytes", MaxBlobBytes),
            ("MaxLayerBytes", MaxLayerBytes),
            ("MaxImageBytes", MaxImageBytes),
            ("MaxEntryBytes", MaxEntryBytes),
            ("MaxEntries", MaxEntries),
            ("MaxArchiveEntries", MaxArchiveEntries),
        ];
        foreach ((string name, long v) in fields)
        {
            if (v <= 0)
            {
                throw new OciException($"oci: limit {name} must be positive, got {v}");
            }
        }
        if (MaxZstdWindowBytes == 0)
        {
            throw new OciException("oci: limit MaxZstdWindowBytes must be positive");
        }
        if (RegistryIdleTimeout < TimeSpan.Zero)
        {
            throw new OciException($"oci: limit RegistryIdleTimeout must not be negative, got {GoDuration(RegistryIdleTimeout)}");
        }
    }

    /// <summary>Formats a negative duration as Go time.Duration.String does for whole units.</summary>
    private static string GoDuration(TimeSpan d)
    {
        long ns = d.Ticks * 100;
        return ns % 1_000_000_000 == 0 ? $"{ns / 1_000_000_000}s" : $"{ns}ns";
    }
}

/// <summary>A shared byte counter that several readers draw from (byteBudget).</summary>
internal sealed class ByteBudget(string what, long limit)
{
    private readonly long _limit = limit;
    private long _remaining = limit;

    public long Remaining => Volatile.Read(ref _remaining);

    /// <summary>Draws n bytes and returns a LimitException when the budget runs out.</summary>
    public Exception? Take(long n) =>
        Interlocked.Add(ref _remaining, -n) < 0 ? new LimitException(what, _limit) : null;
}

/// <summary>
/// Reads at most limit bytes from r (boundedReader). Unlike a plain limit, it
/// fails with a LimitException when r holds more data. It also draws every
/// byte from an optional shared budget.
/// </summary>
internal sealed class BoundedReader(IGoReader r, string what, long limit, ByteBudget? shared) : IGoReader
{
    /// <summary>Bytes consumed so far, including charged sparse holes.</summary>
    public long N;

    public int Read(Span<byte> p, out Exception? err)
    {
        err = null;
        if (p.IsEmpty)
        {
            return 0;
        }
        if (N > limit)
        {
            err = new LimitException(what, limit);
            return 0;
        }
        // Request one byte beyond the limit so that an overrun is observable.
        long allowed = limit - N + 1;
        if (p.Length > allowed)
        {
            p = p[..(int)allowed];
        }
        int n = r.Read(p, out err);
        N += n;
        long over = N - limit;
        if (over > 0)
        {
            err = new LimitException(what, limit);
            return n - (int)over;
        }
        if (n > 0 && shared is not null)
        {
            Exception? takeErr = shared.Take(n);
            if (takeErr is not null)
            {
                err = takeErr;
                return 0;
            }
        }
        return n;
    }

    /// <summary>Draws n bytes that a consumer produced without a read, such as sparse holes.</summary>
    public Exception? Charge(long n)
    {
        N += n;
        if (N > limit)
        {
            return new LimitException(what, limit);
        }
        return shared?.Take(n);
    }
}
