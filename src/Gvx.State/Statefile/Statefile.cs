// Port of pkg/state/statefile/statefile.go: the state file header and
// metadata framing.
//
// A state file is:
//
//   magic "gVisorSF" (8 bytes) | metadata length N (8 bytes, big endian) |
//   N bytes of JSON metadata | [HMAC-SHA256 of the above (32 bytes)] | data
//
// The metadata is a JSON object of strings. Keys that begin with "_" are
// reserved. The data is a compressio stream: compressed with flate at best
// speed when the "compression" key says "flate-best-speed", otherwise
// uncompressed. Both use 1 MiB chunks.

using System.Buffers;
using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using Gvx.Compressio;

namespace Gvx.State.Statefile;

/// <summary>An error of the statefile package, with Go's error text.</summary>
public sealed class StatefileException(string message) : IOException(message)
{
}

/// <summary>The image compression level (statefile.CompressionLevel).</summary>
public readonly record struct CompressionLevel(string Value)
{
    /// <summary>Flate in best-speed mode.</summary>
    public static readonly CompressionLevel FlateBestSpeed = new("flate-best-speed");

    /// <summary>No compression.</summary>
    public static readonly CompressionLevel None = new("none");

    /// <summary>The default level: none.</summary>
    public static readonly CompressionLevel Default = None;

    public override string ToString() => Value;

    /// <summary>Returns the level as a metadata map.</summary>
    public Dictionary<string, string> ToMetadata() => new(StringComparer.Ordinal) { [Statefile.CompressionKey] = Value };
}

/// <summary>Package functions of pkg/state/statefile.</summary>
public static class Statefile
{
    /// <summary>The chunk size of the data stream.</summary>
    internal const uint StateFileChunkSize = 1024 * 1024;

    /// <summary>The largest metadata section.</summary>
    internal const int MaxMetadataSize = 16 * 1024 * 1024;

    internal const string CompressionKey = "compression";

    private const string TimestampKey = "_timestamp";

    /// <summary>flate.BestSpeed.</summary>
    private const int FlateBestSpeed = 1;

    /// <summary>The magic bytes at the start of every state file.</summary>
    public static ReadOnlySpan<byte> MagicHeader => "gVisorSF"u8;

    /// <summary>ErrBadMagic.</summary>
    public const string ErrBadMagic = "bad magic header";

    /// <summary>ErrMetadataMissing.</summary>
    public const string ErrMetadataMissing = "missing metadata";

    /// <summary>ErrInvalidMetadataLength.</summary>
    public const string ErrInvalidMetadataLength = "metadata length invalid, maximum size is 16777216";

    /// <summary>ErrMetadataInvalid.</summary>
    public const string ErrMetadataInvalid = "metadata invalid, can't start with _";

    /// <summary>ErrInvalidFlags.</summary>
    public const string ErrInvalidFlags = "flags set is invalid";

    /// <summary>Parses a compression level; "" means the default. Throws ErrInvalidFlags otherwise.</summary>
    public static CompressionLevel CompressionLevelFromString(string val) => val switch
    {
        "flate-best-speed" => CompressionLevel.FlateBestSpeed,
        "none" => CompressionLevel.None,
        "" => CompressionLevel.Default,
        _ => throw new StatefileException(ErrInvalidFlags),
    };

    /// <summary>
    /// Returns the compression level in metadata. When the key is missing,
    /// the default level is returned and added to metadata.
    /// </summary>
    public static CompressionLevel CompressionLevelFromMetadata(IDictionary<string, string>? metadata)
    {
        if (metadata is not null && metadata.TryGetValue(CompressionKey, out string? val))
        {
            return CompressionLevelFromString(val);
        }
        if (metadata is null)
        {
            // Go writes to a nil map here and panics.
            throw new InvalidOperationException("assignment to entry in nil map");
        }
        metadata[CompressionKey] = CompressionLevel.Default.Value;
        return CompressionLevel.Default;
    }

    /// <summary>
    /// Writes the header and metadata and returns the data stream
    /// (statefile.NewWriter); dispose it to finish the file. A null
    /// metadata means an empty map. As in Go, a missing "compression" key
    /// is added to the caller's metadata. clock supplies the "_timestamp"
    /// value; it defaults to the system clock.
    /// </summary>
    public static Stream NewWriter(Stream w, ReadOnlySpan<byte> key, IDictionary<string, string>? metadata, TimeProvider? clock = null)
    {
        metadata ??= new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string k in metadata.Keys)
        {
            if (k.StartsWith('_'))
            {
                throw new StatefileException(ErrMetadataInvalid);
            }
        }

        using IncrementalHash? h = key.IsEmpty ? null : IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
        void Write(ReadOnlySpan<byte> p)
        {
            w.Write(p);
            h?.AppendData(p);
        }

        Write(MagicHeader);

        // A timestamp, for convenience only.
        metadata[TimestampKey] = GoTimeString((clock ?? TimeProvider.System).GetUtcNow());
        CompressionLevel compression;
        byte[] b;
        try
        {
            compression = CompressionLevelFromMetadata(metadata);
            b = GoJson.MarshalStringMap(metadata);
        }
        finally
        {
            metadata.Remove(TimestampKey);
        }
        if (b.Length > MaxMetadataSize)
        {
            throw new StatefileException(ErrInvalidMetadataLength);
        }
        Span<byte> len = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(len, (ulong)b.Length);
        Write(len);
        Write(b);
        if (h is not null)
        {
            Span<byte> sum = stackalloc byte[32];
            h.GetCurrentHash(sum);
            w.Write(sum);
        }

        // Best compression gains little size for much more CPU at save time.
        if (compression == CompressionLevel.FlateBestSpeed)
        {
            return new Compressio.Writer(w, key, StateFileChunkSize, FlateBestSpeed);
        }
        return new SimpleWriter(w, key, StateFileChunkSize);
    }

    /// <summary>
    /// Formats a UTC time as Go's time.Time.String: fractional seconds lose
    /// trailing zeros and are omitted when zero.
    /// </summary>
    internal static string GoTimeString(DateTimeOffset t)
    {
        DateTime u = t.UtcDateTime;
        string s = u.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
        long ns = u.Ticks % TimeSpan.TicksPerSecond * 100;
        if (ns != 0)
        {
            s += "." + ns.ToString("D9", CultureInfo.InvariantCulture).TrimEnd('0');
        }
        return s + " +0000 UTC";
    }

    /// <summary>
    /// Reads the metadata of a state file and checks its HMAC when key is
    /// not empty (statefile.Metadata). Returns null for a JSON null.
    /// </summary>
    public static Dictionary<string, string>? Metadata(Stream r, ReadOnlySpan<byte> key) => ReadMetadata(r, key);

    /// <summary>
    /// Reads the metadata without checking any HMAC (statefile.MetadataUnsafe).
    /// Do not use it on untrusted files.
    /// </summary>
    public static Dictionary<string, string>? MetadataUnsafe(Stream r) => ReadMetadata(r, default);

    /// <summary>One Read with Go's contract: zero bytes means io.EOF.</summary>
    private static int GoRead(Stream r, Span<byte> p, out bool eof)
    {
        eof = false;
        if (p.IsEmpty)
        {
            return 0;
        }
        int n = r.Read(p);
        eof = n == 0;
        return n;
    }

    /// <summary>io.ReadFull: throws "EOF" if nothing was read and "unexpected EOF" if some was.</summary>
    private static void ReadFull(Stream r, Span<byte> p, bool noEOF)
    {
        int n = 0;
        bool eof = false;
        while (n < p.Length && !eof)
        {
            n += GoRead(r, p[n..], out eof);
        }
        if (n >= p.Length)
        {
            return;
        }
        throw new StatefileException(n > 0 || noEOF ? Compressio.Compressio.ErrUnexpectedEOF : "EOF");
    }

    private static Dictionary<string, string>? ReadMetadata(Stream r, ReadOnlySpan<byte> key)
    {
        // The magic, the length, and the metadata share one buffer, so that
        // the HMAC (Go hashes them through an io.TeeReader) is one call.
        Span<byte> head = stackalloc byte[16];

        // Go makes a single Read call for the magic.
        int n = GoRead(r, head[..8], out bool eof);
        if (eof)
        {
            throw new StatefileException("EOF");
        }
        if (n != 8 || !head[..8].SequenceEqual(MagicHeader))
        {
            throw new StatefileException(ErrBadMagic);
        }

        ReadFull(r, head[8..], noEOF: false);
        ulong metadataLen = BinaryPrimitives.ReadUInt64BigEndian(head[8..]);
        if (metadataLen > MaxMetadataSize)
        {
            throw new StatefileException(ErrInvalidMetadataLength);
        }
        int total = 16 + (int)metadataLen;
        byte[] buf = ArrayPool<byte>.Shared.Rent(total);
        try
        {
            head.CopyTo(buf);
            ReadFull(r, buf.AsSpan(16, (int)metadataLen), noEOF: false);

            if (!key.IsEmpty)
            {
                // Check the hash before decoding.
                Span<byte> cur = stackalloc byte[32];
                HMACSHA256.HashData(key, buf.AsSpan(0, total), cur);
                Span<byte> sum = stackalloc byte[32];
                ReadFull(r, sum, noEOF: true);
                if (!CryptographicOperations.FixedTimeEquals(cur, sum))
                {
                    throw new CompressioException(Compressio.Compressio.ErrHashMismatch);
                }
            }

            Dictionary<string, string>? metadata = GoJson.UnmarshalStringMap(buf.AsSpan(16, (int)metadataLen), out string? jsonErr);
            if (jsonErr is not null)
            {
                throw new StatefileException(jsonErr);
            }
            return metadata;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    /// <summary>
    /// Reads the metadata and returns the data stream of a state file
    /// (statefile.NewReader). Without a "compression" key the data is read
    /// as uncompressed, and the key is added to the returned metadata.
    /// </summary>
    public static VerifiableStream NewReader(Stream r, ReadOnlySpan<byte> key, out Dictionary<string, string> metadata)
    {
        Dictionary<string, string>? m = ReadMetadata(r, key);
        CompressionLevel compression = CompressionLevelFromMetadata(m);
        metadata = m!;
        if (compression == CompressionLevel.FlateBestSpeed)
        {
            return new Compressio.Reader(r, key);
        }
        return new SimpleReader(r, key);
    }
}
