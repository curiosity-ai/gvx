// Port of pkg/oci/compress.go.

namespace Gvx.Oci;

/// <summary>The encoding of a layer or archive stream.</summary>
internal enum Compression
{
    None,
    Gzip,
    Zstd,
    XZ,
    Bzip2,
}

internal static class Decompress
{
    /// <summary>The number of leading bytes that Detect needs.</summary>
    public const int MagicPeekLen = 10;

    /// <summary>
    /// detectCompression: classifies a stream by its leading bytes. A zstd
    /// stream can begin with a skippable frame (magic 0x184D2A5?).
    /// </summary>
    public static Compression Detect(ReadOnlySpan<byte> head)
    {
        if (head.StartsWith((ReadOnlySpan<byte>)[0x1f, 0x8b]))
        {
            return Compression.Gzip;
        }
        if (head.StartsWith((ReadOnlySpan<byte>)[0x28, 0xb5, 0x2f, 0xfd]))
        {
            return Compression.Zstd;
        }
        if (head.Length >= 4 && (head[0] & 0xf0) == 0x50 && head[1] == 0x2a && head[2] == 0x4d && head[3] == 0x18)
        {
            return Compression.Zstd;
        }
        if (head.StartsWith((ReadOnlySpan<byte>)[0xfd, (byte)'7', (byte)'z', (byte)'X', (byte)'Z', 0x00]))
        {
            return Compression.XZ;
        }
        if (head.Length >= 10 && head.StartsWith("BZh"u8) && head[3] >= '1' && head[3] <= '9' &&
            head.Slice(4, 6).SequenceEqual((ReadOnlySpan<byte>)[0x31, 0x41, 0x59, 0x26, 0x53, 0x59]))
        {
            return Compression.Bzip2;
        }
        return Compression.None;
    }

    /// <summary>
    /// openDecompressed: returns a reader of the uncompressed bytes of src.
    /// Throws OciException with the Go message on failure. Disposing the
    /// result releases the decoder but never closes src.
    /// </summary>
    public static IGoReader Open(Stream src, in Limits lim, out IDisposable? owned) =>
        Open(new StreamGoReader(src), lim, out owned);

    /// <summary>openDecompressed over a Go reader.</summary>
    public static IGoReader Open(IGoReader src, in Limits lim, out IDisposable? owned)
    {
        owned = null;
        var br = new BufReader(src, 64 << 10);
        ReadOnlySpan<byte> head = br.Peek(MagicPeekLen, out Exception? err);
        if (err is not null && !ReferenceEquals(err, GoIO.EOF))
        {
            throw new OciException("oci: read stream header: " + err.Message, err);
        }
        switch (Detect(head))
        {
            case Compression.Gzip:
                {
                    var gz = GzipReader.Open(br, out err);
                    if (err is not null)
                    {
                        throw new OciException("oci: open gzip stream: " + err.Message, err);
                    }
                    return gz;
                }
            case Compression.Zstd:
                {
                    var z = new ZstdReader(br, lim.MaxZstdWindowBytes);
                    owned = z;
                    return z;
                }
            case Compression.XZ:
                throw new OciException("oci: xz-compressed layers are not supported");
            case Compression.Bzip2:
                throw new OciException("oci: bzip2-compressed layers are not supported");
            default:
                return br;
        }
    }
}
