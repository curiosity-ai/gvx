// Port of pkg/rand/rng.go, pkg/rand/rand.go, and pkg/rand/rand_linux.go.
//
// Go reads host randomness through getrandom(2) behind a buffered reader. The
// port reads it through a host fill function that Gvx.Host installs
// (getrandom(2) on Linux), or else through RandomNumberGenerator, which on
// Linux initializes OpenSSL and costs milliseconds at start-up. The
// deterministic parts (native byte order, byte consumption, Int63n rejection, UUID layout) match
// Go exactly; tests/golden/rand pins them over a fixed byte stream.

using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Gvx;

/// <summary>Cryptographically secure random numbers (Go <c>pkg/rand</c>).</summary>
public static class Rand
{
    /// <summary>
    /// The default reader. Every Read fills the whole buffer from the host
    /// CSPRNG. Tests may replace it, as Go tests replace <c>rand.Reader</c>.
    /// </summary>
    public static Stream Reader
    {
        get => s_local.Value ?? s_reader;
        set => s_reader = value;
    }

    private static Stream s_reader = new HostReader();

    private static HostFillFunc? s_hostFill;

    /// <summary>Fills the whole buffer with host randomness or throws.</summary>
    public delegate void HostFillFunc(Span<byte> buffer);

    /// <summary>
    /// Sets the function the default reader fills buffers with (Go:
    /// getrandom(2) in rand_linux.go). Without one, the reader uses
    /// RandomNumberGenerator.
    /// </summary>
    public static void SetHostFill(HostFillFunc fill) => s_hostFill = fill;

    private static readonly AsyncLocal<Stream?> s_local = new();

    /// <summary>
    /// Replaces Reader for the current execution flow and the threads it
    /// starts, until the result is disposed. Tests that run in parallel use
    /// it in place of replacing Reader for the whole process.
    /// </summary>
    public static IDisposable UseLocalReader(Stream reader)
    {
        Stream? old = s_local.Value;
        s_local.Value = reader;
        return new LocalReaderScope(old);
    }

    private sealed class LocalReaderScope(Stream? old) : IDisposable
    {
        public void Dispose() => s_local.Value = old;
    }

    /// <summary>Fills b from Reader, retrying short reads (Go <c>io.ReadFull</c>). Throws on end of stream.</summary>
    public static void Read(Span<byte> b) => Reader.ReadExactly(b);

    /// <summary>Ensures the host source works. Kept for API parity; the host source needs no setup.</summary>
    public static void Init()
    {
        Span<byte> p = stackalloc byte[1];
        Read(p);
    }

    /// <summary>Returns a random version 4 UUID in Go's lowercase, hyphenated form.</summary>
    public static string UUID()
    {
        Span<byte> uuid = stackalloc byte[16];
        try
        {
            Read(uuid);
        }
        catch (Exception e) when (e is IOException)
        {
            throw new InvalidOperationException($"failed to read random bytes for UUID: {GoError(e)}", e);
        }
        return FormatUuid(uuid);
    }

    /// <summary>Sets the RFC 4122 variant and version 4 bits in uuid and formats it.</summary>
    internal static string FormatUuid(Span<byte> uuid)
    {
        uuid[8] = (byte)((uuid[8] & 0x3f) | 0x80); // RFC 4122 variant
        uuid[6] = (byte)((uuid[6] & 0x0f) | 0x40); // version 4 (random)
        string h = Convert.ToHexStringLower(uuid);
        return $"{h[..8]}-{h[8..12]}-{h[12..16]}-{h[16..20]}-{h[20..]}";
    }

    /// <summary>Analogous to math/rand.Uint32, over Reader.</summary>
    public static uint Uint32() => new RNG(Reader).Uint32();

    /// <summary>Analogous to math/rand.Int63n, over Reader.</summary>
    public static long Int63n(long n) => new RNG(Reader).Int63n(n);

    /// <summary>Analogous to math/rand.Int63, over Reader.</summary>
    public static long Int63() => new RNG(Reader).Int63();

    /// <summary>Analogous to math/rand.Uint64, over Reader.</summary>
    public static ulong Uint64() => new RNG(Reader).Uint64();

    /// <summary>Returns the Go error text for a read failure ("EOF" at end of stream).</summary>
    internal static string GoError(Exception e) => e is EndOfStreamException ? "EOF" : e.Message;

    /// <summary>
    /// Convenience functions over a cryptographically secure stream (Go
    /// <c>rand.RNG</c>). Each call issues exactly one Read, as Go does; a
    /// short read leaves the remaining bytes zero.
    /// </summary>
    public readonly struct RNG(Stream reader)
    {
        /// <summary>The source. It must be cryptographically secure.</summary>
        public Stream Reader { get; } = reader;

        /// <summary>Returns a new RNG over r (Go <c>RNGFrom</c>).</summary>
        public static RNG From(Stream r) => new(r);

        /// <summary>Analogous to math/rand.Uint16.</summary>
        public ushort Uint16()
        {
            Span<byte> data = stackalloc byte[2];
            ReadOnce(data);
            return MemoryMarshal.Read<ushort>(data);
        }

        /// <summary>Analogous to math/rand.Uint32.</summary>
        public uint Uint32()
        {
            Span<byte> data = stackalloc byte[4];
            ReadOnce(data);
            return MemoryMarshal.Read<uint>(data);
        }

        /// <summary>Analogous to math/rand.Uint64.</summary>
        public ulong Uint64()
        {
            Span<byte> data = stackalloc byte[8];
            ReadOnce(data);
            return MemoryMarshal.Read<ulong>(data);
        }

        /// <summary>Analogous to math/rand.Int63.</summary>
        public long Int63() => (long)(Uint64() & long.MaxValue);

        /// <summary>
        /// Analogous to math/rand.Int63n: a uniform value in [0, n). Rejects
        /// samples above the largest multiple of n to stay unbiased. Throws
        /// for n &lt;= 0.
        /// </summary>
        public long Int63n(long n)
        {
            if (n <= 0)
            {
                ThrowNotPositive(n);
            }
            // Fast path for powers of two.
            if ((n & (n - 1)) == 0)
            {
                return (long)Uint64() & (n - 1);
            }
            long maximum = (long)((1UL << 63) - 1 - ((1UL << 63) % (ulong)n));
            long ret = Int63();
            while (ret > maximum)
            {
                ret = Int63();
            }
            return ret % n;
        }

        // Go's RNG calls Reader.Read once and panics on any error. A Stream
        // signals end of stream by returning 0, which Go readers report as io.EOF.
        private void ReadOnce(Span<byte> data)
        {
            if (Reader.Read(data) == 0)
            {
                ThrowReadFailed();
            }
        }

        private static void ThrowNotPositive(long n) => throw new ArgumentOutOfRangeException(nameof(n), n, $"n must be positive, but got {n}");

        private static void ThrowReadFailed() => throw new IOException("Read() failed: EOF");
    }

    /// <summary>An endless read-only stream over the host CSPRNG.</summary>
    private sealed class HostReader : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(Span<byte> buffer)
        {
            if (s_hostFill is { } fill)
            {
                fill(buffer);
            }
            else
            {
                RandomNumberGenerator.Fill(buffer);
            }
            return buffer.Length;
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
