// Go strings are immutable byte sequences with no encoding. Guest names,
// paths, and xattr names may hold any bytes, so the port keeps them as bytes.
// ByteString is the owning form for dictionary keys and stored names;
// ReadOnlySpan<byte> is the borrowed form for hot paths.

using System.Text;

namespace Gvx;

/// <summary>An immutable byte string with Go string semantics (ordinal compare, byte equality).</summary>
public readonly struct ByteString : IEquatable<ByteString>, IComparable<ByteString>
{
    private readonly byte[]? _bytes;

    public static readonly ByteString Empty = default;

    /// <summary>Wraps bytes without copying. The caller must not mutate them afterwards.</summary>
    private ByteString(byte[] bytes) => _bytes = bytes;

    /// <summary>Copies span into a new ByteString.</summary>
    public ByteString(ReadOnlySpan<byte> span) => _bytes = span.IsEmpty ? null : span.ToArray();

    /// <summary>Takes ownership of bytes without copying.</summary>
    public static ByteString FromOwned(byte[] bytes) => new(bytes);

    /// <summary>Encodes s as UTF-8.</summary>
    public static ByteString FromString(string s) => s.Length == 0 ? Empty : new(Encoding.UTF8.GetBytes(s));

    public static implicit operator ReadOnlySpan<byte>(ByteString s) => s._bytes;

    public ReadOnlySpan<byte> Span => _bytes;

    public int Length => _bytes?.Length ?? 0;

    public bool IsEmpty => Length == 0;

    public byte this[int i] => _bytes![i];

    public bool Equals(ByteString other) => Span.SequenceEqual(other.Span);

    public bool Equals(ReadOnlySpan<byte> other) => Span.SequenceEqual(other);

    public override bool Equals(object? obj) => obj is ByteString o && Equals(o);

    public override int GetHashCode()
    {
        var h = new HashCode();
        h.AddBytes(Span);
        return h.ToHashCode();
    }

    /// <summary>Ordinal byte comparison, as Go compares strings.</summary>
    public int CompareTo(ByteString other) => Span.SequenceCompareTo(other.Span);

    public static bool operator ==(ByteString a, ByteString b) => a.Equals(b);

    public static bool operator !=(ByteString a, ByteString b) => !a.Equals(b);

    public static bool operator <(ByteString a, ByteString b) => a.CompareTo(b) < 0;

    public static bool operator >(ByteString a, ByteString b) => a.CompareTo(b) > 0;

    public static bool operator <=(ByteString a, ByteString b) => a.CompareTo(b) <= 0;

    public static bool operator >=(ByteString a, ByteString b) => a.CompareTo(b) >= 0;

    /// <summary>Decodes as UTF-8 for display. Invalid sequences become U+FFFD; do not round-trip.</summary>
    public override string ToString() => Encoding.UTF8.GetString(Span);
}
