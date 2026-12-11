// Port of pkg/fspath/builder.go.

namespace Gvx.Fspath;

/// <summary>
/// Builds a pathname from components given in reverse order, leaf to root
/// (Go <c>fspath.Builder</c>). Bytes accumulate at the end of the buffer and
/// grow toward its start. Builder is a mutable value type: call methods on a
/// field or local, not on a copy. Reset keeps the buffer for reuse.
/// </summary>
public struct Builder
{
    private byte[]? _buf;
    private int _start;
    private bool _needSep;

    private readonly int BufLen => _buf?.Length ?? 0;

    /// <summary>Empties the builder and keeps its buffer.</summary>
    public void Reset()
    {
        _start = BufLen;
        _needSep = false;
    }

    /// <summary>Returns the number of accumulated bytes.</summary>
    public readonly int Len() => BufLen - _start;

    private void Grow(int n)
    {
        long newLen = (long)Len() + n;
        long newCap = BufLen == 0 ? 64 : 2L * BufLen; // 64 is arbitrary
        while (newCap < newLen)
        {
            newCap *= 2;
        }
        if (newCap > Array.MaxLength)
        {
            throw new InvalidOperationException($"required length ({newLen}) causes buffer size to overflow");
        }
        var newBuf = new byte[newCap];
        int len = Len();
        _buf.AsSpan(_start).CopyTo(newBuf.AsSpan((int)newCap - len));
        _start += (int)newCap - BufLen;
        _buf = newBuf;
    }

    /// <summary>Prepends a path component, inserting a separator when needed.</summary>
    public void PrependComponent(ReadOnlySpan<byte> pc)
    {
        if (_needSep)
        {
            PrependByte((byte)'/');
        }
        PrependString(pc);
        _needSep = true;
    }

    /// <summary>Prepends str.</summary>
    public void PrependString(ReadOnlySpan<byte> str)
    {
        if (_start < str.Length)
        {
            Grow(str.Length);
        }
        _start -= str.Length;
        str.CopyTo(_buf.AsSpan(_start));
    }

    /// <summary>Prepends c.</summary>
    public void PrependByte(byte c)
    {
        if (_start < 1)
        {
            Grow(1);
        }
        _start--;
        _buf![_start] = c;
    }

    /// <summary>Appends str.</summary>
    public void AppendString(ReadOnlySpan<byte> str)
    {
        if (_start < str.Length)
        {
            Grow(str.Length);
        }
        int oldStart = _start;
        _start -= str.Length;
        Span<byte> buf = _buf;
        buf[oldStart..].CopyTo(buf[_start..]);
        str.CopyTo(buf[(buf.Length - str.Length)..]);
    }

    /// <summary>
    /// Returns the accumulated bytes, borrowed from the builder's buffer (Go
    /// <c>String</c>). The span is valid until the next mutation.
    /// </summary>
    public readonly ReadOnlySpan<byte> Bytes() => _buf.AsSpan(_start);

    /// <summary>Returns a copy of the accumulated bytes.</summary>
    public readonly ByteString ToByteString() => new(Bytes());

    public override readonly string ToString() => ToByteString().ToString();
}
