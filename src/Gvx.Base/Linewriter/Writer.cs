// Port of pkg/linewriter/linewriter.go.

namespace Gvx.Linewriter;

/// <summary>
/// Buffers written bytes and passes each complete line, without its newline,
/// to an emitter. Write may be called concurrently.
/// </summary>
public sealed class Writer
{
    private readonly Lock _mu = new();
    private readonly Action<ReadOnlySpan<byte>> _emit;
    private byte[] _buf = [];
    private int _len;

    /// <summary>
    /// Creates a Writer that emits through emitter. The emitter runs with the
    /// writer's lock held, must not reenter it, and must not keep the span.
    /// </summary>
    public Writer(Action<ReadOnlySpan<byte>> emitter) => _emit = emitter;

    /// <summary>Creates a Writer (Go <c>NewWriter</c>).</summary>
    public static Writer NewWriter(Action<ReadOnlySpan<byte>> emitter) => new(emitter);

    /// <summary>
    /// Emits each line of p, buffering any trailing partial line. Returns the
    /// number of bytes consumed, which is always p.Length, newlines included.
    /// </summary>
    public int Write(ReadOnlySpan<byte> p)
    {
        lock (_mu)
        {
            int total = 0;
            while (!p.IsEmpty)
            {
                int i = p.IndexOf((byte)'\n');
                bool emit = i >= 0;
                if (!emit)
                {
                    // No newline: buffer everything.
                    i = p.Length;
                }
                Append(p[..i]);
                total += i;
                p = p[i..];
                if (emit)
                {
                    // Skip the newline, but still count it.
                    p = p[1..];
                    total++;
                    _emit(_buf.AsSpan(0, _len));
                    _len = 0;
                }
            }
            return total;
        }
    }

    private void Append(ReadOnlySpan<byte> s)
    {
        if (_len + s.Length > _buf.Length)
        {
            Array.Resize(ref _buf, Math.Max(_len + s.Length, Math.Max(64, _buf.Length * 2)));
        }
        s.CopyTo(_buf.AsSpan(_len));
        _len += s.Length;
    }
}
