// The ImageFile output interface of pkg/oci/tar2erofs.go and two implementations.

using Microsoft.Win32.SafeHandles;

namespace Gvx.Oci;

/// <summary>
/// The output of the compiler (ImageFile: io.ReaderAt and io.WriterAt). The
/// compiler writes file data blocks while the tar stream arrives, then the
/// metadata and the superblock, then reads the image back to hash it.
/// </summary>
public interface IImageFile
{
    /// <summary>Writes all of p at byte offset off, extending the file as needed.</summary>
    void WriteAt(ReadOnlySpan<byte> p, long off);

    /// <summary>Reads up to p.Length bytes at off. Returns the count, which is short only at the end of the file.</summary>
    int ReadAt(Span<byte> p, long off);
}

/// <summary>An image file backed by a file handle (os.File).</summary>
public sealed class FileImageFile(SafeFileHandle handle) : IImageFile
{
    public SafeFileHandle Handle { get; } = handle;

    public void WriteAt(ReadOnlySpan<byte> p, long off) => RandomAccess.Write(Handle, p, off);

    public int ReadAt(Span<byte> p, long off)
    {
        int total = 0;
        while (total < p.Length)
        {
            int n = RandomAccess.Read(Handle, p[total..], off + total);
            if (n == 0)
            {
                break;
            }
            total += n;
        }
        return total;
    }
}

/// <summary>
/// A growable in-memory image file. Reset keeps the buffer, so one instance
/// can take repeated compilations without new allocations.
/// </summary>
public sealed class MemoryImageFile : IImageFile
{
    private byte[] _buf;
    private long _len;

    public MemoryImageFile(int capacity = 0) => _buf = capacity > 0 ? new byte[capacity] : [];

    /// <summary>The written length: one past the highest byte written.</summary>
    public long Length => _len;

    /// <summary>The image bytes written so far.</summary>
    public ReadOnlySpan<byte> Bytes => _buf.AsSpan(0, (int)_len);

    /// <summary>Copies the image into a new array.</summary>
    public byte[] ToArray() => Bytes.ToArray();

    /// <summary>Empties the file and zeroes the used buffer for reuse.</summary>
    public void Reset()
    {
        _buf.AsSpan(0, (int)_len).Clear();
        _len = 0;
    }

    public void WriteAt(ReadOnlySpan<byte> p, long off)
    {
        long end = off + p.Length;
        if (end > _buf.Length)
        {
            long cap = Math.Max(end, Math.Min((long)_buf.Length * 2, Array.MaxLength));
            if (cap > Array.MaxLength)
            {
                throw new IOException("memory image file exceeds the maximum array length");
            }
            Array.Resize(ref _buf, (int)cap);
        }
        p.CopyTo(_buf.AsSpan((int)off));
        _len = Math.Max(_len, end);
    }

    public int ReadAt(Span<byte> p, long off)
    {
        if (off >= _len)
        {
            return 0;
        }
        int n = (int)Math.Min(p.Length, _len - off);
        _buf.AsSpan((int)off, n).CopyTo(p);
        return n;
    }
}
