// Port of pkg/fd/fd.go.
//
// Descriptors are host descriptors on Linux and macOS and HANDLE values on
// Windows, as in Go's windows build of internal/xsys/unix.

using System.Text;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Microsoft.Win32.SafeHandles;

namespace Gvx.Fd;

/// <summary>
/// Reads and writes a host descriptor it does not own (Go: fd.ReadWriter).
/// Methods return Errno and report the count through an out parameter.
/// </summary>
public class ReadWriter
{
    // Accessed atomically so FD.Close and FD.Release can swap it.
    private protected long _fd;

    /// <summary>Creates a ReadWriter for fd.</summary>
    public ReadWriter(long fd) => _fd = fd;

    /// <summary>The descriptor. Ownership is unchanged.</summary>
    public long FD => Volatile.Read(ref _fd);

    /// <summary>io.Reader. Returns GoErr.EOF when the host reports end of file.</summary>
    public Errno Read(Span<byte> b, out long n)
    {
        Errno err = HostIO.Read(FD, b, out long c);
        n = c < 0 ? 0 : c;
        if (n == 0 && b.Length > 0 && err == Errno.NOERRNO)
        {
            return GoErr.EOF;
        }
        return err;
    }

    /// <summary>io.ReaderAt. Returns a non-zero Errno whenever n &lt; b.Length.</summary>
    public Errno ReadAt(Span<byte> b, long off, out long n)
    {
        long c = 0;
        Errno err = Errno.NOERRNO;
        while (b.Length > 0)
        {
            err = HostIO.Pread(FD, b, off, out long m);
            if (m < 0)
            {
                m = 0;
            }
            if (m == 0 && err == Errno.NOERRNO)
            {
                n = c;
                return GoErr.EOF;
            }
            if (err != Errno.NOERRNO)
            {
                n = c;
                return err;
            }
            c += m;
            b = b[(int)m..];
            off += m;
        }
        n = c;
        return err;
    }

    /// <summary>io.Writer. Retries after EINTR and stops at any other error.</summary>
    public Errno Write(ReadOnlySpan<byte> b, out long n)
    {
        Errno err = Errno.NOERRNO;
        long remaining = b.Length;
        while (remaining > 0)
        {
            long woff = b.Length - remaining;
            err = HostIO.Write(FD, b[(int)woff..], out long w);
            if (w > 0)
            {
                remaining -= w;
            }
            else
            {
                if (err == Errno.NOERRNO)
                {
                    ThrowNoProgress(w);
                }
                if (err != Errno.EINTR)
                {
                    break;
                }
            }
        }
        n = b.Length - remaining;
        return err;
    }

    /// <summary>io.WriterAt.</summary>
    public Errno WriteAt(ReadOnlySpan<byte> b, long off, out long n)
    {
        long c = 0;
        Errno err = Errno.NOERRNO;
        while (b.Length > 0)
        {
            err = HostIO.Pwrite(FD, b, off, out long m);
            if (m < 0)
            {
                m = 0;
            }
            if (err != Errno.NOERRNO)
            {
                break;
            }
            c += m;
            b = b[(int)m..];
            off += m;
        }
        n = c;
        return err;
    }

    /// <summary>Go: String.</summary>
    public override string ToString() => $"FD: {FD}";

    private static void ThrowNoProgress(long n) =>
        throw new InvalidOperationException($"unix.Write returned {n} with no error");
}

/// <summary>
/// Owns a host descriptor (Go: fd.FD). A finalizer closes it unless Close or
/// Release ran first.
/// </summary>
public sealed class FD : ReadWriter, IDisposable
{
    private FD(long fd, bool finalize) : base(fd)
    {
        if (!finalize)
        {
            GC.SuppressFinalize(this);
        }
    }

    /// <summary>Takes ownership of fd. A negative fd yields an FD holding -1.</summary>
    public static FD New(long fd) => fd < 0 ? new FD(-1, false) : new FD(fd, true);

    ~FD()
    {
        long fd = Interlocked.Exchange(ref _fd, -1);
        if (fd >= 0)
        {
            HostIO.Close(fd);
        }
    }

    /// <summary>
    /// Duplicates the descriptor of file (Go: NewFromFile). Both must be closed.
    /// On failure the returned FD holds -1 and the Errno is set.
    /// </summary>
    public static Errno NewFromFile(SafeFileHandle file, out FD fd)
    {
        bool added = false;
        try
        {
            file.DangerousAddRef(ref added);
            Errno err = HostIO.Dup(file.DangerousGetHandle(), out long d);
            if (err != Errno.NOERRNO)
            {
                fd = new FD(-1, false);
                return err;
            }
            fd = New(d);
            return Errno.NOERRNO;
        }
        catch (ObjectDisposedException)
        {
            fd = new FD(-1, false);
            return Errno.EBADF;
        }
        finally
        {
            if (added)
            {
                file.DangerousRelease();
            }
        }
    }

    /// <summary>Calls NewFromFile on each file; on failure closes the FDs made so far.</summary>
    public static Errno NewFromFiles(IReadOnlyList<SafeFileHandle> files, out FD[]? fds)
    {
        var rv = new List<FD>(files.Count);
        foreach (SafeFileHandle f in files)
        {
            Errno err = NewFromFile(f, out FD nf);
            if (err != Errno.NOERRNO)
            {
                foreach (FD fd in rv)
                {
                    fd.Close();
                }
                fds = null;
                return err;
            }
            rv.Add(nf);
        }
        fds = [.. rv];
        return Errno.NOERRNO;
    }

    /// <summary>open(2). Flags and mode are host values.</summary>
    public static Errno Open(string path, int openmode, uint perm, out FD? fd) =>
        Open(Encoding.UTF8.GetBytes(path), openmode, perm, out fd);

    /// <summary>open(2) with a byte path.</summary>
    public static Errno Open(ReadOnlySpan<byte> path, int openmode, uint perm, out FD? fd)
    {
        fd = null;
        Errno err = HostIO.Openat(HostIO.AtFdcwd, path, openmode, perm, out long f);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = New(f);
        return Errno.NOERRNO;
    }

    /// <summary>openat(2) relative to dir.</summary>
    public static Errno OpenAt(FD dir, string path, int flags, uint mode, out FD? fd) =>
        OpenAt(dir, Encoding.UTF8.GetBytes(path), flags, mode, out fd);

    /// <summary>openat(2) with a byte path.</summary>
    public static Errno OpenAt(FD dir, ReadOnlySpan<byte> path, int flags, uint mode, out FD? fd)
    {
        fd = null;
        Errno err = HostIO.Openat(dir.FD, path, flags, mode, out long f);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = New(f);
        return Errno.NOERRNO;
    }

    /// <summary>Closes the descriptor. A second call returns EBADF.</summary>
    public Errno Close()
    {
        GC.SuppressFinalize(this);
        return HostIO.Close(Interlocked.Exchange(ref _fd, -1));
    }

    /// <summary>Same as Close, ignoring the result.</summary>
    public void Dispose() => Close();

    /// <summary>Gives up ownership and returns the descriptor.</summary>
    public long Release()
    {
        GC.SuppressFinalize(this);
        return Interlocked.Exchange(ref _fd, -1);
    }

    /// <summary>Duplicates the descriptor into a new SafeFileHandle (Go: File).</summary>
    public Errno File(out SafeFileHandle? file)
    {
        file = null;
        Errno err = HostIO.Dup(FD, out long d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        file = new SafeFileHandle((nint)d, ownsHandle: true);
        return Errno.NOERRNO;
    }

    /// <summary>Returns a SafeFileHandle that owns the descriptor (Go: ReleaseToFile).</summary>
    public SafeFileHandle ReleaseToFile() => new((nint)Release(), ownsHandle: true);

    /// <summary>Calls ReleaseToFile on each FD.</summary>
    public static SafeFileHandle[] ReleaseToFiles(IReadOnlyList<FD> fds)
    {
        var files = new SafeFileHandle[fds.Count];
        for (int i = 0; i < files.Length; i++)
        {
            files[i] = fds[i].ReleaseToFile();
        }
        return files;
    }
}

/// <summary>The unix.* calls pkg/fd makes, for every host.</summary>
internal static class HostIO
{
    public const int AtFdcwd = -100;

    private static readonly bool s_windows = OperatingSystem.IsWindows();

    public static Errno Read(long fd, Span<byte> b, out long n)
    {
        if (s_windows)
        {
            // Go: syscall.Read maps ERROR_BROKEN_PIPE to end of file.
            int e = Win32.Read((nint)fd, b, out int done);
            n = done;
            if (e == 109)
            {
                n = 0;
                return Errno.NOERRNO;
            }
            if (e != 0)
            {
                n = -1;
            }
            return HostErrno.FromWindows(e);
        }
        n = Posix.Read((int)fd, b);
        return HostErrno.FromResult(n);
    }

    public static Errno Write(long fd, ReadOnlySpan<byte> b, out long n)
    {
        if (s_windows)
        {
            int e = Win32.Write((nint)fd, b, out int done);
            n = e != 0 ? -1 : done;
            return HostErrno.FromWindows(e);
        }
        n = Posix.Write((int)fd, b);
        return HostErrno.FromResult(n);
    }

    public static Errno Pread(long fd, Span<byte> b, long off, out long n)
    {
        if (s_windows)
        {
            // Go: winPread; ERROR_HANDLE_EOF is end of file.
            if (off < 0)
            {
                n = 0;
                return Errno.EINVAL;
            }
            if (b.IsEmpty)
            {
                n = 0;
                return Errno.NOERRNO;
            }
            int e = Win32.ReadAt((nint)fd, b[..Math.Min(b.Length, 1 << 30)], off, out int done);
            n = done;
            return e == 38 ? Errno.NOERRNO : HostErrno.FromWindows(e);
        }
        n = Posix.Pread((int)fd, b, off);
        return HostErrno.FromResult(n);
    }

    public static Errno Pwrite(long fd, ReadOnlySpan<byte> b, long off, out long n)
    {
        if (s_windows)
        {
            if (off < 0)
            {
                n = 0;
                return Errno.EINVAL;
            }
            if (b.IsEmpty)
            {
                n = 0;
                return Errno.NOERRNO;
            }
            int e = Win32.WriteAt((nint)fd, b[..Math.Min(b.Length, 1 << 30)], off, out int done);
            n = done;
            return HostErrno.FromWindows(e);
        }
        n = Posix.Pwrite((int)fd, b, off);
        return HostErrno.FromResult(n);
    }

    public static Errno Close(long fd)
    {
        if (s_windows)
        {
            return HostErrno.FromWindows(Win32.Close((nint)fd));
        }
        return HostErrno.FromResult(Posix.Close((int)fd));
    }

    public static Errno Dup(long fd, out long dup)
    {
        if (s_windows)
        {
            int e = Win32.Dup((nint)fd, out nint d);
            dup = e == 0 ? d : -1;
            return HostErrno.FromWindows(e);
        }
        int r = Posix.Dup((int)fd);
        dup = r < 0 ? -1 : r;
        return HostErrno.FromResult(r);
    }

    /// <summary>openat(2). The path gets a NUL terminator; an embedded NUL is EINVAL, as in Go.</summary>
    public static Errno Openat(long dirfd, ReadOnlySpan<byte> path, int flags, uint mode, out long fd)
    {
        fd = -1;
        if (s_windows)
        {
            return Errno.ENOSYS;
        }
        if (path.Contains((byte)0))
        {
            return Errno.EINVAL;
        }
        Span<byte> buf = path.Length < 512 ? stackalloc byte[path.Length + 1] : new byte[path.Length + 1];
        path.CopyTo(buf);
        buf[^1] = 0;
        int r = dirfd == AtFdcwd ? Posix.Open(buf, flags, mode) : Posix.Openat((int)dirfd, buf, flags, mode);
        if (r >= 0)
        {
            fd = r;
        }
        return HostErrno.FromResult(r);
    }
}
