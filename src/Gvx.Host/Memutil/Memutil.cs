// Port of pkg/memutil: memfd_linux_unsafe.go, memutil_unsafe.go, mmap.go,
// memfd_exec_verify_xplat.go, memfd_exec_verify_other_xplat.go, and the
// CreateMemFD functions of memutil_darwin.go and memutil_windows.go.
//
// Arena.cs ports arena_registry_xplat.go, the arena functions of the macOS
// and Windows builds, and the Windows MapFile.

using System.Security.Cryptography;
using System.Text;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;

namespace Gvx.Memutil;

/// <summary>A host mapping returned by MapSlice (Go: a []byte over mmap memory).</summary>
public readonly struct HostSlice(nint address, ulong length)
{
    /// <summary>The first byte of the mapping.</summary>
    public nint Address { get; } = address;

    /// <summary>The mapping size in bytes.</summary>
    public ulong Length { get; } = length;

    /// <summary>A span over the mapping. Throws when it exceeds 2 GiB.</summary>
    public Span<byte> Span => Posix.SpanAt(Address, checked((int)Length));

    /// <summary>A span over [off, off+n) of the mapping.</summary>
    public Span<byte> Slice(ulong off, int n)
    {
        if (off > Length || (ulong)n > Length - off)
        {
            throw new ArgumentOutOfRangeException(nameof(off));
        }
        return Posix.SpanAt(Address + (nint)off, n);
    }
}

/// <summary>An error from pkg/memutil that Go reports with fmt.Errorf.</summary>
public sealed partial class MemutilException(string message, Errno errno) : IOException(message)
{
    /// <summary>The wrapped errno, if any.</summary>
    public Errno Errno { get; } = errno;
}

/// <summary>Shared memory file helpers (Go: package memutil).</summary>
public static partial class Memutil
{
    /// <summary>
    /// Creates a memfd and returns its descriptor. macOS creates an unlinked
    /// temporary file; Windows a delete-on-close temporary file (a HANDLE).
    /// Throws <see cref="MemutilException"/> where Go returns a formatted error.
    /// </summary>
    public static Errno CreateMemFD(string name, long flags, out long fd)
    {
        if (OperatingSystem.IsWindows())
        {
            fd = CreateWindows(name);
            return Errno.NOERRNO;
        }
        if (OperatingSystem.IsMacOS())
        {
            fd = CreateDarwin(name);
            return Errno.NOERRNO;
        }
        fd = -1;
        byte[] utf8 = Encoding.UTF8.GetBytes(name);
        if (utf8.AsSpan().Contains((byte)0))
        {
            return Errno.EINVAL;
        }
        Span<byte> buf = utf8.Length < 512 ? stackalloc byte[utf8.Length + 1] : new byte[utf8.Length + 1];
        utf8.CopyTo(buf);
        buf[^1] = 0;
        int r = Posix.MemfdCreate(buf, (uint)flags);
        if (r < 0)
        {
            Errno e = HostErrno.FromResult(r);
            if (e == Errno.ENOSYS)
            {
                throw new MemutilException("memfd_create(2) is not implemented. Check that you have Linux 3.17 or higher", e);
            }
            return e;
        }
        fd = r;
        return Errno.NOERRNO;
    }

    private static long CreateDarwin(string name)
    {
        const int oRdwr = 0x2, oCreat = 0x200, oExcl = 0x800, oCloexec = 0x1000000;
        for (int attempt = 0; ; attempt++)
        {
            string path = Path.Combine(Path.GetTempPath(), $"gvx-memfd-{name}-{RandomNumberGenerator.GetHexString(10, true)}");
            byte[] p = Encoding.UTF8.GetBytes(path + "\0");
            int r = Posix.Open(p, oRdwr | oCreat | oExcl | oCloexec, 0x180);
            if (r >= 0)
            {
                File.Delete(path);
                return r;
            }
            Errno e = HostErrno.FromResult(r);
            if (e != Errno.EEXIST || attempt >= 10000)
            {
                throw new MemutilException($"create temp memfd {name}: {e}", e);
            }
        }
    }

    private static long CreateWindows(string name)
    {
        var safe = new StringBuilder(name.Length);
        foreach (char c in name)
        {
            safe.Append(c is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '-' or '_' ? c : '_');
        }
        const int attempts = 8;
        for (int i = 0; i < attempts; i++)
        {
            string path = Path.Combine(Path.GetTempPath(), $"gvx-memfd-{safe}-{RandomNumberGenerator.GetHexString(16, true)}");
            // GENERIC_READ|GENERIC_WRITE, share read/write/delete, CREATE_NEW,
            // FILE_ATTRIBUTE_TEMPORARY|FILE_FLAG_DELETE_ON_CLOSE.
            int e = Win32.CreateFile(path, 0xC0000000, 7, 1, 0x100 | 0x04000000, out nint h);
            if (e == 0)
            {
                return h;
            }
            if (e != 80)
            {
                Errno err = HostErrno.FromWindows(e);
                throw new MemutilException($"create temp memfd {name}: {err}", err);
            }
        }
        throw new MemutilException($"create temp memfd {name}: no unused file name after {attempts} attempts", Errno.NOERRNO);
    }

    /// <summary>mmap(2). fd is ^0 (or any value with MAP_ANONYMOUS) for anonymous memory.</summary>
    public static Errno MapFile(ulong addr, ulong size, ulong prot, ulong flags, ulong fd, ulong offset, out ulong mapped)
    {
        if (OperatingSystem.IsWindows())
        {
            mapped = MapFileWindows(addr, size, prot, flags, fd, offset);
            return Errno.NOERRNO;
        }
        long r = Posix.Mmap((nint)addr, size, (int)prot, (int)flags, (int)fd, (long)offset);
        if (r < 0 && r > -4096)
        {
            mapped = 0;
            return HostErrno.FromResult(r);
        }
        mapped = (ulong)r;
        return Errno.NOERRNO;
    }

    /// <summary>Like MapFile, but returns the mapping as a HostSlice.</summary>
    public static Errno MapSlice(ulong addr, ulong size, ulong prot, ulong flags, ulong fd, ulong offset, out HostSlice slice)
    {
        Errno err = MapFile(addr, size, prot, flags, fd, offset, out ulong m);
        slice = err == Errno.NOERRNO ? new HostSlice((nint)m, size) : default;
        return err;
    }

    /// <summary>
    /// Unmaps a mapping returned by MapSlice. On Windows it releases the view
    /// that MapFile or RemapAnonymousView recorded, as Go does.
    /// </summary>
    public static Errno UnmapSlice(HostSlice slice)
    {
        if (OperatingSystem.IsWindows())
        {
            if (slice.Length == 0)
            {
                return Errno.NOERRNO;
            }
            try
            {
                UnmapView(slice);
                return Errno.NOERRNO;
            }
            catch (MemutilException e) when (e.Cause == ErrNotMapped)
            {
            }
            int err = Win32.UnmapViewOfFile(slice.Address);
            if (err != 0)
            {
                throw new MemutilException("UnmapViewOfFile: " + Win32.ErrorText((uint)err), HostErrno.FromWindows(err));
            }
            return Errno.NOERRNO;
        }
        return HostErrno.FromResult(Posix.Munmap(slice.Address, slice.Length));
    }

    /// <summary>
    /// Maps one page of fd with PROT_EXEC and unmaps it, so a host that
    /// forbids executable memory-file mappings fails early. Other hosts do
    /// nothing. Throws <see cref="MemutilException"/> with Go's message.
    /// </summary>
    public static void VerifyExecMapping(long fd)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsAndroid())
        {
            return;
        }
        int page = Posix.Getpagesize();
        long r = Posix.Mmap(0, (ulong)page, 0x1 | 0x4, 0x1, (int)fd, 0);
        if (r < 0 && r > -4096)
        {
            Errno e = HostErrno.FromResult(r);
            throw new MemutilException($"the host denies an executable mapping of the memory file (a seccomp or SELinux rule of the host): {e}", e);
        }
        Errno u = HostErrno.FromResult(Posix.Munmap((nint)r, (ulong)page));
        if (u != Errno.NOERRNO)
        {
            throw new MemutilException(u.ToString(), u);
        }
    }
}
