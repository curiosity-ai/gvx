// Host system calls of the device proxies (pkg/sentry/devices/nvproxy,
// tpuproxy, and rdmaproxy), and the pinned scratch memory they pass to host
// ioctls. Go passes pointers to heap values; the C# port lays the values out
// in pinned memory, so a struct and the buffers it points to have stable
// addresses for the duration of one host call.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Interop;
using Sysno = Gvx.Host.Sysno;

namespace Gvx.Sentry.Devices;

/// <summary>
/// The host calls of the device proxies. Each returns the result, or the
/// negated errno, as Go's unix.Syscall does. Tests replace it with a scripted
/// host through <see cref="DeviceProxyHost.Current"/>.
/// </summary>
public interface IDeviceProxyHost
{
    /// <summary>ioctl(2) with an address argument.</summary>
    long Ioctl(int fd, ulong cmd, ulong arg);

    /// <summary>
    /// ioctl(2) without a GC transition, for callers that Go serves with
    /// unix.RawSyscall (tpuproxy). It defaults to Ioctl.
    /// </summary>
    long IoctlRaw(int fd, ulong cmd, ulong arg) => Ioctl(fd, cmd, arg);

    /// <summary>openat(-1, path, flags, 0).</summary>
    int Openat(string path, int flags);

    /// <summary>close(2).</summary>
    int Close(int fd);

    /// <summary>mmap(2).</summary>
    long Mmap(ulong addr, ulong length, int prot, int flags, int fd, long offset);

    /// <summary>munmap(2).</summary>
    long Munmap(ulong addr, ulong length);

    /// <summary>mremap(2).</summary>
    long Mremap(ulong oldAddr, ulong oldSize, ulong newSize, int flags, ulong newAddr);

    /// <summary>madvise(2).</summary>
    long Madvise(ulong addr, ulong length, int advice);

    /// <summary>pread64(2) into a host address range.</summary>
    long Pread(int fd, ulong buf, ulong count, long offset);

    /// <summary>pwrite64(2) from a host address range.</summary>
    long Pwrite(int fd, ulong buf, ulong count, long offset);

    /// <summary>eventfd2(2).</summary>
    int Eventfd(uint initval, int flags);

    /// <summary>read(2) into a host address range.</summary>
    long Read(int fd, ulong buf, ulong count) => Posix.Syscall6(Sysno.Read, (ulong)fd, buf, count, 0, 0, 0);

    /// <summary>
    /// Opens /dev/relpath through the device gofer client of ctx, returning
    /// the host fd and the container name (Go: devutil.GoferClient.OpenAt).
    /// </summary>
    Errno GoferOpenAt(IContext ctx, string relpath, uint flags, out int fd, out string containerName)
    {
        fd = -1;
        containerName = "";
        var client = Gvx.Devutil.Devutil.GoferClientFromContext(ctx);
        if (client is null)
        {
            Log.Warningf($"devutil.CtxDevGoferClient is not set");
            return Errno.ENOENT;
        }
        containerName = client.ContainerName();
        return client.OpenAt(ctx, relpath, flags, out fd);
    }
}

/// <summary>The real host.</summary>
public sealed class LinuxDeviceProxyHost : IDeviceProxyHost
{
    public long Ioctl(int fd, ulong cmd, ulong arg) => Posix.Syscall6(Sysno.Ioctl, (ulong)fd, cmd, arg, 0, 0, 0);

    public long IoctlRaw(int fd, ulong cmd, ulong arg) => Posix.RawSyscall6(Sysno.Ioctl, (ulong)fd, cmd, arg, 0, 0, 0);

    public int Openat(string path, int flags)
    {
        int n = System.Text.Encoding.UTF8.GetByteCount(path);
        Span<byte> p = n < 512 ? stackalloc byte[n + 1] : new byte[n + 1];
        System.Text.Encoding.UTF8.GetBytes(path, p);
        p[n] = 0;
        return Posix.Openat(-1, p, flags, 0);
    }

    public int Close(int fd) => Posix.Close(fd);

    public long Mmap(ulong addr, ulong length, int prot, int flags, int fd, long offset) =>
        Posix.Syscall6(Sysno.Mmap, addr, length, (ulong)prot, (ulong)flags, (ulong)(long)fd, (ulong)offset);

    public long Munmap(ulong addr, ulong length) => Posix.RawSyscall6(Sysno.Munmap, addr, length, 0, 0, 0, 0);

    public long Mremap(ulong oldAddr, ulong oldSize, ulong newSize, int flags, ulong newAddr) =>
        Posix.RawSyscall6(Sysno.Mremap, oldAddr, oldSize, newSize, (ulong)flags, newAddr, 0);

    public long Madvise(ulong addr, ulong length, int advice) => Posix.Syscall6(Sysno.Madvise, addr, length, (ulong)advice, 0, 0, 0);

    public long Pread(int fd, ulong buf, ulong count, long offset) => Posix.Syscall6(Sysno.Pread64, (ulong)fd, buf, count, (ulong)offset, 0, 0);

    public long Pwrite(int fd, ulong buf, ulong count, long offset) => Posix.Syscall6(Sysno.Pwrite64, (ulong)fd, buf, count, (ulong)offset, 0, 0);

    public int Eventfd(uint initval, int flags) => Posix.Eventfd(initval, flags);
}

/// <summary>The host the device proxies call.</summary>
public static class DeviceProxyHost
{
    /// <summary>The current host. Tests swap in a scripted host and restore this one.</summary>
    public static IDeviceProxyHost Current = new LinuxDeviceProxyHost();

    /// <summary>Converts a raw result to an errno (0 when the call succeeded).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Errno Err(long r) => r < 0 ? Gvx.Host.HostErrno.FromResult(r) : Errno.NOERRNO;
}

/// <summary>
/// Per-thread pinned scratch memory for host calls. A caller takes a mark,
/// allocates zeroed buffers, makes the host call, and resets to the mark.
/// Buffers keep their addresses until the reset.
/// </summary>
public sealed class HostArena
{
    private const int ChunkSize = 64 << 10;

    [ThreadStatic]
    private static HostArena? t_arena;

    private readonly byte[] _buf = GC.AllocateUninitializedArray<byte>(ChunkSize, pinned: true);
    private readonly nint _base;
    private int _used;

    // Buffers too big for the chunk, released at the reset that drops them.
    private readonly List<(int Mark, byte[] Buf)> _big = [];

    private HostArena() => _base = Marshal.UnsafeAddrOfPinnedArrayElement(_buf, 0);

    /// <summary>Returns the calling thread's arena.</summary>
    public static HostArena Get() => t_arena ??= new HostArena();

    /// <summary>The current allocation mark.</summary>
    public int Mark => _used;

    /// <summary>Frees every buffer allocated after mark.</summary>
    public void Reset(int mark)
    {
        _used = mark;
        if (_big.Count != 0)
        {
            ResetBig(mark);
        }
    }

    private void ResetBig(int mark)
    {
        for (int i = _big.Count - 1; i >= 0; i--)
        {
            if (_big[i].Mark >= mark)
            {
                _big.RemoveAt(i);
            }
        }
    }

    /// <summary>Allocates n zeroed bytes, 8-byte aligned, and returns their host address.</summary>
    public Span<byte> Alloc(int n, out ulong addr)
    {
        int start = (_used + 7) & ~7;
        if (n <= ChunkSize - start)
        {
            _used = start + n;
            addr = (ulong)(_base + start);
            Span<byte> s = _buf.AsSpan(start, n);
            s.Clear();
            return s;
        }
        return AllocBig(n, out addr);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private Span<byte> AllocBig(int n, out ulong addr)
    {
        byte[] b = GC.AllocateArray<byte>(Math.Max(n, 1), pinned: true);
        _big.Add((_used, b));
        // Advance the mark so a reset below this point drops the buffer.
        _used++;
        addr = (ulong)Marshal.UnsafeAddrOfPinnedArrayElement(b, 0);
        return b.AsSpan(0, n);
    }

    /// <summary>Allocates a copy of value and returns its address.</summary>
    public Span<byte> Put<T>(scoped in T value, out ulong addr) where T : unmanaged
    {
        Span<byte> s = Alloc(Unsafe.SizeOf<T>(), out addr);
        MemoryMarshal.Write(s, in value);
        return s;
    }
}
