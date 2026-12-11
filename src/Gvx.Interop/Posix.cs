// POSIX system calls for the host I/O layer (Go: internal/xsys/unix, the
// subset that pkg/fd, pkg/rawfile, pkg/memutil, pkg/fdnotifier, pkg/fsutil,
// and pkg/fdchannel use).
//
// Every call returns the result of the C function, or the negated host errno
// when the C function reports failure. That is the raw Linux system call
// convention, so callers need no second out value. Errno values are host
// values: Gvx.Host translates macOS numbers to Linux numbers.
//
// Why unsafe: the calls take raw pointers to spans and structs. Pointers come
// from `fixed` statements, so they stay valid for the length of the call.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Gvx.Interop;

/// <summary>struct iovec.</summary>
[StructLayout(LayoutKind.Sequential)]
public struct Iovec
{
    /// <summary>Base address. The memory must stay pinned while the kernel uses it.</summary>
    public nint Base;

    /// <summary>Length in bytes.</summary>
    public ulong Len;

    /// <summary>Sets Len (Go: Iovec.SetLen).</summary>
    public void SetLen(long length) => Len = (ulong)length;
}

/// <summary>struct msghdr with the Linux 64-bit layout (Go: unix.Msghdr on linux/amd64 and linux/arm64).</summary>
[StructLayout(LayoutKind.Sequential)]
public struct Msghdr
{
    public nint Name;
    public uint Namelen;
    private readonly uint _pad0;
    public nint Iov;
    public ulong Iovlen;
    public nint Control;
    public ulong Controllen;
    public int Flags;
    private readonly int _pad1;

    /// <summary>Sets Controllen (Go: Msghdr.SetControllen).</summary>
    public void SetControllen(long length) => Controllen = (ulong)length;

    /// <summary>Sets Iovlen (Go: Msghdr.SetIovlen).</summary>
    public void SetIovlen(long length) => Iovlen = (ulong)length;
}

/// <summary>struct mmsghdr (Go: rawfile.MMsgHdr).</summary>
[StructLayout(LayoutKind.Sequential)]
public struct MMsgHdr
{
    public Msghdr Msg;
    public uint Len;
    private readonly uint _pad;
}

/// <summary>struct pollfd (Go: rawfile.PollEvent).</summary>
[StructLayout(LayoutKind.Sequential)]
public struct PollEvent
{
    public int FD;
    public short Events;
    public short Revents;
}

/// <summary>struct timespec.</summary>
[StructLayout(LayoutKind.Sequential)]
public struct Timespec
{
    public long Sec;
    public long Nsec;
}

/// <summary>Thin wrappers over libc. Each returns the result or the negated host errno.</summary>
public static unsafe partial class Posix
{
    private const string Libc = "libc";

    private static readonly bool s_darwinArm64 =
        OperatingSystem.IsMacOS() && RuntimeInformation.ProcessArchitecture == Architecture.Arm64;

    /// <summary>Converts a C result to the raw system call convention.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static long Ret(long r) => r == -1 ? -Marshal.GetLastPInvokeError() : r;

    /// <summary>
    /// Like Ret for calls without a GC transition: no managed code runs
    /// between the call and this read, so errno is still the call's.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static long RetRaw(long r) => r == -1 ? -Marshal.GetLastSystemError() : r;

    /// <summary>read(2).</summary>
    public static long Read(int fd, Span<byte> b)
    {
        fixed (byte* p = b)
        {
            return Ret(read(fd, p, (nuint)b.Length));
        }
    }

    /// <summary>write(2).</summary>
    public static long Write(int fd, ReadOnlySpan<byte> b)
    {
        fixed (byte* p = b)
        {
            return Ret(write(fd, p, (nuint)b.Length));
        }
    }

    /// <summary>pread(2).</summary>
    public static long Pread(int fd, Span<byte> b, long off)
    {
        fixed (byte* p = b)
        {
            return Ret(pread(fd, p, (nuint)b.Length, off));
        }
    }

    /// <summary>pwrite(2).</summary>
    public static long Pwrite(int fd, ReadOnlySpan<byte> b, long off)
    {
        fixed (byte* p = b)
        {
            return Ret(pwrite(fd, p, (nuint)b.Length, off));
        }
    }

    /// <summary>readv(2). The iovecs must point at pinned memory.</summary>
    public static long Readv(int fd, ReadOnlySpan<Iovec> iov)
    {
        fixed (Iovec* p = iov)
        {
            return Ret(readv(fd, p, iov.Length));
        }
    }

    /// <summary>writev(2). The iovecs must point at pinned memory.</summary>
    public static long Writev(int fd, ReadOnlySpan<Iovec> iov)
    {
        fixed (Iovec* p = iov)
        {
            return Ret(writev(fd, p, iov.Length));
        }
    }

    // Raw variants for descriptors in non-blocking mode (Go: unix.RawSyscall).
    // They skip the GC transition, as RawSyscall skips entersyscall. A call
    // that blocks stalls the GC, so callers must pass non-blocking descriptors.
    // On Linux they go through syscall(3), which skips the cancellation-point
    // bookkeeping of glibc's read and write wrappers (about 25 ns per call).

    private static readonly bool s_rawSys = OperatingSystem.IsLinux() &&
        RuntimeInformation.ProcessArchitecture is Architecture.X64 or Architecture.Arm64;

    private static readonly bool s_x64 = RuntimeInformation.ProcessArchitecture == Architecture.X64;
    private static readonly long s_nrRead = s_x64 ? 0 : 63;
    private static readonly long s_nrWrite = s_x64 ? 1 : 64;
    private static readonly long s_nrReadv = s_x64 ? 19 : 65;
    private static readonly long s_nrWritev = s_x64 ? 20 : 66;

    /// <summary>read(2) without a GC transition. fd must be non-blocking.</summary>
    public static long RawRead(int fd, Span<byte> b)
    {
        fixed (byte* p = b)
        {
            return s_rawSys ? RetRaw(syscall_raw(s_nrRead, (ulong)fd, (ulong)p, (ulong)b.Length, 0, 0, 0)) : RetRaw(read_raw(fd, p, (nuint)b.Length));
        }
    }

    /// <summary>write(2) without a GC transition. fd must be non-blocking.</summary>
    public static long RawWrite(int fd, ReadOnlySpan<byte> b)
    {
        fixed (byte* p = b)
        {
            return s_rawSys ? RetRaw(syscall_raw(s_nrWrite, (ulong)fd, (ulong)p, (ulong)b.Length, 0, 0, 0)) : RetRaw(write_raw(fd, p, (nuint)b.Length));
        }
    }

    /// <summary>writev(2) without a GC transition. fd must be non-blocking.</summary>
    public static long RawWritev(int fd, ReadOnlySpan<Iovec> iov)
    {
        fixed (Iovec* p = iov)
        {
            return s_rawSys ? RetRaw(syscall_raw(s_nrWritev, (ulong)fd, (ulong)p, (ulong)iov.Length, 0, 0, 0)) : RetRaw(writev_raw(fd, p, iov.Length));
        }
    }

    /// <summary>readv(2) without a GC transition. fd must be non-blocking.</summary>
    public static long RawReadv(int fd, ReadOnlySpan<Iovec> iov)
    {
        fixed (Iovec* p = iov)
        {
            return s_rawSys ? RetRaw(syscall_raw(s_nrReadv, (ulong)fd, (ulong)p, (ulong)iov.Length, 0, 0, 0)) : RetRaw(readv_raw(fd, p, iov.Length));
        }
    }

    /// <summary>write(2) of a raw address range.</summary>
    public static long WriteRaw(int fd, nint addr, ulong len) => Ret(write(fd, (byte*)addr, (nuint)len));

    /// <summary>close(2).</summary>
    public static int Close(int fd)
    {
        if (FdTrace.Path != null)
        {
            FdTrace.BeforeClose(fd);
        }
        return (int)Ret(close(fd));
    }

    /// <summary>dup(2).</summary>
    public static int Dup(int fd) => (int)Ret(dup(fd));

    /// <summary>dup2(2).</summary>
    public static int Dup2(int oldfd, int newfd) => (int)Ret(dup2(oldfd, newfd));

    /// <summary>fcntl(2) with an integer argument.</summary>
    public static int Fcntl(int fd, int cmd, long arg) =>
        (int)Ret(s_darwinArm64 ? fcntl_va(fd, cmd, 0, 0, 0, 0, 0, 0, (nint)arg) : fcntl(fd, cmd, (nint)arg));

    /// <summary>ftruncate(2).</summary>
    public static int Ftruncate(int fd, long length) => (int)Ret(ftruncate(fd, length));

    /// <summary>lseek(2).</summary>
    public static long Lseek(int fd, long off, int whence) => Ret(lseek(fd, off, whence));

    /// <summary>open(2). path is NUL-terminated.</summary>
    public static int Open(ReadOnlySpan<byte> path, int flags, uint mode)
    {
        fixed (byte* p = path)
        {
            return (int)Ret(s_darwinArm64 ? open_va(p, flags, 0, 0, 0, 0, 0, 0, (nint)mode) : open(p, flags, mode));
        }
    }

    /// <summary>openat(2). path is NUL-terminated.</summary>
    public static int Openat(int dirfd, ReadOnlySpan<byte> path, int flags, uint mode)
    {
        fixed (byte* p = path)
        {
            return (int)Ret(s_darwinArm64 ? openat_va(dirfd, p, flags, 0, 0, 0, 0, 0, (nint)mode) : openat(dirfd, p, flags, mode));
        }
    }

    /// <summary>socket(2).</summary>
    public static int Socket(int domain, int type, int protocol) => (int)Ret(socket(domain, type, protocol));

    /// <summary>socketpair(2).</summary>
    public static int Socketpair(int domain, int type, int protocol, out int fd0, out int fd1)
    {
        int* fds = stackalloc int[2];
        int r = (int)Ret(socketpair(domain, type, protocol, fds));
        fd0 = fds[0];
        fd1 = fds[1];
        return r;
    }

    /// <summary>pipe2(2) on Linux; pipe(2) on hosts without pipe2 when flags is 0.</summary>
    public static int Pipe2(int flags, out int r, out int w)
    {
        int* fds = stackalloc int[2];
        int ret = OperatingSystem.IsLinux() || OperatingSystem.IsAndroid() || flags != 0
            ? (int)Ret(pipe2(fds, flags))
            : (int)Ret(pipe(fds));
        r = fds[0];
        w = fds[1];
        return ret;
    }

    /// <summary>shutdown(2).</summary>
    public static int Shutdown(int fd, int how) => (int)Ret(shutdown(fd, how));

    /// <summary>ioctl(2) with a pointer argument.</summary>
    public static int Ioctl(int fd, ulong req, void* arg) =>
        (int)Ret(s_darwinArm64 ? ioctl_va(fd, (nuint)req, 0, 0, 0, 0, 0, 0, arg) : ioctl(fd, (nuint)req, arg));

    /// <summary>ioctl(2) over a byte buffer (for example struct ifreq).</summary>
    public static int Ioctl(int fd, ulong req, Span<byte> arg)
    {
        fixed (byte* p = arg)
        {
            return Ioctl(fd, req, p);
        }
    }

    /// <summary>poll(2).</summary>
    public static int Poll(Span<PollEvent> fds, int timeoutMs)
    {
        fixed (PollEvent* p = fds)
        {
            return (int)Ret(poll(p, (nuint)fds.Length, timeoutMs));
        }
    }

    /// <summary>ppoll(2) (Linux). A null timeout blocks.</summary>
    public static int Ppoll(Span<PollEvent> fds, Timespec* timeout)
    {
        fixed (PollEvent* p = fds)
        {
            return (int)Ret(ppoll(p, (nuint)fds.Length, timeout, null));
        }
    }

    /// <summary>ppoll(2) (Linux). An empty timeout span passes NULL, which blocks.</summary>
    public static int Ppoll(Span<PollEvent> fds, ReadOnlySpan<Timespec> timeout)
    {
        fixed (PollEvent* p = fds)
        fixed (Timespec* t = timeout)
        {
            return (int)Ret(ppoll(p, (nuint)fds.Length, t, null));
        }
    }

    /// <summary>ppoll(2) over a raw pollfd array (Go: rawfile.BlockingPoll).</summary>
    public static int Ppoll(PollEvent* fds, long nfds, Timespec* timeout) => (int)Ret(ppoll(fds, (nuint)nfds, timeout, null));

    /// <summary>mmap(2). Returns the address or the negated errno.</summary>
    public static long Mmap(nint addr, ulong length, int prot, int flags, int fd, long offset)
    {
        nint r = mmap(addr, (nuint)length, prot, flags, fd, offset);
        return r == -1 ? -Marshal.GetLastPInvokeError() : r;
    }

    /// <summary>munmap(2).</summary>
    public static int Munmap(nint addr, ulong length) => (int)Ret(munmap(addr, (nuint)length));

    /// <summary>mprotect(2).</summary>
    public static int Mprotect(nint addr, ulong length, int prot) => (int)Ret(mprotect(addr, (nuint)length, prot));

    /// <summary>memfd_create(2) (Linux). name is NUL-terminated.</summary>
    public static int MemfdCreate(ReadOnlySpan<byte> name, uint flags)
    {
        fixed (byte* p = name)
        {
            return (int)Ret(memfd_create(p, flags));
        }
    }

    /// <summary>epoll_create1(2) (Linux).</summary>
    public static int EpollCreate1(int flags) => (int)Ret(epoll_create1(flags));

    /// <summary>
    /// epoll_ctl(2) (Linux). The event is built from events and data in the
    /// host layout (packed on amd64, padded on arm64).
    /// </summary>
    public static int EpollCtl(int epfd, int op, int fd, uint events, ulong data)
    {
        byte* ev = stackalloc byte[16];
        *(uint*)ev = events;
        Unsafe.WriteUnaligned(ev + EpollDataOffset, data);
        return (int)Ret(epoll_ctl(epfd, op, fd, ev));
    }

    /// <summary>epoll_ctl(2) with a null event (EPOLL_CTL_DEL).</summary>
    public static int EpollCtlDel(int epfd, int op, int fd) => (int)Ret(epoll_ctl(epfd, op, fd, null));

    /// <summary>The size of struct epoll_event on this host: 12 on x86-64, 16 elsewhere.</summary>
    public static readonly int EpollEventSize = RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 12 : 16;

    private static readonly int EpollDataOffset = RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 4 : 8;

    /// <summary>epoll_pwait(2) with a null sigmask (Linux). events holds whole epoll_event records.</summary>
    public static int EpollPwait(int epfd, Span<byte> events, int msec)
    {
        int max = events.Length / EpollEventSize;
        fixed (byte* p = events)
        {
            return (int)Ret(epoll_pwait(epfd, p, max, msec, null));
        }
    }

    /// <summary>Decodes record i of an epoll_pwait buffer.</summary>
    public static void EpollEventAt(ReadOnlySpan<byte> events, int i, out uint mask, out ulong data)
    {
        ReadOnlySpan<byte> rec = events.Slice(i * EpollEventSize, EpollEventSize);
        mask = MemoryMarshal.Read<uint>(rec);
        data = MemoryMarshal.Read<ulong>(rec[EpollDataOffset..]);
    }

    /// <summary>eventfd(2) (Linux).</summary>
    public static int Eventfd(uint initval, int flags) => (int)Ret(eventfd(initval, flags));

    /// <summary>uname(2): copies the release field, without its NUL, into release. Returns its length.</summary>
    public static int UnameRelease(Span<byte> release)
    {
        // Linux fields are 65 bytes; macOS fields are 256 bytes. Release is the third.
        int field = OperatingSystem.IsMacOS() ? 256 : 65;
        byte* buf = stackalloc byte[6 * 256];
        long r = Ret(uname(buf));
        if (r < 0)
        {
            return (int)r;
        }
        var rel = new ReadOnlySpan<byte>(buf + 2 * field, field);
        int n = rel.IndexOf((byte)0);
        if (n < 0)
        {
            n = field;
        }
        n = Math.Min(n, release.Length);
        rel[..n].CopyTo(release);
        return n;
    }

    /// <summary>sendmsg(2) with a Linux-layout header.</summary>
    public static long Sendmsg(int fd, ref Msghdr msg, int flags)
    {
        if (OperatingSystem.IsMacOS())
        {
            DarwinMsghdr d = DarwinMsghdr.From(in msg);
            return Ret(sendmsg(fd, &d, flags));
        }
        fixed (Msghdr* p = &msg)
        {
            return Ret(sendmsg(fd, p, flags));
        }
    }

    /// <summary>recvmsg(2) with a Linux-layout header.</summary>
    public static long Recvmsg(int fd, ref Msghdr msg, int flags)
    {
        if (OperatingSystem.IsMacOS())
        {
            DarwinMsghdr d = DarwinMsghdr.From(in msg);
            long r = Ret(recvmsg(fd, &d, flags));
            d.CopyBack(ref msg);
            return r;
        }
        fixed (Msghdr* p = &msg)
        {
            return Ret(recvmsg(fd, p, flags));
        }
    }

    /// <summary>sendmmsg(2) (Linux).</summary>
    public static int Sendmmsg(int fd, Span<MMsgHdr> msgs, int flags)
    {
        fixed (MMsgHdr* p = msgs)
        {
            return (int)Ret(sendmmsg(fd, p, (uint)msgs.Length, flags));
        }
    }

    /// <summary>recvmmsg(2) (Linux) with no timeout.</summary>
    public static int Recvmmsg(int fd, Span<MMsgHdr> msgs, int flags)
    {
        fixed (MMsgHdr* p = msgs)
        {
            return (int)Ret(recvmmsg(fd, p, (uint)msgs.Length, flags, null));
        }
    }

    /// <summary>getdents64(2) (Linux).</summary>
    public static long Getdents64(int fd, Span<byte> buf)
    {
        fixed (byte* p = buf)
        {
            return Ret(getdents64(fd, p, (nuint)buf.Length));
        }
    }

    /// <summary>
    /// renameat2(2) (Linux). Null names pass NULL pointers, as Go does for
    /// empty names. It makes the system call itself, as Go does: glibc's
    /// renameat2 calls renameat(2) when flags is 0, which the gofer's
    /// seccomp filter does not allow.
    /// </summary>
    public static int Renameat2(int olddirfd, ReadOnlySpan<byte> oldName, int newdirfd, ReadOnlySpan<byte> newName, uint flags)
    {
        fixed (byte* o = oldName)
        fixed (byte* n = newName)
        {
            return (int)Ret(syscall_u(IsX64 ? 316 : 276, (ulong)olddirfd, (ulong)o, (ulong)newdirfd, (ulong)n, flags, 0));
        }
    }

    /// <summary>utimensat(2). An empty name passes NULL, which acts on dirfd itself.</summary>
    public static int Utimensat(int dirfd, ReadOnlySpan<byte> name, ReadOnlySpan<Timespec> times, int flags)
    {
        fixed (byte* n = name)
        fixed (Timespec* t = times)
        {
            if (OperatingSystem.IsLinux() || OperatingSystem.IsAndroid())
            {
                // glibc rejects a NULL path; the raw system call accepts it.
                return (int)Ret(syscall(UtimensatNr, dirfd, (nint)n, (nint)t, flags, 0, 0));
            }
            return (int)Ret(utimensat(dirfd, n, t, flags));
        }
    }

    /// <summary>fstatat(2) into a raw struct stat buffer (Linux: newfstatat on amd64, fstatat on arm64).</summary>
    public static int Fstatat(int dirfd, ReadOnlySpan<byte> name, Span<byte> stat, int flags)
    {
        fixed (byte* n = name)
        fixed (byte* s = stat)
        {
            return (int)Ret(syscall(FstatatNr, dirfd, (nint)n, (nint)s, flags, 0, 0));
        }
    }

    private static readonly long UtimensatNr = RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 280 : 88;
    private static readonly long FstatatNr = RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 262 : 79;

    /// <summary>
    /// syscall(2) with six arguments and a GC transition (Go: unix.Syscall6).
    /// Returns the result or the negated errno.
    /// </summary>
    public static long Syscall6(long nr, ulong a1, ulong a2, ulong a3, ulong a4, ulong a5, ulong a6) =>
        Ret(syscall_u(nr, a1, a2, a3, a4, a5, a6));

    /// <summary>
    /// syscall(2) without a GC transition (Go: RawSyscall6). A call that
    /// blocks stalls the GC, so use it only for calls that return promptly.
    /// Returns the result or the negated errno.
    /// </summary>
    public static long RawSyscall6(long nr, ulong a1, ulong a2, ulong a3, ulong a4, ulong a5, ulong a6) =>
        RetRaw(syscall_raw(nr, a1, a2, a3, a4, a5, a6));

    /// <summary>syscall(2) with a pointer as the fifth argument (prctl and friends).</summary>
    public static long Syscall6(long nr, ulong a1, ulong a2, ulong a3, ulong a4, Span<byte> a5)
    {
        fixed (byte* p = a5)
        {
            return Ret(syscall_u(nr, a1, a2, a3, a4, (ulong)p, 0));
        }
    }

    /// <summary>syscall(2) with a pointer as the second argument (io_uring_setup).</summary>
    public static long SyscallPtr2(long nr, ulong a1, Span<byte> a2, ulong a3)
    {
        fixed (byte* p = a2)
        {
            return Ret(syscall_u(nr, a1, (ulong)p, a3, 0, 0, 0));
        }
    }

    /// <summary>syscall(2) with a pointer as the third argument (io_uring_register).</summary>
    public static long SyscallPtr3(long nr, ulong a1, ulong a2, ReadOnlySpan<byte> a3, ulong a4)
    {
        fixed (byte* p = a3)
        {
            return Ret(syscall_u(nr, a1, a2, (ulong)p, a4, 0, 0));
        }
    }

    /// <summary>syscall(2) with pointers as the second and third arguments (rt_sigaction).</summary>
    public static long RawSyscall6(long nr, ulong a1, ReadOnlySpan<byte> a2, Span<byte> a3, ulong a4)
    {
        fixed (byte* p2 = a2)
        fixed (byte* p3 = a3)
        {
            return RetRaw(syscall_raw(nr, a1, (ulong)p2, (ulong)p3, a4, 0, 0));
        }
    }

    /// <summary>syscall(2) with a pointer as the fourth argument (rt_tgsigqueueinfo).</summary>
    public static long RawSyscall6(long nr, ulong a1, ulong a2, ulong a3, ReadOnlySpan<byte> a4)
    {
        fixed (byte* p4 = a4)
        {
            return RetRaw(syscall_raw(nr, a1, a2, a3, (ulong)p4, 0, 0));
        }
    }

    /// <summary>getpagesize(2).</summary>
    public static int Getpagesize() => getpagesize();

    /// <summary>
    /// usleep(3). Sleeps for at least usec microseconds plus the host timer
    /// slack; Thread.Sleep only has millisecond granularity.
    /// </summary>
    public static long Usleep(uint usec) => Ret(usleep(usec));

    /// <summary>readlink(2) into buf. path is NUL-terminated.</summary>
    public static long Readlink(ReadOnlySpan<byte> path, Span<byte> buf)
    {
        fixed (byte* p = path)
        fixed (byte* b = buf)
        {
            return Ret(readlink(p, b, (nuint)buf.Length));
        }
    }

    /// <summary>Returns a span over a host mapping. The caller owns its lifetime.</summary>
    public static Span<byte> SpanAt(nint addr, int length) => new((void*)addr, length);

    // Darwin's msghdr uses 32-bit lengths.
    [StructLayout(LayoutKind.Sequential)]
    private struct DarwinMsghdr
    {
        public nint Name;
        public uint Namelen;
        public nint Iov;
        public int Iovlen;
        public nint Control;
        public uint Controllen;
        public int Flags;

        public static DarwinMsghdr From(in Msghdr m) => new()
        {
            Name = m.Name,
            Namelen = m.Namelen,
            Iov = m.Iov,
            Iovlen = (int)m.Iovlen,
            Control = m.Control,
            Controllen = (uint)m.Controllen,
            Flags = m.Flags,
        };

        public readonly void CopyBack(ref Msghdr m)
        {
            m.Namelen = Namelen;
            m.Controllen = Controllen;
            m.Flags = Flags;
        }
    }

    [LibraryImport(Libc, SetLastError = true)]
    private static partial nint read(int fd, byte* buf, nuint count);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial nint write(int fd, byte* buf, nuint count);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial nint pread(int fd, byte* buf, nuint count, long off);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial nint pwrite(int fd, byte* buf, nuint count, long off);

    [LibraryImport(Libc, EntryPoint = "read")]
    [SuppressGCTransition]
    private static partial nint read_raw(int fd, byte* buf, nuint count);

    [LibraryImport(Libc, EntryPoint = "write")]
    [SuppressGCTransition]
    private static partial nint write_raw(int fd, byte* buf, nuint count);

    [LibraryImport(Libc, EntryPoint = "readv")]
    [SuppressGCTransition]
    private static partial nint readv_raw(int fd, Iovec* iov, int cnt);

    [LibraryImport(Libc, EntryPoint = "writev")]
    [SuppressGCTransition]
    private static partial nint writev_raw(int fd, Iovec* iov, int cnt);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial nint readv(int fd, Iovec* iov, int cnt);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial nint writev(int fd, Iovec* iov, int cnt);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int close(int fd);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int dup(int fd);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int dup2(int oldfd, int newfd);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int fcntl(int fd, int cmd, nint arg);

    // Apple arm64 passes variadic arguments on the stack. Six dummies fill the
    // remaining argument registers so the real argument lands on the stack.
    [LibraryImport(Libc, EntryPoint = "fcntl", SetLastError = true)]
    private static partial int fcntl_va(int fd, int cmd, nint d0, nint d1, nint d2, nint d3, nint d4, nint d5, nint arg);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int ftruncate(int fd, long length);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial long lseek(int fd, long off, int whence);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int open(byte* path, int flags, uint mode);

    [LibraryImport(Libc, EntryPoint = "open", SetLastError = true)]
    private static partial int open_va(byte* path, int flags, nint d0, nint d1, nint d2, nint d3, nint d4, nint d5, nint mode);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int openat(int dirfd, byte* path, int flags, uint mode);

    [LibraryImport(Libc, EntryPoint = "openat", SetLastError = true)]
    private static partial int openat_va(int dirfd, byte* path, int flags, nint d0, nint d1, nint d2, nint d3, nint d4, nint mode);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int socket(int domain, int type, int protocol);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int socketpair(int domain, int type, int protocol, int* fds);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int pipe2(int* fds, int flags);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int pipe(int* fds);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int shutdown(int fd, int how);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int ioctl(int fd, nuint req, void* arg);

    [LibraryImport(Libc, EntryPoint = "ioctl", SetLastError = true)]
    private static partial int ioctl_va(int fd, nuint req, nint d0, nint d1, nint d2, nint d3, nint d4, nint d5, void* arg);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int poll(PollEvent* fds, nuint nfds, int timeout);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int ppoll(PollEvent* fds, nuint nfds, Timespec* timeout, void* sigmask);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial nint mmap(nint addr, nuint length, int prot, int flags, int fd, long offset);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int munmap(nint addr, nuint length);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int mprotect(nint addr, nuint length, int prot);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int memfd_create(byte* name, uint flags);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int epoll_create1(int flags);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int epoll_ctl(int epfd, int op, int fd, void* ev);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int epoll_pwait(int epfd, void* events, int maxevents, int timeout, void* sigmask);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int eventfd(uint initval, int flags);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int uname(byte* buf);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial nint sendmsg(int fd, void* msg, int flags);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial nint recvmsg(int fd, void* msg, int flags);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int sendmmsg(int fd, MMsgHdr* msgs, uint vlen, int flags);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int recvmmsg(int fd, MMsgHdr* msgs, uint vlen, int flags, Timespec* timeout);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial nint getdents64(int fd, byte* buf, nuint count);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int utimensat(int dirfd, byte* path, Timespec* times, int flags);

    // syscall(3) with Linux numbers goes through LinuxSys, which skips the
    // call off Linux and fails with ENOSYS. Ret and RetRaw read that errno.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static long syscall(long nr, long a1, nint a2, nint a3, long a4, long a5, long a6) =>
        LinuxSys.Syscall(nr, (ulong)a1, (ulong)a2, (ulong)a3, (ulong)a4, (ulong)a5, (ulong)a6);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static long syscall_u(long nr, ulong a1, ulong a2, ulong a3, ulong a4, ulong a5, ulong a6) =>
        LinuxSys.Syscall(nr, a1, a2, a3, a4, a5, a6);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static long syscall_raw(long nr, ulong a1, ulong a2, ulong a3, ulong a4, ulong a5, ulong a6) =>
        LinuxSys.RawSyscall(nr, a1, a2, a3, a4, a5, a6);

    [LibraryImport(Libc)]
    private static partial int getpagesize();

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int usleep(uint usec);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial nint readlink(byte* path, byte* buf, nuint size);
}
