// Host system calls of pkg/sentry/fsimpl/host: host_unsafe.go,
// ioctl_unsafe.go, util.go, util_unsafe.go, and the unix.Fstat, unix.Statx,
// and fcntl calls of host.go. Results are Linux errnos.

using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Timespec = Gvx.Interop.Timespec;

namespace Gvx.Sentry.Fsimpl.Host;

/// <summary>The fields of a host struct stat that the host fs uses (Go unix.Stat_t).</summary>
internal struct HostStat
{
    public uint Mode;
    public uint Uid;
    public uint Gid;
    public ulong Dev;
    public ulong Nlink;
    public long Size;
    public long Blksize;
    public long Blocks;
    public StatxTimestamp Atim;
    public StatxTimestamp Mtim;
    public StatxTimestamp Ctim;
}

/// <summary>Host system calls of the host filesystem.</summary>
internal static class HostSys
{
    private static readonly bool s_x64 = RuntimeInformation.ProcessArchitecture == Architecture.X64;
    private const int AtEmptyPath = 0x1000;
    private const int FGetfl = 3;
    private const int FSetfl = 4;
    private const int FGetfd = 1;
    private const int ONonblock = 0x800;
    private static readonly long s_nrFdatasync = s_x64 ? 75 : 83;

    /// <summary>fstat(2) (Go unix.Fstat).</summary>
    public static Errno Fstat(int fd, out HostStat st)
    {
        st = default;
        Span<byte> buf = stackalloc byte[144];
        int r = Posix.Fstatat(fd, "\0"u8, buf, AtEmptyPath);
        if (r < 0)
        {
            return HostErrno.FromResult(r);
        }
        if (s_x64)
        {
            var s = MemoryMarshal.Read<Gvx.Abi.Amd64.Stat>(buf);
            st = new HostStat
            {
                Mode = s.Mode, Uid = s.UID, Gid = s.GID, Dev = s.Dev, Nlink = s.Nlink, Size = s.Size,
                Blksize = s.Blksize, Blocks = s.Blocks, Atim = Ts(s.ATime), Mtim = Ts(s.MTime), Ctim = Ts(s.CTime),
            };
        }
        else
        {
            var s = MemoryMarshal.Read<Gvx.Abi.Arm64.Stat>(buf);
            st = new HostStat
            {
                Mode = s.Mode, Uid = s.UID, Gid = s.GID, Dev = s.Dev, Nlink = s.Nlink, Size = s.Size,
                Blksize = s.Blksize, Blocks = s.Blocks, Atim = Ts(s.ATime), Mtim = Ts(s.MTime), Ctim = Ts(s.CTime),
            };
        }
        return Errno.NOERRNO;
    }

    // Go timespecToStatxTimestamp.
    private static StatxTimestamp Ts(Gvx.Abi.Timespec t) => new() { Sec = t.Sec, Nsec = (uint)t.Nsec };

    /// <summary>statx(2) of fd itself (Go unix.Statx with AT_EMPTY_PATH).</summary>
    public static Errno Statx(int fd, int flags, uint mask, out Statx st)
    {
        st = default;
        Span<byte> buf = stackalloc byte[256];
        int r = Posix.Statx(fd, "\0"u8, AtEmptyPath | flags, mask, buf);
        if (r < 0)
        {
            return HostErrno.FromResult(r);
        }
        st = MemoryMarshal.Read<Statx>(buf);
        return Errno.NOERRNO;
    }

    /// <summary>fcntl(F_GETFL).</summary>
    public static Errno GetFlags(int fd, out uint flags)
    {
        int r = Posix.Fcntl(fd, FGetfl, 0);
        flags = r < 0 ? 0 : (uint)r;
        return HostErrno.FromResult(r);
    }

    /// <summary>fcntl(F_GETFD).</summary>
    public static Errno GetFDFlags(int fd, out int flags)
    {
        int r = Posix.Fcntl(fd, FGetfd, 0);
        flags = r < 0 ? 0 : r;
        return HostErrno.FromResult(r);
    }

    /// <summary>Sets or clears O_NONBLOCK (Go unix.SetNonblock).</summary>
    public static Errno SetNonblock(int fd, bool nonblocking)
    {
        int r = Posix.Fcntl(fd, FGetfl, 0);
        if (r < 0)
        {
            return HostErrno.FromResult(r);
        }
        int flags = nonblocking ? r | ONonblock : r & ~ONonblock;
        return HostErrno.FromResult(Posix.Fcntl(fd, FSetfl, flags));
    }

    /// <summary>lseek(2) (Go unix.Seek).</summary>
    public static Errno Seek(int fd, long offset, int whence, out long result)
    {
        long r = Posix.Lseek(fd, offset, whence);
        result = r < 0 ? 0 : r;
        return HostErrno.FromResult(r);
    }

    /// <summary>Whether epoll accepts fd (Go isEpollable).</summary>
    public static bool IsEpollable(int fd)
    {
        int epfd = Posix.EpollCreate1(0);
        if (epfd < 0)
        {
            // Say the file does not support epoll.
            return false;
        }
        try
        {
            return Posix.EpollCtl(epfd, 1 /* EPOLL_CTL_ADD */, fd, 1 /* EPOLLIN */, (ulong)(uint)fd) >= 0;
        }
        finally
        {
            Posix.Close(epfd);
        }
    }

    /// <summary>ioctl(FIONREAD) (Go ioctlFionread).</summary>
    public static Errno IoctlFionread(int fd, out uint v)
    {
        Span<byte> b = stackalloc byte[4];
        int r = Posix.Ioctl(fd, Linux.FIONREAD, b);
        v = BitConverter.ToUInt32(b);
        return HostErrno.FromResult(r);
    }

    /// <summary>ioctl with an argument struct T (Go ioctlGetTermios and friends).</summary>
    public static Errno Ioctl<T>(int fd, ulong req, ref T arg) where T : unmanaged =>
        HostErrno.FromResult(Posix.Ioctl(fd, req, Marshalling.Marshaller.AsBytes(ref arg)));

    /// <summary>Whether fd is a terminal (Go IsTTY).</summary>
    public static bool IsTTY(int fd)
    {
        Termios t = default;
        return Ioctl(fd, Linux.TCGETS, ref t) == Errno.NOERRNO;
    }

    /// <summary>ftruncate(2).</summary>
    public static Errno Ftruncate(int fd, long size) => HostErrno.FromResult(Posix.Ftruncate(fd, size));

    /// <summary>fsync(2).</summary>
    public static Errno Fsync(int fd) => HostErrno.FromResult(Posix.Fsync(fd));

    /// <summary>fdatasync(2).</summary>
    public static Errno Fdatasync(int fd) => HostErrno.FromResult(Posix.Syscall6(s_nrFdatasync, (ulong)fd, 0, 0, 0, 0, 0));

    /// <summary>fallocate(2).</summary>
    public static Errno Fallocate(int fd, uint mode, long off, long len) => HostErrno.FromResult(Posix.Fallocate(fd, (int)mode, off, len));

    /// <summary>utimensat(fd, NULL, ts, 0) (Go setTimestamps).</summary>
    public static Errno SetTimestamps(int fd, ReadOnlySpan<Timespec> ts) => HostErrno.FromResult(Posix.Utimensat(fd, default, ts, 0));

    /// <summary>The host timespec of a statx timestamp; UTIME_OMIT if omit (Go toTimespec).</summary>
    public static Timespec ToTimespec(StatxTimestamp ts, bool omit) =>
        omit ? new Timespec { Sec = 0, Nsec = (1L << 30) - 2 } : new Timespec { Sec = ts.Sec, Nsec = ts.Nsec };

    /// <summary>Whether err is EAGAIN or EWOULDBLOCK (Go isBlockError).</summary>
    public static bool IsBlockError(Errno err) => err == Errno.EAGAIN;

    /// <summary>eventfd2(0, 0) and fstat, for the host eventfd device number.</summary>
    public static Errno EventfdDevice(out ulong dev)
    {
        dev = 0;
        int efd = Posix.Eventfd(0, 0);
        if (efd < 0)
        {
            return HostErrno.FromResult(efd);
        }
        try
        {
            Errno err = Fstat(efd, out HostStat st);
            dev = st.Dev;
            return err;
        }
        finally
        {
            Posix.Close(efd);
        }
    }

    /// <summary>close(2).</summary>
    public static void Close(int fd) => Posix.Close(fd);
}
