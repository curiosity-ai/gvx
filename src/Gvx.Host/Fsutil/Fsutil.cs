// Port of pkg/fsutil: fsutil.go, fsutil_unsafe.go, fsutil_amd64_unsafe.go,
// and fsutil_arm64_unsafe.go. Linux only, as in Go.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;

namespace Gvx.Fsutil;

/// <summary>Receives one dirent (Go: DirentHandler). The name is borrowed for the call.</summary>
public interface IDirentHandler
{
    void Handle(ulong ino, long off, byte ftype, ReadOnlySpan<byte> name, ushort reclen);
}

/// <summary>Delegate form of <see cref="IDirentHandler"/> for cold callers.</summary>
public delegate void DirentHandler(ulong ino, long off, byte ftype, ReadOnlySpan<byte> name, ushort reclen);

/// <summary>The fields of the host struct stat (Go: unix.Stat_t).</summary>
public struct Stat
{
    public ulong Dev;
    public ulong Ino;
    public ulong Nlink;
    public uint Mode;
    public uint Uid;
    public uint Gid;
    public ulong Rdev;
    public long Size;
    public long Blksize;
    public long Blocks;
    public Timespec Atim;
    public Timespec Mtim;
    public Timespec Ctim;
}

/// <summary>File system helpers (Go: package fsutil).</summary>
public static class Fsutil
{
    /// <summary>The prefix of the self filestore file name.</summary>
    public const string SelfFilestorePrefix = ".gvisor.filestore.";

    /// <summary>The size of unix.Dirent in bytes.</summary>
    public const long UnixDirentMaxSize = 280;

    private const int InoOff = 0, OffOff = 8, ReclenOff = 16, TypeOff = 18, NameOff = 19;

    /// <summary>Reads every dirent of dirfd with getdents64(2) and passes it to h.</summary>
    public static Errno ForEachDirent<THandler>(int dirfd, ref THandler h)
        where THandler : IDirentHandler, allows ref struct
    {
        // Go: unix.Seek(dirfd, unix.SEEK_SET, 0), which seeks to offset 0.
        long r = Posix.Lseek(dirfd, 0, 0);
        if (r < 0)
        {
            return HostErrno.FromResult(r);
        }
        byte[] buf = new byte[8192];
        while (true)
        {
            long n = Posix.Getdents64(dirfd, buf);
            if (n < 0)
            {
                return HostErrno.FromResult(n);
            }
            if (n == 0)
            {
                return Errno.NOERRNO;
            }
            ParseDirents(buf.AsSpan(0, (int)n), ref h);
        }
    }

    /// <summary>Delegate overload of ForEachDirent.</summary>
    public static Errno ForEachDirent(int dirfd, DirentHandler h)
    {
        var a = new DelegateHandler(h);
        return ForEachDirent(dirfd, ref a);
    }

    /// <summary>Returns the names of every dirent of dirfd except "." and "..".</summary>
    public static Errno DirentNames(int dirfd, out List<ByteString> names)
    {
        var c = new NameCollector { Names = [] };
        Errno err = ForEachDirent(dirfd, ref c);
        names = c.Names;
        return err;
    }

    /// <summary>renameat(2) as RenameAt2 with zero flags.</summary>
    public static Errno RenameAt(int oldDirFD, string oldName, int newDirFD, string newName) =>
        RenameAt2(oldDirFD, oldName, newDirFD, newName, 0);

    /// <summary>renameat2(2). Empty names pass NULL. Errors go through syserr.FromHost.</summary>
    public static Errno RenameAt2(int oldDirFD, string oldName, int newDirFD, string newName, uint flags)
    {
        if (!CString(oldName, out byte[]? o) || !CString(newName, out byte[]? n))
        {
            return Errno.EINVAL;
        }
        int r = Posix.Renameat2(oldDirFD, o, newDirFD, n, flags);
        return r < 0 ? Gvx.Syserr.FromHost((int)HostErrno.FromResult(r)).ToError() : Errno.NOERRNO;
    }

    /// <summary>utimensat(2). An empty name acts on dirFd itself. Errors go through syserr.FromHost.</summary>
    public static Errno Utimensat(int dirFd, string name, ReadOnlySpan<Timespec> times, int flags)
    {
        if (times.Length != 2)
        {
            throw new ArgumentException("times needs two entries", nameof(times));
        }
        if (!CString(name, out byte[]? nb))
        {
            return Errno.EINVAL;
        }
        int r = Posix.Utimensat(dirFd, nb, times, flags);
        return r < 0 ? Gvx.Syserr.FromHost((int)HostErrno.FromResult(r)).ToError() : Errno.NOERRNO;
    }

    /// <summary>fstatat(2) with AT_SYMLINK_NOFOLLOW. Errors go through syserr.FromHost.</summary>
    public static Errno StatAt(int dirFd, string name, out Stat stat)
    {
        stat = default;
        byte[] nb = Encoding.UTF8.GetBytes(name + "\0");
        if (Array.IndexOf(nb, (byte)0) != nb.Length - 1)
        {
            return Errno.EINVAL;
        }
        Span<byte> raw = stackalloc byte[256];
        int r = Posix.Fstatat(dirFd, nb, raw, 0x100 /* AT_SYMLINK_NOFOLLOW */);
        if (r < 0)
        {
            return Gvx.Syserr.FromHost((int)HostErrno.FromResult(r)).ToError();
        }
        stat = Decode(raw);
        return Errno.NOERRNO;
    }

    /// <summary>fstat(2) (fstatat with AT_EMPTY_PATH). Errors go through syserr.FromHost.</summary>
    public static Errno Fstat(int fd, out Stat stat)
    {
        stat = default;
        Span<byte> raw = stackalloc byte[256];
        int r = Posix.Fstatat(fd, "\0"u8, raw, 0x1000 /* AT_EMPTY_PATH */);
        if (r < 0)
        {
            return Gvx.Syserr.FromHost((int)HostErrno.FromResult(r)).ToError();
        }
        stat = Decode(raw);
        return Errno.NOERRNO;
    }

    /// <summary>Decodes a raw host struct stat.</summary>
    public static Stat DecodeStat(ReadOnlySpan<byte> raw) => Decode(raw);

    private static Stat Decode(ReadOnlySpan<byte> b)
    {
        static Timespec Ts(ReadOnlySpan<byte> b, int off) =>
            new() { Sec = BinaryPrimitives.ReadInt64LittleEndian(b[off..]), Nsec = BinaryPrimitives.ReadInt64LittleEndian(b[(off + 8)..]) };

        if (RuntimeInformation.ProcessArchitecture == Architecture.X64)
        {
            return new Stat
            {
                Dev = BinaryPrimitives.ReadUInt64LittleEndian(b),
                Ino = BinaryPrimitives.ReadUInt64LittleEndian(b[8..]),
                Nlink = BinaryPrimitives.ReadUInt64LittleEndian(b[16..]),
                Mode = BinaryPrimitives.ReadUInt32LittleEndian(b[24..]),
                Uid = BinaryPrimitives.ReadUInt32LittleEndian(b[28..]),
                Gid = BinaryPrimitives.ReadUInt32LittleEndian(b[32..]),
                Rdev = BinaryPrimitives.ReadUInt64LittleEndian(b[40..]),
                Size = BinaryPrimitives.ReadInt64LittleEndian(b[48..]),
                Blksize = BinaryPrimitives.ReadInt64LittleEndian(b[56..]),
                Blocks = BinaryPrimitives.ReadInt64LittleEndian(b[64..]),
                Atim = Ts(b, 72),
                Mtim = Ts(b, 88),
                Ctim = Ts(b, 104),
            };
        }
        // The generic layout of arm64 and other 64-bit architectures.
        return new Stat
        {
            Dev = BinaryPrimitives.ReadUInt64LittleEndian(b),
            Ino = BinaryPrimitives.ReadUInt64LittleEndian(b[8..]),
            Mode = BinaryPrimitives.ReadUInt32LittleEndian(b[16..]),
            Nlink = BinaryPrimitives.ReadUInt32LittleEndian(b[20..]),
            Uid = BinaryPrimitives.ReadUInt32LittleEndian(b[24..]),
            Gid = BinaryPrimitives.ReadUInt32LittleEndian(b[28..]),
            Rdev = BinaryPrimitives.ReadUInt64LittleEndian(b[32..]),
            Size = BinaryPrimitives.ReadInt64LittleEndian(b[48..]),
            Blksize = BinaryPrimitives.ReadInt32LittleEndian(b[56..]),
            Blocks = BinaryPrimitives.ReadInt64LittleEndian(b[64..]),
            Atim = Ts(b, 72),
            Mtim = Ts(b, 88),
            Ctim = Ts(b, 104),
        };
    }

    // Go: unix.BytePtrFromString, or nil for an empty name.
    private static bool CString(string s, out byte[]? b)
    {
        if (s.Length == 0)
        {
            b = null;
            return true;
        }
        b = Encoding.UTF8.GetBytes(s + "\0");
        return Array.IndexOf(b, (byte)0) == b.Length - 1;
    }

    /// <summary>
    /// Parses getdents64(2) records from buf and passes each to h, skipping
    /// "." and "..". Stops at a record whose length is zero, too short, or
    /// past the end of buf.
    /// </summary>
    public static void ParseDirents<THandler>(ReadOnlySpan<byte> buf, ref THandler h)
        where THandler : IDirentHandler, allows ref struct
    {
        while (buf.Length >= NameOff)
        {
            ushort reclen = BinaryPrimitives.ReadUInt16LittleEndian(buf[ReclenOff..]);
            if (reclen == 0 || reclen < NameOff || reclen > buf.Length)
            {
                break;
            }
            ulong ino = BinaryPrimitives.ReadUInt64LittleEndian(buf[InoOff..]);
            long off = BinaryPrimitives.ReadInt64LittleEndian(buf[OffOff..]);
            byte ftype = buf[TypeOff];
            ReadOnlySpan<byte> name = buf[NameOff..reclen];
            int nul = name.IndexOf((byte)0);
            if (nul >= 0)
            {
                name = name[..nul];
            }
            buf = buf[reclen..];
            if (name.SequenceEqual("."u8) || name.SequenceEqual(".."u8))
            {
                continue;
            }
            h.Handle(ino, off, ftype, name, reclen);
        }
    }

    /// <summary>Delegate overload of ParseDirents.</summary>
    public static void ParseDirents(ReadOnlySpan<byte> buf, DirentHandler h)
    {
        var a = new DelegateHandler(h);
        ParseDirents(buf, ref a);
    }

    private readonly struct DelegateHandler(DirentHandler h) : IDirentHandler
    {
        public void Handle(ulong ino, long off, byte ftype, ReadOnlySpan<byte> name, ushort reclen) => h(ino, off, ftype, name, reclen);
    }

    private struct NameCollector : IDirentHandler
    {
        public List<ByteString> Names;

        public readonly void Handle(ulong ino, long off, byte ftype, ReadOnlySpan<byte> name, ushort reclen) => Names.Add(new ByteString(name));
    }
}
