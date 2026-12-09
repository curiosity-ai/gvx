// The host ABI of internal/gvxshim on Linux and macOS (platform_unix.go,
// platform_linux.go, platform_darwin.go): the flag values, the stat record,
// and the libc calls whose symbols or layouts differ on macOS. The macOS
// values are pinned by tests/golden/gvxshimdarwin/layout.txt.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Interop;

namespace Gvx.Internal.Gvxshim;

/// <summary>Constants of internal/xsys/unix and syscall for the shim's host.</summary>
public static class ShimAbi
{
    /// <summary>The shim runs on macOS.</summary>
    [System.Runtime.Versioning.SupportedOSPlatformGuard("macos")]
    public static readonly bool Darwin = OperatingSystem.IsMacOS();

    private static readonly bool s_x64 = RuntimeInformation.ProcessArchitecture == Architecture.X64;

    public static readonly int O_CREAT = Darwin ? Mac.O_CREAT : 0x40;
    public static readonly int O_EXCL = Darwin ? Mac.O_EXCL : 0x80;
    public static readonly int O_TRUNC = Darwin ? Mac.O_TRUNC : 0x200;
    public static readonly int O_APPEND = Darwin ? Mac.O_APPEND : 0x400;
    public static readonly int O_NONBLOCK = Darwin ? Mac.O_NONBLOCK : 0x800;
    public static readonly int O_CLOEXEC = Darwin ? Mac.O_CLOEXEC : 0x80000;
    public static readonly int O_NOFOLLOW = Darwin ? Mac.O_NOFOLLOW : s_x64 ? 0x20000 : 0x8000;
    public static readonly int O_DIRECTORY = Darwin ? Mac.O_DIRECTORY : s_x64 ? 0x10000 : 0x4000;
    public static readonly int AT_FDCWD = Darwin ? Mac.AT_FDCWD : -100;
    public static readonly int AT_REMOVEDIR = Darwin ? Mac.AT_REMOVEDIR : 0x200;
    public static readonly int AT_SYMLINK_NOFOLLOW = Darwin ? Mac.AT_SYMLINK_NOFOLLOW : 0x100;
    public const int AT_EMPTY_PATH = 0x1000;
    public static readonly int F_DUPFD_CLOEXEC = Darwin ? Mac.F_DUPFD_CLOEXEC : 1030;
    public const int F_GETFL = 3;
    public const int F_SETFL = 4;
    public const int F_SETFD = 2;
    public const int FD_CLOEXEC = 1;
    public const int LOCK_EX = 2;
    public const int LOCK_NB = 4;
    public const int LOCK_UN = 8;

    /// <summary>The macOS values (tests compare them with the golden on every host).</summary>
    internal static class Mac
    {
        public const int O_CREAT = 0x200;
        public const int O_EXCL = 0x800;
        public const int O_TRUNC = 0x400;
        public const int O_APPEND = 0x8;
        public const int O_NONBLOCK = 0x4;
        public const int O_CLOEXEC = 0x1000000;
        public const int O_NOFOLLOW = 0x100;
        public const int O_DIRECTORY = 0x100000;
        public const int AT_FDCWD = -2;
        public const int AT_REMOVEDIR = 0x80;
        public const int AT_SYMLINK_NOFOLLOW = 0x20;
        public const int F_DUPFD_CLOEXEC = 67;
        public const int SOL_SOCKET = 0xffff;
        public const int S_IFSOCK = 0xc000;
        public const int StatDev = 0;
        public const int StatMode = 4;
        public const int StatNlink = 6;
        public const int StatIno = 8;
        public const int StatUid = 16;
        public const int StatSize = 144;
    }

    /// <summary>SOL_LOCAL and LOCAL_PEERCRED (macOS): getsockopt returns a struct xucred.</summary>
    public const int SOL_LOCAL = 0;
    public const int LOCAL_PEERCRED = 1;

    /// <summary>sizeof(struct xucred) and the offset of cr_uid.</summary>
    public const int XucredSize = 76;
    public const int XucredUid = 4;

    /// <summary>Parses a raw struct stat of the host (Linux by architecture, or macOS with 64-bit inodes).</summary>
    public static HostStat ParseStat(ReadOnlySpan<byte> st)
    {
        if (Darwin)
        {
            return ParseDarwinStat(st);
        }
        if (RuntimeInformation.ProcessArchitecture == Architecture.Arm64)
        {
            return new HostStat(MemoryMarshal.Read<ulong>(st), MemoryMarshal.Read<ulong>(st[8..]), MemoryMarshal.Read<uint>(st[20..]),
                MemoryMarshal.Read<uint>(st[16..]), MemoryMarshal.Read<uint>(st[24..]));
        }
        return new HostStat(MemoryMarshal.Read<ulong>(st), MemoryMarshal.Read<ulong>(st[8..]), MemoryMarshal.Read<ulong>(st[16..]),
            MemoryMarshal.Read<uint>(st[24..]), MemoryMarshal.Read<uint>(st[28..]));
    }

    /// <summary>
    /// Parses a macOS struct stat with 64-bit inodes: dev int32 (sign-extended,
    /// as uint64(st.Dev) is in Go), mode and nlink uint16, ino uint64, uid.
    /// </summary>
    internal static HostStat ParseDarwinStat(ReadOnlySpan<byte> st) =>
        new((ulong)(long)BinaryPrimitives.ReadInt32LittleEndian(st[Mac.StatDev..]), BinaryPrimitives.ReadUInt64LittleEndian(st[Mac.StatIno..]),
            BinaryPrimitives.ReadUInt16LittleEndian(st[Mac.StatNlink..]), BinaryPrimitives.ReadUInt16LittleEndian(st[Mac.StatMode..]),
            BinaryPrimitives.ReadUInt32LittleEndian(st[Mac.StatUid..]));

    /// <summary>fstat into st (256 bytes); the result is 0 or a negated host errno.</summary>
    public static int Fstat(int fd, Span<byte> st) => Darwin ? DarwinFs.Fstat(fd, st) : Posix.Fstatat(fd, "\0"u8, st, AT_EMPTY_PATH);

    /// <summary>fstatat into st (256 bytes).</summary>
    public static int Fstatat(int dirfd, ReadOnlySpan<byte> name, Span<byte> st, int flags) =>
        Darwin ? DarwinFs.Fstatat(dirfd, name, st, flags) : Posix.Fstatat(dirfd, name, st, flags);

    public static int Mkdirat(int dirfd, ReadOnlySpan<byte> name, uint mode) =>
        Darwin ? DarwinFs.Mkdirat(dirfd, name, mode) : Posix.Mkdirat(dirfd, name, mode);

    public static int Unlinkat(int dirfd, ReadOnlySpan<byte> name, int flags) =>
        Darwin ? DarwinFs.Unlinkat(dirfd, name, flags) : Posix.Unlinkat(dirfd, name, flags);

    /// <summary>fchmodat; macOS honors AT_SYMLINK_NOFOLLOW (platform_darwin.go passes it), Linux takes 0.</summary>
    public static int Fchmodat(int dirfd, ReadOnlySpan<byte> name, uint mode, int flags) =>
        Darwin ? DarwinFs.Fchmodat(dirfd, name, mode, flags) : Posix.Fchmodat(dirfd, name, mode);

    public static int Flock(int fd, int op) => Darwin ? DarwinFs.Flock(fd, op) : Posix.Flock(fd, op);

    /// <summary>renameat (Linux renameat2 with no flags).</summary>
    public static int Renameat(int oldDir, ReadOnlySpan<byte> oldName, int newDir, ReadOnlySpan<byte> newName) =>
        Darwin ? DarwinFs.Renameat(oldDir, oldName, newDir, newName) : Posix.Renameat2(oldDir, oldName, newDir, newName, 0);

    /// <summary>os.Pipe: a close-on-exec pipe (pipe plus FD_CLOEXEC on macOS).</summary>
    public static int Pipe(out int r, out int w)
    {
        if (!Darwin)
        {
            return Posix.Pipe2(0x80000 /* O_CLOEXEC */, out r, out w);
        }
        int e = Posix.Pipe2(0, out r, out w);
        if (e < 0)
        {
            return e;
        }
        Posix.Fcntl(r, F_SETFD, FD_CLOEXEC);
        Posix.Fcntl(w, F_SETFD, FD_CLOEXEC);
        return 0;
    }
}
