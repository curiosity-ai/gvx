// The libc constants and struct stat offsets that the volume store and the
// ephemeral staging files of pkg/gvx read on Unix hosts (volumes_unix.go and
// ephemeral_volume_unix.go reach them through syscall.Stat_t and the unix
// package). The macOS values are pinned by golden gvxhost (hostabi.txt).

using System.Runtime.InteropServices;
using Gvx.Interop;

namespace Gvx.Sdk;

/// <summary>The open flags, at-flags, and struct stat layout of a Unix host.</summary>
internal sealed record UnixHostAbi(
    bool Darwin,
    int AtFdcwd,
    int AtSymlinkNofollow,
    int ModeOffset,
    bool Mode16,
    int UidOffset,
    int SizeOffset,
    int BlocksOffset,
    int MtimOffset,
    int ORdonly,
    int ORdwr,
    int OCreat,
    int OExcl,
    int ODirectory,
    int OCloexec,
    int ONofollow)
{
    /// <summary>linux/amd64.</summary>
    public static readonly UnixHostAbi LinuxAmd64 = new(false, -100, 0x100, 24, false, 28, 48, 64, 88, 0, 2, 0x40, 0x80, 0x10000, 0x80000, 0x20000);

    /// <summary>linux/arm64 (the generic layout).</summary>
    public static readonly UnixHostAbi LinuxArm64 = new(false, -100, 0x100, 16, false, 24, 48, 64, 88, 0, 2, 0x40, 0x80, 0x4000, 0x80000, 0x8000);

    /// <summary>darwin/amd64 and darwin/arm64 (libSystem struct stat with 64-bit inodes).</summary>
    public static readonly UnixHostAbi DarwinAbi = new(true, -2, 0x20, 4, true, 16, 96, 104, 48, 0, 2, 0x200, 0x800, 0x100000, 0x1000000, 0x100);

    /// <summary>The ABI of this host.</summary>
    public static readonly UnixHostAbi Host = OperatingSystem.IsMacOS() ? DarwinAbi
        : RuntimeInformation.ProcessArchitecture == Architecture.X64 ? LinuxAmd64 : LinuxArm64;

    /// <summary>The size of a buffer that holds struct stat on every host.</summary>
    public const int StatBufferSize = 256;

    /// <summary>fstatat(2). Returns 0 or the negated errno.</summary>
    public int Fstatat(int dirfd, ReadOnlySpan<byte> name, Span<byte> st, int flags) =>
        Darwin ? DarwinFs.Fstatat(dirfd, name, st, flags) : Posix.Fstatat(dirfd, name, st, flags);

    /// <summary>unlinkat(2). Returns 0 or the negated errno.</summary>
    public int Unlinkat(int dirfd, ReadOnlySpan<byte> name, int flags) =>
        Darwin ? DarwinFs.Unlinkat(dirfd, name, flags) : Posix.Unlinkat(dirfd, name, flags);

    /// <summary>flock(2). Returns 0 or the negated errno.</summary>
    public int Flock(int fd, int op) => Darwin ? DarwinFs.Flock(fd, op) : Posix.Flock(fd, op);

    /// <summary>st_mode of a struct stat.</summary>
    public uint Mode(ReadOnlySpan<byte> st) =>
        Mode16 ? MemoryMarshal.Read<ushort>(st[ModeOffset..]) : MemoryMarshal.Read<uint>(st[ModeOffset..]);

    /// <summary>st_uid of a struct stat.</summary>
    public uint Uid(ReadOnlySpan<byte> st) => MemoryMarshal.Read<uint>(st[UidOffset..]);
}
