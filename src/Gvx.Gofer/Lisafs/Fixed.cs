// Fixed-layout lisafs messages, ported from the go_marshal output for
// pkg/lisafs (lisafs_abi_autogen_unsafe.go) and the struct definitions in
// message.go, statx.go, sock.go, and channel.go. Layouts are packed and
// little-endian. A script wrote this file from the Go field lists.
//
// MarshalUnsafe copies the whole struct, padding included, as Go's memmove
// does. MarshalBytes writes each field but skips the struct's own padding,
// leaving those destination bytes as they were, as go_marshal's MarshalBytes
// does. Nested structs are always copied whole. Padding fields keep the
// bytes they were decoded from, so round trips match Go.

using System.Runtime.InteropServices;

namespace Gvx.Lisafs;


/// <summary>Go: lisafs.StatxTimestamp (16 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct StatxTimestamp : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 16;

    public long Sec;
    public uint Nsec;
    internal int Pad0;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.PutSkipping(this, dst, 12, 4);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.Statx (144 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct Statx : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 144;

    public uint Mask;
    public uint Blksize;
    public ulong Attributes;
    public uint Nlink;
    public uint UID;
    public uint GID;
    public ushort Mode;
    internal ushort Pad0;
    public ulong Ino;
    public ulong Size;
    public ulong Blocks;
    public ulong AttributesMask;
    public StatxTimestamp Atime;
    public StatxTimestamp Btime;
    public StatxTimestamp Ctime;
    public StatxTimestamp Mtime;
    public uint RdevMajor;
    public uint RdevMinor;
    public uint DevMajor;
    public uint DevMinor;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.PutSkipping(this, dst, 30, 2);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.Timespec (16 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct Timespec : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 16;

    public long Sec;
    public long Nsec;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.Inode (152 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct Inode : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 152;

    public ulong ControlFD;
    public Statx Stat;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.ChannelResp (16 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct ChannelResp : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 16;

    public long DataOffset;
    public ulong DataLength;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.ErrorResp (4 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct ErrorResp : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 4;

    public uint Errno;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.StatReq (8 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct StatReq : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 8;

    public ulong FD;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.SetStatReq (64 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct SetStatReq : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 64;

    public ulong FD;
    public uint Mask;
    public uint Mode;
    public uint UID;
    public uint GID;
    public ulong Size;
    public Timespec Atime;
    public Timespec Mtime;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.SetStatResp (8 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct SetStatResp : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 8;

    public uint FailureMask;
    public uint FailureErrNo;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.OpenAtReq (16 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct OpenAtReq : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 16;

    public ulong FD;
    public uint Flags;
    internal uint Pad0;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.PutSkipping(this, dst, 12, 4);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.OpenAtResp (8 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct OpenAtResp : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 8;

    public ulong OpenFD;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.CreateCommon (24 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct CreateCommon : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 24;

    public ulong DirFD;
    public uint UID;
    public uint GID;
    public ushort Mode;
    internal ushort Pad0;
    internal uint Pad1;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.PutSkipping(this, dst, 18, 2, 20, 4);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.OpenCreateAtResp (160 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct OpenCreateAtResp : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 160;

    public Inode Child;
    public ulong NewFD;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.PReadReq (24 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct PReadReq : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 24;

    public ulong Offset;
    public ulong FD;
    public uint Count;
    internal uint Pad0;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.PutSkipping(this, dst, 20, 4);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.PWriteResp (8 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct PWriteResp : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 8;

    public ulong Count;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.MkdirAtResp (152 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct MkdirAtResp : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 152;

    public Inode ChildDir;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.MknodAtResp (152 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct MknodAtResp : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 152;

    public Inode Child;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.SymlinkAtResp (152 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct SymlinkAtResp : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 152;

    public Inode Symlink;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.LinkAtResp (152 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct LinkAtResp : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 152;

    public Inode Link;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.FStatFSReq (8 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct FStatFSReq : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 8;

    public ulong FD;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.StatFS (64 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct StatFS : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 64;

    public ulong Type;
    public long BlockSize;
    public ulong Blocks;
    public ulong BlocksFree;
    public ulong BlocksAvailable;
    public ulong Files;
    public ulong FilesFree;
    public ulong NameLength;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.FAllocateReq (32 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct FAllocateReq : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 32;

    public ulong FD;
    public ulong Mode;
    public ulong Offset;
    public ulong Length;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.ReadLinkAtReq (8 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct ReadLinkAtReq : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 8;

    public ulong FD;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.FlushReq (8 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct FlushReq : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 8;

    public ulong FD;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.ConnectReq (16 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct ConnectReq : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 16;

    public ulong FD;
    public uint SockType;
    internal uint Pad0;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.PutSkipping(this, dst, 12, 4);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.ConnectWithCredsReq (24 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct ConnectWithCredsReq : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 24;

    public ConnectReq ConnectReq;
    public uint UID;
    public uint GID;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.BindAtResp (160 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct BindAtResp : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 160;

    public Inode Child;
    public ulong BoundSocketFD;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.ListenReq (16 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct ListenReq : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 16;

    public ulong FD;
    public int Backlog;
    internal uint Pad0;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.PutSkipping(this, dst, 12, 4);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.AcceptReq (8 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct AcceptReq : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 8;

    public ulong FD;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.Getdents64Req (16 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct Getdents64Req : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 16;

    public ulong DirFD;
    public int Count;
    internal uint Pad0;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.PutSkipping(this, dst, 12, 4);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.FListXattrReq (16 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct FListXattrReq : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 16;

    public ulong FD;
    public ulong Size;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.Put(this, dst);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.SockHeader (8 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct SockHeader : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 8;

    public uint PayloadLen;
    public ushort Message;
    internal ushort Pad0;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.PutSkipping(this, dst, 6, 2);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}

/// <summary>Go: lisafs.ChannelHeader (4 bytes).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
public partial struct ChannelHeader : IFixedMessage
{
    /// <summary>The encoded size.</summary>
    public const int EncodedSize = 4;

    public ushort Message;
    public byte NumFDs;
    internal byte Pad0;

    public readonly int SizeBytes() => EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst) => Wire.PutSkipping(this, dst, 3, 1);

    public readonly int MarshalUnsafe(Span<byte> dst) => Wire.Put(this, dst);

    public int UnmarshalUnsafe(ReadOnlySpan<byte> src) => Wire.Get(out this, src);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Wire.Checked(out this, src, out consumed);
}
