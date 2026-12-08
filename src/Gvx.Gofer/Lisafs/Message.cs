// Port of the variable-size messages of pkg/lisafs/message.go and the MID,
// UID, and GID definitions. Strings are Go strings: byte arrays that need not
// be valid UTF-8.
//
// CheckedUnmarshal reports consumed as Go's len(src)-len(rest): zero on most
// failures, but RenameAt2Req returns its partial progress as Go does.

using System.Text;

namespace Gvx.Lisafs;

/// <summary>Message identifiers (Go: lisafs.MID).</summary>
public enum MID : ushort
{
    Error = 0,
    Mount = 1,
    Channel = 2,
    FStat = 3,
    SetStat = 4,
    Walk = 5,
    WalkStat = 6,
    OpenAt = 7,
    OpenCreateAt = 8,
    Close = 9,
    FSync = 10,
    PWrite = 11,
    PRead = 12,
    MkdirAt = 13,
    MknodAt = 14,
    SymlinkAt = 15,
    LinkAt = 16,
    FStatFS = 17,
    FAllocate = 18,
    ReadLinkAt = 19,
    Flush = 20,
    Connect = 21,
    UnlinkAt = 22,
    RenameAt = 23,
    Getdents64 = 24,
    FGetXattr = 25,
    FSetXattr = 26,
    FListXattr = 27,
    FRemoveXattr = 28,
    BindAt = 29,
    Listen = 30,
    Accept = 31,
    ConnectWithCreds = 32,
    RenameAt2 = 33,
    ConnectWithGroups = 34,
}

/// <summary>Package-level lisafs constants (Go: package lisafs).</summary>
public static partial class Lisafs
{
    public const uint NoUID = uint.MaxValue;
    public const uint NoGID = uint.MaxValue;

    /// <summary>The invalid FDID (Go: InvalidFDID).</summary>
    public const ulong InvalidFDID = 0;

    // Go: WalkStatus values.
    public const byte WalkSuccess = 0;
    public const byte WalkComponentDoesNotExist = 1;
    public const byte WalkComponentSymlink = 2;

    /// <summary>Go: MaxMessageSize: a huge page minus one page.</summary>
    public static uint MaxMessageSize() => (uint)((2 << 20) - Interop.Posix.Getpagesize());

    /// <summary>Go: FDID.Ok.</summary>
    public static bool FDIDOk(ulong fd) => fd != InvalidFDID;
}

/// <summary>A message with no payload (Go: lisafs.EmptyMessage).</summary>
public struct EmptyMessage : IMessage
{
    public readonly int SizeBytes() => 0;

    public readonly int MarshalBytes(Span<byte> dst) => 0;

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        return true;
    }
}

/// <summary>A string with a 16-bit length prefix (Go: lisafs.SizedString).</summary>
public struct SizedString : IMessage
{
    public byte[] Bytes;

    public SizedString(byte[] b) => Bytes = b;

    public SizedString(string s) => Bytes = Encoding.UTF8.GetBytes(s);

    private readonly byte[] B => Bytes ?? [];

    public readonly int SizeBytes() => 2 + B.Length;

    /// <summary>Go writes the length truncated to 16 bits and only that many bytes.</summary>
    public readonly int MarshalBytes(Span<byte> dst)
    {
        ushort n = (ushort)B.Length;
        Wire.PutU16(dst, n);
        B.AsSpan(0, n).CopyTo(dst[2..]);
        return 2 + n;
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        if (src.Length < 2)
        {
            return false;
        }
        int n = Wire.U16(src);
        if (src.Length - 2 < n)
        {
            return false;
        }
        Bytes = src.Slice(2, n).ToArray();
        consumed = 2 + n;
        return true;
    }

    public override readonly string ToString() => Encoding.UTF8.GetString(B);
}

/// <summary>A list of sized strings with a 16-bit count (Go: lisafs.StringArray).</summary>
public struct StringArray : IMessage
{
    public byte[][] Strings;

    public StringArray(byte[][] s) => Strings = s;

    private readonly byte[][] S => Strings ?? [];

    public readonly int SizeBytes()
    {
        int n = 2;
        foreach (var s in S)
        {
            n += 2 + s.Length;
        }
        return n;
    }

    public readonly int MarshalBytes(Span<byte> dst)
    {
        Wire.PutU16(dst, S.Length);
        int off = 2;
        foreach (var s in S)
        {
            off += new SizedString(s).MarshalBytes(dst[off..]);
        }
        return off;
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        if (src.Length < 2)
        {
            return false;
        }
        int n = Wire.U16(src);
        var strs = new byte[n][];
        int off = 2;
        for (int i = 0; i < n; i++)
        {
            var s = default(SizedString);
            if (!s.CheckedUnmarshal(src[off..], out int c))
            {
                Strings = strs[..i];
                return false;
            }
            strs[i] = s.Bytes!;
            off += c;
        }
        Strings = strs;
        consumed = off;
        return true;
    }
}

/// <summary>A list of FDIDs with a 16-bit count (Go: lisafs.FdArray).</summary>
public struct FdArray : IMessage
{
    public ulong[] FDs;

    public FdArray(ulong[] fds) => FDs = fds;

    private readonly ulong[] F => FDs ?? [];

    public readonly int SizeBytes() => 2 + F.Length * 8;

    public readonly int MarshalBytes(Span<byte> dst)
    {
        Wire.PutU16(dst, F.Length);
        for (int i = 0; i < F.Length; i++)
        {
            Wire.PutU64(dst[(2 + i * 8)..], F[i]);
        }
        return 2 + F.Length * 8;
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        FDs = [];
        if (src.Length < 2)
        {
            return false;
        }
        int n = Wire.U16(src);
        if ((long)n * 8 > src.Length - 2)
        {
            return false;
        }
        var fds = new ulong[n];
        for (int i = 0; i < n; i++)
        {
            fds[i] = Wire.U64(src[(2 + i * 8)..]);
        }
        FDs = fds;
        consumed = 2 + n * 8;
        return true;
    }
}

/// <summary>A list of GIDs with a 32-bit count (Go: lisafs.GIDArray).</summary>
public struct GIDArray : IMessage
{
    public uint[] GIDs;

    public GIDArray(uint[] g) => GIDs = g;

    private readonly uint[] G => GIDs ?? [];

    public readonly int SizeBytes() => 4 + G.Length * 4;

    public readonly int MarshalBytes(Span<byte> dst)
    {
        Wire.PutU32(dst, (uint)G.Length);
        for (int i = 0; i < G.Length; i++)
        {
            Wire.PutU32(dst[(4 + i * 4)..], G[i]);
        }
        return 4 + G.Length * 4;
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        GIDs = [];
        if (src.Length < 4)
        {
            return false;
        }
        long n = Wire.U32(src);
        if (n * 4 > src.Length - 4)
        {
            return false;
        }
        var g = new uint[n];
        for (int i = 0; i < n; i++)
        {
            g[i] = Wire.U32(src[(4 + i * 4)..]);
        }
        GIDs = g;
        consumed = 4 + (int)n * 4;
        return true;
    }
}

/// <summary>Go: lisafs.MountResp.</summary>
public struct MountResp : IMessage
{
    public Inode Root;
    public uint MaxMessageSize;
    public MID[] SupportedMs;

    private readonly MID[] M => SupportedMs ?? [];

    public readonly int SizeBytes() => Inode.EncodedSize + 4 + 2 + M.Length * 2;

    public readonly int MarshalBytes(Span<byte> dst)
    {
        int off = Root.MarshalUnsafe(dst);
        Wire.PutU32(dst[off..], MaxMessageSize);
        off += 4;
        Wire.PutU16(dst[off..], M.Length);
        off += 2;
        foreach (var m in M)
        {
            Wire.PutU16(dst[off..], (ushort)m);
            off += 2;
        }
        return off;
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        SupportedMs = [];
        if (SizeBytes() > src.Length)
        {
            return false;
        }
        int off = Root.UnmarshalUnsafe(src);
        MaxMessageSize = Wire.U32(src[off..]);
        off += 4;
        int n = Wire.U16(src[off..]);
        off += 2;
        if (n * 2 > src.Length - off)
        {
            return false;
        }
        var ms = new MID[n];
        for (int i = 0; i < n; i++)
        {
            ms[i] = (MID)Wire.U16(src[(off + i * 2)..]);
        }
        SupportedMs = ms;
        consumed = off + n * 2;
        return true;
    }
}

/// <summary>Go: lisafs.MountReq and the other empty requests and responses use EmptyMessage.</summary>
public struct WalkReq : IMessage
{
    public ulong DirFD;
    public StringArray Path;

    public readonly int SizeBytes() => 8 + Path.SizeBytes();

    public readonly int MarshalBytes(Span<byte> dst)
    {
        Wire.PutU64(dst, DirFD);
        return 8 + Path.MarshalBytes(dst[8..]);
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        Path = default;
        if (SizeBytes() > src.Length)
        {
            return false;
        }
        DirFD = Wire.U64(src);
        if (!Path.CheckedUnmarshal(src[8..], out int c))
        {
            return false;
        }
        consumed = 8 + c;
        return true;
    }
}

/// <summary>Go: lisafs.WalkResp.</summary>
public struct WalkResp : IMessage
{
    public byte Status;
    public Inode[] Inodes;

    private readonly Inode[] I => Inodes ?? [];

    public readonly int SizeBytes() => 3 + I.Length * Inode.EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst)
    {
        dst[0] = Status;
        Wire.PutU16(dst[1..], I.Length);
        int off = 3;
        foreach (var i in I)
        {
            off += i.MarshalUnsafe(dst[off..]);
        }
        return off;
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        Inodes = [];
        if (3 > src.Length)
        {
            return false;
        }
        Status = src[0];
        int n = Wire.U16(src[1..]);
        if ((long)n * Inode.EncodedSize > src.Length - 3)
        {
            return false;
        }
        var inodes = new Inode[n];
        int off = 3;
        for (int i = 0; i < n; i++)
        {
            off += inodes[i].UnmarshalUnsafe(src[off..]);
        }
        Inodes = inodes;
        consumed = off;
        return true;
    }
}

/// <summary>Go: lisafs.WalkStatResp.</summary>
public struct WalkStatResp : IMessage
{
    public Statx[] Stats;

    private readonly Statx[] S => Stats ?? [];

    public readonly int SizeBytes() => 2 + S.Length * Statx.EncodedSize;

    public readonly int MarshalBytes(Span<byte> dst)
    {
        Wire.PutU16(dst, S.Length);
        int off = 2;
        foreach (var s in S)
        {
            off += s.MarshalUnsafe(dst[off..]);
        }
        return off;
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        Stats = [];
        if (2 > src.Length)
        {
            return false;
        }
        int n = Wire.U16(src);
        if ((long)n * Statx.EncodedSize > src.Length - 2)
        {
            return false;
        }
        var stats = new Statx[n];
        int off = 2;
        for (int i = 0; i < n; i++)
        {
            off += stats[i].UnmarshalUnsafe(src[off..]);
        }
        Stats = stats;
        consumed = off;
        return true;
    }
}

/// <summary>Go: lisafs.OpenCreateAtReq.</summary>
public struct OpenCreateAtReq : IMessage
{
    public CreateCommon Common;
    public uint Flags;
    public SizedString Name;

    public readonly int SizeBytes() => CreateCommon.EncodedSize + 4 + Name.SizeBytes();

    public readonly int MarshalBytes(Span<byte> dst)
    {
        int off = Common.MarshalUnsafe(dst);
        Wire.PutU32(dst[off..], Flags);
        return off + 4 + Name.MarshalBytes(dst[(off + 4)..]);
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        Name = default;
        if (SizeBytes() > src.Length)
        {
            return false;
        }
        int off = Common.UnmarshalUnsafe(src);
        Flags = Wire.U32(src[off..]);
        off += 4;
        if (!Name.CheckedUnmarshal(src[off..], out int c))
        {
            return false;
        }
        consumed = off + c;
        return true;
    }
}

/// <summary>Go: lisafs.CloseReq.</summary>
public struct CloseReq : IMessage
{
    public FdArray FDs;

    public readonly int SizeBytes() => FDs.SizeBytes();

    public readonly int MarshalBytes(Span<byte> dst) => FDs.MarshalBytes(dst);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => FDs.CheckedUnmarshal(src, out consumed);
}

/// <summary>Go: lisafs.FsyncReq.</summary>
public struct FsyncReq : IMessage
{
    public FdArray FDs;

    public readonly int SizeBytes() => FDs.SizeBytes();

    public readonly int MarshalBytes(Span<byte> dst) => FDs.MarshalBytes(dst);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => FDs.CheckedUnmarshal(src, out consumed);
}

/// <summary>
/// Go: lisafs.PReadResp. Buf is the caller's destination: decoding fails
/// when the server sends more bytes than it holds.
/// </summary>
public struct PReadResp : IMessage
{
    public ulong NumBytes;
    public Memory<byte> Buf;

    public readonly int SizeBytes() => 8 + (int)NumBytes;

    public readonly int MarshalBytes(Span<byte> dst)
    {
        Wire.PutU64(dst, NumBytes);
        Buf.Span[..(int)NumBytes].CopyTo(dst[8..]);
        return 8 + (int)NumBytes;
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        if (src.Length < 8)
        {
            return false;
        }
        NumBytes = Wire.U64(src);
        if (NumBytes > (ulong)(src.Length - 8) || NumBytes > (ulong)Buf.Length)
        {
            return false;
        }
        Buf = Buf[..(int)NumBytes];
        src.Slice(8, (int)NumBytes).CopyTo(Buf.Span);
        consumed = 8 + (int)NumBytes;
        return true;
    }
}

/// <summary>Go: lisafs.PWriteReq.</summary>
public struct PWriteReq : IMessage
{
    public ulong Offset;
    public ulong FD;
    public uint NumBytes;
    public ReadOnlyMemory<byte> Buf;

    public readonly int SizeBytes() => 20 + (int)NumBytes;

    public readonly int MarshalBytes(Span<byte> dst)
    {
        Wire.PutU64(dst, Offset);
        Wire.PutU64(dst[8..], FD);
        Wire.PutU32(dst[16..], NumBytes);
        Buf.Span[..(int)NumBytes].CopyTo(dst[20..]);
        return 20 + (int)NumBytes;
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        NumBytes = 0;
        if (20 > src.Length)
        {
            return false;
        }
        Offset = Wire.U64(src);
        FD = Wire.U64(src[8..]);
        NumBytes = Wire.U32(src[16..]);
        if (NumBytes > (uint)(src.Length - 20))
        {
            return false;
        }
        Buf = src.Slice(20, (int)NumBytes).ToArray();
        consumed = 20 + (int)NumBytes;
        return true;
    }
}

/// <summary>Go: lisafs.MkdirAtReq.</summary>
public struct MkdirAtReq : IMessage
{
    public CreateCommon Common;
    public SizedString Name;

    public readonly int SizeBytes() => CreateCommon.EncodedSize + Name.SizeBytes();

    public readonly int MarshalBytes(Span<byte> dst)
    {
        int off = Common.MarshalUnsafe(dst);
        return off + Name.MarshalBytes(dst[off..]);
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        Name = default;
        if (SizeBytes() > src.Length)
        {
            return false;
        }
        int off = Common.UnmarshalUnsafe(src);
        if (!Name.CheckedUnmarshal(src[off..], out int c))
        {
            return false;
        }
        consumed = off + c;
        return true;
    }
}

/// <summary>Go: lisafs.MknodAtReq.</summary>
public struct MknodAtReq : IMessage
{
    public CreateCommon Common;
    public uint Minor;
    public uint Major;
    public SizedString Name;

    public readonly int SizeBytes() => CreateCommon.EncodedSize + 8 + Name.SizeBytes();

    public readonly int MarshalBytes(Span<byte> dst)
    {
        int off = Common.MarshalUnsafe(dst);
        Wire.PutU32(dst[off..], Minor);
        Wire.PutU32(dst[(off + 4)..], Major);
        return off + 8 + Name.MarshalBytes(dst[(off + 8)..]);
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        Name = default;
        if (SizeBytes() > src.Length)
        {
            return false;
        }
        int off = Common.UnmarshalUnsafe(src);
        Minor = Wire.U32(src[off..]);
        Major = Wire.U32(src[(off + 4)..]);
        off += 8;
        if (!Name.CheckedUnmarshal(src[off..], out int c))
        {
            return false;
        }
        consumed = off + c;
        return true;
    }
}

/// <summary>Go: lisafs.SymlinkAtReq.</summary>
public struct SymlinkAtReq : IMessage
{
    public ulong DirFD;
    public uint UID;
    public uint GID;
    public SizedString Name;
    public SizedString Target;

    public readonly int SizeBytes() => 16 + Name.SizeBytes() + Target.SizeBytes();

    public readonly int MarshalBytes(Span<byte> dst)
    {
        Wire.PutU64(dst, DirFD);
        Wire.PutU32(dst[8..], UID);
        Wire.PutU32(dst[12..], GID);
        int off = 16 + Name.MarshalBytes(dst[16..]);
        return off + Target.MarshalBytes(dst[off..]);
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        Name = default;
        Target = default;
        if (SizeBytes() > src.Length)
        {
            return false;
        }
        DirFD = Wire.U64(src);
        UID = Wire.U32(src[8..]);
        GID = Wire.U32(src[12..]);
        if (!Name.CheckedUnmarshal(src[16..], out int c1) || !Target.CheckedUnmarshal(src[(16 + c1)..], out int c2))
        {
            return false;
        }
        consumed = 16 + c1 + c2;
        return true;
    }
}

/// <summary>Go: lisafs.LinkAtReq.</summary>
public struct LinkAtReq : IMessage
{
    public ulong DirFD;
    public ulong Target;
    public SizedString Name;

    public readonly int SizeBytes() => 16 + Name.SizeBytes();

    public readonly int MarshalBytes(Span<byte> dst)
    {
        Wire.PutU64(dst, DirFD);
        Wire.PutU64(dst[8..], Target);
        return 16 + Name.MarshalBytes(dst[16..]);
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        Name = default;
        if (SizeBytes() > src.Length)
        {
            return false;
        }
        DirFD = Wire.U64(src);
        Target = Wire.U64(src[8..]);
        if (!Name.CheckedUnmarshal(src[16..], out int c))
        {
            return false;
        }
        consumed = 16 + c;
        return true;
    }
}

/// <summary>Go: lisafs.ReadLinkAtResp, FGetXattrResp, and AcceptResp: one sized string.</summary>
public struct StringResp : IMessage
{
    public SizedString Value;

    public readonly int SizeBytes() => Value.SizeBytes();

    public readonly int MarshalBytes(Span<byte> dst) => Value.MarshalBytes(dst);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Value.CheckedUnmarshal(src, out consumed);
}

/// <summary>Go: lisafs.ConnectWithGroupsReq.</summary>
public struct ConnectWithGroupsReq : IMessage
{
    public ConnectWithCredsReq Creds;
    public GIDArray Groups;

    public readonly int SizeBytes() => ConnectWithCredsReq.EncodedSize + Groups.SizeBytes();

    public readonly int MarshalBytes(Span<byte> dst)
    {
        int off = Creds.MarshalUnsafe(dst);
        return off + Groups.MarshalBytes(dst[off..]);
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        Groups = default;
        if (SizeBytes() > src.Length)
        {
            return false;
        }
        int off = Creds.UnmarshalUnsafe(src);
        if (!Groups.CheckedUnmarshal(src[off..], out int c))
        {
            return false;
        }
        consumed = off + c;
        return true;
    }
}

/// <summary>Go: lisafs.BindAtReq.</summary>
public struct BindAtReq : IMessage
{
    public CreateCommon Common;
    public uint SockType;
    public SizedString Name;

    public readonly int SizeBytes() => CreateCommon.EncodedSize + 4 + Name.SizeBytes();

    public readonly int MarshalBytes(Span<byte> dst)
    {
        int off = Common.MarshalUnsafe(dst);
        Wire.PutU32(dst[off..], SockType);
        return off + 4 + Name.MarshalBytes(dst[(off + 4)..]);
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        Name = default;
        if (SizeBytes() > src.Length)
        {
            return false;
        }
        int off = Common.UnmarshalUnsafe(src);
        SockType = Wire.U32(src[off..]);
        off += 4;
        if (!Name.CheckedUnmarshal(src[off..], out int c))
        {
            return false;
        }
        consumed = off + c;
        return true;
    }
}

/// <summary>Go: lisafs.UnlinkAtReq.</summary>
public struct UnlinkAtReq : IMessage
{
    public ulong DirFD;
    public uint Flags;
    public SizedString Name;

    public readonly int SizeBytes() => 12 + Name.SizeBytes();

    public readonly int MarshalBytes(Span<byte> dst)
    {
        Wire.PutU64(dst, DirFD);
        Wire.PutU32(dst[8..], Flags);
        return 12 + Name.MarshalBytes(dst[12..]);
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        Name = default;
        if (SizeBytes() > src.Length)
        {
            return false;
        }
        DirFD = Wire.U64(src);
        Flags = Wire.U32(src[8..]);
        if (!Name.CheckedUnmarshal(src[12..], out int c))
        {
            return false;
        }
        consumed = 12 + c;
        return true;
    }
}

/// <summary>Go: lisafs.RenameAtReq.</summary>
public struct RenameAtReq : IMessage
{
    public ulong OldDir;
    public ulong NewDir;
    public SizedString OldName;
    public SizedString NewName;

    public readonly int SizeBytes() => 16 + OldName.SizeBytes() + NewName.SizeBytes();

    public readonly int MarshalBytes(Span<byte> dst)
    {
        Wire.PutU64(dst, OldDir);
        Wire.PutU64(dst[8..], NewDir);
        int off = 16 + OldName.MarshalBytes(dst[16..]);
        return off + NewName.MarshalBytes(dst[off..]);
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        OldName = default;
        NewName = default;
        if (SizeBytes() > src.Length)
        {
            return false;
        }
        OldDir = Wire.U64(src);
        NewDir = Wire.U64(src[8..]);
        if (!OldName.CheckedUnmarshal(src[16..], out int c1) || !NewName.CheckedUnmarshal(src[(16 + c1)..], out int c2))
        {
            return false;
        }
        consumed = 16 + c1 + c2;
        return true;
    }
}

/// <summary>Go: lisafs.RenameAt2Req.</summary>
public struct RenameAt2Req : IMessage
{
    public RenameAtReq Rename;
    public uint Flags;

    public readonly int SizeBytes() => Rename.SizeBytes() + 4;

    public readonly int MarshalBytes(Span<byte> dst)
    {
        int off = Rename.MarshalBytes(dst);
        Wire.PutU32(dst[off..], Flags);
        return off + 4;
    }

    /// <summary>
    /// Go checks the size with the current names, and a short flags field
    /// returns the progress made so far as consumed.
    /// </summary>
    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        if (SizeBytes() > src.Length)
        {
            return false;
        }
        if (!Rename.CheckedUnmarshal(src, out int c))
        {
            return false;
        }
        consumed = c;
        if (src.Length - c < 4)
        {
            return false;
        }
        Flags = Wire.U32(src[c..]);
        consumed = c + 4;
        return true;
    }
}

/// <summary>Go: lisafs.Dirent64.</summary>
public struct Dirent64 : IMessage
{
    public ulong Ino;
    public uint DevMinor;
    public uint DevMajor;
    public ulong Off;
    public byte Type;
    public SizedString Name;

    public readonly int SizeBytes() => 25 + Name.SizeBytes();

    public readonly int MarshalBytes(Span<byte> dst)
    {
        Wire.PutU64(dst, Ino);
        Wire.PutU32(dst[8..], DevMinor);
        Wire.PutU32(dst[12..], DevMajor);
        Wire.PutU64(dst[16..], Off);
        dst[24] = Type;
        return 25 + Name.MarshalBytes(dst[25..]);
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        Name = default;
        if (SizeBytes() > src.Length)
        {
            return false;
        }
        Ino = Wire.U64(src);
        DevMinor = Wire.U32(src[8..]);
        DevMajor = Wire.U32(src[12..]);
        Off = Wire.U64(src[16..]);
        Type = src[24];
        if (!Name.CheckedUnmarshal(src[25..], out int c))
        {
            return false;
        }
        consumed = 25 + c;
        return true;
    }
}

/// <summary>Go: lisafs.Getdents64Resp.</summary>
public struct Getdents64Resp : IMessage
{
    public Dirent64[] Dirents;

    private readonly Dirent64[] D => Dirents ?? [];

    public readonly int SizeBytes()
    {
        int n = 2;
        foreach (var d in D)
        {
            n += d.SizeBytes();
        }
        return n;
    }

    public readonly int MarshalBytes(Span<byte> dst)
    {
        Wire.PutU16(dst, D.Length);
        int off = 2;
        foreach (var d in D)
        {
            off += d.MarshalBytes(dst[off..]);
        }
        return off;
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        Dirents = [];
        if (2 > src.Length)
        {
            return false;
        }
        int n = Wire.U16(src);
        var ds = new Dirent64[n];
        int off = 2;
        for (int i = 0; i < n; i++)
        {
            if (!ds[i].CheckedUnmarshal(src[off..], out int c))
            {
                Dirents = ds;
                return false;
            }
            off += c;
        }
        Dirents = ds;
        consumed = off;
        return true;
    }
}

/// <summary>Go: lisafs.FGetXattrReq.</summary>
public struct FGetXattrReq : IMessage
{
    public ulong FD;
    public uint BufSize;
    public SizedString Name;

    public readonly int SizeBytes() => 12 + Name.SizeBytes();

    public readonly int MarshalBytes(Span<byte> dst)
    {
        Wire.PutU64(dst, FD);
        Wire.PutU32(dst[8..], BufSize);
        return 12 + Name.MarshalBytes(dst[12..]);
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        Name = default;
        if (SizeBytes() > src.Length)
        {
            return false;
        }
        FD = Wire.U64(src);
        BufSize = Wire.U32(src[8..]);
        if (!Name.CheckedUnmarshal(src[12..], out int c))
        {
            return false;
        }
        consumed = 12 + c;
        return true;
    }
}

/// <summary>Go: lisafs.FSetXattrReq.</summary>
public struct FSetXattrReq : IMessage
{
    public ulong FD;
    public uint Flags;
    public SizedString Name;
    public SizedString Value;

    public readonly int SizeBytes() => 12 + Name.SizeBytes() + Value.SizeBytes();

    public readonly int MarshalBytes(Span<byte> dst)
    {
        Wire.PutU64(dst, FD);
        Wire.PutU32(dst[8..], Flags);
        int off = 12 + Name.MarshalBytes(dst[12..]);
        return off + Value.MarshalBytes(dst[off..]);
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        Name = default;
        Value = default;
        if (SizeBytes() > src.Length)
        {
            return false;
        }
        FD = Wire.U64(src);
        Flags = Wire.U32(src[8..]);
        if (!Name.CheckedUnmarshal(src[12..], out int c1) || !Value.CheckedUnmarshal(src[(12 + c1)..], out int c2))
        {
            return false;
        }
        consumed = 12 + c1 + c2;
        return true;
    }
}

/// <summary>Go: lisafs.FRemoveXattrReq.</summary>
public struct FRemoveXattrReq : IMessage
{
    public ulong FD;
    public SizedString Name;

    public readonly int SizeBytes() => 8 + Name.SizeBytes();

    public readonly int MarshalBytes(Span<byte> dst)
    {
        Wire.PutU64(dst, FD);
        return 8 + Name.MarshalBytes(dst[8..]);
    }

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed)
    {
        consumed = 0;
        Name = default;
        if (SizeBytes() > src.Length)
        {
            return false;
        }
        FD = Wire.U64(src);
        if (!Name.CheckedUnmarshal(src[8..], out int c))
        {
            return false;
        }
        consumed = 8 + c;
        return true;
    }
}

/// <summary>Go: lisafs.FListXattrResp.</summary>
public struct FListXattrResp : IMessage
{
    public StringArray Xattrs;

    public readonly int SizeBytes() => Xattrs.SizeBytes();

    public readonly int MarshalBytes(Span<byte> dst) => Xattrs.MarshalBytes(dst);

    public bool CheckedUnmarshal(ReadOnlySpan<byte> src, out int consumed) => Xattrs.CheckedUnmarshal(src, out consumed);
}
