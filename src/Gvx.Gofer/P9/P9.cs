// Port of pkg/p9/p9.go. This fork keeps only the 9P type helpers that the
// gofer and the sentry share; it has no 9P message codec, client, or server.

using System.Globalization;
using System.Text;

namespace Gvx.P9;

/// <summary>9P open flags (Go: p9.OpenFlags).</summary>
public readonly record struct OpenFlags(uint Value)
{
    public static readonly OpenFlags ReadOnly = new(0);
    public static readonly OpenFlags WriteOnly = new(1);
    public static readonly OpenFlags ReadWrite = new(2);
    public static readonly OpenFlags OpenFlagsModeMask = new(3);
    public static readonly OpenFlags OpenTruncate = new(0x200);

    public static implicit operator uint(OpenFlags f) => f.Value;

    public static implicit operator OpenFlags(uint v) => new(v);

    /// <summary>Go: OpenFlags.OSFlags.</summary>
    public long OSFlags() => Value;

    /// <summary>Go: OpenFlags.String, e.g. "ReadWrite|OpenTruncate|0100".</summary>
    public override string ToString()
    {
        var sb = new StringBuilder();
        uint mode = Value & 3;
        sb.Append(mode switch
        {
            0 => "ReadOnly",
            1 => "WriteOnly",
            2 => "ReadWrite",
            _ => GoOctal(mode),
        });
        uint other = Value & ~3u;
        if ((other & 0x200) != 0)
        {
            sb.Append("|OpenTruncate");
            other &= ~0x200u;
        }
        if (other != 0)
        {
            sb.Append('|').Append(GoOctal(other));
        }
        return sb.ToString();
    }

    /// <summary>Go fmt %#o: a leading 0 unless the value is 0.</summary>
    internal static string GoOctal(ulong v) => v == 0 ? "0" : "0" + Convert.ToString((long)v, 8);
}

/// <summary>9P socket types (Go: p9.SocketType).</summary>
public enum SocketType : uint
{
    StreamSocket = 0,
    DgramSocket = 1,
    SeqpacketSocket = 2,
    AnonymousSocket = 3,
}

/// <summary>9P file modes (Go: p9.FileMode).</summary>
public readonly record struct FileMode(uint Value)
{
    public const uint FileModeMask = 0xF000;
    public const uint ModeSocket = 0xC000;
    public const uint ModeSymlink = 0xA000;
    public const uint ModeRegular = 0x8000;
    public const uint ModeBlockDevice = 0x6000;
    public const uint ModeDirectory = 0x4000;
    public const uint ModeCharacterDevice = 0x2000;
    public const uint ModeNamedPipe = 0x1000;
    public const uint Read = 4;
    public const uint Write = 2;
    public const uint Exec = 1;
    public const uint AllPermissions = 0x1FF;
    public const uint Sticky = 0x200;
    public const uint SetGID = 0x400;
    public const uint SetUID = 0x800;
    private const uint PermissionsMask = 0xFFF;

    public static implicit operator uint(FileMode m) => m.Value;

    public static implicit operator FileMode(uint v) => new(v);

    public FileMode FileType() => Value & FileModeMask;

    public FileMode Permissions() => Value & PermissionsMask;

    public FileMode Writable() => Value | 0x92;

    public bool IsReadable() => (Value & 0x124) != 0;

    public bool IsWritable() => (Value & 0x92) != 0;

    public bool IsExecutable() => (Value & 0x49) != 0;

    public bool IsRegular() => (Value & FileModeMask) == ModeRegular;

    public bool IsDir() => (Value & FileModeMask) == ModeDirectory;

    public bool IsNamedPipe() => (Value & FileModeMask) == ModeNamedPipe;

    public bool IsCharacterDevice() => (Value & FileModeMask) == ModeCharacterDevice;

    public bool IsBlockDevice() => (Value & FileModeMask) == ModeBlockDevice;

    public bool IsSocket() => (Value & FileModeMask) == ModeSocket;

    public bool IsSymlink() => (Value & FileModeMask) == ModeSymlink;

    // Go os.FileMode type bits.
    internal const uint OsModeDir = 1u << 31;
    internal const uint OsModeSymlink = 1u << 27;
    internal const uint OsModeDevice = 1u << 26;
    internal const uint OsModeNamedPipe = 1u << 25;
    internal const uint OsModeSocket = 1u << 24;
    internal const uint OsModeCharDevice = 1u << 21;

    /// <summary>Converts a Go os.FileMode value (Go: p9.ModeFromOS).</summary>
    public static FileMode ModeFromOS(uint osMode)
    {
        uint m = osMode & 0x1FF;
        if ((osMode & OsModeDir) != 0)
        {
            m |= ModeDirectory;
        }
        else if ((osMode & OsModeSymlink) != 0)
        {
            m |= ModeSymlink;
        }
        else if ((osMode & OsModeSocket) != 0)
        {
            m |= ModeSocket;
        }
        else if ((osMode & OsModeNamedPipe) != 0)
        {
            m |= ModeNamedPipe;
        }
        else if ((osMode & OsModeCharDevice) != 0)
        {
            m |= ModeCharacterDevice;
        }
        else if ((osMode & OsModeDevice) != 0)
        {
            m |= ModeBlockDevice;
        }
        else
        {
            m |= ModeRegular;
        }
        return m;
    }

    /// <summary>Converts to a Go os.FileMode value (Go: FileMode.OSMode).</summary>
    public uint OSMode()
    {
        uint os = Permissions();
        if (IsDir())
        {
            os |= OsModeDir;
        }
        else if (IsSymlink())
        {
            os |= OsModeSymlink;
        }
        else if (IsSocket())
        {
            os |= OsModeSocket;
        }
        else if (IsNamedPipe())
        {
            os |= OsModeNamedPipe;
        }
        else if (IsCharacterDevice())
        {
            os |= OsModeCharDevice | OsModeDevice;
        }
        else if (IsBlockDevice())
        {
            os |= OsModeDevice;
        }
        return os;
    }
}

/// <summary>Package-level p9 helpers (Go: package p9).</summary>
public static class P9
{
    public const uint NoUID = uint.MaxValue;
    public const uint NoGID = uint.MaxValue;

    // Linux SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET.
    private const uint SockStream = 1;
    private const uint SockDgram = 2;
    private const uint SockSeqpacket = 5;

    /// <summary>Go: UID.Ok.</summary>
    public static bool UIDOk(uint uid) => uid != NoUID;

    /// <summary>Go: GID.Ok.</summary>
    public static bool GIDOk(uint gid) => gid != NoGID;

    /// <summary>Go: SocketType.ToLinux.</summary>
    public static bool ToLinux(this SocketType st, out uint linuxType)
    {
        linuxType = st switch
        {
            SocketType.StreamSocket => SockStream,
            SocketType.DgramSocket => SockDgram,
            SocketType.SeqpacketSocket => SockSeqpacket,
            _ => 0,
        };
        return linuxType != 0;
    }

    /// <summary>Go: SocketTypeFromLinux.</summary>
    public static bool SocketTypeFromLinux(uint st, out SocketType t)
    {
        switch (st)
        {
            case SockStream:
                t = SocketType.StreamSocket;
                return true;
            case SockDgram:
                t = SocketType.DgramSocket;
                return true;
            case SockSeqpacket:
                t = SocketType.SeqpacketSocket;
                return true;
            default:
                t = 0;
                return false;
        }
    }

    /// <summary>
    /// Go: StatToAttr. Converts the requested fields of a host stat and
    /// clears the mask bits stat cannot provide.
    /// </summary>
    public static Attr StatToAttr(in HostStat s, AttrMask req, out AttrMask valid)
    {
        var attr = new Attr { UID = NoUID, GID = NoGID };
        if (req.Mode)
        {
            attr.Mode = s.Mode;
        }
        if (req.NLink)
        {
            attr.NLink = s.Nlink;
        }
        if (req.UID)
        {
            attr.UID = s.Uid;
        }
        if (req.GID)
        {
            attr.GID = s.Gid;
        }
        if (req.RDev)
        {
            attr.RDev = s.Rdev;
        }
        if (req.ATime)
        {
            attr.ATimeSeconds = (ulong)s.AtimeSec;
            attr.ATimeNanoSeconds = (ulong)s.AtimeNsec;
        }
        if (req.MTime)
        {
            attr.MTimeSeconds = (ulong)s.MtimeSec;
            attr.MTimeNanoSeconds = (ulong)s.MtimeNsec;
        }
        if (req.CTime)
        {
            attr.CTimeSeconds = (ulong)s.CtimeSec;
            attr.CTimeNanoSeconds = (ulong)s.CtimeNsec;
        }
        if (req.Size)
        {
            attr.Size = (ulong)s.Size;
        }
        if (req.Blocks)
        {
            attr.BlockSize = (ulong)s.Blksize;
            attr.Blocks = (ulong)s.Blocks;
        }
        valid = req with { BTime = false, Gen = false, DataVersion = false };
        return attr;
    }
}

/// <summary>The fields of a host stat(2) result that StatToAttr reads (Go: syscall.Stat_t).</summary>
public readonly record struct HostStat(
    uint Mode, ulong Nlink, uint Uid, uint Gid, ulong Rdev, long Size, long Blksize, long Blocks,
    long AtimeSec, long AtimeNsec, long MtimeSec, long MtimeNsec, long CtimeSec, long CtimeNsec);

/// <summary>Filesystem statistics (Go: p9.FSStat).</summary>
public record struct FSStat(uint Type, uint BlockSize, ulong Blocks, ulong BlocksFree, ulong BlocksAvailable,
    ulong Files, ulong FilesFree, ulong FSID, uint NameLength);

/// <summary>Which attributes are requested or valid (Go: p9.AttrMask).</summary>
public record struct AttrMask
{
    public bool Mode;
    public bool NLink;
    public bool UID;
    public bool GID;
    public bool RDev;
    public bool ATime;
    public bool MTime;
    public bool CTime;
    public bool INo;
    public bool Size;
    public bool Blocks;
    public bool BTime;
    public bool Gen;
    public bool DataVersion;

    private readonly bool[] Bits() => [Mode, NLink, UID, GID, RDev, ATime, MTime, CTime, INo, Size, Blocks, BTime, Gen, DataVersion];

    private static readonly string[] s_names =
        ["Mode", "NLink", "UID", "GID", "RDev", "ATime", "MTime", "CTime", "INo", "Size", "Blocks", "BTime", "Gen", "DataVersion"];

    /// <summary>Go: AttrMask.Contains.</summary>
    public readonly bool Contains(AttrMask b)
    {
        bool[] x = Bits(), y = b.Bits();
        for (int i = 0; i < x.Length; i++)
        {
            if (y[i] && !x[i])
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>Go: AttrMask.Empty.</summary>
    public readonly bool Empty() => !Bits().Any(b => b);

    /// <summary>Go: AttrMaskAll.</summary>
    public static AttrMask All() => new()
    {
        Mode = true, NLink = true, UID = true, GID = true, RDev = true, ATime = true, MTime = true,
        CTime = true, INo = true, Size = true, Blocks = true, BTime = true, Gen = true, DataVersion = true,
    };

    /// <summary>Go: AttrMask.String, e.g. "AttrMask{with: Mode UID}".</summary>
    public override readonly string ToString()
    {
        var bits = Bits();
        return "AttrMask{with: " + string.Join(' ', s_names.Where((_, i) => bits[i])) + "}";
    }
}

/// <summary>9P file attributes (Go: p9.Attr).</summary>
public record struct Attr
{
    public FileMode Mode;
    public uint UID;
    public uint GID;
    public ulong NLink;
    public ulong RDev;
    public ulong Size;
    public ulong BlockSize;
    public ulong Blocks;
    public ulong ATimeSeconds;
    public ulong ATimeNanoSeconds;
    public ulong MTimeSeconds;
    public ulong MTimeNanoSeconds;
    public ulong CTimeSeconds;
    public ulong CTimeNanoSeconds;
    public ulong BTimeSeconds;
    public ulong BTimeNanoSeconds;
    public ulong Gen;
    public ulong DataVersion;

    /// <summary>Go: Attr.String.</summary>
    public override readonly string ToString() => string.Create(CultureInfo.InvariantCulture,
        $"Attr{{Mode: 0o{Convert.ToString((long)Mode.Value, 8)}, UID: {UID}, GID: {GID}, NLink: {NLink}, RDev: {RDev}, Size: {Size}, BlockSize: {BlockSize}, Blocks: {Blocks}, ATime: {{Sec: {ATimeSeconds}, NanoSec: {ATimeNanoSeconds}}}, MTime: {{Sec: {MTimeSeconds}, NanoSec: {MTimeNanoSeconds}}}, CTime: {{Sec: {CTimeSeconds}, NanoSec: {CTimeNanoSeconds}}}, BTime: {{Sec: {BTimeSeconds}, NanoSec: {BTimeNanoSeconds}}}, Gen: {Gen}, DataVersion: {DataVersion}}}");
}

/// <summary>fallocate(2) mode bits as booleans (Go: p9.AllocateMode).</summary>
public record struct AllocateMode(bool KeepSize, bool PunchHole, bool NoHideStale, bool CollapseRange, bool ZeroRange, bool InsertRange, bool Unshare)
{
    /// <summary>Go: ToAllocateMode.</summary>
    public static AllocateMode From(ulong mode) => new(
        (mode & 0x1) != 0, (mode & 0x2) != 0, (mode & 0x4) != 0, (mode & 0x8) != 0,
        (mode & 0x10) != 0, (mode & 0x20) != 0, (mode & 0x40) != 0);

    /// <summary>Go: AllocateMode.ToLinux.</summary>
    public readonly uint ToLinux() =>
        (KeepSize ? 0x1u : 0) | (PunchHole ? 0x2u : 0) | (NoHideStale ? 0x4u : 0) | (CollapseRange ? 0x8u : 0) |
        (ZeroRange ? 0x10u : 0) | (InsertRange ? 0x20u : 0) | (Unshare ? 0x40u : 0);
}
