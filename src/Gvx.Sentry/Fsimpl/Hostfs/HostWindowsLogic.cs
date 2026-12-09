// Port of the pure logic of the Windows backend of pkg/sentry/fsimpl/hostfs:
// validateWindowsName, filetimeToTime, timeToFiletime, parseSymlinkReparse,
// parseDirBuffer, and dirEntryKind (inode_windows.go), ntStatusErrno and
// win32Errno (errors_windows.go), and pathAtOrBelow (fileid_windows.go).
// Strings are workspace strings: one char per byte of the Go string.
// The handle backend that calls them is not ported yet.

using System.Buffers.Binary;
using System.Text;
using Gvx.Errors;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>The host-independent helpers of the Windows backend.</summary>
internal static class WinLogic
{
    public const uint IO_REPARSE_TAG_SYMLINK = 0xA000000C;
    public const uint FILE_ATTRIBUTE_DIRECTORY = 0x10;
    public const uint FILE_ATTRIBUTE_DEVICE = 0x40;
    public const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x400;
    public const int ERROR_INVALID_DATA = 13;
    public const int ERROR_NOT_A_REPARSE_POINT = 4390;

    private const uint SymlinkFlagRelative = 0x1;
    private const int ReparseSymlinkHeaderSize = 20;
    private const int IdDirInfoAttributesOffset = 56;
    private const int IdDirInfoNameLengthOffset = 60;
    private const int IdDirInfoEaSizeOffset = 64;
    private const int IdDirInfoFileIDOffset = 96;
    private const int IdDirInfoNameOffset = 104;
    private const long FiletimeToUnixSeconds = 11644473600;
    private const long FiletimeTicksPerSec = 10_000_000;

    /// <summary>A Win32 error as a Go syscall.Errno would carry it (above the Linux range).</summary>
    public readonly record struct Win32Error(int Code);

    /// <summary>validateWindowsName: ErrInvalidHostName for a name that Windows stores under another meaning.</summary>
    public static Errno ValidateWindowsName(string name)
    {
        if (name.Length == 0 || !System.Text.Unicode.Utf8.IsValid(Encoding.Latin1.GetBytes(name)))
        {
            return HostfsErrors.ErrInvalidHostName;
        }
        foreach (char c in name)
        {
            if (c < 0x20 || "\\/:*?\"<>|".Contains(c, StringComparison.Ordinal))
            {
                return HostfsErrors.ErrInvalidHostName;
            }
        }
        if (name[^1] is ' ' or '.' || NameCodec.IsReservedDeviceName(name))
        {
            return HostfsErrors.ErrInvalidHostName;
        }
        return Errno.NOERRNO;
    }

    /// <summary>filetimeToTime: Unix seconds and nanoseconds of a FILETIME tick count.</summary>
    public static (long Sec, long Nsec) FiletimeToTime(ulong ticks) =>
        ((long)(ticks / FiletimeTicksPerSec) - FiletimeToUnixSeconds, (long)(ticks % FiletimeTicksPerSec) * 100);

    /// <summary>timeToFiletime: false (fs.ErrInvalid) before 1601, at its first instant, or past the last FILETIME.</summary>
    public static bool TimeToFiletime(long unixSec, long nsec, out uint low, out uint high)
    {
        low = high = 0;
        long sec = unixSec + FiletimeToUnixSeconds;
        if (sec <= 0 || sec > long.MaxValue / FiletimeTicksPerSec - 1)
        {
            return false;
        }
        ulong ticks = (ulong)sec * FiletimeTicksPerSec + (ulong)(nsec / 100);
        low = (uint)ticks;
        high = (uint)(ticks >> 32);
        return true;
    }

    // windows.UTF16ToString: stops at a NUL; unpaired surrogates become U+FFFD.
    internal static string Utf16ToWorkspace(ReadOnlySpan<byte> data, int units)
    {
        var sb = new StringBuilder(units);
        for (int i = 0; i < units; i++)
        {
            char c = (char)BinaryPrimitives.ReadUInt16LittleEndian(data[(2 * i)..]);
            if (c == 0)
            {
                break;
            }
            sb.Append(c);
        }
        string s = sb.ToString();
        var b = new StringBuilder();
        Span<byte> u = stackalloc byte[4];
        for (int i = 0; i < s.Length;)
        {
            Rune r;
            if (Rune.DecodeFromUtf16(s.AsSpan(i), out r, out int n) != System.Buffers.OperationStatus.Done)
            {
                r = Rune.ReplacementChar;
                n = 1;
            }
            int w = r.EncodeToUtf8(u);
            for (int k = 0; k < w; k++)
            {
                b.Append((char)u[k]);
            }
            i += n;
        }
        return b.ToString();
    }

    /// <summary>parseSymlinkReparse: the target of a symbolic link reparse buffer, with "/" as the separator.</summary>
    public static bool ParseSymlinkReparse(ReadOnlySpan<byte> data, out string target, out int win32Error)
    {
        target = "";
        win32Error = 0;
        if (data.Length < 4 || BinaryPrimitives.ReadUInt32LittleEndian(data) != IO_REPARSE_TAG_SYMLINK)
        {
            win32Error = ERROR_NOT_A_REPARSE_POINT;
            return false;
        }
        if (data.Length < ReparseSymlinkHeaderSize)
        {
            win32Error = ERROR_INVALID_DATA;
            return false;
        }
        int offset = BinaryPrimitives.ReadUInt16LittleEndian(data[8..]);
        int length = BinaryPrimitives.ReadUInt16LittleEndian(data[10..]);
        uint flags = BinaryPrimitives.ReadUInt32LittleEndian(data[16..]);
        ReadOnlySpan<byte> pathBuffer = data[ReparseSymlinkHeaderSize..];
        if (offset % 2 != 0 || length % 2 != 0 || offset + length > pathBuffer.Length)
        {
            win32Error = ERROR_INVALID_DATA;
            return false;
        }
        string t = Utf16ToWorkspace(pathBuffer[offset..], length / 2);
        if ((flags & SymlinkFlagRelative) == 0)
        {
            if (t.StartsWith("\\??\\", StringComparison.Ordinal))
            {
                t = t[4..];
            }
            if (t.StartsWith("UNC\\", StringComparison.Ordinal))
            {
                t = "\\" + t[3..];
            }
            t = t.Replace('\\', '/');
            if (!t.StartsWith('/'))
            {
                t = "/" + t;
            }
            target = t;
            return true;
        }
        target = t.Replace('\\', '/');
        return true;
    }

    /// <summary>parseDirBuffer: appends the entries of a FILE_ID_BOTH_DIR_INFO buffer; EIO for a malformed one.</summary>
    public static Errno ParseDirBuffer(ReadOnlySpan<byte> buf, List<HostDirEntry> output)
    {
        int off = 0;
        while (true)
        {
            if (off < 0 || off + IdDirInfoNameOffset > buf.Length)
            {
                return Errno.EIO;
            }
            ReadOnlySpan<byte> entry = buf[off..];
            int next = (int)BinaryPrimitives.ReadUInt32LittleEndian(entry);
            uint attrs = BinaryPrimitives.ReadUInt32LittleEndian(entry[IdDirInfoAttributesOffset..]);
            int nameLen = (int)BinaryPrimitives.ReadUInt32LittleEndian(entry[IdDirInfoNameLengthOffset..]);
            uint eaSize = BinaryPrimitives.ReadUInt32LittleEndian(entry[IdDirInfoEaSizeOffset..]);
            ulong fileID = BinaryPrimitives.ReadUInt64LittleEndian(entry[IdDirInfoFileIDOffset..]);
            if (nameLen % 2 != 0 || nameLen < 0 || IdDirInfoNameOffset + nameLen > entry.Length)
            {
                return Errno.EIO;
            }
            string name = Utf16ToWorkspace(entry[IdDirInfoNameOffset..], nameLen / 2);
            if (name != "." && name != ".." && ValidateWindowsName(name) == Errno.NOERRNO)
            {
                output.Add(new HostDirEntry(name, DirEntryKind(attrs, eaSize), fileID));
            }
            if (next == 0)
            {
                return Errno.NOERRNO;
            }
            off += next;
        }
    }

    /// <summary>dirEntryKind: the kind from the attributes and, for a reparse point, the tag in EaSize.</summary>
    public static HostKind DirEntryKind(uint attrs, uint eaSize)
    {
        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        {
            return eaSize == IO_REPARSE_TAG_SYMLINK ? HostKind.Symlink : HostKind.Other;
        }
        if ((attrs & FILE_ATTRIBUTE_DEVICE) != 0)
        {
            return HostKind.Other;
        }
        return (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 ? HostKind.Dir : HostKind.Regular;
    }

    /// <summary>ntStatusErrno: the NTSTATUS values with a direct Linux errno.</summary>
    public static bool NtStatusErrno(uint status, out Errno e)
    {
        e = status switch
        {
            0xC0000034 or 0xC000003A or 0xC000000F or 0xC0000033 or 0xC0000039 or 0xC000003B => Errno.ENOENT,
            0xC0000103 => Errno.ENOTDIR,
            0xC00000BA => Errno.EISDIR,
            0xC0000035 => Errno.EEXIST,
            0xC0000101 => Errno.ENOTEMPTY,
            0xC00000BB or 0xC0000010 => Errno.EOPNOTSUPP,
            _ => Errno.NOERRNO,
        };
        return e != Errno.NOERRNO;
    }

    /// <summary>win32Errno: the Win32 errors with a Linux errno.</summary>
    public static bool Win32Errno(int code, out Errno e)
    {
        e = code switch
        {
            2 or 3 or 123 or 161 => Errno.ENOENT,
            5 => Errno.EACCES,
            32 or 33 => Errno.EBUSY,
            145 => Errno.ENOTEMPTY,
            267 => Errno.ENOTDIR,
            183 or 80 => Errno.EEXIST,
            17 => Errno.EXDEV,
            112 or 39 => Errno.ENOSPC,
            1142 => Errno.EMLINK,
            50 => Errno.EOPNOTSUPP,
            206 or 111 => Errno.ENAMETOOLONG,
            19 => Errno.EROFS,
            1314 => Errno.EPERM,
            4390 or 4394 => Errno.EINVAL,
            _ => Errno.NOERRNO,
        };
        return e != Errno.NOERRNO;
    }

    /// <summary>pathAtOrBelow: path names root or an entry below it, comparing runes without case.</summary>
    public static bool PathAtOrBelow(string path, string root)
    {
        ReadOnlySpan<byte> p = Encoding.Latin1.GetBytes(path);
        ReadOnlySpan<byte> r = Encoding.Latin1.GetBytes(root.TrimEnd('\\'));
        while (!r.IsEmpty)
        {
            if (p.IsEmpty)
            {
                return false;
            }
            (int pr, int pn) = GoText.DecodeRune(p);
            (int rr, int rn) = GoText.DecodeRune(r);
            if (pr != rr && !GoText.EqualFoldRune(pr, rr))
            {
                return false;
            }
            p = p[pn..];
            r = r[rn..];
        }
        return p.IsEmpty || p[0] == (byte)'\\';
    }
}
