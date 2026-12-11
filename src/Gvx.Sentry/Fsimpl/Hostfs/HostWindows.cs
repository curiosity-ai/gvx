// Port of pkg/sentry/fsimpl/hostfs inode_windows.go, posix_rename_windows.go,
// fileid_windows.go, statfs_windows.go, punch_windows.go,
// allocate_windows.go, filesize_windows.go, single_file_windows.go,
// rename_flags_windows.go, caps_windows.go, and caps_ids_windows.go: the
// Windows handle backend.
//
// Go hands *os.File values around. The port keeps the int descriptors of the
// other backends: WinFds maps each one to a Win32 HANDLE, and the static I/O
// helpers of HostRoot dispatch through it on Windows. Workspace strings hold
// UTF-8 bytes one char per byte; the backend converts them to UTF-16 at each
// host call.

using System.Buffers.Binary;
using System.Runtime.Versioning;
using System.Text;
using Gvx.Errors;
using Gvx.Fd;
using Gvx.Interop;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>The int descriptors of Windows handles that the backend opened.</summary>
internal static class WinFds
{
    private static readonly System.Threading.Lock s_mu = new();
    private static nint[] s_handles = new nint[64];
    private static readonly Stack<int> s_free = new();
    private static int s_next;

    // Descriptors start above the standard streams so no value collides with 0, 1, or 2.
    private const int Base = 3;

    /// <summary>Registers h and returns its descriptor.</summary>
    public static int Add(nint h)
    {
        lock (s_mu)
        {
            int i;
            if (s_free.Count > 0)
            {
                i = s_free.Pop();
            }
            else
            {
                i = s_next++;
                if (i == s_handles.Length)
                {
                    Array.Resize(ref s_handles, i * 2);
                }
            }
            s_handles[i] = h;
            return i + Base;
        }
    }

    /// <summary>The handle of fd, or 0 for an unknown descriptor.</summary>
    public static nint Get(int fd)
    {
        int i = fd - Base;
        nint[] t = Volatile.Read(ref s_handles);
        return (uint)i < (uint)t.Length ? Volatile.Read(ref t[i]) : 0;
    }

    /// <summary>Forgets fd and returns its handle, or 0.</summary>
    public static nint Remove(int fd)
    {
        lock (s_mu)
        {
            int i = fd - Base;
            if ((uint)i >= (uint)s_next || s_handles[i] == 0)
            {
                return 0;
            }
            nint h = s_handles[i];
            s_handles[i] = 0;
            s_free.Push(i);
            return h;
        }
    }
}

/// <summary>The Win32 and NT calls of the backend, with errors as errnos.</summary>
[SupportedOSPlatform("windows")]
internal static class WinHost
{
    internal const uint FILE_READ_DATA = 0x1;
    internal const uint FILE_LIST_DIRECTORY = 0x1;
    internal const uint FILE_TRAVERSE = 0x20;
    internal const uint FILE_READ_ATTRIBUTES = 0x80;
    internal const uint FILE_WRITE_ATTRIBUTES = 0x100;
    internal const uint DELETE = 0x10000;
    internal const uint SYNCHRONIZE = 0x100000;
    internal const uint FILE_GENERIC_READ = 0x120089;
    internal const uint FILE_GENERIC_WRITE = 0x120116;
    internal const uint FILE_SHARE_ALL = 0x7;
    internal const uint FILE_ATTRIBUTE_READONLY = 0x1;
    internal const uint FILE_ATTRIBUTE_NORMAL = 0x80;
    internal const uint FILE_OPEN = 1;
    internal const uint FILE_CREATE = 2;
    internal const uint FILE_OPEN_IF = 3;
    internal const uint FILE_DIRECTORY_FILE = 0x1;
    internal const uint FILE_SYNCHRONOUS_IO_NONALERT = 0x20;
    internal const uint FILE_NON_DIRECTORY_FILE = 0x40;
    internal const uint FILE_OPEN_FOR_BACKUP_INTENT = 0x4000;
    internal const uint FILE_OPEN_REPARSE_POINT = 0x200000;
    internal const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
    internal const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
    private const int FileBasicInfo = 0;
    private const int FileStandardInfo = 1;
    private const int FileEndOfFileInfo = 6;
    private const int FileAllocationInfo = 5;
    private const int FileAttributeTagInfo = 9;
    private const int FileIdBothDirectoryInfo = 10;
    private const int FileIdBothDirectoryRestartInfo = 11;
    private const int FileIdInfo = 18;
    private const int FileDispositionInfoEx = 21;
    private const int FileFullDirectoryInformation = 2;
    private const int FileLinkInformation = 11;
    private const int FileRenameInformationEx = 65;
    private const uint FILE_RENAME_REPLACE_IF_EXISTS = 0x1;
    private const uint FILE_RENAME_POSIX_SEMANTICS = 0x2;
    private const uint FSCTL_GET_REPARSE_POINT = 0x000900A8;
    private const uint FSCTL_SET_SPARSE = 0x000900C4;
    private const uint FSCTL_SET_ZERO_DATA = 0x000980C8;
    private const int MAXIMUM_REPARSE_DATA_BUFFER_SIZE = 16 * 1024;
    private const uint FILE_TYPE_DISK = 1;
    internal const int ERROR_FILE_NOT_FOUND = 2;
    internal const int ERROR_PATH_NOT_FOUND = 3;
    internal const int ERROR_ACCESS_DENIED = 5;
    internal const int ERROR_INVALID_HANDLE = 6;
    internal const int ERROR_INVALID_FUNCTION = 1;
    internal const int ERROR_SHARING_VIOLATION = 32;
    internal const int ERROR_LOCK_VIOLATION = 33;
    internal const int ERROR_HANDLE_EOF = 38;
    internal const int ERROR_NOT_SUPPORTED = 50;
    internal const int ERROR_INVALID_PARAMETER = 87;
    internal const int ERROR_DISK_FULL = 112;
    internal const int ERROR_ALREADY_EXISTS = 183;
    internal const int ERROR_NO_MORE_FILES = 18;
    internal const int ERROR_NOT_FOUND = 1168;
    internal const int ERROR_PRIVILEGE_NOT_HELD = 1314;
    internal const int ERROR_FILE_SYSTEM_LIMITATION = 665;
    internal const uint STATUS_FILE_IS_A_DIRECTORY = 0xC00000BA;
    internal const uint STATUS_NOT_A_DIRECTORY = 0xC0000103;
    private const uint FinalPathNormalizedNoVolume = 0x4;
    private const int DirInfoNameLengthOffset = 60;
    private const int DirInfoNameOffset = 68;

    /// <summary>The errno of an NTSTATUS (hostErrno): the direct table, then the Win32 error.</summary>
    public static Errno Nt(uint status)
    {
        if (WinLogic.NtStatusErrno(status, out Errno e))
        {
            return e;
        }
        return Win(Win32Lockdown.NtStatusToDosError(status));
    }

    /// <summary>The errno of a Win32 error; an unmapped error reads as EIO.</summary>
    public static Errno Win(int code) => code == 0 ? Errno.NOERRNO : WinLogic.Win32Errno(code, out Errno e) ? e : Errno.EIO;

    /// <summary>The UTF-16 form of a workspace name (UTF-8 bytes one char per byte).</summary>
    public static string Wide(string name) => Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(name));

    /// <summary>The workspace form of a UTF-16 host name.</summary>
    public static string Narrow(string wide) => Encoding.Latin1.GetString(Encoding.UTF8.GetBytes(wide));

    /// <summary>openAt: NtCreateFile relative to dir; never follows a reparse point.</summary>
    public static Errno OpenAt(nint dir, string name, uint access, uint fileAttrs, uint disposition, uint options, out nint h)
    {
        if (WindowsFileBroker.Active is { } b)
        {
            try
            {
                h = b.OpenAt(dir, Wide(name), access, fileAttrs, disposition, options);
                return Errno.NOERRNO;
            }
            catch (IOException e)
            {
                h = 0;
                return BrokerErr(e);
            }
        }
        if (name == ".")
        {
            name = "";
        }
        uint st = Win32Lockdown.NtCreateFile(dir, Wide(name), access | SYNCHRONIZE, fileAttrs, FILE_SHARE_ALL, disposition,
            options | FILE_OPEN_FOR_BACKUP_INTENT | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT, out h);
        return st == 0 ? Errno.NOERRNO : Nt(st);
    }

    private static Errno BrokerErr(IOException e) => e is HostHandleException he && he.Errno != Errno.NOERRNO ? he.Errno : Errno.EACCES;

    public static void Close(nint h) => Win32.Close(h);

    /// <summary>os.Stat and os.Lstat of a host path (UTF-16).</summary>
    public static Errno StatPath(string path, bool follow, out HostInfo info)
    {
        info = default;
        uint flags = FILE_FLAG_BACKUP_SEMANTICS | (follow ? 0 : FILE_FLAG_OPEN_REPARSE_POINT);
        int werr = Win32.CreateFile(path, FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, 3 /* OPEN_EXISTING */, flags, out nint h);
        if (werr != 0)
        {
            return Win(werr);
        }
        Errno err = StatHandle(h, out info);
        Close(h);
        return err;
    }

    /// <summary>queryAttributeTag.</summary>
    public static Errno QueryAttributeTag(nint h, out uint attrs, out uint tag)
    {
        Span<byte> b = stackalloc byte[8];
        int err = Win32Lockdown.GetFileInformationByHandleEx(h, FileAttributeTagInfo, b);
        attrs = BinaryPrimitives.ReadUInt32LittleEndian(b);
        tag = BinaryPrimitives.ReadUInt32LittleEndian(b[4..]);
        return Win(err);
    }

    /// <summary>rejectReparsePoint: ErrPathTraversal for a reparse point.</summary>
    public static Errno RejectReparsePoint(nint h)
    {
        Errno err = QueryAttributeTag(h, out uint attrs, out _);
        return err != Errno.NOERRNO ? err : (attrs & WinLogic.FILE_ATTRIBUTE_REPARSE_POINT) != 0 ? HostfsErrors.ErrPathTraversal : Errno.NOERRNO;
    }

    /// <summary>descend: opens the directory name below parent for traversal and listing.</summary>
    public static Errno Descend(nint parent, string name, out nint h)
    {
        h = 0;
        Errno err = WinLogic.ValidateWindowsName(name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = OpenAt(parent, name, FILE_TRAVERSE | FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, FILE_ATTRIBUTE_NORMAL, FILE_OPEN, FILE_DIRECTORY_FILE, out h);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = RejectReparsePoint(h);
        if (err != Errno.NOERRNO)
        {
            Close(h);
            h = 0;
        }
        return err;
    }

    private static long Ft(long ticks)
    {
        (long sec, long nsec) = WinLogic.FiletimeToTime((ulong)ticks);
        return sec * 1_000_000_000L + nsec;
    }

    /// <summary>handleKind.</summary>
    private static Errno HandleKind(nint h, uint attrs, out HostKind kind)
    {
        kind = HostKind.Other;
        if ((attrs & WinLogic.FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        {
            Errno err = QueryAttributeTag(h, out _, out uint tag);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            kind = tag == WinLogic.IO_REPARSE_TAG_SYMLINK ? HostKind.Symlink : HostKind.Other;
            return Errno.NOERRNO;
        }
        if ((attrs & WinLogic.FILE_ATTRIBUTE_DEVICE) != 0)
        {
            return Errno.NOERRNO;
        }
        int werr = Win32Hostfs.GetFileType(h, out uint type);
        if (werr != 0)
        {
            return Win(werr);
        }
        if (type != FILE_TYPE_DISK)
        {
            return Errno.NOERRNO;
        }
        kind = (attrs & WinLogic.FILE_ATTRIBUTE_DIRECTORY) != 0 ? HostKind.Dir : HostKind.Regular;
        return Errno.NOERRNO;
    }

    /// <summary>statHandle: the metadata of an open handle.</summary>
    public static Errno StatHandle(nint h, out HostInfo info)
    {
        info = default;
        int werr = Win32Lockdown.GetFileInformationByHandle(h, out Win32Lockdown.ByHandleFileInformation bhfi);
        if (werr != 0)
        {
            return Win(werr);
        }
        Span<byte> basic = stackalloc byte[40];
        werr = Win32Lockdown.GetFileInformationByHandleEx(h, FileBasicInfo, basic);
        if (werr != 0)
        {
            return Win(werr);
        }
        Errno err = HandleKind(h, bhfi.FileAttributes, out HostKind kind);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        info = new HostInfo
        {
            Kind = kind,
            Id = new HostID(bhfi.VolumeSerialNumber, ((ulong)bhfi.FileIndexHigh << 32) | bhfi.FileIndexLow),
            Nlink = bhfi.NumberOfLinks,
            Perm = 0x1ED, // 0755
            Atime = Ft(bhfi.LastAccessTime),
            Mtime = Ft(bhfi.LastWriteTime),
            Ctime = Ft(BinaryPrimitives.ReadInt64LittleEndian(basic[24..])),
            Btime = Ft(bhfi.CreationTime),
        };
        if (kind == HostKind.Dir)
        {
            if (info.Nlink == 0)
            {
                info.Nlink = 1;
            }
        }
        else
        {
            info.Size = (long)(((ulong)bhfi.FileSizeHigh << 32) | bhfi.FileSizeLow);
            info.Blocks = (info.Size + 511) / 512;
        }
        if ((bhfi.FileAttributes & FILE_ATTRIBUTE_READONLY) != 0)
        {
            info.Perm &= ~0x92u; // 0222
        }
        (info.Fid, info.FidOK) = FileIdentity(h, bhfi);
        return Errno.NOERRNO;
    }

    /// <summary>fileIdentity: the 128-bit FileIdInfo key, or the 64-bit index as a fallback without trust.</summary>
    public static (FileKey Key, bool OK) FileIdentity(nint h, in Win32Lockdown.ByHandleFileInformation bhfi)
    {
        Span<byte> id = stackalloc byte[24];
        if (Win32Lockdown.GetFileInformationByHandleEx(h, FileIdInfo, id) != 0)
        {
            return (new FileKey(bhfi.VolumeSerialNumber, ((ulong)bhfi.FileIndexHigh << 32) | bhfi.FileIndexLow, 0, 0), false);
        }
        return (new FileKey(BinaryPrimitives.ReadUInt64LittleEndian(id), BinaryPrimitives.ReadUInt64LittleEndian(id[8..]), BinaryPrimitives.ReadUInt64LittleEndian(id[16..]), 0), true);
    }

    /// <summary>finalPathLeaf: the last component of the normalized path of h.</summary>
    private static Errno FinalPathLeaf(nint h, out string leaf)
    {
        leaf = "";
        int werr = Win32Lockdown.GetFinalPathName(h, FinalPathNormalizedNoVolume, out string path);
        if (werr != 0)
        {
            return Win(werr);
        }
        leaf = Narrow(path[(path.LastIndexOf('\\') + 1)..]);
        return Errno.NOERRNO;
    }

    /// <summary>fallbackPathLeaf: the final path leaf, or the broker's answer when the token cannot read the path.</summary>
    private static Errno FallbackPathLeaf(nint dir, nint h, out string leaf)
    {
        Errno err = FinalPathLeaf(h, out leaf);
        if (err == Errno.EACCES && WindowsFileBroker.Active is { } b)
        {
            try
            {
                leaf = Narrow(b.FinalPathLeaf(dir, h));
                return Errno.NOERRNO;
            }
            catch (IOException e)
            {
                return BrokerErr(e);
            }
        }
        return err;
    }

    /// <summary>storedNameIn: the name that dir stores for the entry name resolves to.</summary>
    public static Errno StoredNameIn(nint dir, nint h, string name, out string stored)
    {
        stored = "";
        if (OpenAt(dir, "", FILE_LIST_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_OPEN, FILE_DIRECTORY_FILE, out nint list) != Errno.NOERRNO)
        {
            return FallbackPathLeaf(dir, h, out stored);
        }
        try
        {
            Span<byte> buf = stackalloc byte[(DirInfoNameOffset + 2 * 512 + 7) / 8 * 8];
            uint st = Win32Hostfs.NtQueryDirectoryFile(list, buf, FileFullDirectoryInformation, true, Wide(name), true);
            if (st != 0)
            {
                return FallbackPathLeaf(dir, h, out stored);
            }
            int nameLen = (int)BinaryPrimitives.ReadUInt32LittleEndian(buf[DirInfoNameLengthOffset..]);
            if (nameLen % 2 != 0 || nameLen < 0 || DirInfoNameOffset + nameLen > buf.Length)
            {
                return Errno.EIO;
            }
            stored = WinLogic.Utf16ToWorkspace(buf[DirInfoNameOffset..], nameLen / 2);
            return Errno.NOERRNO;
        }
        finally
        {
            Close(list);
        }
    }

    /// <summary>lstatIn: opens name in dir without following it, checks its stored case, and reads its metadata.</summary>
    public static Errno LstatIn(nint dir, string name, out HostInfo info)
    {
        info = default;
        Errno err = OpenAt(dir, name, FILE_READ_ATTRIBUTES, FILE_ATTRIBUTE_NORMAL, FILE_OPEN, 0, out nint h);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = StoredNameIn(dir, h, name, out string stored);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (stored != name)
            {
                return HostfsErrors.ErrNameMismatch;
            }
            return StatHandle(h, out info);
        }
        finally
        {
            Close(h);
        }
    }

    /// <summary>readlinkHandle: the target of a symbolic link reparse point.</summary>
    public static Errno ReadlinkHandle(nint h, out string target)
    {
        target = "";
        byte[] buf = new byte[MAXIMUM_REPARSE_DATA_BUFFER_SIZE];
        int werr = Win32Hostfs.DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, default, buf, out int n);
        if (werr != 0)
        {
            return Win(werr);
        }
        if (!WinLogic.ParseSymlinkReparse(buf.AsSpan(0, n), out string t, out int perr))
        {
            return Win(perr);
        }
        target = t;
        return Errno.NOERRNO;
    }

    /// <summary>readDirHandle: every entry of the directory h, with types and file ids.</summary>
    public static Errno ReadDirHandle(nint h, List<HostDirEntry> output)
    {
        byte[] buf = new byte[64 * 1024];
        int cls = FileIdBothDirectoryRestartInfo;
        while (true)
        {
            int werr = Win32Lockdown.GetFileInformationByHandleEx(h, cls, buf);
            if (werr == ERROR_NO_MORE_FILES || (werr == ERROR_FILE_NOT_FOUND && cls == FileIdBothDirectoryRestartInfo))
            {
                return Errno.NOERRNO;
            }
            if (werr != 0)
            {
                return Win(werr);
            }
            cls = FileIdBothDirectoryInfo;
            Errno err = WinLogic.ParseDirBuffer(buf, output);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
    }

    /// <summary>The FILETIME of a Unix nanosecond time (timeToFiletime).</summary>
    public static Errno Filetime(long? ns, out long? ft)
    {
        ft = null;
        if (ns is not { } t)
        {
            return Errno.NOERRNO;
        }
        long sec = Math.DivRem(t, 1_000_000_000L, out long nsec);
        if (nsec < 0)
        {
            sec--;
            nsec += 1_000_000_000L;
        }
        if (!WinLogic.TimeToFiletime(sec, nsec, out uint low, out uint high))
        {
            return HostfsErrors.ErrInvalid;
        }
        ft = (long)(((ulong)high << 32) | low);
        return Errno.NOERRNO;
    }

    /// <summary>The 24-byte FILE_STANDARD_INFO: allocation size, end of file.</summary>
    private static Errno StandardInfo(nint h, out long alloc, out long eof)
    {
        Span<byte> b = stackalloc byte[24];
        int werr = Win32Lockdown.GetFileInformationByHandleEx(h, FileStandardInfo, b);
        alloc = BinaryPrimitives.ReadInt64LittleEndian(b);
        eof = BinaryPrimitives.ReadInt64LittleEndian(b[8..]);
        return Win(werr);
    }

    private static int SetInt64Info(nint h, int cls, long v)
    {
        Span<byte> b = stackalloc byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(b, v);
        return Win32Lockdown.SetFileInformationByHandle(h, cls, b);
    }

    private static int SetSparse(nint h) => Win32Hostfs.DeviceIoControl(h, FSCTL_SET_SPARSE, default, default, out _);

    /// <summary>setFileSize (filesize_windows.go): a full volume retries as a sparse file.</summary>
    public static Errno SetFileSize(nint h, long size)
    {
        int werr = SetInt64Info(h, FileEndOfFileInfo, size);
        if (werr == ERROR_DISK_FULL)
        {
            if (SetSparse(h) is int serr and not 0)
            {
                return Win(serr);
            }
            werr = SetInt64Info(h, FileEndOfFileInfo, size);
        }
        return werr == ERROR_INVALID_PARAMETER ? HostfsErrors.ErrFileTooLarge : Win(werr);
    }

    /// <summary>allocateNative (allocate_windows.go) and punchNative (punch_windows.go).</summary>
    public static Errno Allocate(nint h, uint mode, long off, long length)
    {
        const uint FALLOC_FL_KEEP_SIZE = 1, FALLOC_FL_PUNCH_HOLE = 2;
        if ((mode & FALLOC_FL_PUNCH_HOLE) != 0)
        {
            int perr = Punch(h, off, length);
            if (perr == 0)
            {
                return Errno.NOERRNO;
            }
            return perr is ERROR_INVALID_FUNCTION or ERROR_NOT_SUPPORTED or ERROR_FILE_SYSTEM_LIMITATION ? HostfsErrors.ErrHostUnsupported : Win(perr);
        }
        Errno err = StandardInfo(h, out long alloc, out long eof);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        long target = off + length;
        if (target > alloc && SetInt64Info(h, FileAllocationInfo, target) is int aerr and not 0)
        {
            return Win(aerr);
        }
        if ((mode & FALLOC_FL_KEEP_SIZE) == 0 && target > eof)
        {
            return Win(SetInt64Info(h, FileEndOfFileInfo, target));
        }
        return Errno.NOERRNO;
    }

    // punchHandle: zeroes [off, min(off+length, EOF)) of a sparse file.
    private static int Punch(nint h, long off, long length)
    {
        Span<byte> b = stackalloc byte[24];
        int werr = Win32Lockdown.GetFileInformationByHandleEx(h, FileStandardInfo, b);
        if (werr != 0)
        {
            return werr;
        }
        long end = Math.Min(off + length, BinaryPrimitives.ReadInt64LittleEndian(b[8..]));
        if (off >= end)
        {
            return 0;
        }
        werr = SetSparse(h);
        if (werr != 0)
        {
            return werr;
        }
        Span<byte> zero = stackalloc byte[16];
        BinaryPrimitives.WriteInt64LittleEndian(zero, off);
        BinaryPrimitives.WriteInt64LittleEndian(zero[8..], end);
        return Win32Hostfs.DeviceIoControl(h, FSCTL_SET_ZERO_DATA, zero, default, out _);
    }

    /// <summary>File.ReadAt on a handle: reads all of p, or EOF.</summary>
    public static Errno ReadAt(nint h, Span<byte> p, long off, out int n)
    {
        n = 0;
        while (n < p.Length)
        {
            int werr = Win32.ReadAt(h, p[n..], off + n, out int done);
            if (werr == ERROR_HANDLE_EOF || (werr == 0 && done == 0))
            {
                return GoErr.EOF;
            }
            if (werr != 0)
            {
                return Win(werr);
            }
            n += done;
        }
        return Errno.NOERRNO;
    }

    /// <summary>File.WriteAt on a handle.</summary>
    public static Errno WriteAt(nint h, ReadOnlySpan<byte> p, long off, out int n)
    {
        n = 0;
        while (n < p.Length)
        {
            int werr = Win32.WriteAt(h, p[n..], off + n, out int done);
            if (werr != 0)
            {
                return Win(werr);
            }
            n += done;
        }
        return Errno.NOERRNO;
    }

    /// <summary>removeIn: POSIX unlink or rmdir of name in dir.</summary>
    public static Errno RemoveIn(nint dir, string name, bool wantDir)
    {
        if (WindowsFileBroker.Active is { } b)
        {
            try
            {
                b.RemoveAt(dir, Wide(name), wantDir);
                return Errno.NOERRNO;
            }
            catch (IOException e)
            {
                return BrokerErr(e);
            }
        }
        Errno err = OpenAt(dir, name, DELETE | FILE_READ_ATTRIBUTES, FILE_ATTRIBUTE_NORMAL, FILE_OPEN, wantDir ? FILE_DIRECTORY_FILE : 0, out nint h);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = QueryAttributeTag(h, out uint attrs, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            bool isLink = (attrs & WinLogic.FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            if (wantDir && isLink)
            {
                return Nt(STATUS_NOT_A_DIRECTORY);
            }
            if (!wantDir && !isLink && (attrs & WinLogic.FILE_ATTRIBUTE_DIRECTORY) != 0)
            {
                return Nt(STATUS_FILE_IS_A_DIRECTORY);
            }
            // FILE_DISPOSITION_DELETE | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE.
            Span<byte> disp = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(disp, 0x1 | 0x2 | 0x10);
            return Win(Win32Lockdown.SetFileInformationByHandle(h, FileDispositionInfoEx, disp));
        }
        finally
        {
            Close(h);
        }
    }

    /// <summary>setTargetNameIn: renames (POSIX semantics, replacing) or hard-links oldName in oldDir to newName in newDir.</summary>
    public static Errno SetTargetNameIn(nint oldDir, string oldName, nint newDir, string newName, bool link)
    {
        uint access = link ? FILE_WRITE_ATTRIBUTES : DELETE | FILE_READ_ATTRIBUTES;
        uint flags = link ? 0 : FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS;
        int infoClass = link ? FileLinkInformation : FileRenameInformationEx;
        if (WindowsFileBroker.Active is { } b)
        {
            try
            {
                b.SetTargetNameAt(oldDir, Wide(oldName), newDir, Wide(newName), access, flags, (uint)infoClass);
                return Errno.NOERRNO;
            }
            catch (IOException e)
            {
                return BrokerErr(e);
            }
        }
        Errno err = OpenAt(oldDir, oldName, access, FILE_ATTRIBUTE_NORMAL, FILE_OPEN, 0, out nint src);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            // FILE_RENAME_INFORMATION / FILE_LINK_INFORMATION: flags, RootDirectory, FileNameLength, FileName.
            string wide = Wide(newName);
            int total = Math.Max(24, 20 + wide.Length * 2);
            byte[] buf = new byte[(total + 7) / 8 * 8];
            BinaryPrimitives.WriteUInt32LittleEndian(buf, flags);
            BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(8), newDir);
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(16), (uint)(wide.Length * 2));
            for (int i = 0; i < wide.Length; i++)
            {
                BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(20 + 2 * i), wide[i]);
            }
            uint st = Win32Lockdown.NtSetInformationFile(src, buf, infoClass);
            return st == 0 ? Errno.NOERRNO : Nt(st);
        }
        finally
        {
            Close(src);
        }
    }

    /// <summary>rootLocation: the volume of the root's file id and its final path without the volume.</summary>
    public static (ulong Volume, string Path) RootLocation(nint h)
    {
        ulong volume = 0;
        if (Win32Lockdown.GetFileInformationByHandle(h, out Win32Lockdown.ByHandleFileInformation bhfi) == 0)
        {
            volume = FileIdentity(h, bhfi).Key.Dev;
        }
        return (volume, Win32Lockdown.GetFinalPathName(h, FinalPathNormalizedNoVolume, out string path) == 0 ? path : "");
    }

    /// <summary>statfsByHandle: FileFsFullSizeInformation of the volume of h.</summary>
    public static bool StatfsByHandle(nint h, out HostVolume v)
    {
        v = default;
        Span<byte> b = stackalloc byte[32];
        const int FileFsFullSizeInformation = 7;
        uint st = Win32Hostfs.NtQueryVolumeInformationFile(h, b, FileFsFullSizeInformation);
        long total = BinaryPrimitives.ReadInt64LittleEndian(b);
        ulong unit = (ulong)BinaryPrimitives.ReadUInt32LittleEndian(b[24..]) * BinaryPrimitives.ReadUInt32LittleEndian(b[28..]);
        if ((int)st < 0 || unit == 0 || total < 0)
        {
            return false;
        }
        v = new HostVolume(unit, (ulong)total, (ulong)BinaryPrimitives.ReadInt64LittleEndian(b[16..]), (ulong)BinaryPrimitives.ReadInt64LittleEndian(b[8..]), 0, 0);
        return true;
    }

    // meta_lock_windows.go: the byte-range lock sits at 1 GiB so it never blocks the header reads.
    private const ulong MetaLockByteOffset = 0x40000000;
    private const uint LOCKFILE_FAIL_IMMEDIATELY = 1;
    private const uint LOCKFILE_EXCLUSIVE_LOCK = 2;

    /// <summary>The meta lock of meta_lock_windows.go in flock terms (LOCK_SH 1, LOCK_EX 2, LOCK_NB 4, LOCK_UN 8).</summary>
    public static int Flock(nint h, int op)
    {
        if ((op & 8) != 0)
        {
            return -(int)Win(Win32Hostfs.UnlockFileEx(h, MetaLockByteOffset, 1));
        }
        uint flags = (op & 2) != 0 ? LOCKFILE_EXCLUSIVE_LOCK : 0;
        if ((op & 4) != 0)
        {
            flags |= LOCKFILE_FAIL_IMMEDIATELY;
        }
        int werr = Win32Hostfs.LockFileEx(h, flags, MetaLockByteOffset, 1);
        if (werr == ERROR_LOCK_VIOLATION && (op & 4) != 0)
        {
            return -(int)Errno.EWOULDBLOCK;
        }
        return -(int)Win(werr);
    }
}

/// <summary>The Windows handle backend (Go: hostRoot in inode_windows.go).</summary>
[SupportedOSPlatform("windows")]
internal sealed class WinHostRoot : HostRoot
{
    private readonly nint _handle;
    private readonly ulong _volume;
    private readonly string _rootPath;
    private readonly bool _byID;

    private WinHostRoot(int fd, nint handle, string single)
        : base(fd, single)
    {
        _handle = handle;
        (_volume, _rootPath) = WinHost.RootLocation(handle);
        _byID = System.Runtime.InteropServices.NativeLibrary.TryLoad("kernel32.dll", out nint k32) &&
            System.Runtime.InteropServices.NativeLibrary.TryGetExport(k32, "OpenFileById", out _);
    }

    /// <summary>newHostRoot: pins the directory path (UTF-16) with backup semantics.</summary>
    public static Errno OpenRoot(string path, string single, out WinHostRoot? root)
    {
        root = null;
        int werr = Win32.CreateFile(path, WinHost.FILE_LIST_DIRECTORY | WinHost.FILE_TRAVERSE | WinHost.FILE_READ_ATTRIBUTES | WinHost.SYNCHRONIZE,
            WinHost.FILE_SHARE_ALL, 3 /* OPEN_EXISTING */, WinHost.FILE_FLAG_BACKUP_SEMANTICS, out nint h);
        if (werr != 0)
        {
            return WinHost.Win(werr);
        }
        root = new WinHostRoot(WinFds.Add(h), h, single);
        return Errno.NOERRNO;
    }

    private static nint H(int fd) => WinFds.Get(fd);

    private Errno WalkParent(string rel, out nint dir, out string name, out bool owned)
    {
        dir = _handle;
        name = rel;
        owned = false;
        if (rel == ".")
        {
            return Errno.NOERRNO;
        }
        string rest = rel;
        while (true)
        {
            int slash = rest.IndexOf('/');
            if (slash < 0)
            {
                break;
            }
            Errno err = WinHost.Descend(dir, rest[..slash], out nint next);
            if (owned)
            {
                WinHost.Close(dir);
            }
            if (err != Errno.NOERRNO)
            {
                owned = false;
                return err;
            }
            dir = next;
            owned = true;
            rest = rest[(slash + 1)..];
        }
        Errno verr = WinLogic.ValidateWindowsName(rest);
        if (verr != Errno.NOERRNO)
        {
            if (owned)
            {
                WinHost.Close(dir);
                owned = false;
            }
            return verr;
        }
        name = rest;
        return Errno.NOERRNO;
    }

    public override Errno Lstat(string rel, out HostInfo info)
    {
        info = default;
        if (rel == ".")
        {
            if (Single.Length != 0)
            {
                return LstatBound(Single, out info);
            }
            return WinHost.StatHandle(_handle, out info);
        }
        Errno err = WalkParent(rel, out nint dir, out string name, out bool owned);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return WinHost.LstatIn(dir, name, out info);
        }
        finally
        {
            if (owned)
            {
                WinHost.Close(dir);
            }
        }
    }

    // lstatBound (single_file_windows.go): the bound file without the case check.
    private Errno LstatBound(string name, out HostInfo info)
    {
        info = default;
        Errno err = WinHost.OpenAt(_handle, name, WinHost.FILE_READ_ATTRIBUTES, WinHost.FILE_ATTRIBUTE_NORMAL, WinHost.FILE_OPEN, 0, out nint h);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = WinHost.StatHandle(h, out info);
        WinHost.Close(h);
        return err;
    }

    public override Errno Fstat(int fd, out HostInfo info) => WinHost.StatHandle(H(fd), out info);

    public override Errno FstatDir(int dir, out HostInfo info) => WinHost.StatHandle(H(dir), out info);

    public override Errno LstatAt(int dir, string name, out HostInfo info)
    {
        info = default;
        Errno err = WinLogic.ValidateWindowsName(name);
        return err != Errno.NOERRNO ? err : WinHost.LstatIn(H(dir), name, out info);
    }

    /// <summary>tmpfile_other.go: no native unnamed file.</summary>
    public override Errno OpenAnonAt(int dir, out int fd)
    {
        fd = -1;
        return HostfsErrors.ErrHostUnsupported;
    }

    public override Errno OpenDir(string rel, out int h)
    {
        h = -1;
        Errno err = OpenDirHandle(rel, WinHost.FILE_LIST_DIRECTORY | WinHost.FILE_READ_ATTRIBUTES, out nint dh);
        if (err == Errno.NOERRNO)
        {
            h = WinFds.Add(dh);
        }
        return err;
    }

    private Errno OpenDirHandle(string rel, uint access, out nint h)
    {
        h = 0;
        Errno err = WalkParent(rel, out nint dir, out string name, out bool owned);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = WinHost.OpenAt(dir, name, access, WinHost.FILE_ATTRIBUTE_NORMAL, WinHost.FILE_OPEN, WinHost.FILE_DIRECTORY_FILE, out h);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (rel != ".")
            {
                err = WinHost.RejectReparsePoint(h);
                if (err != Errno.NOERRNO)
                {
                    WinHost.Close(h);
                    h = 0;
                }
            }
            return err;
        }
        finally
        {
            if (owned)
            {
                WinHost.Close(dir);
            }
        }
    }

    public override Errno OpenDirAt(int dir, string name, out int h, out HostInfo info)
    {
        h = -1;
        info = default;
        nint d = H(dir);
        Errno err = WinHost.Descend(d, name, out nint dh);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = WinHost.StoredNameIn(d, dh, name, out string stored);
        if (err == Errno.NOERRNO && stored != name)
        {
            err = HostfsErrors.ErrNameMismatch;
        }
        if (err == Errno.NOERRNO)
        {
            err = WinHost.StatHandle(dh, out info);
        }
        if (err != Errno.NOERRNO)
        {
            WinHost.Close(dh);
            return err;
        }
        h = WinFds.Add(dh);
        return Errno.NOERRNO;
    }

    public override Errno CloseDir(int dir) => CloseFd(dir);

    public override bool CaseInsensitive() => false;

    public override bool CaseVerified() => true;

    // newOpenRequest.
    private static Errno OpenRequest(int flags, uint perm, out uint access, out uint attrs, out uint disposition, out bool truncate)
    {
        access = WinHost.FILE_READ_ATTRIBUTES;
        attrs = WinHost.FILE_ATTRIBUTE_NORMAL;
        disposition = WinHost.FILE_OPEN;
        truncate = false;
        int supported = O_ACCMODE | O_CREAT | O_EXCL | O_TRUNC;
        if ((flags & ~supported) != 0)
        {
            return HostfsErrors.ErrInvalid;
        }
        bool write;
        switch (flags & (O_WRONLY | O_RDWR))
        {
            case O_RDONLY:
                access |= WinHost.FILE_GENERIC_READ;
                write = false;
                break;
            case O_WRONLY:
                access |= WinHost.FILE_GENERIC_WRITE;
                write = true;
                break;
            case O_RDWR:
                access |= WinHost.FILE_GENERIC_READ | WinHost.FILE_GENERIC_WRITE;
                write = true;
                break;
            default:
                return HostfsErrors.ErrInvalid;
        }
        truncate = write && (flags & O_TRUNC) != 0;
        if ((flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL))
        {
            disposition = WinHost.FILE_CREATE;
        }
        else if ((flags & O_CREAT) != 0)
        {
            disposition = WinHost.FILE_OPEN_IF;
        }
        if ((perm & 0x80) == 0)
        {
            attrs = WinHost.FILE_ATTRIBUTE_READONLY;
        }
        return Errno.NOERRNO;
    }

    // openIn: opens a non-directory, refuses a reparse point, truncates on request.
    private static Errno OpenIn(nint dir, string name, int flags, uint perm, out int fd, out HostInfo info)
    {
        fd = -1;
        info = default;
        Errno err = OpenRequest(flags, perm, out uint access, out uint attrs, out uint disposition, out bool truncate);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = WinHost.OpenAt(dir, name, access, attrs, disposition, WinHost.FILE_NON_DIRECTORY_FILE, out nint h);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = WinHost.RejectReparsePoint(h);
        if (err == Errno.NOERRNO && truncate)
        {
            err = WinHost.SetFileSize(h, 0);
        }
        if (err == Errno.NOERRNO)
        {
            err = WinHost.StatHandle(h, out info);
        }
        if (err != Errno.NOERRNO)
        {
            WinHost.Close(h);
            return err;
        }
        fd = WinFds.Add(h);
        return Errno.NOERRNO;
    }

    public override Errno OpenChildAt(int dir, string name, int flags, uint perm, out int fd, out HostInfo info)
    {
        fd = -1;
        info = default;
        Errno err = OpenRequest(flags, perm, out _, out _, out _, out _);
        if (err == Errno.NOERRNO)
        {
            err = WinLogic.ValidateWindowsName(name);
        }
        return err != Errno.NOERRNO ? err : OpenIn(H(dir), name, flags, perm, out fd, out info);
    }

    public override Errno Open(string rel, int flags, uint perm, out int fd, out HostInfo info)
    {
        fd = -1;
        info = default;
        if (rel == ".")
        {
            if (Single.Length != 0)
            {
                return OpenIn(_handle, Single, flags, perm, out fd, out info);
            }
            return WinHost.Nt(WinHost.STATUS_FILE_IS_A_DIRECTORY);
        }
        Errno err = OpenRequest(flags, perm, out _, out _, out _, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = WalkParent(rel, out nint dir, out string name, out bool owned);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return OpenIn(dir, name, flags, perm, out fd, out info);
        }
        finally
        {
            if (owned)
            {
                WinHost.Close(dir);
            }
        }
    }

    public override Errno MkdirAt(int dir, string name) => MkdirIn(H(dir), name);

    public override Errno MkdirModeAt(int dir, string name, uint mode) => MkdirIn(H(dir), name);

    private static Errno MkdirIn(nint dir, string name)
    {
        Errno err = WinLogic.ValidateWindowsName(name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = WinHost.OpenAt(dir, name, WinHost.FILE_READ_ATTRIBUTES, WinHost.FILE_ATTRIBUTE_NORMAL, WinHost.FILE_CREATE, WinHost.FILE_DIRECTORY_FILE, out nint h);
        if (err == Errno.NOERRNO)
        {
            WinHost.Close(h);
        }
        return err;
    }

    public override Errno UnlinkAt(int dir, string name) => RemoveAt(H(dir), name, false);

    public override Errno RmdirAt(int dir, string name) => RemoveAt(H(dir), name, true);

    private static Errno RemoveAt(nint dir, string name, bool wantDir)
    {
        Errno err = WinLogic.ValidateWindowsName(name);
        return err != Errno.NOERRNO ? err : WinHost.RemoveIn(dir, name, wantDir);
    }

    public override Errno Unlink(string rel)
    {
        if (rel == ".")
        {
            return WinHost.Win(WinHost.ERROR_SHARING_VIOLATION);
        }
        Errno err = WalkParent(rel, out nint dir, out string name, out bool owned);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return WinHost.RemoveIn(dir, name, false);
        }
        finally
        {
            if (owned)
            {
                WinHost.Close(dir);
            }
        }
    }

    /// <summary>rename (posix_rename_windows.go): POSIX rename between the two parents.</summary>
    public override Errno Rename(string oldRel, string newRel)
    {
        if (oldRel == "." || newRel == ".")
        {
            return WinHost.Win(WinHost.ERROR_SHARING_VIOLATION);
        }
        Errno err = WalkParent(oldRel, out nint oldDir, out string oldName, out bool oldOwned);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = WalkParent(newRel, out nint newDir, out string newName, out bool newOwned);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                return WinHost.SetTargetNameIn(oldDir, oldName, newDir, newName, false);
            }
            finally
            {
                if (newOwned)
                {
                    WinHost.Close(newDir);
                }
            }
        }
        finally
        {
            if (oldOwned)
            {
                WinHost.Close(oldDir);
            }
        }
    }

    /// <summary>exchange (rename_flags_windows.go): Windows has no exchange call.</summary>
    public override Errno Exchange(string oldRel, string newRel) => HostfsErrors.ErrHostUnsupported;

    public override Errno RenameAt(int oldDir, string oldName, int newDir, string newName) => TargetAt(oldDir, oldName, newDir, newName, false);

    /// <summary>exchange (rename_flags_windows.go): Windows has no exchange; other flags are not Linux's.</summary>
    public override Errno Rename2At(int oldDir, string oldName, int newDir, string newName, uint flags) =>
        flags == 0 ? TargetAt(oldDir, oldName, newDir, newName, false) : HostfsErrors.ErrHostUnsupported;

    public override Errno LinkAt(int oldDir, string oldName, int newDir, string newName) => TargetAt(oldDir, oldName, newDir, newName, true);

    private static Errno TargetAt(int oldDir, string oldName, int newDir, string newName, bool link)
    {
        Errno err = WinLogic.ValidateWindowsName(oldName);
        if (err == Errno.NOERRNO)
        {
            err = WinLogic.ValidateWindowsName(newName);
        }
        return err != Errno.NOERRNO ? err : WinHost.SetTargetNameIn(H(oldDir), oldName, H(newDir), newName, link);
    }

    /// <summary>symlinkAt: the backend never creates host links; the workspace keeps them virtual.</summary>
    public override Errno SymlinkAt(int dir, string name, string target) => HostfsErrors.ErrHostUnsupported;

    public override Errno Readlink(string rel, out string target)
    {
        target = "";
        if (rel == ".")
        {
            return WinHost.Win(WinLogic.ERROR_NOT_A_REPARSE_POINT);
        }
        Errno err = WalkParent(rel, out nint dir, out string name, out bool owned);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return ReadlinkIn(dir, name, out target);
        }
        finally
        {
            if (owned)
            {
                WinHost.Close(dir);
            }
        }
    }

    public override Errno ReadlinkAt(int dir, string name, out string target)
    {
        target = "";
        Errno err = WinLogic.ValidateWindowsName(name);
        return err != Errno.NOERRNO ? err : ReadlinkIn(H(dir), name, out target);
    }

    private static Errno ReadlinkIn(nint dir, string name, out string target)
    {
        target = "";
        Errno err = WinHost.OpenAt(dir, name, WinHost.FILE_READ_ATTRIBUTES, WinHost.FILE_ATTRIBUTE_NORMAL, WinHost.FILE_OPEN, 0, out nint h);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = WinHost.ReadlinkHandle(h, out string t);
        WinHost.Close(h);
        target = err == Errno.NOERRNO ? WinHost.Narrow(t) : "";
        return err;
    }

    public override Errno ChtimesAt(int dir, string name, long? atime, long? mtime)
    {
        Errno err = WinLogic.ValidateWindowsName(name);
        if (err == Errno.NOERRNO)
        {
            err = WinHost.Filetime(atime, out long? aft);
            if (err == Errno.NOERRNO)
            {
                err = WinHost.Filetime(mtime, out long? mft);
                if (err == Errno.NOERRNO)
                {
                    err = WinHost.OpenAt(H(dir), name, WinHost.FILE_WRITE_ATTRIBUTES, WinHost.FILE_ATTRIBUTE_NORMAL, WinHost.FILE_OPEN, 0, out nint h);
                    if (err == Errno.NOERRNO)
                    {
                        err = WinHost.Win(Win32Hostfs.SetFileTime(h, aft, mft));
                        WinHost.Close(h);
                    }
                }
            }
        }
        return err;
    }

    public override Errno ReadDirAt(int dir, out List<HostDirEntry> entries)
    {
        entries = [];
        Errno err = WinHost.OpenAt(H(dir), "", WinHost.FILE_LIST_DIRECTORY | WinHost.FILE_READ_ATTRIBUTES, WinHost.FILE_ATTRIBUTE_NORMAL,
            WinHost.FILE_OPEN, WinHost.FILE_DIRECTORY_FILE, out nint h);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = WinHost.ReadDirHandle(h, entries);
        WinHost.Close(h);
        return err;
    }

    /// <summary>syncDirAt: Windows offers no directory flush; NTFS logs metadata.</summary>
    public override Errno SyncDirAt(int dir) => Errno.NOERRNO;

    /// <summary>statfs (statfs_windows.go).</summary>
    public override Errno Statfs(out HostVolume v)
    {
        if (WinHost.StatfsByHandle(_handle, out v))
        {
            return Errno.NOERRNO;
        }
        int werr = Win32Lockdown.GetFinalPathName(_handle, 0, out string path);
        if (werr == 0)
        {
            werr = Win32Hostfs.GetDiskFreeSpaceEx(path + "\\", out ulong avail, out ulong total, out ulong free);
            const ulong bs = 4096;
            v = new HostVolume(bs, total / bs, free / bs, avail / bs, 0, 0);
        }
        return WinHost.Win(werr);
    }

    public override Errno ChmodAt(int dir, string name, uint mode, int fd) => HostfsErrors.ErrHostUnsupported;

    public override Errno ChownAt(int dir, string name, int uid, int gid, int fd) => HostfsErrors.ErrHostUnsupported;

    /// <summary>existsByID (fileid_windows.go): opens the file by its 128-bit id and checks that it lies below the root.</summary>
    public override Errno ExistsByID(FileKey key, out bool found)
    {
        found = false;
        if (!_byID)
        {
            return HostfsErrors.ErrHostUnsupported;
        }
        if (key.Dev != 0 && _volume != 0 && key.Dev != _volume)
        {
            return Errno.NOERRNO;
        }
        Span<byte> id = stackalloc byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(id, key.Ino);
        BinaryPrimitives.WriteUInt64LittleEndian(id[8..], key.Ino2);
        if (WindowsFileBroker.Active is { } b)
        {
            try
            {
                found = b.ExistsByID(_handle, id);
                return Errno.NOERRNO;
            }
            catch (IOException)
            {
                return Errno.EIO;
            }
        }
        int werr = Win32Lockdown.OpenFileById(_handle, id, WinHost.FILE_READ_ATTRIBUTES, WinHost.FILE_SHARE_ALL,
            WinHost.FILE_FLAG_BACKUP_SEMANTICS | WinHost.FILE_FLAG_OPEN_REPARSE_POINT, out nint opened);
        if (werr == 0)
        {
            try
            {
                if (_rootPath.Length == 0)
                {
                    found = true;
                    return Errno.NOERRNO;
                }
                int perr = Win32Lockdown.GetFinalPathName(opened, 0x4, out string path);
                if (perr == 0)
                {
                    found = WinLogic.PathAtOrBelow(path, _rootPath);
                    return Errno.NOERRNO;
                }
                if (perr == WinHost.ERROR_ACCESS_DENIED)
                {
                    found = true;
                    return Errno.NOERRNO;
                }
                return Errno.EIO;
            }
            finally
            {
                WinHost.Close(opened);
            }
        }
        switch (werr)
        {
            case WinHost.ERROR_FILE_NOT_FOUND or WinHost.ERROR_PATH_NOT_FOUND or WinHost.ERROR_INVALID_PARAMETER or WinHost.ERROR_NOT_FOUND:
                return Errno.NOERRNO;
            case WinHost.ERROR_ACCESS_DENIED or WinHost.ERROR_SHARING_VIOLATION:
                found = true;
                return Errno.NOERRNO;
        }
        return Errno.EIO;
    }
}
