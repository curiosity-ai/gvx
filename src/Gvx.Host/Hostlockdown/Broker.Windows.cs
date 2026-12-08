// Port of pkg/hostlockdown/broker_windows.go and workspace_windows.go.

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Runtime.Versioning;
using System.Text;
using Gvx.Interop;
using static Gvx.Hostlockdown.Hostlockdown;

namespace Gvx.Hostlockdown;

/// <summary>
/// Capability-checked file operations beneath host mount handles pinned
/// before Apply (Go: WindowsFileBroker). Names are UTF-8, as Go strings are.
/// </summary>
public interface IWindowsFileBroker
{
    WinError OpenAt(nint dir, ReadOnlySpan<byte> name, uint access, uint fileAttrs, uint disposition, uint options, out nint handle);

    WinError OpenWatchHandle(nint dir, out nint handle);

    WinError RemoveAt(nint dir, ReadOnlySpan<byte> name, bool wantDir);

    WinError SetTargetNameAt(nint oldDir, ReadOnlySpan<byte> oldName, nint newDir, ReadOnlySpan<byte> newName, uint access, uint flags, uint infoClass);

    WinError ExistsByID(nint root, ReadOnlySpan<byte> id, out bool present);

    WinError FinalPathLeaf(nint dir, nint handle, out string leaf);
}

/// <summary>The pre-lockdown identity and kernel path of one directory mount (Go: sealedDirMount).</summary>
internal sealed class SealedDirMount
{
    public required string MountPath { get; init; }

    public nint RootHandle { get; set; }

    public FileIdKey RootKey { get; init; }

    public bool RootKeyOK { get; init; }

    public required string NtPath { get; init; }

    public bool ReadOnly { get; init; }

    public HashSet<FileIdKey> KnownDirs { get; } = [];
}

/// <summary>The pre-lockdown parent identity and stored leaf name of one file mount (Go: sealedFileMount).</summary>
internal sealed class SealedFileMount
{
    public required string MountPath { get; init; }

    public required string ParentPath { get; init; }

    public nint ParentHandle { get; set; }

    public FileIdKey ParentKey { get; init; }

    public bool ParentKeyOK { get; init; }

    public required string ParentNtPath { get; init; }

    public required string LeafName { get; init; }

    public bool ReadOnly { get; init; }
}

/// <summary>All mounts pinned before Apply drops privileges (Go: sealedMountSet).</summary>
[SupportedOSPlatform("windows")]
internal sealed class SealedMountSet
{
    public List<SealedDirMount> Dirs { get; } = [];

    public List<SealedFileMount> Files { get; } = [];

    public void Close()
    {
        foreach (SealedDirMount d in Dirs)
        {
            if (d.RootHandle is not 0 and not -1)
            {
                Win32Lockdown.Close(d.RootHandle);
                d.RootHandle = 0;
            }
        }
        foreach (SealedFileMount f in Files)
        {
            if (f.ParentHandle is not 0 and not -1)
            {
                Win32Lockdown.Close(f.ParentHandle);
                f.ParentHandle = 0;
            }
        }
    }
}

internal static partial class WinLockdown
{
    private const uint OpenExisting = 3;
    internal const uint FileFlagBackupSemantics = 0x02000000;
    internal const uint FileFlagOpenReparsePoint = 0x00200000;
    private const int FileIdInfoClass = 18;
    private const int FileAttributeTagInfoClass = 9;
    private const int FileDispositionInfoExClass = 21;

    /// <summary>
    /// Resolves symlinks and opens read-only directory handles for every
    /// mount without altering any security descriptor on the host volume.
    /// </summary>
    private static (SealedMountSet Set, List<string> MountsReal) PinHostMounts(IReadOnlyList<HostMount> mounts)
    {
        var set = new SealedMountSet();
        var mountsReal = new List<string>(mounts.Count);
        try
        {
            foreach (HostMount m in mounts)
            {
                string real = ResolveMountPath(m.Path).Real;
                mountsReal.Add(real);
                if (m.File)
                {
                    set.Files.Add(PinSingleFileMount(real, m.ReadOnly));
                    continue;
                }
                set.Dirs.Add(PinDirectoryMount(real, m.ReadOnly));
            }
        }
        catch
        {
            set.Close();
            throw;
        }
        return (set, mountsReal);
    }

    private static SealedDirMount PinDirectoryMount(string real, bool readOnly)
    {
        int err = Win32.CreateFile(real, FileTraverse | FileListDirectory | FileReadAttributes, BrokerShareAll, OpenExisting, FileFlagBackupSemantics, out nint h);
        if (err != 0)
        {
            throw new LockdownException($"hostlockdown: open mount directory {GoText.Quote(real)}: {WinErrText(err)}");
        }
        err = Win32Lockdown.GetFileInformationByHandle(h, out Win32Lockdown.ByHandleFileInformation bhfi);
        if (err != 0)
        {
            Win32Lockdown.Close(h);
            throw new LockdownException($"hostlockdown: stat mount directory {GoText.Quote(real)}: {WinErrText(err)}");
        }
        if ((bhfi.FileAttributes & FileAttributeDirectory) == 0)
        {
            Win32Lockdown.Close(h);
            throw new LockdownException($"hostlockdown: mount {GoText.Quote(real)} is not a directory");
        }
        (FileIdKey key, bool keyOK) = QueryFileIdKey(h, bhfi);
        err = Win32Lockdown.GetFinalPathName(h, FinalPathVolumeNT, out string ntPath);
        if (err != 0 && !keyOK)
        {
            Win32Lockdown.Close(h);
            throw new LockdownException($"hostlockdown: query mount identity {GoText.Quote(real)}: {WinErrText(err)}");
        }
        var dm = new SealedDirMount
        {
            MountPath = real,
            RootHandle = h,
            RootKey = key,
            RootKeyOK = keyOK,
            NtPath = err == 0 ? ntPath : "",
            ReadOnly = readOnly,
        };
        if (keyOK)
        {
            dm.KnownDirs.Add(key);
        }
        return dm;
    }

    private static SealedFileMount PinSingleFileMount(string real, bool readOnly)
    {
        int err = Win32.CreateFile(real, FileReadAttributes, BrokerShareAll, OpenExisting, FileFlagBackupSemantics | FileFlagOpenReparsePoint, out nint fh);
        if (err != 0)
        {
            throw new LockdownException($"hostlockdown: open file mount {GoText.Quote(real)}: {WinErrText(err)}");
        }
        err = Win32Lockdown.GetFileInformationByHandle(fh, out Win32Lockdown.ByHandleFileInformation fileBhfi);
        Win32Lockdown.Close(fh);
        if (err != 0)
        {
            throw new LockdownException($"hostlockdown: stat file mount {GoText.Quote(real)}: {WinErrText(err)}");
        }
        if ((fileBhfi.FileAttributes & (FileAttributeDirectory | FileAttributeReparsePoint)) != 0)
        {
            throw new LockdownException($"hostlockdown: file mount {GoText.Quote(real)} is not a regular file");
        }

        // filepath.Split, then Clean on the directory part.
        int i = real.Length - 1;
        while (i >= GoPathWindows.VolumeNameLen(real) && !GoPathWindows.IsPathSeparator(real[i]))
        {
            i--;
        }
        string dirPath = GoPathWindows.Clean(real[..(i + 1)]);
        string reqLeaf = real[(i + 1)..];
        string storedLeaf = StoredLeafInDir(dirPath, reqLeaf);
        if (!ValidateBrokerName(storedLeaf).IsNil)
        {
            throw new LockdownException($"hostlockdown: invalid file mount leaf {GoText.Quote(storedLeaf)}: {WinErrText(123)}");
        }

        err = Win32.CreateFile(dirPath, FileTraverse | FileReadAttributes, BrokerShareAll, OpenExisting, FileFlagBackupSemantics, out nint ph);
        if (err != 0)
        {
            throw new LockdownException($"hostlockdown: open file mount parent {GoText.Quote(dirPath)}: {WinErrText(err)}");
        }
        err = Win32Lockdown.GetFileInformationByHandle(ph, out Win32Lockdown.ByHandleFileInformation parentBhfi);
        if (err != 0)
        {
            Win32Lockdown.Close(ph);
            throw new LockdownException($"hostlockdown: stat file mount parent {GoText.Quote(dirPath)}: {WinErrText(err)}");
        }
        (FileIdKey parentKey, bool parentKeyOK) = QueryFileIdKey(ph, parentBhfi);
        err = Win32Lockdown.GetFinalPathName(ph, FinalPathVolumeNT, out string parentNtPath);
        if (err != 0 && !parentKeyOK)
        {
            Win32Lockdown.Close(ph);
            throw new LockdownException($"hostlockdown: query file mount parent {GoText.Quote(dirPath)}: {WinErrText(err)}");
        }
        return new SealedFileMount
        {
            MountPath = real,
            ParentPath = dirPath,
            ParentHandle = ph,
            ParentKey = parentKey,
            ParentKeyOK = parentKeyOK,
            ParentNtPath = err == 0 ? parentNtPath : "",
            LeafName = storedLeaf,
            ReadOnly = readOnly,
        };
    }

    /// <summary>The stored name of reqLeaf in dirPath: an exact match first, else the first case-insensitive one.</summary>
    private static string StoredLeafInDir(string dirPath, string reqLeaf)
    {
        IEnumerable<string> names;
        try
        {
            names = Directory.EnumerateFileSystemEntries(dirPath).Select(Path.GetFileName).OfType<string>().Order(StringComparer.Ordinal).ToList();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new LockdownException($"hostlockdown: list parent {GoText.Quote(dirPath)}: {e.Message}", inner: e);
        }
        string fold = "";
        foreach (string name in names)
        {
            if (name == reqLeaf)
            {
                return reqLeaf;
            }
            if (fold.Length == 0 && GoText.EqualFold(name, reqLeaf))
            {
                fold = name;
            }
        }
        if (fold.Length != 0)
        {
            return fold;
        }
        throw new LockdownException($"hostlockdown: {GoText.Quote(reqLeaf)} not found in {GoText.Quote(dirPath)}: file does not exist");
    }

    internal static (FileIdKey Key, bool OK) QueryFileIdKey(nint handle, in Win32Lockdown.ByHandleFileInformation bhfi)
    {
        Span<byte> info = stackalloc byte[24];
        if (Win32Lockdown.GetFileInformationByHandleEx(handle, FileIdInfoClass, info) == 0)
        {
            return (new FileIdKey(BinaryPrimitives.ReadUInt64LittleEndian(info), BinaryPrimitives.ReadUInt128LittleEndian(info[8..])), true);
        }
        ulong fileIndex = ((ulong)bhfi.FileIndexHigh << 32) | bhfi.FileIndexLow;
        if (bhfi.VolumeSerialNumber == 0 && fileIndex == 0)
        {
            return (default, false);
        }
        return (new FileIdKey(bhfi.VolumeSerialNumber, fileIndex), true);
    }

    internal static WinError QueryAttrTag(nint handle, out uint attrs)
    {
        Span<byte> info = stackalloc byte[8];
        int err = Win32Lockdown.GetFileInformationByHandleEx(handle, FileAttributeTagInfoClass, info);
        attrs = err == 0 ? BinaryPrimitives.ReadUInt32LittleEndian(info) : 0;
        return err == 0 ? WinError.None : WinError.Win32(err);
    }

    internal static WinError QueryFinalPath(nint handle, out string path)
    {
        int err = Win32Lockdown.GetFinalPathName(handle, FinalPathVolumeNT, out path);
        return err == 0 ? WinError.None : WinError.Win32(err);
    }
}

/// <summary>
/// Services capability-checked relative file operations on one locked OS
/// thread that holds a privilege-stripped Medium-integrity impersonation
/// token (Go: winMountBroker).
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class WinMountBroker : IWindowsFileBroker
{
    private readonly SealedMountSet _mounts;
    private readonly bool _hasOpenById;
    private readonly BlockingCollection<Action> _reqs = new();

    private WinMountBroker(SealedMountSet mounts, bool hasOpenById)
    {
        _mounts = mounts;
        _hasOpenById = hasOpenById;
    }

    /// <summary>
    /// Starts the dedicated thread, attaches a privilege-stripped copy of
    /// primary, and closes the token handle at once.
    /// </summary>
    public static WinMountBroker Start(nint primary, SealedMountSet mounts, Func<nint, nint> createBrokerToken)
    {
        bool hasOpenById = NativeLibraryHas("kernel32", "OpenFileById");
        nint tok = createBrokerToken(primary);
        var b = new WinMountBroker(mounts, hasOpenById);
        var ready = new TaskCompletionSource<Exception?>();
        var t = new Thread(() =>
        {
            uint tid = WinLockdown.ExcludeCurrentThread();
            int setErr = Win32Lockdown.SetThreadToken(0, tok);
            Win32Lockdown.Close(tok);
            if (setErr != 0)
            {
                WinLockdown.UnexcludeThread(tid);
                ready.SetResult(new LockdownException($"hostlockdown: SetThreadToken(file broker): {WinLockdown.WinErrText(setErr)}"));
                return;
            }
            ready.SetResult(null);
            foreach (Action fn in b._reqs.GetConsumingEnumerable())
            {
                fn();
            }
        })
        { IsBackground = true, Name = "hostlockdown file broker" };
        t.Start();
        Exception? e = ready.Task.GetAwaiter().GetResult();
        if (e is not null)
        {
            throw e;
        }
        return b;
    }

    private static bool NativeLibraryHas(string lib, string name) =>
        System.Runtime.InteropServices.NativeLibrary.TryLoad(lib, out nint h) && System.Runtime.InteropServices.NativeLibrary.TryGetExport(h, name, out _);

    public void Stop() => _reqs.CompleteAdding();

    private WinError Call(Func<WinError> fn)
    {
        WinError result = default;
        using var done = new ManualResetEventSlim();
        _reqs.Add(() =>
        {
            result = fn();
            done.Set();
        });
        done.Wait();
        return result;
    }

    private sealed class DirAuth
    {
        public bool Covered;
        public bool Writable;
        public List<int> CoveringIdxs = [];
        public FileIdKey Key;
        public bool KeyOK;
        public string NtPath = "";
    }

    private bool IsExactMountRoot(FileIdKey dirKey, bool dirKeyOK, string dirNtPath)
    {
        foreach (SealedDirMount dm in _mounts.Dirs)
        {
            if (SameDirIdentity(dirKey, dirKeyOK, dirNtPath, dm.RootKey, dm.RootKeyOK, dm.NtPath))
            {
                return true;
            }
        }
        foreach (SealedFileMount fm in _mounts.Files)
        {
            if (SameDirIdentity(dirKey, dirKeyOK, dirNtPath, fm.ParentKey, fm.ParentKeyOK, fm.ParentNtPath))
            {
                return true;
            }
        }
        return false;
    }

    private DirAuth? AuthorizeDir(nint dir)
    {
        if (dir is 0 or -1 || Win32Lockdown.GetFileInformationByHandle(dir, out Win32Lockdown.ByHandleFileInformation bhfi) != 0 ||
            (bhfi.FileAttributes & FileAttributeDirectory) == 0)
        {
            return null;
        }
        (FileIdKey dirKey, bool dirKeyOK) = WinLockdown.QueryFileIdKey(dir, bhfi);
        bool ntOK = WinLockdown.QueryFinalPath(dir, out string dirNtPath).IsNil;
        if (!ntOK)
        {
            dirNtPath = "";
        }
        if ((bhfi.FileAttributes & FileAttributeReparsePoint) != 0 && !IsExactMountRoot(dirKey, dirKeyOK, dirNtPath))
        {
            return null;
        }
        var auth = new DirAuth { Key = dirKey, KeyOK = dirKeyOK, NtPath = dirNtPath };
        for (int i = 0; i < _mounts.Dirs.Count; i++)
        {
            SealedDirMount dm = _mounts.Dirs[i];
            bool match = false;
            if (ntOK && dm.NtPath.Length != 0)
            {
                match = NtPathAtOrBelow(dirNtPath, dm.NtPath);
            }
            else if (dirKeyOK)
            {
                match = dm.KnownDirs.Contains(dirKey);
            }
            if (match)
            {
                auth.Covered = true;
                auth.CoveringIdxs.Add(i);
                if (!dm.ReadOnly)
                {
                    auth.Writable = true;
                }
            }
        }
        return auth;
    }

    private (bool Covered, bool Writable) AuthorizeSingleFile(DirAuth auth, string name, uint disposition, uint options)
    {
        if (name.Length == 0 || disposition != FileOpen || (options & FileDirectoryFile) != 0)
        {
            return (false, false);
        }
        bool covered = false, writable = false;
        foreach (SealedFileMount fm in _mounts.Files)
        {
            if (!SameDirIdentity(auth.Key, auth.KeyOK, auth.NtPath, fm.ParentKey, fm.ParentKeyOK, fm.ParentNtPath))
            {
                continue;
            }
            if (name == fm.LeafName)
            {
                covered = true;
                if (!fm.ReadOnly)
                {
                    writable = true;
                }
            }
        }
        return (covered, writable);
    }

    private static WinError NtOpenAt(nint dir, string name, uint access, uint fileAttrs, uint disposition, uint createOptions, out nint handle)
    {
        uint st = Win32Lockdown.NtCreateFile(dir, name, access | Synchronize, fileAttrs, BrokerShareAll, disposition, createOptions | FileOpenReparsePoint, out handle);
        return st == 0 ? WinError.None : WinError.Nt(st);
    }

    public WinError OpenAt(nint dir, ReadOnlySpan<byte> nameUtf8, uint access, uint fileAttrs, uint disposition, uint options, out nint handle)
    {
        handle = 0;
        if (nameUtf8.SequenceEqual("."u8))
        {
            nameUtf8 = default;
        }
        if (!nameUtf8.IsEmpty)
        {
            WinError ve = ValidateBrokerName(nameUtf8);
            if (!ve.IsNil)
            {
                return ve;
            }
        }
        else if (disposition != FileOpen)
        {
            return WinError.AccessDenied;
        }
        (bool needWrite, WinError pe) = ValidateBrokerOpenParams(access, fileAttrs, disposition, options);
        if (!pe.IsNil)
        {
            return pe;
        }
        string name = Encoding.UTF8.GetString(nameUtf8);
        nint outHandle = 0;
        WinError err = Call(() =>
        {
            DirAuth? auth = AuthorizeDir(dir);
            if (auth is null)
            {
                return WinError.AccessDenied;
            }
            bool fileCov = false, fileRW = false;
            if (!auth.Writable && name.Length != 0)
            {
                (fileCov, fileRW) = AuthorizeSingleFile(auth, name, disposition, options);
            }
            if (!auth.Covered && !fileCov)
            {
                return WinError.AccessDenied;
            }
            if (needWrite && !(auth.Writable || fileRW))
            {
                return WinError.AccessDenied;
            }
            uint createOpts = options | FileOpenForBackupIntent | FileOpenReparsePoint | FileSynchronousIoNonalert;
            WinError oe = NtOpenAt(dir, name, access, fileAttrs, disposition, createOpts, out nint h);
            if (!oe.IsNil)
            {
                return oe;
            }
            if ((!auth.Covered || (needWrite && !auth.Writable)) && fileCov)
            {
                if (Win32Lockdown.GetFileInformationByHandle(h, out Win32Lockdown.ByHandleFileInformation bhfi) != 0 ||
                    (bhfi.FileAttributes & (FileAttributeDirectory | FileAttributeReparsePoint)) != 0)
                {
                    Win32Lockdown.Close(h);
                    return WinError.AccessDenied;
                }
            }
            else if (auth.CoveringIdxs.Count > 0 && name.Length != 0)
            {
                if (Win32Lockdown.GetFileInformationByHandle(h, out Win32Lockdown.ByHandleFileInformation bhfi) == 0 &&
                    (bhfi.FileAttributes & FileAttributeDirectory) != 0 && (bhfi.FileAttributes & FileAttributeReparsePoint) == 0)
                {
                    (FileIdKey childKey, bool ok) = WinLockdown.QueryFileIdKey(h, bhfi);
                    if (ok)
                    {
                        foreach (int idx in auth.CoveringIdxs)
                        {
                            _mounts.Dirs[idx].KnownDirs.Add(childKey);
                        }
                    }
                }
            }
            outHandle = h;
            return WinError.None;
        });
        handle = outHandle;
        return err;
    }

    public WinError OpenWatchHandle(nint dir, out nint handle)
    {
        nint outHandle = 0;
        WinError err = Call(() =>
        {
            DirAuth? auth = AuthorizeDir(dir);
            if (auth is null || !auth.Covered)
            {
                return WinError.AccessDenied;
            }
            uint createOpts = FileDirectoryFile | FileOpenForBackupIntent | FileOpenReparsePoint;
            WinError oe = NtOpenAt(dir, "", FileListDirectory, FileAttributeNormal, FileOpen, createOpts, out nint h);
            if (oe.IsNil)
            {
                outHandle = h;
            }
            return oe;
        });
        handle = outHandle;
        return err;
    }

    public WinError RemoveAt(nint dir, ReadOnlySpan<byte> nameUtf8, bool wantDir)
    {
        WinError ve = ValidateBrokerName(nameUtf8);
        if (!ve.IsNil)
        {
            return ve;
        }
        string name = Encoding.UTF8.GetString(nameUtf8);
        return Call(() =>
        {
            DirAuth? auth = AuthorizeDir(dir);
            if (auth is null || !auth.Covered || !auth.Writable)
            {
                return WinError.AccessDenied;
            }
            uint createOpts = FileOpenForBackupIntent | FileOpenReparsePoint | FileSynchronousIoNonalert;
            if (wantDir)
            {
                createOpts |= FileDirectoryFile;
            }
            WinError oe = NtOpenAt(dir, name, Delete | FileReadAttributes, FileAttributeNormal, FileOpen, createOpts, out nint h);
            if (!oe.IsNil)
            {
                return oe;
            }
            try
            {
                WinError ae = WinLockdown.QueryAttrTag(h, out uint attrs);
                if (!ae.IsNil)
                {
                    return ae;
                }
                bool isLink = (attrs & FileAttributeReparsePoint) != 0;
                if (wantDir && isLink)
                {
                    return WinError.StatusNotADirectory;
                }
                if (!wantDir && !isLink && (attrs & FileAttributeDirectory) != 0)
                {
                    return WinError.StatusFileIsADirectory;
                }
                // FILE_DISPOSITION_DELETE | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE.
                Span<byte> disp = stackalloc byte[BrokerDispositionInfoExSize];
                BinaryPrimitives.WriteUInt32LittleEndian(disp, 0x1 | 0x2 | 0x10);
                int se = Win32Lockdown.SetFileInformationByHandle(h, 21, disp);
                return se == 0 ? WinError.None : WinError.Win32(se);
            }
            finally
            {
                Win32Lockdown.Close(h);
            }
        });
    }

    private static WinError SetBrokerTargetName(nint src, nint root, string name, uint flags, int infoClass)
    {
        // FILE_RENAME_INFORMATION / FILE_LINK_INFORMATION: flags (4), padding,
        // RootDirectory (8), FileNameLength (4), FileName; padded to 8 bytes.
        const int nameOffset = 20;
        int nameBytes = name.Length * 2;
        int total = Math.Max(24, nameOffset + nameBytes);
        int words = (total + 7) / 8;
        byte[] buf = new byte[words * 8];
        BinaryPrimitives.WriteUInt32LittleEndian(buf, flags);
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(8), root);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(16), (uint)nameBytes);
        for (int i = 0; i < name.Length; i++)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(nameOffset + 2 * i), name[i]);
        }
        uint st = Win32Lockdown.NtSetInformationFile(src, buf, infoClass);
        return st == 0 ? WinError.None : WinError.Nt(st);
    }

    public WinError SetTargetNameAt(nint oldDir, ReadOnlySpan<byte> oldNameUtf8, nint newDir, ReadOnlySpan<byte> newNameUtf8, uint access, uint flags, uint infoClass)
    {
        WinError ve = ValidateBrokerName(oldNameUtf8);
        if (!ve.IsNil)
        {
            return ve;
        }
        ve = ValidateBrokerName(newNameUtf8);
        if (!ve.IsNil)
        {
            return ve;
        }
        ve = ValidateBrokerTargetParams(access, flags, infoClass);
        if (!ve.IsNil)
        {
            return ve;
        }
        string oldName = Encoding.UTF8.GetString(oldNameUtf8);
        string newName = Encoding.UTF8.GetString(newNameUtf8);
        return Call(() =>
        {
            DirAuth? oldAuth = AuthorizeDir(oldDir);
            if (oldAuth is null || !oldAuth.Covered || !oldAuth.Writable)
            {
                return WinError.AccessDenied;
            }
            DirAuth? newAuth = AuthorizeDir(newDir);
            if (newAuth is null || !newAuth.Covered || !newAuth.Writable)
            {
                return WinError.AccessDenied;
            }
            uint createOpts = FileOpenForBackupIntent | FileOpenReparsePoint | FileSynchronousIoNonalert;
            WinError oe = NtOpenAt(oldDir, oldName, access, FileAttributeNormal, FileOpen, createOpts, out nint src);
            if (!oe.IsNil)
            {
                return oe;
            }
            try
            {
                return SetBrokerTargetName(src, newDir, newName, flags, (int)infoClass);
            }
            finally
            {
                Win32Lockdown.Close(src);
            }
        });
    }

    public WinError ExistsByID(nint root, ReadOnlySpan<byte> id, out bool present)
    {
        present = false;
        if (!_hasOpenById)
        {
            return new WinError(127, false); // ERROR_PROC_NOT_FOUND
        }
        byte[] idCopy = id.ToArray();
        bool found = false;
        WinError err = Call(() =>
        {
            DirAuth? auth = AuthorizeDir(root);
            if (auth is null || !auth.Covered)
            {
                return WinError.AccessDenied;
            }
            int oe = Win32Lockdown.OpenFileById(root, idCopy, FileReadAttributes, BrokerShareAll, WinLockdown.FileFlagBackupSemantics | WinLockdown.FileFlagOpenReparsePoint, out nint opened);
            if (oe == 0)
            {
                try
                {
                    WinError pe = WinLockdown.QueryFinalPath(opened, out string ntPath);
                    if (pe.IsNil)
                    {
                        foreach (int idx in auth.CoveringIdxs)
                        {
                            SealedDirMount dm = _mounts.Dirs[idx];
                            if (dm.NtPath.Length != 0 && NtPathAtOrBelow(ntPath, dm.NtPath))
                            {
                                found = true;
                                break;
                            }
                        }
                        return WinError.None;
                    }
                    if (pe.Code is 5 or 2 or 3)
                    {
                        return WinError.None;
                    }
                    return new WinError(pe.Code, false, $"hostfs: final path of file opened by id: {WinLockdown.WinErrText((int)pe.Code)}");
                }
                finally
                {
                    Win32Lockdown.Close(opened);
                }
            }
            // ERROR_FILE_NOT_FOUND, PATH_NOT_FOUND, INVALID_PARAMETER, NOT_FOUND, ACCESS_DENIED, SHARING_VIOLATION.
            if (oe is 2 or 3 or 87 or 1168 or 5 or 32)
            {
                return WinError.None;
            }
            return new WinError((uint)oe, false, $"hostfs: open file by id: {WinLockdown.WinErrText(oe)}");
        });
        present = found;
        return err;
    }

    public WinError FinalPathLeaf(nint dir, nint handle, out string leaf)
    {
        string result = "";
        WinError err = Call(() =>
        {
            DirAuth? auth = AuthorizeDir(dir);
            if (auth is null || !auth.Covered)
            {
                return WinError.AccessDenied;
            }
            WinError pe = WinLockdown.QueryFinalPath(handle, out string ntPath);
            if (!pe.IsNil)
            {
                return pe;
            }
            bool covered = false;
            foreach (int idx in auth.CoveringIdxs)
            {
                SealedDirMount dm = _mounts.Dirs[idx];
                if (dm.NtPath.Length != 0 && NtPathAtOrBelow(ntPath, dm.NtPath))
                {
                    covered = true;
                    break;
                }
            }
            if (!covered)
            {
                return WinError.AccessDenied;
            }
            string trimmed = ntPath.TrimEnd('\\');
            int sep = trimmed.LastIndexOf('\\');
            result = sep < 0 ? trimmed : trimmed[(sep + 1)..];
            return WinError.None;
        });
        leaf = result;
        return err;
    }
}
