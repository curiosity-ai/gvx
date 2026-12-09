// Ports the host calls of internal/gvxshim/platform_windows.go: the owner
// SID and protected DACL, the DACL and owner checks, handle-relative opens
// through NtCreateFile, file identities, LockFileEx locks, the endpoint
// listeners and dialer over named pipes, and the WaitNamedPipeW absence
// check. Handles travel as nint; HostPaths keeps them in its int fields,
// since Windows handle values fit in 32 bits.

using System.Runtime.Versioning;
using Gvx.Interop;
using Gvx.Runsc;

namespace Gvx.Internal.Gvxshim;

/// <summary>A Go *os.PathError over a Windows error code (Go: windowsPathError).</summary>
public sealed class WinPathError(string op, string path, uint code) : IOException($"{op} {path}: {Win32.ErrorText(code)}")
{
    /// <summary>The operation.</summary>
    public string Op { get; } = op;

    /// <summary>The path.</summary>
    public string Path { get; } = path;

    /// <summary>The Win32 error code.</summary>
    public uint Code { get; } = code;

    /// <summary>errors.Is(err, os.ErrNotExist) for a Windows errno.</summary>
    public bool IsNotExist => Code is 2 /* ERROR_FILE_NOT_FOUND */ or 3 /* ERROR_PATH_NOT_FOUND */ or 53 /* ERROR_BAD_NETPATH */;

    /// <summary>errors.Is(err, os.ErrExist) for a Windows errno.</summary>
    public bool IsExist => Code is 183 /* ERROR_ALREADY_EXISTS */ or 145 /* ERROR_DIR_NOT_EMPTY */ or 80 /* ERROR_FILE_EXISTS */;
}

/// <summary>Windows host functions of internal/gvxshim.</summary>
public static class WinShimPlatform
{
    /// <summary>The SID of LocalSystem.</summary>
    public const string SystemSid = "S-1-5-18";

    internal const uint FileGenericRead = 0x120089;
    internal const uint FileGenericWrite = 0x120116;
    private const uint FileWriteData = 0x2;
    private const uint FileAppendData = 0x4;
    private const uint Delete = 0x10000;
    private const uint ReadControl = 0x20000;
    private const uint Synchronize = 0x100000;
    private const uint FileReadAttributes = 0x80;
    private const uint FileOpen = 1;
    private const uint FileCreate = 2;
    private const uint FileOpenIf = 3;
    private const uint FileDirectoryFile = 0x1;
    private const uint FileNonDirectoryFile = 0x40;

    /// <summary>The creation flags of configureChild: DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP.</summary>
    public const uint ChildCreationFlags = 0x00000008 | 0x00000200;

    /// <summary>The S-1-... text of SID bytes, as windows.SID.String gives it.</summary>
    public static string SidText(ReadOnlySpan<byte> sid)
    {
        if (sid.Length < 8 || sid.Length < 8 + (4 * sid[1]))
        {
            return "";
        }
        ulong auth = 0;
        for (int i = 2; i < 8; i++)
        {
            auth = (auth << 8) | sid[i];
        }
        var b = new System.Text.StringBuilder("S-").Append(sid[0].ToString(System.Globalization.CultureInfo.InvariantCulture)).Append('-');
        b.Append(auth < 1UL << 32 ? auth.ToString(System.Globalization.CultureInfo.InvariantCulture) : "0x" + auth.ToString("X12", System.Globalization.CultureInfo.InvariantCulture));
        for (int i = 0; i < sid[1]; i++)
        {
            b.Append('-').Append(System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(sid[(8 + (4 * i))..]).ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        return b.ToString();
    }

    /// <summary>Go: currentOwner. The user SID of the process token.</summary>
    [SupportedOSPlatform("windows")]
    public static string CurrentOwner()
    {
        int err = Win32Lockdown.OpenProcessToken(0x0008 /* TOKEN_QUERY */, out nint token);
        if (err != 0)
        {
            throw new WinPathError("OpenProcessToken", "", (uint)err);
        }
        try
        {
            err = Win32Lockdown.GetTokenUser(token, out byte[] sid);
            if (err != 0)
            {
                throw new RunscException(Win32.ErrorText((uint)err));
            }
            return SidText(sid);
        }
        finally
        {
            Win32Lockdown.Close(token);
        }
    }

    /// <summary>Go: protectedDACL for an owner SID.</summary>
    public static string ProtectedDACL(string owner)
    {
        string acl = "D:P(A;;GA;;;" + owner + ")";
        if (owner != SystemSid)
        {
            acl += "(A;;GA;;;SY)";
        }
        return acl;
    }

    /// <summary>
    /// The decision of validateWindowsSecurity over a decoded descriptor.
    /// daclErr is the error of SECURITY_DESCRIPTOR.DACL, or 0.
    /// </summary>
    public static void CheckSecurity(Win32Security sd, int daclErr, string current, bool priv)
    {
        if (sd.Owner is null || SidText(sd.Owner) != current)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        if (priv && (sd.Control & 0x1000 /* SE_DACL_PROTECTED */) == 0)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        if (daclErr != 0 || !sd.HasDacl)
        {
            throw ShimErrors.Join(ShimErrors.UnsafeEntry, daclErr != 0 ? new RunscException(Win32.ErrorText((uint)daclErr)) : null)!;
        }
        int count = sd.Aces.Length;
        if (priv && ((current == SystemSid && count != 1) || (current != SystemSid && count != 2)))
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        bool userAllowed = false, systemAllowed = false;
        foreach (Win32Ace ace in sd.Aces)
        {
            if (ace.Type == 1 /* ACCESS_DENIED */ && !priv)
            {
                continue;
            }
            if (ace.Type != 0 /* ACCESS_ALLOWED */)
            {
                throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
            }
            string sid = SidText(ace.Sid);
            if (priv && (ace.Flags != 0 || (ace.Mask != 0x10000000 /* GENERIC_ALL */ && ace.Mask != 0x001f01ff)))
            {
                throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
            }
            if (sid == current)
            {
                if (priv && userAllowed)
                {
                    throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
                }
                if ((ace.Flags & 0x8 /* INHERIT_ONLY_ACE */) == 0)
                {
                    userAllowed = true;
                }
                continue;
            }
            if (sid == SystemSid)
            {
                if (priv && systemAllowed)
                {
                    throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
                }
                systemAllowed = true;
                continue;
            }
            if (!priv && sid == "S-1-5-32-544")
            {
                continue;
            }
            const uint mutable = 0x10000000 | 0x40000000 | Delete | 0x40000 /* WRITE_DAC */ | 0x80000 /* WRITE_OWNER */ | FileWriteData | FileAppendData
                | 0x10 /* FILE_WRITE_EA */ | 0x100 /* FILE_WRITE_ATTRIBUTES */ | 0x40 /* FILE_DELETE_CHILD */;
            if (priv || (ace.Mask & mutable) != 0)
            {
                throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
            }
        }
        if (!userAllowed || (priv && current != SystemSid && !systemAllowed))
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
    }

    /// <summary>Go: validateWindowsSecurity.</summary>
    [SupportedOSPlatform("windows")]
    public static void ValidateSecurity(nint h, bool priv)
    {
        int err = Win32Shim.GetSecurity(h, out Win32Security sd, out int daclErr);
        if (err != 0)
        {
            throw new RunscException(Win32.ErrorText((uint)err));
        }
        CheckSecurity(sd, daclErr, CurrentOwner(), priv);
    }

    /// <summary>Go: windowsFileIdentity (FILE_ID_INFO).</summary>
    [SupportedOSPlatform("windows")]
    public static FileIdentity Identity(nint h)
    {
        Span<byte> info = stackalloc byte[24];
        int err = Win32Lockdown.GetFileInformationByHandleEx(h, 18 /* FileIdInfo */, info);
        if (err != 0)
        {
            throw new RunscException(Win32.ErrorText((uint)err));
        }
        var id = new FileIdentity { Volume = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(info) };
        info[8..].CopyTo(id.Object);
        return id;
    }

    /// <summary>Go: validateFile.</summary>
    [SupportedOSPlatform("windows")]
    public static FileIdentity ValidateFile(nint h, byte kind, bool priv)
    {
        int err = Win32Lockdown.GetFileInformationByHandle(h, out Win32Lockdown.ByHandleFileInformation info);
        if (err != 0)
        {
            throw new RunscException(Win32.ErrorText((uint)err));
        }
        if ((info.FileAttributes & 0x400 /* REPARSE_POINT */) != 0)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        bool isDir = (info.FileAttributes & 0x10) != 0;
        if ((kind != EntryKind.Regular && kind != EntryKind.Directory) || (kind == EntryKind.Directory && !isDir)
            || (kind == EntryKind.Regular && (isDir || info.NumberOfLinks != 1)))
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        if (priv)
        {
            ValidateSecurity(h, true);
        }
        return Identity(h);
    }

    /// <summary>Go: validateBundle.</summary>
    [SupportedOSPlatform("windows")]
    public static void ValidateBundle(nint h) => ValidateSecurity(h, false);

    [SupportedOSPlatform("windows")]
    private static WinPathError PathError(string op, string name, uint status) =>
        new(op, name, (uint)Win32Lockdown.NtStatusToDosError(status));

    /// <summary>Go: platformOpenInitial.</summary>
    [SupportedOSPlatform("windows")]
    public static nint OpenInitial(string path)
    {
        if (path.Contains('\0'))
        {
            throw new RunscException("invalid argument");
        }
        int err = Win32.CreateFile(path, 0x80000000 /* GENERIC_READ */ | ReadControl, 7, 3 /* OPEN_EXISTING */,
            0x02000000 /* BACKUP_SEMANTICS */ | 0x00200000 /* OPEN_REPARSE_POINT */, out nint h);
        if (err != 0)
        {
            throw new WinPathError("open", path, (uint)err);
        }
        return h;
    }

    /// <summary>Go: nativeRelative.</summary>
    [SupportedOSPlatform("windows")]
    public static nint NativeRelative(nint dir, string name, uint access, uint disposition, uint options, bool create)
    {
        if (!Gvxshim.ValidComponent(name))
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        string? sddl = null;
        if (create)
        {
            string owner = CurrentOwner();
            sddl = "O:" + owner + ProtectedDACL(owner);
        }
        uint st = Win32Shim.NtCreateFile(dir, name, 0x40 /* OBJ_CASE_INSENSITIVE */ | 0x1000 /* OBJ_DONT_REPARSE */, sddl,
            access | Synchronize | ReadControl | FileReadAttributes, 0x80 /* FILE_ATTRIBUTE_NORMAL */, 7, disposition,
            options | 0x00200000 /* FILE_OPEN_REPARSE_POINT */ | 0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */, out nint h, out int sddlErr);
        if (sddlErr != 0)
        {
            throw new RunscException(Win32.ErrorText((uint)sddlErr));
        }
        if (st != 0)
        {
            throw PathError("NtCreateFile", name, st);
        }
        return h;
    }

    /// <summary>Go: platformOpenRelative. flags are Go os.O_* flags.</summary>
    [SupportedOSPlatform("windows")]
    public static nint OpenRelative(nint dir, string name, int flags, bool directory)
    {
        (uint access, uint disposition, uint options) = OpenRequest(flags, directory);
        nint h = NativeRelative(dir, name, access, disposition, options, (flags & Platform.OCreate) != 0);
        if (disposition == FileCreate)
        {
            try
            {
                ValidateFile(h, directory ? EntryKind.Directory : EntryKind.Regular, true);
            }
            catch (Exception e) when (Defer.IsGoError(e))
            {
                // FILE_CREATE proves ownership; delete through that handle, not a potentially replaced path.
                int removeErr = Win32Lockdown.SetFileInformationByHandle(h, 4 /* FileDispositionInfo */, [1]);
                int closeErr = Win32.Close(h);
                throw ShimErrors.Join(e, removeErr != 0 ? new RunscException(Win32.ErrorText((uint)removeErr)) : null,
                    closeErr != 0 ? new RunscException(Win32.ErrorText((uint)closeErr)) : null)!;
            }
        }
        return h;
    }

    /// <summary>The access, disposition, and options platformOpenRelative asks NtCreateFile for.</summary>
    public static (uint Access, uint Disposition, uint Options) OpenRequest(int flags, bool directory)
    {
        uint access = FileGenericRead;
        if ((flags & Platform.ORdwr) != 0)
        {
            access |= FileGenericWrite;
        }
        else if ((flags & Platform.OWronly) != 0)
        {
            access = FileGenericWrite;
        }
        if ((flags & Platform.OAppend) != 0)
        {
            access &= ~FileWriteData;
            access |= FileAppendData;
        }
        uint disposition = FileOpen;
        if ((flags & Platform.OCreate) != 0)
        {
            disposition = FileOpenIf;
        }
        if ((flags & Platform.OExcl) != 0)
        {
            disposition = FileCreate;
            access |= Delete;
        }
        return (access, disposition, directory ? FileDirectoryFile : FileNonDirectoryFile);
    }

    /// <summary>Go: platformMkdir.</summary>
    [SupportedOSPlatform("windows")]
    public static void Mkdir(nint dir, string name)
    {
        nint h = NativeRelative(dir, name, FileGenericRead | FileGenericWrite, FileCreate, FileDirectoryFile, true);
        Win32.Close(h);
    }

    /// <summary>Go: platformEntryIdentity.</summary>
    [SupportedOSPlatform("windows")]
    public static FileIdentity EntryIdentity(nint dir, string name, byte kind)
    {
        nint h = OpenRelative(dir, name, Platform.ORdonly, kind == EntryKind.Directory);
        try
        {
            return ValidateFile(h, kind, true);
        }
        finally
        {
            Win32.Close(h);
        }
    }

    /// <summary>Go: platformRemove.</summary>
    [SupportedOSPlatform("windows")]
    public static void Remove(nint dir, OwnedEntry entry)
    {
        uint options = entry.Kind == EntryKind.Directory ? FileDirectoryFile : FileNonDirectoryFile;
        nint h;
        try
        {
            h = NativeRelative(dir, entry.Name, Delete | FileGenericRead, FileOpen, options, false);
        }
        catch (WinPathError e) when (e.IsNotExist)
        {
            return;
        }
        FileIdentity? id = null;
        Exception? err = null;
        try
        {
            id = ValidateFile(h, entry.Kind, true);
        }
        catch (Exception e) when (Defer.IsGoError(e))
        {
            err = e;
        }
        if (err is not null || !Platform.Same(id, entry.Identity))
        {
            Win32.Close(h);
            throw ShimErrors.Join(ShimErrors.PathChanged, err)!;
        }
        int removeErr = Win32Lockdown.SetFileInformationByHandle(h, 4 /* FileDispositionInfo */, [1]);
        Win32.Close(h);
        if (removeErr != 0)
        {
            throw new RunscException(Win32.ErrorText((uint)removeErr));
        }
    }

    /// <summary>Go: tryLock (LockFileEx, exclusive, fail immediately, one byte).</summary>
    [SupportedOSPlatform("windows")]
    public static void TryLock(nint h)
    {
        int err = Win32Hostfs.LockFileEx(h, 0x2 /* EXCLUSIVE */ | 0x1 /* FAIL_IMMEDIATELY */, 0, 1);
        if (err is 33 /* ERROR_LOCK_VIOLATION */ or 997 /* ERROR_IO_PENDING */)
        {
            throw ShimErrors.Wrap(ShimErrors.LockBusy);
        }
        if (err != 0)
        {
            throw new RunscException(Win32.ErrorText((uint)err));
        }
    }

    /// <summary>Go: unlock.</summary>
    [SupportedOSPlatform("windows")]
    public static Exception? Unlock(nint h)
    {
        int err = Win32Hostfs.UnlockFileEx(h, 0, 1);
        return err != 0 ? new RunscException(Win32.ErrorText((uint)err)) : null;
    }

    /// <summary>Go: listenProtectedPipe.</summary>
    [SupportedOSPlatform("windows")]
    public static WinPipeListener ListenProtectedPipe(string address)
    {
        string normalized;
        try
        {
            normalized = Gvxshim.NormalizeContainerdAddress(address, windows: true);
        }
        catch (RunscException e)
        {
            throw ShimErrors.Join(ShimErrors.UnsafeEntry, e)!;
        }
        if (normalized != address)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        return WinPipeListener.Listen(address, ProtectedDACL(CurrentOwner()));
    }

    /// <summary>Go: listenLocal.</summary>
    [SupportedOSPlatform("windows")]
    public static OwnedEndpoint ListenLocal(ShimContext ctx, HostPaths paths, bool stop)
    {
        ctx.ThrowIfDone();
        paths.Revalidate(paths.Snapshot);
        string address = stop ? paths.StopAddress : paths.TaskAddress;
        return new OwnedEndpoint { Listener = ListenProtectedPipe(address), Ref = new EndpointRef { Address = address } };
    }

    /// <summary>Go: dialLocal (go-winio DialPipeContext).</summary>
    [SupportedOSPlatform("windows")]
    public static ShimConn DialLocal(ShimContext ctx, string address)
    {
        string normalized;
        try
        {
            normalized = Gvxshim.NormalizeContainerdAddress(address, windows: true);
        }
        catch (RunscException e)
        {
            throw ShimErrors.Join(ShimErrors.UnsafeEntry, e)!;
        }
        if (normalized != address)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        return WinPipeListener.Dial(ctx.Token, address);
    }

    /// <summary>Go: absentEndpoints for the task and stop addresses.</summary>
    [SupportedOSPlatform("windows")]
    public static void AbsentEndpoints(string task, string stop)
    {
        foreach (string address in new[] { task, stop })
        {
            if (address.Contains('\0'))
            {
                throw new RunscException("invalid argument");
            }
            int err = Win32Shim.WaitNamedPipe(address, 1);
            if (err is 0 or 121 /* ERROR_SEM_TIMEOUT */)
            {
                throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
            }
            if (err != 2 /* ERROR_FILE_NOT_FOUND */)
            {
                throw new WinPathError("WaitNamedPipe", address, (uint)err);
            }
        }
    }
}
