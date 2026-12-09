// Windows file calls of the pkg/oci layer cache (Go: pkg/oci/fileid_windows.go
// and fileops_windows.go, through golang.org/x/sys/windows and pkg/fd):
// GetFileInformationByHandleEx (FileIdInfo, FileBasicInfo), CreateHardLinkW,
// and SetFileInformationByHandle with FileRenameInfoEx for POSIX-semantics
// replacement.
//
// Every call returns 0 on success or the Win32 error code.
//
// Why unsafe: the calls take pointers to fixed stack and span buffers.

using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace Gvx.Interop;

/// <summary>kernel32 file identity, hard link, and rename calls.</summary>
[SupportedOSPlatform("windows")]
public static unsafe partial class Win32Oci
{
    private const string Kernel32 = "kernel32";

    private const int FileBasicInfoClass = 0;
    private const int FileIdInfoClass = 18;
    private const int FileRenameInfoExClass = 22;

    /// <summary>FILE_RENAME_FLAG_REPLACE_IF_EXISTS.</summary>
    public const uint RenameReplaceIfExists = 0x1;

    /// <summary>FILE_RENAME_FLAG_POSIX_SEMANTICS.</summary>
    public const uint RenamePosixSemantics = 0x2;

    [LibraryImport(Kernel32, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandleEx(SafeFileHandle h, int cls, void* info, uint size);

    [LibraryImport(Kernel32, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetFileInformationByHandle(SafeFileHandle h, int cls, void* info, uint size);

    [LibraryImport(Kernel32, EntryPoint = "CreateHardLinkW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateHardLink(string newName, string existing, nint reserved);

    /// <summary>
    /// FILE_ID_INFO and FILE_BASIC_INFO of h: the volume serial number, the
    /// 16-byte file id, and the last write and change times in FILETIME ticks.
    /// </summary>
    public static int FileIdentity(SafeFileHandle h, out ulong volume, Span<byte> fileID, out long lastWrite, out long change)
    {
        volume = 0;
        lastWrite = 0;
        change = 0;
        byte* id = stackalloc byte[24];
        if (!GetFileInformationByHandleEx(h, FileIdInfoClass, id, 24))
        {
            return Marshal.GetLastPInvokeError();
        }
        long* basic = stackalloc long[5];
        if (!GetFileInformationByHandleEx(h, FileBasicInfoClass, basic, 40))
        {
            return Marshal.GetLastPInvokeError();
        }
        volume = *(ulong*)id;
        new ReadOnlySpan<byte>(id + 8, 16).CopyTo(fileID);
        lastWrite = basic[2];
        change = basic[3];
        return 0;
    }

    /// <summary>CreateHardLinkW(newName, existing).</summary>
    public static int Link(string existing, string newName) =>
        CreateHardLink(newName, existing, 0) ? 0 : Marshal.GetLastPInvokeError();

    /// <summary>
    /// SetFileInformationByHandle(FileRenameInfoEx) on h, a handle opened with
    /// DELETE access, renaming it to ntName with the given flags.
    /// </summary>
    public static int RenameEx(SafeFileHandle h, string ntName, uint flags)
    {
        int nameBytes = ntName.Length * 2;
        int size = 20 + nameBytes + 2;
        byte[] buf = new byte[(size + 7) & ~7];
        fixed (byte* p = buf)
        {
            *(uint*)p = flags;
            *(nint*)(p + 8) = 0;
            *(uint*)(p + 16) = (uint)nameBytes;
            fixed (char* n = ntName)
            {
                Buffer.MemoryCopy(n, p + 20, nameBytes, nameBytes);
            }
            return SetFileInformationByHandle(h, FileRenameInfoExClass, p, (uint)buf.Length) ? 0 : Marshal.GetLastPInvokeError();
        }
    }
}
