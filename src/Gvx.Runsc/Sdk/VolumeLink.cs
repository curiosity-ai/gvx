// Port of pkg/gvx/volume_dir_link_windows.go and volume_dir_link_other.go:
// the link that lets earlier gvx releases reach a migrated volume directory.
// Windows publishes an NTFS directory junction, which needs no privilege; it
// falls back to a symbolic link, as other hosts use.

using System.Buffers.Binary;
using System.Runtime.Versioning;
using Gvx.Errors;
using Gvx.Interop;

namespace Gvx.Sdk;

public static partial class GvxSdk
{
    // golang.org/x/sys/windows (golden gvxhost hostabi.txt).
    internal const uint IoReparseTagMountPoint = 0xA0000003;
    internal const int MaximumReparseDataBufferSize = 16384;
    private const uint FsctlSetReparsePoint = 0x900A4;
    private const uint GenericWrite = 0x40000000;
    private const uint FileShareAll = 0x1 | 0x2 | 0x4;
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint FileFlagOpenReparsePoint = 0x00200000;

    /// <summary>
    /// Creates the link at legacy that points to root (Go:
    /// createLegacyVolumeLink): a directory junction on Windows, with a
    /// symbolic link as the fallback, and a symbolic link elsewhere.
    /// </summary>
    internal static void CreateLegacyVolumeLink(string legacy, string root)
    {
        if (OperatingSystem.IsWindows() && CreateDirectoryJunction(legacy, root) is null)
        {
            return;
        }
        Directory.CreateSymbolicLink(legacy, root);
    }

    /// <summary>
    /// Stages the reparse point in a private sibling directory and publishes
    /// it with MoveFileEx without overwrite flags, so no empty directory ever
    /// appears at linkPath (Go: createDirectoryJunction). Returns the failure.
    /// </summary>
    [SupportedOSPlatform("windows")]
    internal static Exception? CreateDirectoryJunction(string linkPath, string target)
    {
        byte[] data;
        string tmpDir;
        try
        {
            data = BuildMountPointReparseData(target);
            tmpDir = MkdirTemp(HostFiles.Dir(linkPath), ".gvx-junction-");
        }
        catch (Exception e) when (e is GvxException or IOException or UnauthorizedAccessException)
        {
            return e;
        }
        bool published = false;
        try
        {
            int err = Win32.CreateFile(tmpDir, GenericWrite, FileShareAll, OpenExisting, FileFlagBackupSemantics | FileFlagOpenReparsePoint, out nint h);
            if (err != 0)
            {
                return new GvxException(Win32.ErrorText((uint)err));
            }
            int ioctlErr = Win32Hostfs.DeviceIoControl(h, FsctlSetReparsePoint, data, Span<byte>.Empty, out _);
            int closeErr = Win32.Close(h);
            if (ioctlErr != 0)
            {
                return new GvxException(Win32.ErrorText((uint)ioctlErr));
            }
            if (closeErr != 0)
            {
                return new GvxException(Win32.ErrorText((uint)closeErr));
            }
            err = Win32Gvx.MoveFile(tmpDir, linkPath, 0);
            if (err != 0)
            {
                return new GvxException(Win32.ErrorText((uint)err));
            }
            published = true;
            return null;
        }
        finally
        {
            if (!published)
            {
                try
                {
                    Directory.Delete(tmpDir);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
    }

    // os.MkdirTemp(dir, pattern + "*"): a new directory with a random suffix.
    private static string MkdirTemp(string dir, string prefix)
    {
        for (int i = 0; i < 10000; i++)
        {
            string p = HostFiles.Join(dir, prefix + ((uint)Random.Shared.Next()).ToString(System.Globalization.CultureInfo.InvariantCulture));
            if (Directory.Exists(p) || File.Exists(p))
            {
                continue;
            }
            Directory.CreateDirectory(p);
            return p;
        }
        throw new GvxException("mkdirtemp " + HostFiles.Join(dir, prefix + "*") + ": file exists");
    }

    /// <summary>
    /// Encodes a REPARSE_DATA_BUFFER for IO_REPARSE_TAG_MOUNT_POINT that
    /// targets a local volume path (Go: buildMountPointReparseData). UNC
    /// targets fail, so the caller falls back to a symbolic link.
    /// </summary>
    internal static byte[] BuildMountPointReparseData(string target) =>
        BuildMountPointReparseDataAbs(HostFiles.Clean(HostFiles.Abs(target)));

    /// <summary>buildMountPointReparseData after filepath.Abs and filepath.Clean.</summary>
    internal static byte[] BuildMountPointReparseDataAbs(string abs)
    {
        if (abs.Contains('\0'))
        {
            throw new GvxException("gvx: junction target contains NUL byte");
        }
        string printName;
        if (abs.Length >= 8 && GoText.EqualFold(abs.AsSpan(0, 8), @"\\?\UNC\"))
        {
            throw new GvxException("gvx: NTFS directory junctions do not support UNC targets");
        }
        else if (abs.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            printName = abs[4..];
        }
        else if (abs.StartsWith(@"\\", StringComparison.Ordinal))
        {
            throw new GvxException("gvx: NTFS directory junctions do not support UNC targets");
        }
        else
        {
            printName = abs;
        }
        string subName = @"\??\" + printName;
        int subBytes = subName.Length * 2;
        int printOff = (subName.Length + 1) * 2;
        int printBytes = printName.Length * 2;
        int reparseDataLen = 8 + (subName.Length + 1 + printName.Length + 1) * 2;
        int totalLen = 8 + reparseDataLen;
        if (reparseDataLen > ushort.MaxValue || totalLen > MaximumReparseDataBufferSize)
        {
            throw new GvxException($"gvx: junction reparse buffer size {totalLen} exceeds limit");
        }
        byte[] buf = new byte[totalLen];
        Span<byte> b = buf;
        BinaryPrimitives.WriteUInt32LittleEndian(b, IoReparseTagMountPoint);
        BinaryPrimitives.WriteUInt16LittleEndian(b[4..], (ushort)reparseDataLen);
        BinaryPrimitives.WriteUInt16LittleEndian(b[8..], 0);
        BinaryPrimitives.WriteUInt16LittleEndian(b[10..], (ushort)subBytes);
        BinaryPrimitives.WriteUInt16LittleEndian(b[12..], (ushort)printOff);
        BinaryPrimitives.WriteUInt16LittleEndian(b[14..], (ushort)printBytes);
        for (int i = 0; i < subName.Length; i++)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(b[(16 + i * 2)..], subName[i]);
        }
        for (int i = 0; i < printName.Length; i++)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(b[(16 + printOff + i * 2)..], printName[i]);
        }
        return buf;
    }
}
