// The host-independent rules of the Windows lockdown: the file broker's
// parameter allowlists and name checks (Go: broker_windows.go,
// workspace_windows.go), the network broker's network check
// (netbroker_windows.go), the job and token constants (job_windows.go,
// lockdown_windows.go, token_windows.go), and the SID helpers of
// token_windows.go. They build and run on every host so tests replay the
// oracle on Linux.

using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using System.Text.Unicode;

namespace Gvx.Hostlockdown;

/// <summary>A Windows error: a Win32 error code or an NTSTATUS, with optional wrapping text.</summary>
public readonly record struct WinError(uint Code, bool IsNtStatus, string? Message = null)
{
    /// <summary>The nil error.</summary>
    public static readonly WinError None = default;

    /// <summary>ERROR_ACCESS_DENIED.</summary>
    public static readonly WinError AccessDenied = new(5, false);

    /// <summary>ERROR_INVALID_NAME.</summary>
    public static readonly WinError InvalidName = new(123, false);

    /// <summary>STATUS_NOT_A_DIRECTORY.</summary>
    public static readonly WinError StatusNotADirectory = new(0xC0000103, true);

    /// <summary>STATUS_FILE_IS_A_DIRECTORY.</summary>
    public static readonly WinError StatusFileIsADirectory = new(0xC00000BA, true);

    /// <summary>Reports whether this is the nil error.</summary>
    public bool IsNil => Code == 0 && Message is null;

    /// <summary>A Win32 error code.</summary>
    public static WinError Win32(int code) => new((uint)code, false);

    /// <summary>An NTSTATUS.</summary>
    public static WinError Nt(uint status) => new(status, true);

    public override string ToString() =>
        Message ?? (IsNtStatus ? "NTSTATUS 0x" + Code.ToString("X8", CultureInfo.InvariantCulture) : "Windows error " + Code.ToString(CultureInfo.InvariantCulture));
}

/// <summary>The identity of an open file or directory on a volume (Go: fileIDKey).</summary>
internal readonly record struct FileIdKey(ulong Dev, UInt128 Id);

public static partial class Hostlockdown
{
    // Windows access, share, create, and attribute bits (winnt.h, ntifs.h).
    internal const uint FileReadData = 0x1;
    internal const uint FileListDirectory = 0x1;
    internal const uint FileWriteData = 0x2;
    internal const uint FileAppendData = 0x4;
    internal const uint FileWriteEa = 0x10;
    internal const uint FileTraverse = 0x20;
    internal const uint FileReadAttributes = 0x80;
    internal const uint FileWriteAttributes = 0x100;
    internal const uint Delete = 0x10000;
    internal const uint WriteDac = 0x40000;
    internal const uint WriteOwner = 0x80000;
    internal const uint Synchronize = 0x100000;
    internal const uint AccessSystemSecurity = 0x1000000;
    internal const uint MaximumAllowed = 0x2000000;
    internal const uint GenericAll = 0x10000000;
    internal const uint GenericWrite = 0x40000000;
    internal const uint GenericRead = 0x80000000;
    internal const uint FileShareAll = 0x7;
    internal const uint FileSupersede = 0;
    internal const uint FileOpen = 1;
    internal const uint FileCreate = 2;
    internal const uint FileOpenIf = 3;
    internal const uint FileDirectoryFile = 0x1;
    internal const uint FileSynchronousIoNonalert = 0x20;
    internal const uint FileNonDirectoryFile = 0x40;
    internal const uint FileOpenForBackupIntent = 0x4000;
    internal const uint FileOpenReparsePoint = 0x200000;
    internal const uint FileAttributeReadonly = 0x1;
    internal const uint FileAttributeHidden = 0x2;
    internal const uint FileAttributeDirectory = 0x10;
    internal const uint FileAttributeArchive = 0x20;
    internal const uint FileAttributeNormal = 0x80;
    internal const uint FileAttributeReparsePoint = 0x400;
    internal const uint FileRenameReplaceIfExists = 0x1;
    internal const uint FileRenamePosixSemantics = 0x2;

    // broker_windows.go.
    internal const uint FileDeleteChild = 0x40;
    internal const int FileLinkInformationClass = 11;
    internal const int FileRenameInformationExClass = 65;
    internal const int BrokerDispositionInfoExSize = 4;
    internal const int ExtendedFileIdType = 2;
    internal const uint ForbiddenBrokerAccess = WriteDac | WriteOwner | AccessSystemSecurity | MaximumAllowed;
    internal const uint WriteBrokerAccess = FileWriteData | FileAppendData | FileWriteEa | FileDeleteChild |
        FileWriteAttributes | Delete | GenericWrite | GenericAll;
    internal const uint AllowedBrokerOpenOptions = FileDirectoryFile | FileNonDirectoryFile;
    internal const uint AllowedBrokerFileAttrs = FileAttributeNormal | FileAttributeReadonly | FileAttributeHidden | FileAttributeArchive;
    internal const uint AllowedBrokerTargetAccess = Delete | FileReadAttributes | FileWriteAttributes | Synchronize;
    internal const uint AllowedBrokerRenameFlags = FileRenameReplaceIfExists | FileRenamePosixSemantics;

    // workspace_windows.go.
    internal const uint BrokerShareAll = FileShareAll;
    internal const uint FinalPathVolumeNT = 0x2;

    // netbroker_windows.go.
    internal const int DefaultNetDialWorkers = 4;
    internal const int MinNetAcceptWorkers = 4;

    // job_windows.go.
    internal const uint JobLimitFlags = 0x8 | 0x400; // JOB_OBJECT_LIMIT_ACTIVE_PROCESS | DIE_ON_UNHANDLED_EXCEPTION
    internal const uint JobUILimits = 0x1 | 0x2 | 0x4; // UILIMIT_HANDLES | READCLIPBOARD | WRITECLIPBOARD
    internal const int ProcessSystemCallDisablePolicy = 4;
    internal const int JobObjectCPURateControlInformation = 15;
    internal const uint JobCPURateControlEnable = 0x1;
    internal const uint JobCPURateControlHardCap = 0x4;
    internal const uint DisallowWin32kSystemCalls = 1;
    internal const int JobObjectExtendedLimitInformation = 9;
    internal const int JobObjectBasicUIRestrictions = 4;

    // lockdown_windows.go.
    internal const uint TlsOutOfIndexes = 0xffffffff;
    internal const int MinPrewarmedThreads = 128;
    internal const int PrewarmThreadsPerCPU = 16;
    internal const long ThreadSweepIntervalNanos = 2_000_000;

    // token_windows.go.
    internal const string UntrustedIntegritySID = "S-1-16-0";
    internal const uint UntrustedIntegrityRID = 0x0;
    internal const string LowIntegritySID = "S-1-16-4096";
    internal const uint LowIntegrityRID = 0x1000;
    internal const string NullSIDString = "S-1-0-0";
    internal const string EveryoneSIDString = "S-1-1-0";
    internal const string LocalSystemSIDString = "S-1-5-18";
    internal const uint DisableMaxPrivilege = 0x1;
    internal const uint SeGroupEnabled = 0x4;
    internal const uint SeGroupUseForDenyOnly = 0x10;
    internal const uint SeGroupIntegrity = 0x20;
    internal const uint SeGroupLogonId = 0xC0000000;

    internal static (bool NeedWrite, WinError Err) ClassifyBrokerAccess(uint access, uint disposition)
    {
        if ((access & ForbiddenBrokerAccess) != 0)
        {
            return (false, WinError.AccessDenied);
        }
        return ((access & WriteBrokerAccess) != 0 || disposition != FileOpen, WinError.None);
    }

    internal static (bool NeedWrite, WinError Err) ValidateBrokerOpenParams(uint access, uint fileAttrs, uint disposition, uint options)
    {
        if ((options & ~AllowedBrokerOpenOptions) != 0 || (options & AllowedBrokerOpenOptions) == AllowedBrokerOpenOptions ||
            (fileAttrs & ~AllowedBrokerFileAttrs) != 0 || disposition is not (FileOpen or FileCreate or FileOpenIf))
        {
            return (false, WinError.AccessDenied);
        }
        return ClassifyBrokerAccess(access, disposition);
    }

    internal static WinError ValidateBrokerTargetParams(uint access, uint flags, uint infoClass)
    {
        if (access == 0 || (access & ~AllowedBrokerTargetAccess) != 0)
        {
            return WinError.AccessDenied;
        }
        return infoClass switch
        {
            FileLinkInformationClass => flags != 0 ? WinError.AccessDenied : WinError.None,
            FileRenameInformationExClass => (flags & ~AllowedBrokerRenameFlags) != 0 ? WinError.AccessDenied : WinError.None,
            _ => WinError.AccessDenied,
        };
    }

    internal static bool SameDirIdentity(FileIdKey keyA, bool okA, string ntA, FileIdKey keyB, bool okB, string ntB)
    {
        if (ntA.Length != 0 && ntB.Length != 0)
        {
            return NtPathAtOrBelow(ntA, ntB) && NtPathAtOrBelow(ntB, ntA);
        }
        return okA && okB && keyA == keyB;
    }

    /// <summary>
    /// Rejects path separators, dot segments, NTFS stream colons, control
    /// bytes, trailing spaces or dots, and Win32 device names. name is UTF-8,
    /// as Go strings are.
    /// </summary>
    internal static WinError ValidateBrokerName(ReadOnlySpan<byte> name)
    {
        if (name.IsEmpty || name.SequenceEqual("."u8) || name.SequenceEqual(".."u8) || !Utf8.IsValid(name))
        {
            return WinError.InvalidName;
        }
        foreach (byte c in name)
        {
            if (c < 0x20 || "\\/:*?\"<>|"u8.Contains(c))
            {
                return WinError.InvalidName;
            }
        }
        if (name[^1] is (byte)' ' or (byte)'.')
        {
            return WinError.InvalidName;
        }
        return IsReservedWindowsDevice(name) ? WinError.InvalidName : WinError.None;
    }

    internal static WinError ValidateBrokerName(string name) => ValidateBrokerName(Encoding.UTF8.GetBytes(name));

    internal static bool IsReservedWindowsDevice(ReadOnlySpan<byte> name)
    {
        int dot = name.IndexOf((byte)'.');
        ReadOnlySpan<byte> stem = dot >= 0 ? name[..dot] : name;
        stem = stem.TrimEnd((byte)' ');
        if (stem.Length < 3 || stem.Length > 7)
        {
            return false;
        }
        foreach (string dev in (ReadOnlySpan<string>)["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"])
        {
            if (AsciiEqualFold(stem, dev))
            {
                return true;
            }
        }
        if (!AsciiEqualFold(stem[..3], "COM") && !AsciiEqualFold(stem[..3], "LPT"))
        {
            return false;
        }
        (int r, int size) = GoText.DecodeRune(stem[3..]);
        if (size == 0 || size != stem.Length - 3)
        {
            return false;
        }
        return (r >= '0' && r <= '9') || r == '\u00b9' || r == '\u00b2' || r == '\u00b3';
    }

    // strings.EqualFold where one side is ASCII: a non-ASCII rune of s can
    // still fold to an ASCII letter (U+212A KELVIN SIGN to k, U+017F to s).
    private static bool AsciiEqualFold(ReadOnlySpan<byte> s, string ascii)
    {
        int i = 0;
        while (!s.IsEmpty)
        {
            if (i == ascii.Length)
            {
                return false;
            }
            (int r, int n) = GoText.DecodeRune(s);
            if (!GoText.EqualFoldRune(r, ascii[i]))
            {
                return false;
            }
            s = s[n..];
            i++;
        }
        return i == ascii.Length;
    }

    /// <summary>
    /// Reports whether path names root or a descendant of root when both
    /// carry non-empty VOLUME_NAME_NT prefixes. Paths are UTF-8.
    /// </summary>
    internal static bool NtPathAtOrBelow(ReadOnlySpan<byte> path, ReadOnlySpan<byte> root)
    {
        root = root.TrimEnd((byte)'\\');
        path = path.TrimEnd((byte)'\\');
        if (root.IsEmpty || path.IsEmpty)
        {
            return false;
        }
        return FoldPrefixBoundary(path, root);
    }

    /// <summary>NtPathAtOrBelow on UTF-16 paths, converted to UTF-8 as Go's UTF16ToString does.</summary>
    internal static bool NtPathAtOrBelow(string path, string root) =>
        NtPathAtOrBelow(Encoding.UTF8.GetBytes(path), Encoding.UTF8.GetBytes(root));

    private static bool FoldPrefixBoundary(ReadOnlySpan<byte> path, ReadOnlySpan<byte> root)
    {
        while (!root.IsEmpty)
        {
            if (path.IsEmpty)
            {
                return false;
            }
            (int pr, int pn) = GoText.DecodeRune(path);
            (int rr, int rn) = GoText.DecodeRune(root);
            if (pr != rr && !GoText.EqualFoldRune(pr, rr))
            {
                return false;
            }
            path = path[pn..];
            root = root[rn..];
        }
        return path.IsEmpty || path[0] == '\\';
    }

    internal static bool IsAllowedNetBrokerNetwork(string network) =>
        network is "tcp" or "tcp4" or "tcp6" or "udp" or "udp4" or "udp6";

    /// <summary>
    /// Parses an "S-R-I-S-S..." SID string into self-relative SID bytes, as
    /// ConvertStringSidToSid does for the literal SIDs here. Returns null for
    /// malformed text.
    /// </summary>
    internal static byte[]? StringToSid(string s)
    {
        string[] parts = s.Split('-');
        if (parts.Length < 3 || parts.Length > 3 + 15 || !string.Equals(parts[0], "S", StringComparison.OrdinalIgnoreCase) || parts[1] != "1")
        {
            return null;
        }
        if (!ulong.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out ulong auth) || auth > 0xFFFFFFFFFFFF)
        {
            return null;
        }
        int subs = parts.Length - 3;
        byte[] sid = new byte[8 + 4 * subs];
        sid[0] = 1;
        sid[1] = (byte)subs;
        for (int i = 0; i < 6; i++)
        {
            sid[2 + i] = (byte)(auth >> (8 * (5 - i)));
        }
        for (int i = 0; i < subs; i++)
        {
            if (!uint.TryParse(parts[3 + i], NumberStyles.None, CultureInfo.InvariantCulture, out uint v))
            {
                return null;
            }
            BinaryPrimitives.WriteUInt32LittleEndian(sid.AsSpan(8 + 4 * i), v);
        }
        return sid;
    }

    /// <summary>The identifier authority and sub-authorities of a valid SID (Go: sidFields).</summary>
    internal static bool SidFields(ReadOnlySpan<byte> sid, out ulong authority, out uint[] subs)
    {
        authority = 0;
        subs = [];
        // A SID is Revision, SubAuthorityCount, a 6-byte authority, and the
        // sub-authorities; IsValidSid also requires revision 1 and at most 15.
        if (sid.Length < 8 || sid[0] != 1 || sid[1] > 15 || sid.Length < 8 + 4 * sid[1])
        {
            return false;
        }
        for (int i = 0; i < 6; i++)
        {
            authority = (authority << 8) | sid[2 + i];
        }
        subs = new uint[sid[1]];
        for (int i = 0; i < subs.Length; i++)
        {
            subs[i] = BinaryPrimitives.ReadUInt32LittleEndian(sid[(8 + 4 * i)..]);
        }
        return true;
    }

    /// <summary>The S-R-I-S... text of SID bytes, as windows.SID.String gives it.</summary>
    internal static string SidString(ReadOnlySpan<byte> sid)
    {
        if (!SidFields(sid, out ulong auth, out uint[] subs))
        {
            return "";
        }
        var b = new System.Text.StringBuilder("S-1-");
        b.Append(auth < 1UL << 32 ? auth.ToString(System.Globalization.CultureInfo.InvariantCulture) : "0x" + auth.ToString("X12", System.Globalization.CultureInfo.InvariantCulture));
        foreach (uint s in subs)
        {
            b.Append('-').Append(s.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        return b.ToString();
    }

    internal static bool IsEveryoneSID(ReadOnlySpan<byte> sid) =>
        SidFields(sid, out ulong auth, out uint[] subs) && auth == 1 && subs.Length == 1 && subs[0] == 0;

    internal static bool IsIntegritySID(ReadOnlySpan<byte> sid, uint rid) =>
        SidFields(sid, out ulong auth, out uint[] subs) && subs.Length > 0 && auth == 16 && subs[^1] == rid;

    internal static bool IsLowIntegritySID(ReadOnlySpan<byte> sid) => IsIntegritySID(sid, LowIntegrityRID);

    internal static bool IsUntrustedIntegritySID(ReadOnlySpan<byte> sid) => IsIntegritySID(sid, UntrustedIntegrityRID);

    /// <summary>The logon session SID among groups (Go: findLogonSID).</summary>
    internal static byte[] FindLogonSID(IReadOnlyList<(byte[] Sid, uint Attributes)> groups)
    {
        foreach ((byte[] sid, uint attrs) in groups)
        {
            if ((attrs & SeGroupLogonId) == SeGroupLogonId)
            {
                return sid;
            }
        }
        throw new LockdownException("hostlockdown: process token has no logon SID");
    }

    /// <summary>
    /// Every enabled token SID that the restricted thread token converts to
    /// deny-only: the user SID and all enabled groups except the logon SID,
    /// the integrity label, and groups already deny-only or disabled.
    /// </summary>
    internal static List<(byte[] Sid, uint Attributes)> BuildDenyOnlySIDs(byte[] user, IReadOnlyList<(byte[] Sid, uint Attributes)> groups, bool keepEveryone)
    {
        var outList = new List<(byte[], uint)> { (user, SeGroupUseForDenyOnly) };
        foreach ((byte[] sid, uint attrs) in groups)
        {
            if ((attrs & SeGroupLogonId) == SeGroupLogonId || (attrs & SeGroupIntegrity) != 0 ||
                (attrs & SeGroupUseForDenyOnly) != 0 || (attrs & SeGroupEnabled) == 0 || (keepEveryone && IsEveryoneSID(sid)))
            {
                continue;
            }
            outList.Add((sid, SeGroupUseForDenyOnly));
        }
        return outList;
    }

    internal static List<(byte[] Sid, uint Attributes)> DenyOnlySIDs(byte[] user, IReadOnlyList<(byte[] Sid, uint Attributes)> groups) =>
        BuildDenyOnlySIDs(user, groups, keepEveryone: false);

    /// <summary>
    /// Host locations outside every mount for the restricted-open probe: the
    /// parent of each mount, the profile directory, and the hosts file
    /// (Go: unlistedProbeTargets).
    /// </summary>
    internal static List<string> UnlistedProbeTargets(IReadOnlyList<string> mountsReal, Func<string, string?> getenv)
    {
        var candidates = new List<string>();
        foreach (string real in mountsReal)
        {
            candidates.Add(HostFilepath.Dir(real));
        }
        string? home = getenv("USERPROFILE");
        if (!string.IsNullOrEmpty(home))
        {
            candidates.Add(home);
        }
        string? root = getenv("SystemRoot");
        if (!string.IsNullOrEmpty(root))
        {
            candidates.Add(HostFilepath.Join(root, "System32", "drivers", "etc", "hosts"));
        }
        var targets = new List<string>();
        foreach (string c in candidates)
        {
            if (OutsideAll(c, mountsReal))
            {
                targets.Add(c);
            }
        }
        return targets;
    }
}
