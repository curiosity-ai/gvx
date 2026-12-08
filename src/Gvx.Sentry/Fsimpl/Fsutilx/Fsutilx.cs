// Port of pkg/sentry/fsimpl/fsutilx/fsutilx.go.

using System.Runtime.CompilerServices;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Time;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FileMode = Gvx.Abi.FileMode;
using LimitsPkg = Gvx.Sentry.Limits.Limits;
using VfsPkg = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Fsutilx;

/// <summary>The operation that fallocate mode flags select (Go: fsutilx.FallocateOp).</summary>
public enum FallocateOp : byte
{
    /// <summary>Allocates or reserves space over the byte range.</summary>
    FallocateReserve,

    /// <summary>Deallocates and zeroes the byte range while keeping the size.</summary>
    FallocatePunchHole,

    /// <summary>Zeroes the byte range and extends the size unless keep-size is set.</summary>
    FallocateZeroRange,

    /// <summary>Removes the byte range and shifts trailing extents down.</summary>
    FallocateCollapseRange,

    /// <summary>Inserts a zeroed hole and shifts trailing extents up.</summary>
    FallocateInsertRange,
}

/// <summary>The inode attributes that populate a Statx record (Go: fsutilx.StatxAttr).</summary>
public struct StatxAttr
{
    public uint Blksize;
    public uint Nlink;
    public uint UID;
    public uint GID;
    public ushort Mode;
    public ulong Ino;
    public ulong Size;
    public ulong Blocks;
    public StatxTimestamp Atime;
    public StatxTimestamp Mtime;
    public StatxTimestamp Ctime;
    public StatxTimestamp Btime;
    public uint DevMajor;
    public uint DevMinor;
    public uint RdevMajor;
    public uint RdevMinor;
}

/// <summary>Returns the size of a file for a seek (Go: func() (int64, error)), as a struct visitor.</summary>
public interface ISeekSize
{
    Errno Size(out long size);
}

/// <summary>Finds the next data or hole offset for SEEK_DATA and SEEK_HOLE, as a struct visitor.</summary>
public interface ISeekDataHole
{
    Errno SeekDataHole(long offset, bool seekData, out long newOff);
}

/// <summary>Returns the size of a file for a seek.</summary>
public delegate Errno SeekSizeFunc(out long size);

/// <summary>Finds the next data or hole offset for SEEK_DATA and SEEK_HOLE.</summary>
public delegate Errno SeekDataHoleFunc(long offset, bool seekData, out long newOff);

/// <summary>Package-level functions of pkg/sentry/fsimpl/fsutilx.</summary>
public static class Fsutilx
{
    /// <summary>The statx mask that hostfs and ext4lite return.</summary>
    public const uint BasicStatxMask = Linux.STATX_BASIC_STATS | Linux.STATX_BTIME;

    /// <summary>The statx fields that SetStat accepts.</summary>
    public const uint SupportedSetStatMask = Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID |
        Linux.STATX_ATIME | Linux.STATX_MTIME | Linux.STATX_CTIME | Linux.STATX_SIZE;

    /// <summary>preadv2 and pwritev2 flags beyond pkg/abi/linux.</summary>
    public const uint RWFNoWait = 0x8, RWFAppend = 0x10, RWFNoAppend = 0x20;

    /// <summary>The per-call flags that CheckRWFlags accepts.</summary>
    public const uint SupportedRWFlags = Linux.RWF_HIPRI | Linux.RWF_DSYNC | Linux.RWF_SYNC | RWFNoWait | RWFAppend | RWFNoAppend;

    /// <summary>The fallocate modes of hostfs.</summary>
    public const ulong HostfsFallocateModes = Linux.FALLOC_FL_KEEP_SIZE | Linux.FALLOC_FL_PUNCH_HOLE;

    /// <summary>The fallocate modes of ext4lite.</summary>
    public const ulong Ext4FallocateModes = Linux.FALLOC_FL_KEEP_SIZE | Linux.FALLOC_FL_PUNCH_HOLE |
        Linux.FALLOC_FL_ZERO_RANGE | Linux.FALLOC_FL_COLLAPSE_RANGE | Linux.FALLOC_FL_INSERT_RANGE;

    private static readonly Capability CapSysAdmin = new(Linux.CAP_SYS_ADMIN);
    private static readonly Capability CapFsetid = new(Linux.CAP_FSETID);

    // Go: xattrPrefixes.
    private static bool HasXattrPrefix(string name) =>
        name.StartsWith(Linux.XATTR_USER_PREFIX, StringComparison.Ordinal) ||
        name.StartsWith(Linux.XATTR_TRUSTED_PREFIX, StringComparison.Ordinal) ||
        name.StartsWith(Linux.XATTR_SECURITY_PREFIX, StringComparison.Ordinal);

    // Go len(name): names are strings in the vfs layer, so count UTF-8 bytes.
    private static int ByteLen(string s) => Encoding.UTF8.GetByteCount(s);

    /// <summary>Accepts the user, trusted, and security namespaces; rejects others with EOPNOTSUPP.</summary>
    public static Errno CheckXattrPrefix(string name) => HasXattrPrefix(name) ? Errno.NOERRNO : Errno.EOPNOTSUPP;

    /// <summary>Validates the length and namespace prefix of name.</summary>
    public static Errno CheckXattrName(string name)
    {
        if (ByteLen(name) > Linux.XATTR_NAME_MAX)
        {
            return Errno.ERANGE;
        }
        return CheckXattrPrefix(name);
    }

    /// <summary>Validates setxattr flags against whether the attribute exists.</summary>
    public static Errno CheckSetXattrFlags(uint flags, bool exists)
    {
        if ((flags & ~(uint)(Linux.XATTR_CREATE | Linux.XATTR_REPLACE)) != 0)
        {
            return Errno.EINVAL;
        }
        if ((flags & Linux.XATTR_CREATE) != 0 && exists)
        {
            return Errno.EEXIST;
        }
        if ((flags & Linux.XATTR_REPLACE) != 0 && !exists)
        {
            return Errno.ENODATA;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Returns the total byte size of all names and values in m.</summary>
    public static long XattrMapBytes(Dictionary<string, byte[]>? m)
    {
        if (m is null)
        {
            return 0;
        }
        long total = 0;
        foreach (var (name, value) in m)
        {
            total += ByteLen(name) + value.Length;
        }
        return total;
    }

    /// <summary>
    /// Returns a copy of cur with name set to a copy of value, after enforcing
    /// XATTR_SIZE_MAX, XATTR_CREATE, XATTR_REPLACE, and maxBytes.
    /// </summary>
    public static Errno SetXattrMap(Dictionary<string, byte[]>? cur, string name, ReadOnlySpan<byte> value, uint flags, long maxBytes, out Dictionary<string, byte[]>? next)
    {
        next = null;
        if (value.Length > Linux.XATTR_SIZE_MAX)
        {
            return Errno.E2BIG;
        }
        bool exists = cur is not null && cur.ContainsKey(name);
        if ((flags & Linux.XATTR_CREATE) != 0 && exists)
        {
            return Errno.EEXIST;
        }
        if ((flags & Linux.XATTR_REPLACE) != 0 && !exists)
        {
            return Errno.ENODATA;
        }
        var m = cur is null ? new Dictionary<string, byte[]>(1, StringComparer.Ordinal) : new Dictionary<string, byte[]>(cur, StringComparer.Ordinal);
        m[name] = value.ToArray();
        if (maxBytes > 0 && XattrMapBytes(m) > maxBytes)
        {
            return Errno.ENOSPC;
        }
        next = m;
        return Errno.NOERRNO;
    }

    /// <summary>Returns a copy of cur without name, or ENODATA when it is absent. An empty result is null.</summary>
    public static Errno RemoveXattrMap(Dictionary<string, byte[]>? cur, string name, out Dictionary<string, byte[]>? next)
    {
        next = null;
        if (cur is null || !cur.ContainsKey(name))
        {
            return Errno.ENODATA;
        }
        if (cur.Count == 1)
        {
            return Errno.NOERRNO;
        }
        var m = new Dictionary<string, byte[]>(cur, StringComparer.Ordinal);
        m.Remove(name);
        next = m;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Filters names for a caller with creds and checks that the
    /// NUL-terminated list fits in size when size is not zero.
    /// </summary>
    public static Errno FilterXattrList(IReadOnlyList<string> all, Credentials creds, ulong size, out List<string>? names)
    {
        bool haveCap = creds.HasRootCapability(CapSysAdmin);
        var list = new List<string>(all.Count);
        long listSize = 0;
        foreach (string name in all)
        {
            if (!HasXattrPrefix(name))
            {
                continue;
            }
            if (!haveCap && name.StartsWith(Linux.XATTR_TRUSTED_PREFIX, StringComparison.Ordinal))
            {
                continue;
            }
            list.Add(name);
            listSize += ByteLen(name) + 1;
        }
        if (size != 0 && (ulong)listSize > size)
        {
            names = null;
            return Errno.ERANGE;
        }
        names = list;
        return Errno.NOERRNO;
    }

    /// <summary>Checks file read permission, the prefix, and xattr read permission for getxattr.</summary>
    public static Errno CheckGetXattr(Credentials creds, FileMode mode, KUID uid, KGID gid, string name)
    {
        Errno err;
        if (VfsPkg.XattrReadNeedsFilePermission(name))
        {
            err = VfsPkg.GenericCheckPermissions(creds, AccessTypes.MayRead, mode, null, uid, gid);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        err = CheckXattrPrefix(name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return VfsPkg.CheckXattrPermissions(creds, AccessTypes.MayRead, mode, uid, name);
    }

    /// <summary>Checks the caller buffer size and applies security.capability fixups to a raw value.</summary>
    public static Errno FinishGetXattr(Credentials creds, in GetXattrOptions opts, ReadOnlySpan<byte> raw, out ByteString value)
    {
        value = default;
        if (opts.Size != 0 && (ulong)raw.Length > opts.Size)
        {
            return Errno.ERANGE;
        }
        if (opts.Name == Linux.XATTR_SECURITY_CAPABILITY && !opts.RawCapability)
        {
            Errno err = AuthPkg.FixupVfsCapDataOnGet(creds, raw, out byte[] fixedUp);
            value = ByteString.FromOwned(fixedUp);
            return err;
        }
        value = new ByteString(raw);
        return Errno.NOERRNO;
    }

    /// <summary>Checks the prefix, file write permission, and xattr write permission for setxattr.</summary>
    public static Errno CheckSetXattr(Credentials creds, FileMode mode, KUID uid, KGID gid, string name)
    {
        Errno err = CheckXattrPrefix(name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = VfsPkg.GenericCheckPermissions(creds, AccessTypes.MayWrite, mode, null, uid, gid);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return VfsPkg.CheckXattrPermissions(creds, AccessTypes.MayWrite, mode, uid, name);
    }

    /// <summary>Applies security.capability fixups for setxattr. value is opts.Value otherwise.</summary>
    public static Errno PrepareSetXattrValue(Credentials creds, KUID uid, KGID gid, in SetXattrOptions opts, out byte[] value)
    {
        if (opts.Name == Linux.XATTR_SECURITY_CAPABILITY)
        {
            return AuthPkg.FixupVfsCapDataOnSet(creds, opts.Value, uid, gid, out value);
        }
        value = opts.Value;
        return Errno.NOERRNO;
    }

    /// <summary>Checks removexattr exactly as setxattr.</summary>
    public static Errno CheckRemoveXattr(Credentials creds, FileMode mode, KUID uid, KGID gid, string name) =>
        CheckSetXattr(creds, mode, uid, gid, name);

    /// <summary>Builds a Statx record with BasicStatxMask.</summary>
    public static Statx NewStatx(in StatxAttr a) => new()
    {
        Mask = BasicStatxMask,
        Blksize = a.Blksize,
        Nlink = a.Nlink,
        UID = a.UID,
        GID = a.GID,
        Mode = a.Mode,
        Ino = a.Ino,
        Size = a.Size,
        Blocks = a.Blocks,
        Atime = a.Atime,
        Mtime = a.Mtime,
        Ctime = a.Ctime,
        Btime = a.Btime,
        DevMajor = a.DevMajor,
        DevMinor = a.DevMinor,
        RdevMajor = a.RdevMajor,
        RdevMinor = a.RdevMinor,
    };

    /// <summary>Converts a time to a StatxTimestamp.</summary>
    public static StatxTimestamp StatxTimestampFromTime(GoTime t) => new() { Sec = t.Unix(), Nsec = (uint)t.Nanosecond() };

    /// <summary>Resolves a statx timestamp to a time, substituting now for UTIME_NOW.</summary>
    public static GoTime ResolveStatxTime(StatxTimestamp ts, GoTime now) =>
        ts.Nsec == Linux.UTIME_NOW ? now : GoTime.FromUnix(ts.Sec, ts.Nsec);

    /// <summary>Resolves a statx timestamp, substituting now for UTIME_NOW.</summary>
    public static StatxTimestamp ResolveStatxTimestamp(StatxTimestamp ts, StatxTimestamp now) =>
        ts.Nsec == Linux.UTIME_NOW ? now : ts;

    /// <summary>Checks the SetStat mask and the caller's permissions. May clear S_ISGID in opts.</summary>
    public static Errno CheckSetStat(IContext ctx, Credentials creds, ref SetStatOptions opts, FileMode mode, KUID uid, KGID gid)
    {
        if ((opts.Stat.Mask & ~SupportedSetStatMask) != 0)
        {
            return Errno.EPERM;
        }
        return VfsPkg.CheckSetStat(ctx, creds, ref opts, mode, null, uid, gid);
    }

    /// <summary>Checks that mode names a regular file for STATX_SIZE.</summary>
    public static Errno CheckTruncateFileType(uint mode) => (mode & Linux.S_IFMT) switch
    {
        Linux.S_IFDIR => Errno.EISDIR,
        Linux.S_IFREG => Errno.NOERRNO,
        _ => Errno.EINVAL,
    };

    /// <summary>Clears set-user-ID and set-group-ID of a non-directory mode, keeping the type bits.</summary>
    public static uint ClearSUIDAndSGID(uint mode)
    {
        if ((mode & Linux.S_IFMT) == Linux.S_IFDIR)
        {
            return mode;
        }
        return VfsPkg.ClearSUIDAndSGID(mode & ~(uint)Linux.S_IFMT) | (mode & Linux.S_IFMT);
    }

    /// <summary>Returns mode without set-user-ID and set-group-ID unless creds holds CAP_FSETID for the file.</summary>
    public static uint ClearPrivsMode(Credentials? creds, uint mode, uint uid, uint gid)
    {
        if (creds is not null && creds.HasCapabilityOnFile(CapFsetid, new KUID(uid), new KGID(gid)))
        {
            return mode;
        }
        return ClearSUIDAndSGID(mode);
    }

    /// <summary>
    /// Validates fallocate mode bits against supported. Returns the operation
    /// and whether FALLOC_FL_KEEP_SIZE is set.
    /// </summary>
    public static Errno ParseFallocateMode(ulong mode, ulong supported, out FallocateOp op, out bool keepSize)
    {
        op = default;
        keepSize = false;
        if ((mode & ~supported) != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        bool keep = (mode & Linux.FALLOC_FL_KEEP_SIZE) != 0;
        switch (mode & ~(ulong)Linux.FALLOC_FL_KEEP_SIZE)
        {
            case 0:
                op = FallocateOp.FallocateReserve;
                keepSize = keep;
                return Errno.NOERRNO;
            case Linux.FALLOC_FL_PUNCH_HOLE:
                if (!keep)
                {
                    return Errno.EOPNOTSUPP;
                }
                op = FallocateOp.FallocatePunchHole;
                keepSize = true;
                return Errno.NOERRNO;
            case Linux.FALLOC_FL_ZERO_RANGE:
                op = FallocateOp.FallocateZeroRange;
                keepSize = keep;
                return Errno.NOERRNO;
            case Linux.FALLOC_FL_COLLAPSE_RANGE:
                if (keep)
                {
                    return Errno.EOPNOTSUPP;
                }
                op = FallocateOp.FallocateCollapseRange;
                return Errno.NOERRNO;
            case Linux.FALLOC_FL_INSERT_RANGE:
                if (keep)
                {
                    return Errno.EOPNOTSUPP;
                }
                op = FallocateOp.FallocateInsertRange;
                return Errno.NOERRNO;
            default:
                return Errno.EOPNOTSUPP;
        }
    }

    /// <summary>
    /// Checks that offset and length are positive 63-bit bounds whose sum
    /// does not overflow or pass maxEnd. Returns the end.
    /// </summary>
    public static Errno CheckFallocateRange(ulong offset, ulong length, ulong maxEnd, out ulong end)
    {
        end = 0;
        if (length == 0 || offset > long.MaxValue || length > long.MaxValue)
        {
            return Errno.EINVAL;
        }
        ulong e = offset + length;
        if (e < offset || e > maxEnd)
        {
            return Errno.EFBIG;
        }
        end = e;
        return Errno.NOERRNO;
    }

    /// <summary>Enforces RLIMIT_FSIZE on size-extending fallocate calls (E2BIG is Go's ErrExceedsFileSizeLimit).</summary>
    public static Errno CheckFallocateLimit(IContext ctx, ulong offset, ulong length, bool checkLimit)
    {
        if (!checkLimit || LimitsPkg.FromContext(ctx) is null)
        {
            return Errno.NOERRNO;
        }
        Errno err = VfsPkg.CheckLimit(ctx, (long)offset, (long)length, out long limit);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (limit < (long)length)
        {
            return Errno.E2BIG;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Computes the new offset for SEEK_SET, SEEK_CUR, and SEEK_END.</summary>
    public static Errno SeekBasic<TSize>(long cur, long offset, int whence, ref TSize sizeFn, out long newOff)
        where TSize : ISeekSize, allows ref struct
    {
        newOff = 0;
        long off;
        switch (whence)
        {
            case Linux.SEEK_SET:
                off = offset;
                break;
            case Linux.SEEK_CUR:
                off = cur + offset;
                break;
            case Linux.SEEK_END:
                Errno err = sizeFn.Size(out long size);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                off = size + offset;
                break;
            default:
                return Errno.EINVAL;
        }
        if (off < 0)
        {
            return Errno.EINVAL;
        }
        newOff = off;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Computes the new offset for every whence, treating the file as one
    /// data range from 0 to its size with a hole at the size (Go:
    /// SeekOffset with a nil dataHoleFn).
    /// </summary>
    public static Errno SeekOffset<TSize>(long cur, long offset, int whence, ref TSize sizeFn, out long newOff)
        where TSize : ISeekSize, allows ref struct
    {
        NoDataHole none = default;
        return SeekOffset(cur, offset, whence, ref sizeFn, ref none, false, out newOff);
    }

    /// <summary>Computes the new offset for every whence, with dataHoleFn for SEEK_DATA and SEEK_HOLE.</summary>
    public static Errno SeekOffset<TSize, THole>(long cur, long offset, int whence, ref TSize sizeFn, ref THole dataHoleFn, out long newOff)
        where TSize : ISeekSize, allows ref struct
        where THole : ISeekDataHole, allows ref struct =>
        SeekOffset(cur, offset, whence, ref sizeFn, ref dataHoleFn, true, out newOff);

    private static Errno SeekOffset<TSize, THole>(long cur, long offset, int whence, ref TSize sizeFn, ref THole dataHoleFn, bool haveDataHole, out long newOff)
        where TSize : ISeekSize, allows ref struct
        where THole : ISeekDataHole, allows ref struct
    {
        newOff = 0;
        Errno err;
        switch (whence)
        {
            case Linux.SEEK_SET:
            case Linux.SEEK_CUR:
            case Linux.SEEK_END:
                return SeekBasic(cur, offset, whence, ref sizeFn, out newOff);
            case Linux.SEEK_DATA:
            case Linux.SEEK_HOLE:
                if (haveDataHole)
                {
                    err = dataHoleFn.SeekDataHole(offset, whence == Linux.SEEK_DATA, out long off);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    if (off < 0)
                    {
                        return Errno.EINVAL;
                    }
                    newOff = off;
                    return Errno.NOERRNO;
                }
                err = sizeFn.Size(out long size);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (offset < 0 || offset >= size)
                {
                    return Errno.ENXIO;
                }
                newOff = whence == Linux.SEEK_DATA ? offset : size;
                return Errno.NOERRNO;
            default:
                return Errno.EINVAL;
        }
    }

    /// <summary>Computes the new offset for a regular file that is one data range.</summary>
    public static Errno SeekRegular<TSize>(long cur, long offset, int whence, ref TSize sizeFn, out long newOff)
        where TSize : ISeekSize, allows ref struct =>
        SeekOffset(cur, offset, whence, ref sizeFn, out newOff);

    /// <summary>SeekBasic over a delegate.</summary>
    public static Errno SeekBasic(long cur, long offset, int whence, SeekSizeFunc sizeFn, out long newOff)
    {
        var s = new SizeFuncAdapter(sizeFn);
        return SeekBasic(cur, offset, whence, ref s, out newOff);
    }

    /// <summary>SeekOffset over delegates. A null dataHoleFn treats the file as one data range.</summary>
    public static Errno SeekOffset(long cur, long offset, int whence, SeekSizeFunc sizeFn, SeekDataHoleFunc? dataHoleFn, out long newOff)
    {
        var s = new SizeFuncAdapter(sizeFn);
        var h = new DataHoleFuncAdapter(dataHoleFn);
        return SeekOffset(cur, offset, whence, ref s, ref h, dataHoleFn is not null, out newOff);
    }

    /// <summary>SeekRegular over a delegate.</summary>
    public static Errno SeekRegular(long cur, long offset, int whence, SeekSizeFunc sizeFn, out long newOff) =>
        SeekOffset(cur, offset, whence, sizeFn, null, out newOff);

    /// <summary>Checks preadv2 and pwritev2 flags against SupportedRWFlags.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Errno CheckRWFlags(uint flags)
    {
        if ((flags & ~SupportedRWFlags) != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        if ((flags & RWFAppend) != 0 && (flags & RWFNoAppend) != 0)
        {
            return Errno.EINVAL;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Reports whether a write appends to the end of the file.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool AppendsWrite(uint statusFlags, uint rwf)
    {
        if ((rwf & RWFAppend) != 0)
        {
            return true;
        }
        return (statusFlags & Linux.O_APPEND) != 0 && (rwf & RWFNoAppend) == 0;
    }

    private struct NoDataHole : ISeekDataHole
    {
        public readonly Errno SeekDataHole(long offset, bool seekData, out long newOff)
        {
            newOff = 0;
            return Errno.NOERRNO;
        }
    }

    private readonly struct SizeFuncAdapter(SeekSizeFunc f) : ISeekSize
    {
        public Errno Size(out long size) => f(out size);
    }

    private readonly struct DataHoleFuncAdapter(SeekDataHoleFunc? f) : ISeekDataHole
    {
        public Errno SeekDataHole(long offset, bool seekData, out long newOff) => f!(offset, seekData, out newOff);
    }
}
