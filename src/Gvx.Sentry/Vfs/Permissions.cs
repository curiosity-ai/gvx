// Port of pkg/sentry/vfs/permissions.go and options.go. CheckMountAccess
// needs ResolvingPath and Mount, which are not ported yet.

using Gvx.Abi;
using FileMode = Gvx.Abi.FileMode;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Socket.Unix.Transport;

namespace Gvx.Sentry.Vfs;

/// <summary>A bitmask of access types (Go vfs.AccessTypes).</summary>
[Flags]
public enum AccessTypes : ushort
{
    MayExec = 1,
    MayWrite = 2,
    MayRead = 4,
}

/// <summary>Methods of <see cref="AccessTypes"/>.</summary>
public static class AccessTypesExtensions
{
    /// <summary>Reports whether a is exactly MayRead.</summary>
    public static bool OnlyRead(this AccessTypes a) => a == AccessTypes.MayRead;

    public static bool MayRead(this AccessTypes a) => (a & AccessTypes.MayRead) != 0;

    public static bool MayWrite(this AccessTypes a) => (a & AccessTypes.MayWrite) != 0;

    public static bool MayExec(this AccessTypes a) => (a & AccessTypes.MayExec) != 0;

    // Go: checkPerms. Reports whether perms grants every access in a.
    internal static bool CheckPerms(this AccessTypes a, AccessTypes perms) => ((ushort)a & (ushort)perms) == (ushort)a;
}

/// <summary>Options for GetDentryAt (Go GetDentryOptions).</summary>
public struct GetDentryOptions
{
    public bool CheckSearchable;
}

/// <summary>Options for MkdirAt (Go MkdirOptions).</summary>
public struct MkdirOptions
{
    public FileMode Mode;
    public bool ForSyntheticMountpoint;
}

/// <summary>Options for MknodAt (Go MknodOptions).</summary>
public struct MknodOptions
{
    public FileMode Mode;
    public uint DevMajor;
    public uint DevMinor;
    public IBoundEndpoint? Endpoint;
}

/// <summary>Mount flags that do not affect the filesystem (Go MountFlags).</summary>
public struct MountFlags
{
    public bool NoExec;
    public bool NoATime;
    public bool NoDev;
    public bool NoSUID;
}

/// <summary>Options for OpenAt (Go OpenOptions).</summary>
public struct OpenOptions
{
    public uint Flags;
    public FileMode Mode;
    public bool FileExec;
}

/// <summary>Options for FileDescription.Read (Go ReadOptions).</summary>
public struct ReadOptions
{
    public uint Flags;
}

/// <summary>Options for RenameAt (Go RenameOptions).</summary>
public struct RenameOptions
{
    public uint Flags;
    public bool MustBeDir;
}

/// <summary>Options for SetStatAt (Go SetStatOptions).</summary>
public struct SetStatOptions
{
    public Statx Stat;
    public bool NeedWritePerm;
    public bool ClearPrivs;
}

/// <summary>Options for BoundEndpointAt (Go BoundEndpointOptions).</summary>
public struct BoundEndpointOptions
{
    public ByteString Addr;
}

/// <summary>Options for GetXattrAt (Go GetXattrOptions).</summary>
public struct GetXattrOptions
{
    public string Name;
    public ulong Size;
    public bool RawCapability;
}

/// <summary>Options for SetXattrAt (Go SetXattrOptions). Value holds raw bytes.</summary>
public struct SetXattrOptions
{
    public string Name;
    public byte[] Value;
    public uint Flags;
}

/// <summary>Options for StatAt (Go StatOptions).</summary>
public struct StatOptions
{
    public uint Mask;
    public uint Sync;
}

/// <summary>Options for UmountAt (Go UmountOptions).</summary>
public struct UmountOptions
{
    public uint Flags;
}

/// <summary>Options for FileDescription.Write (Go WriteOptions).</summary>
public struct WriteOptions
{
    public uint Flags;
}

/// <summary>Package-level functions of vfs.</summary>
public static partial class Vfs
{
    private static readonly Capability CapDacReadSearch = new(Linux.CAP_DAC_READ_SEARCH);
    private static readonly Capability CapDacOverride = new(Linux.CAP_DAC_OVERRIDE);
    private static readonly Capability CapFowner = new(Linux.CAP_FOWNER);
    private static readonly Capability CapFsetid = new(Linux.CAP_FSETID);
    private static readonly Capability CapChown = new(Linux.CAP_CHOWN);
    private static readonly Capability CapSysAdmin = new(Linux.CAP_SYS_ADMIN);

    /// <summary>
    /// Checks file permissions as Linux generic_permission does: owner,
    /// group, and other bits (or the ACL), then capability overrides.
    /// </summary>
    public static Errno GenericCheckPermissions(Credentials creds, AccessTypes ats, FileMode mode, PosixACL? acl, KUID kuid, KGID kgid)
    {
        if (acl is not null)
        {
            if (acl.CheckPermissions(creds, ats, kuid, kgid))
            {
                return Errno.NOERRNO;
            }
        }
        else
        {
            ushort perms = mode.Permissions().Value;
            if (creds.FilesystemKUID == kuid)
            {
                perms >>= 6;
            }
            else if (creds.InGroup(kgid))
            {
                perms >>= 3;
            }
            if (((ushort)ats & perms) == (ushort)ats)
            {
                return Errno.NOERRNO;
            }
        }
        if ((mode.IsDir() && !ats.MayWrite()) || ats.OnlyRead())
        {
            if (creds.HasCapabilityOnFile(CapDacReadSearch, kuid, kgid))
            {
                return Errno.NOERRNO;
            }
        }
        if (mode.IsDir() || !ats.MayExec() || (mode.Permissions().Value & 0x49) != 0)
        {
            if (creds.HasCapabilityOnFile(CapDacOverride, kuid, kgid))
            {
                return Errno.NOERRNO;
            }
        }
        return Errno.EACCES;
    }

    /// <summary>Checks whether creds may hard link a file (Linux may_linkat).</summary>
    public static Errno MayLink(Credentials creds, FileMode mode, PosixACL? acl, KUID kuid, KGID kgid)
    {
        if (CanActAsOwner(creds, kuid))
        {
            return Errno.NOERRNO;
        }
        if (mode.FileType().Value != Linux.S_IFREG)
        {
            return Errno.EPERM;
        }
        if ((mode.Value & Linux.S_ISUID) != 0)
        {
            return Errno.EPERM;
        }
        if (GenericCheckPermissions(creds, AccessTypes.MayRead | AccessTypes.MayWrite, mode, acl, kuid, kgid) != Errno.NOERRNO)
        {
            return Errno.EPERM;
        }
        return Errno.NOERRNO;
    }

    /// <summary>The access types that opening a file with opts requires.</summary>
    public static AccessTypes AccessTypesForOpenFlags(in OpenOptions opts)
    {
        AccessTypes ats = 0;
        if (opts.FileExec)
        {
            ats |= AccessTypes.MayExec;
        }
        switch (opts.Flags & Linux.O_ACCMODE)
        {
            case Linux.O_RDONLY:
                if ((opts.Flags & Linux.O_TRUNC) != 0)
                {
                    return ats | AccessTypes.MayRead | AccessTypes.MayWrite;
                }
                return opts.FileExec ? ats : ats | AccessTypes.MayRead;
            case Linux.O_WRONLY:
                return ats | AccessTypes.MayWrite;
            default:
                return ats | AccessTypes.MayRead | AccessTypes.MayWrite;
        }
    }

    public static bool MayReadFileWithOpenFlags(uint flags) => (flags & Linux.O_ACCMODE) is Linux.O_RDONLY or Linux.O_RDWR;

    public static bool MayWriteFileWithOpenFlags(uint flags) => (flags & Linux.O_ACCMODE) is Linux.O_WRONLY or Linux.O_RDWR;

    /// <summary>Reports whether a mode change by creds must clear the setgid bit.</summary>
    public static bool ShouldClearSGID(Credentials creds, FileMode mode, KUID kuid, KGID kgid) =>
        (mode.Value & Linux.S_ISGID) != 0 && !creds.HasCapabilityOnFile(CapFsetid, kuid, kgid) && !creds.InGroup(kgid);

    /// <summary>
    /// Checks whether creds may apply opts to a file. It may clear S_ISGID in
    /// opts.Stat.Mode. ctx supplies the file size limit.
    /// </summary>
    public static Errno CheckSetStat(IContext ctx, Credentials creds, ref SetStatOptions opts, FileMode mode, PosixACL? acl, KUID kuid, KGID kgid)
    {
        ref Statx stat = ref opts.Stat;
        if ((stat.Mask & Linux.STATX_SIZE) != 0)
        {
            Errno err = CheckLimit(ctx, 0, (long)stat.Size, out long limit);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (limit < (long)stat.Size)
            {
                return Errno.E2BIG;
            }
        }
        if ((stat.Mask & Linux.STATX_MODE) != 0)
        {
            if (!CanActAsOwner(creds, kuid))
            {
                return Errno.EPERM;
            }
            if (ShouldClearSGID(creds, new FileMode(stat.Mode), kuid, kgid))
            {
                stat.Mode &= unchecked((ushort)~Linux.S_ISGID);
            }
        }
        if ((stat.Mask & Linux.STATX_UID) != 0)
        {
            if (!((creds.FilesystemKUID == kuid && new KUID(stat.UID) == kuid) || creds.HasCapabilityOnFile(CapChown, kuid, kgid)))
            {
                return Errno.EPERM;
            }
        }
        if ((stat.Mask & Linux.STATX_GID) != 0)
        {
            if (!((creds.FilesystemKUID == kuid && creds.InGroup(new KGID(stat.GID))) || creds.HasCapabilityOnFile(CapChown, kuid, kgid)))
            {
                return Errno.EPERM;
            }
        }
        if (opts.NeedWritePerm)
        {
            Errno err = GenericCheckPermissions(creds, AccessTypes.MayWrite, mode, acl, kuid, kgid);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        if ((stat.Mask & (Linux.STATX_ATIME | Linux.STATX_MTIME | Linux.STATX_CTIME)) != 0 && !CanActAsOwner(creds, kuid))
        {
            if (((stat.Mask & Linux.STATX_ATIME) != 0 && stat.Atime.Nsec != Linux.UTIME_NOW) ||
                ((stat.Mask & Linux.STATX_MTIME) != 0 && stat.Mtime.Nsec != Linux.UTIME_NOW) ||
                ((stat.Mask & Linux.STATX_CTIME) != 0 && stat.Ctime.Nsec != Linux.UTIME_NOW))
            {
                return Errno.EPERM;
            }
            Errno err = GenericCheckPermissions(creds, AccessTypes.MayWrite, mode, acl, kuid, kgid);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>Checks whether creds may delete a child of a sticky directory.</summary>
    public static Errno CheckDeleteSticky(Credentials creds, FileMode parentMode, KUID parentKUID, KUID childKUID, KGID childKGID)
    {
        if ((parentMode.Value & Linux.ModeSticky) == 0)
        {
            return Errno.NOERRNO;
        }
        if (creds.FilesystemKUID == childKUID || creds.FilesystemKUID == parentKUID || creds.HasCapabilityOnFile(CapFowner, childKUID, childKGID))
        {
            return Errno.NOERRNO;
        }
        return Errno.EPERM;
    }

    /// <summary>Reports whether creds may act as the owner kuid (Linux inode_owner_or_capable).</summary>
    public static bool CanActAsOwner(Credentials creds, KUID kuid) =>
        creds.FilesystemKUID == kuid || (creds.HasSelfCapability(CapFowner) && creds.UserNamespace.MapFromKUID(kuid).Ok());

    /// <summary>
    /// Limits a write of size bytes at offset to the file size limit of ctx.
    /// Returns E2BIG (Go ErrExceedsFileSizeLimit) when offset is at or past it.
    /// </summary>
    public static Errno CheckLimit(IContext ctx, long offset, long size, out long allowed)
    {
        ulong fileSizeLimit = Limits.Limits.FromContextOrDie(ctx).Get(LimitType.FileSize).Cur;
        allowed = 0;
        if (fileSizeLimit > long.MaxValue)
        {
            allowed = size;
            return Errno.NOERRNO;
        }
        if (offset >= (long)fileSizeLimit)
        {
            return Errno.E2BIG;
        }
        long remaining = (long)fileSizeLimit - offset;
        allowed = remaining < size ? remaining : size;
        return Errno.NOERRNO;
    }

    /// <summary>Reports whether reading the named xattr needs read permission on the file.</summary>
    public static bool XattrReadNeedsFilePermission(string name) =>
        !name.StartsWith(Linux.XATTR_SECURITY_PREFIX, StringComparison.Ordinal) &&
        !name.StartsWith(Linux.XATTR_SYSTEM_PREFIX, StringComparison.Ordinal) &&
        !name.StartsWith(Linux.XATTR_TRUSTED_PREFIX, StringComparison.Ordinal);

    /// <summary>Checks access to an extended attribute by namespace (Linux xattr_permission).</summary>
    public static Errno CheckXattrPermissions(Credentials creds, AccessTypes ats, FileMode mode, KUID kuid, string name)
    {
        if (name.StartsWith(Linux.XATTR_TRUSTED_PREFIX, StringComparison.Ordinal))
        {
            if (creds.HasRootCapability(CapSysAdmin))
            {
                return Errno.NOERRNO;
            }
            return ats.MayWrite() ? Errno.EPERM : Errno.ENODATA;
        }
        if (name.StartsWith(Linux.XATTR_USER_PREFIX, StringComparison.Ordinal))
        {
            int filetype = mode.FileType().Value;
            if (filetype != Linux.ModeRegular && filetype != Linux.ModeDirectory)
            {
                return ats.MayWrite() ? Errno.EPERM : Errno.ENODATA;
            }
            if (filetype == Linux.ModeDirectory && (mode.Value & Linux.ModeSticky) != 0 && ats.MayWrite() && !CanActAsOwner(creds, kuid))
            {
                return Errno.EPERM;
            }
            return Errno.NOERRNO;
        }
        if (name.StartsWith(Linux.XATTR_SECURITY_PREFIX, StringComparison.Ordinal))
        {
            if (ats.MayRead() || name == Linux.XATTR_SECURITY_CAPABILITY)
            {
                return Errno.NOERRNO;
            }
            return Errno.EOPNOTSUPP;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Clears setuid, and setgid when group execute is set, unless mode is a directory.</summary>
    public static uint ClearSUIDAndSGID(uint mode)
    {
        if ((mode & Linux.ModeDirectory) == Linux.ModeDirectory)
        {
            return mode;
        }
        mode &= ~(uint)Linux.ModeSetUID;
        const uint sgid = Linux.ModeSetGID | Linux.ModeGroupExec;
        if ((mode & sgid) == sgid)
        {
            mode &= ~(uint)Linux.ModeSetGID;
        }
        return mode;
    }
}
