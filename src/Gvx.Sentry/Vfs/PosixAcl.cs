// Port of pkg/sentry/vfs/posix_acl.go: POSIX access control lists and their
// xattr encoding.

using System.Globalization;
using System.Text;
using Gvx.Abi;
using FileMode = Gvx.Abi.FileMode;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;

namespace Gvx.Sentry.Vfs;

/// <summary>The kind of an ACL (Go ACLType).</summary>
public enum ACLType : ulong
{
    /// <summary>The ACL checked on access (system.posix_acl_access).</summary>
    AccessACL,

    /// <summary>The ACL new children inherit (system.posix_acl_default).</summary>
    DefaultACL,
}

/// <summary>A named-user ACL entry (Go ACLUser).</summary>
public readonly record struct ACLUser(KUID UID, AccessTypes Perms)
{
    /// <inheritdoc/>
    public override string ToString() => string.Create(CultureInfo.InvariantCulture, $"{{{UID.Value} {(ushort)Perms}}}");
}

/// <summary>A named-group ACL entry (Go ACLGroup).</summary>
public readonly record struct ACLGroup(KGID GID, AccessTypes Perms)
{
    /// <inheritdoc/>
    public override string ToString() => string.Create(CultureInfo.InvariantCulture, $"{{{GID.Value} {(ushort)Perms}}}");
}

/// <summary>
/// A POSIX ACL (Go PosixACL). UGOPerms holds the owner, group (or mask
/// source), and other permission bits in mode layout.
/// </summary>
public sealed class PosixACL
{
    public ushort UGOPerms;

    /// <summary>The ACL_MASK entry, or null.</summary>
    public AccessTypes? Mask;

    public ACLUser[] Users = [];

    public ACLGroup[] Groups = [];

    private PosixACL Copy() => new() { UGOPerms = UGOPerms, Mask = Mask, Users = Users, Groups = Groups };

    private AccessTypes Masked(AccessTypes perms) => Mask is { } m ? perms & m : perms;

    public AccessTypes UserPerms() => (AccessTypes)((UGOPerms & Linux.ModeUserAll) >> 6);

    public AccessTypes GroupPerms() => (AccessTypes)((UGOPerms & Linux.ModeGroupAll) >> 3);

    public AccessTypes OtherPerms() => (AccessTypes)(UGOPerms & Linux.ModeOtherAll);

    /// <summary>Returns the ACL after chmod to mode; the group bits set the mask when there is one.</summary>
    public PosixACL Chmod(ushort mode)
    {
        PosixACL n = Copy();
        n.UGOPerms = (ushort)((n.UGOPerms & ~Linux.ModeUserAll) | (mode & Linux.ModeUserAll));
        n.UGOPerms = (ushort)((n.UGOPerms & ~Linux.ModeOtherAll) | (mode & Linux.ModeOtherAll));
        if (n.Mask is not null)
        {
            n.Mask = (AccessTypes)((mode & Linux.ModeGroupAll) >> 3);
        }
        else
        {
            n.UGOPerms = (ushort)((n.UGOPerms & ~Linux.ModeGroupAll) | (mode & Linux.ModeGroupAll));
        }
        return n;
    }

    /// <summary>Returns the ACL for a new file created with mode (Linux posix_acl_create_masq).</summary>
    public PosixACL MaskNewFileMode(ushort mode)
    {
        PosixACL n = Copy();
        n.UGOPerms &= (ushort)((mode & Linux.ModeUserAll) | (n.UGOPerms & ~Linux.ModeUserAll));
        n.UGOPerms &= (ushort)((mode & Linux.ModeOtherAll) | (n.UGOPerms & ~Linux.ModeOtherAll));
        if (Mask is not null)
        {
            n.Mask = n.Mask!.Value & (AccessTypes)((mode & Linux.ModeGroupAll) >> 3);
        }
        else
        {
            n.UGOPerms &= (ushort)((mode & Linux.ModeGroupAll) | (n.UGOPerms & ~Linux.ModeGroupAll));
        }
        return n;
    }

    /// <summary>The equivalent mode bits, and whether the ACL is fully described by them.</summary>
    public ushort Mode(out bool equivalent)
    {
        ushort mode = UGOPerms;
        if (Mask is { } m)
        {
            mode = (ushort)((mode & ~Linux.ModeGroupAll) | ((ushort)m << 3));
        }
        equivalent = Users.Length == 0 && Groups.Length == 0 && Mask is null;
        return mode;
    }

    private (bool Found, bool Passes) CheckUserWithMask(Credentials creds, AccessTypes ats)
    {
        foreach (ACLUser user in Users)
        {
            if (user.UID == creds.FilesystemKUID)
            {
                return (true, ats.CheckPerms(Masked(user.Perms)));
            }
        }
        return (false, false);
    }

    private (bool Found, bool Passes) CheckGroupsWithMask(Credentials creds, AccessTypes ats)
    {
        bool found = false;
        foreach (ACLGroup group in Groups)
        {
            if (creds.InGroup(group.GID))
            {
                found = true;
                if (ats.CheckPerms(Masked(group.Perms)))
                {
                    return (true, true);
                }
            }
        }
        return (found, false);
    }

    // Go: checkPermissions (Linux posix_acl_permission).
    internal bool CheckPermissions(Credentials creds, AccessTypes ats, KUID kuid, KGID kgid)
    {
        if (creds.FilesystemKUID == kuid)
        {
            return ats.CheckPerms(UserPerms());
        }
        (bool userFound, bool userPasses) = CheckUserWithMask(creds, ats);
        if (userFound)
        {
            return userPasses;
        }
        (bool groupFound, bool groupPasses) = CheckGroupsWithMask(creds, ats);
        if (creds.InGroup(kgid) || groupFound)
        {
            if (creds.InGroup(kgid) && ats.CheckPerms(Masked(GroupPerms())))
            {
                return true;
            }
            return groupFound && groupPasses;
        }
        return ats.CheckPerms(OtherPerms());
    }

    /// <summary>Encodes the ACL as a system.posix_acl_* xattr value, with ids mapped into userns.</summary>
    public byte[] Serialize(UserNamespace userns)
    {
        var ret = new PosixACLXattr { Version = Linux.POSIX_ACL_XATTR_VERSION };
        ret.Entries.Add(new PosixACLXattrEntry { Tag = Linux.ACL_USER_OBJ, Perm = (ushort)UserPerms(), ID = Linux.ACL_UNDEFINED_ID });
        foreach (ACLUser user in Users)
        {
            ret.Entries.Add(new PosixACLXattrEntry { Tag = Linux.ACL_USER, Perm = (ushort)user.Perms, ID = userns.MapFromKUID(user.UID).Value });
        }
        ret.Entries.Add(new PosixACLXattrEntry { Tag = Linux.ACL_GROUP_OBJ, Perm = (ushort)GroupPerms(), ID = Linux.ACL_UNDEFINED_ID });
        foreach (ACLGroup group in Groups)
        {
            ret.Entries.Add(new PosixACLXattrEntry { Tag = Linux.ACL_GROUP, Perm = (ushort)group.Perms, ID = userns.MapFromKGID(group.GID).Value });
        }
        if (Mask is { } m)
        {
            ret.Entries.Add(new PosixACLXattrEntry { Tag = Linux.ACL_MASK, Perm = (ushort)m, ID = Linux.ACL_UNDEFINED_ID });
        }
        ret.Entries.Add(new PosixACLXattrEntry { Tag = Linux.ACL_OTHER, Perm = (ushort)OtherPerms(), ID = Linux.ACL_UNDEFINED_ID });
        byte[] buf = new byte[ret.SizeBytes()];
        ret.MarshalBytes(buf);
        return buf;
    }

    /// <summary>
    /// Decodes a system.posix_acl_* xattr value (Go ParsePosixACL). An empty
    /// value or one with no entries gives a null ACL. On error, acl is an
    /// empty ACL, as in Go.
    /// </summary>
    public static Errno Parse(ReadOnlySpan<byte> src, UserNamespace userns, out PosixACL? acl)
    {
        acl = null;
        if (src.IsEmpty)
        {
            return Errno.NOERRNO;
        }
        var empty = new PosixACL();
        var x = new PosixACLXattr();
        if (src.Length < x.SizeBytes())
        {
            acl = empty;
            return Errno.EINVAL;
        }
        if (!x.UnmarshalBytes(src).IsEmpty)
        {
            acl = empty;
            return Errno.EINVAL;
        }
        if (x.Version != Linux.POSIX_ACL_XATTR_VERSION)
        {
            acl = empty;
            return Errno.EOPNOTSUPP;
        }
        if (x.Entries.Count == 0)
        {
            return Errno.NOERRNO;
        }
        ushort? userObj = null, groupObj = null, other = null, mask = null;
        var users = new List<ACLUser>();
        var groups = new List<ACLGroup>();
        foreach (PosixACLXattrEntry entry in x.Entries)
        {
            if ((entry.Perm & ~(Linux.ACL_READ | Linux.ACL_WRITE | Linux.ACL_EXECUTE)) != 0)
            {
                acl = empty;
                return Errno.EINVAL;
            }
            switch (entry.Tag)
            {
                case Linux.ACL_USER_OBJ when userObj is null:
                    userObj = entry.Perm;
                    break;
                case Linux.ACL_GROUP_OBJ when groupObj is null:
                    groupObj = entry.Perm;
                    break;
                case Linux.ACL_OTHER when other is null:
                    other = entry.Perm;
                    break;
                case Linux.ACL_MASK when mask is null:
                    mask = entry.Perm;
                    break;
                case Linux.ACL_USER:
                {
                    KUID kuid = userns.MapToKUID(new UID(entry.ID));
                    if (!kuid.Ok())
                    {
                        acl = empty;
                        return Errno.EINVAL;
                    }
                    users.Add(new ACLUser(kuid, (AccessTypes)entry.Perm));
                    break;
                }
                case Linux.ACL_GROUP:
                {
                    KGID kgid = userns.MapToKGID(new GID(entry.ID));
                    if (!kgid.Ok())
                    {
                        acl = empty;
                        return Errno.EINVAL;
                    }
                    groups.Add(new ACLGroup(kgid, (AccessTypes)entry.Perm));
                    break;
                }
                default:
                    // An unknown tag or a repeated USER_OBJ, GROUP_OBJ, OTHER, or MASK.
                    acl = empty;
                    return Errno.EINVAL;
            }
        }
        if (userObj is null || groupObj is null || other is null)
        {
            acl = empty;
            return Errno.EINVAL;
        }
        if ((users.Count > 0 || groups.Count > 0) && mask is null)
        {
            acl = empty;
            return Errno.EINVAL;
        }
        acl = new PosixACL
        {
            UGOPerms = (ushort)((userObj.Value << 6) | (groupObj.Value << 3) | other.Value),
            Mask = mask is { } mv ? (AccessTypes)mv : null,
            Users = [.. users],
            Groups = [.. groups],
        };
        return Errno.NOERRNO;
    }

    private static string Octal(ulong v) => "0o" + Convert.ToString((long)v, 8);

    /// <summary>Go String: the fields with %O octal formatting.</summary>
    public override string ToString()
    {
        string mask = Mask is { } m ? Octal((ushort)m) : "nil";
        return $"PosixACL {{ UGOPerms: {Octal(UGOPerms)}, Mask: {mask}, Users: [{string.Join(' ', Users)}], Groups: [{string.Join(' ', Groups)}] }}";
    }
}

public static partial class Vfs
{
    private static Errno AclTypeOf(string name, out ACLType t)
    {
        t = 0;
        switch (name)
        {
            case Linux.XATTR_NAME_POSIX_ACL_ACCESS:
                t = ACLType.AccessACL;
                return Errno.NOERRNO;
            case Linux.XATTR_NAME_POSIX_ACL_DEFAULT:
                t = ACLType.DefaultACL;
                return Errno.NOERRNO;
            default:
                return Errno.EOPNOTSUPP;
        }
    }

    /// <summary>Reads a POSIX ACL xattr (Go ACLGetXattr).</summary>
    public static Errno ACLGetXattr(Credentials creds, in GetXattrOptions opts, FileMode mode, PosixACL? accessACL, PosixACL? defaultACL, out byte[] value)
    {
        value = [];
        if (AclTypeOf(opts.Name, out ACLType t) != Errno.NOERRNO || mode.FileType().Value == Linux.ModeSymlink)
        {
            return Errno.EOPNOTSUPP;
        }
        PosixACL? acl = t == ACLType.AccessACL ? accessACL : defaultACL;
        if (acl is null)
        {
            return Errno.ENODATA;
        }
        value = acl.Serialize(creds.UserNamespace);
        return Errno.NOERRNO;
    }

    /// <summary>Validates and decodes a POSIX ACL xattr write (Go ACLSetXattr).</summary>
    public static Errno ACLSetXattr(Credentials creds, in SetXattrOptions opts, FileMode mode, KUID kuid, out PosixACL? acl, out ACLType aclType)
    {
        acl = null;
        aclType = 0;
        if (AclTypeOf(opts.Name, out ACLType t) != Errno.NOERRNO || mode.FileType().Value == Linux.ModeSymlink)
        {
            return Errno.EOPNOTSUPP;
        }
        Errno err = PosixACL.Parse(opts.Value, creds.UserNamespace, out PosixACL? parsed);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (t == ACLType.DefaultACL && !mode.IsDir())
        {
            if (parsed is not null)
            {
                return Errno.EACCES;
            }
            aclType = t;
            return Errno.NOERRNO;
        }
        if (!CanActAsOwner(creds, kuid))
        {
            return Errno.EPERM;
        }
        acl = parsed;
        aclType = t;
        return Errno.NOERRNO;
    }

    /// <summary>Validates a POSIX ACL xattr removal (Go ACLRemoveXattr).</summary>
    public static Errno ACLRemoveXattr(Credentials creds, string name, FileMode mode, KUID kuid, out ACLType aclType)
    {
        aclType = 0;
        if (AclTypeOf(name, out ACLType t) != Errno.NOERRNO || mode.FileType().Value == Linux.ModeSymlink)
        {
            return Errno.EOPNOTSUPP;
        }
        if (t == ACLType.DefaultACL && mode.FileType().Value != Linux.ModeDirectory)
        {
            aclType = t;
            return Errno.NOERRNO;
        }
        if (!CanActAsOwner(creds, kuid))
        {
            return Errno.EPERM;
        }
        aclType = t;
        return Errno.NOERRNO;
    }
}
