// Port of pkg/sentry/kernel/auth/capability_set.go.

using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;

namespace Gvx.Sentry.Kernel.Auth;

/// <summary>A set of capabilities, one bit per capability.</summary>
public readonly record struct CapabilitySet(ulong Value)
{
    /// <summary>Returns the set holding only cp. Capabilities of 64 or more give the empty set, as in Go.</summary>
    public static CapabilitySet Of(Capability cp) => new(cp.Value is >= 0 and < 64 ? 1UL << (int)cp.Value : 0);

    /// <summary>Returns the set holding cps.</summary>
    public static CapabilitySet OfMany(params ReadOnlySpan<Capability> cps)
    {
        ulong cs = 0;
        foreach (Capability cp in cps)
        {
            cs |= Of(cp).Value;
        }
        return new(cs);
    }

    /// <summary>Returns the set with cp added.</summary>
    public CapabilitySet Add(Capability cp) => new(Value | Of(cp).Value);

    /// <summary>Returns the set with cp removed.</summary>
    public CapabilitySet Clear(Capability cp) => new(Value & ~Of(cp).Value);

    /// <summary>Reports whether every capability in this set is in super.</summary>
    public bool IsSubsetOf(CapabilitySet super) => (Value & super.Value) == Value;

    public static CapabilitySet operator |(CapabilitySet a, CapabilitySet b) => new(a.Value | b.Value);

    public static CapabilitySet operator &(CapabilitySet a, CapabilitySet b) => new(a.Value & b.Value);

    public static CapabilitySet operator ~(CapabilitySet a) => new(~a.Value);
}

/// <summary>The privileges an executable grants (Go: auth.FilePrivileges).</summary>
public struct FilePrivileges
{
    /// <summary>The set-user-ID owner, or NoID.</summary>
    public KUID SetUserID;

    /// <summary>The set-group-ID group, or NoID.</summary>
    public KGID SetGroupID;

    /// <summary>Whether the file has capabilities.</summary>
    public bool HasCaps;

    /// <summary>The root ID of the file capabilities' namespace.</summary>
    public KUID CapRootID;

    public CapabilitySet PermittedCaps;
    public CapabilitySet InheritableCaps;

    /// <summary>The file's effective capability bit.</summary>
    public bool Effective;
}

/// <summary>The capability sets of a task (Go: auth.TaskCapabilities).</summary>
public sealed class TaskCapabilities
{
    public CapabilitySet PermittedCaps { get; set; }
    public CapabilitySet InheritableCaps { get; set; }
    public CapabilitySet EffectiveCaps { get; set; }
    public CapabilitySet BoundingCaps { get; set; }
    public CapabilitySet AmbientCaps { get; set; }
}

public static partial class Auth
{
    /// <summary>Every capability up to CAP_LAST_CAP.</summary>
    public static readonly CapabilitySet AllCapabilities = new(CapabilitySet.Of(Linux.CAP_LAST_CAP + 1).Value - 1);

    /// <summary>The capabilities that the filesystem UID affects.</summary>
    public static readonly CapabilitySet FilesystemCapabilities = CapabilitySet.OfMany(
        Linux.CAP_CHOWN, Linux.CAP_MKNOD, Linux.CAP_DAC_OVERRIDE, Linux.CAP_DAC_READ_SEARCH,
        Linux.CAP_FOWNER, Linux.CAP_FSETID, Linux.CAP_MAC_OVERRIDE, Linux.CAP_LINUX_IMMUTABLE);

    /// <summary>Parses a security.capability xattr value. Returns EINVAL for a bad size or magic.</summary>
    public static Errno VfsCapDataOf(ReadOnlySpan<byte> data, out VfsNsCapData capData)
    {
        capData = default;
        int size = data.Length;
        if (size != Linux.XATTR_CAPS_SZ_2 && size != Linux.XATTR_CAPS_SZ_3)
        {
            Log.Warningf($"the size of security.capability is invalid: size={size}");
            return Errno.EINVAL;
        }
        if (size == Linux.XATTR_CAPS_SZ_3)
        {
            capData = MemoryMarshal.Read<VfsNsCapData>(data);
        }
        else
        {
            capData.VfsCapData = MemoryMarshal.Read<VfsCapData>(data);
        }
        uint sansflags = capData.VfsCapData.MagicEtc & ~(uint)Linux.VFS_CAP_FLAGS_EFFECTIVE;
        if ((size == Linux.XATTR_CAPS_SZ_2 && sansflags != Linux.VFS_CAP_REVISION_2) ||
            (size == Linux.XATTR_CAPS_SZ_3 && sansflags != Linux.VFS_CAP_REVISION_3))
        {
            Log.Warningf($"the magic header of security.capability is invalid: magic=0x{capData.VfsCapData.MagicEtc:x}, size={size}");
            capData = default;
            return Errno.EINVAL;
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Converts a security.capability value being set by creds to the form
    /// stored on disk, mapping its root ID to a KUID.
    /// </summary>
    public static Errno FixupVfsCapDataOnSet(Credentials creds, ReadOnlySpan<byte> value, KUID kuid, KGID kgid, out byte[] result)
    {
        result = [];
        Errno e = VfsCapDataOf(value, out VfsNsCapData caps);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        if (!creds.HasCapabilityOnFile(Linux.CAP_SETFCAP, kuid, kgid))
        {
            return Errno.EPERM;
        }
        if (caps.VfsCapData.IsRevision2() && creds.HasRootCapability(Linux.CAP_SETFCAP))
        {
            result = value.ToArray();
            return Errno.NOERRNO;
        }
        KUID rootID = creds.UserNamespace.MapToKUID(new UID(caps.RootID));
        if (!rootID.Ok())
        {
            return Errno.EINVAL;
        }
        caps.ConvertToV3(rootID.Value);
        result = caps.ToBytes();
        return Errno.NOERRNO;
    }

    /// <summary>Converts a stored security.capability value to the form creds sees.</summary>
    public static Errno FixupVfsCapDataOnGet(Credentials creds, ReadOnlySpan<byte> value, out byte[] result)
    {
        result = [];
        Errno e = VfsCapDataOf(value, out VfsNsCapData caps);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        var rootID = new KUID(caps.RootID);
        UID mappedRoot = creds.UserNamespace.MapFromKUID(rootID);
        if (mappedRoot.Ok() && mappedRoot != RootUID)
        {
            caps.ConvertToV3(mappedRoot.Value);
            result = caps.ToBytes();
            return Errno.NOERRNO;
        }
        if (!RootIDOwnsCurrentUserns(creds, rootID))
        {
            return Errno.EOVERFLOW;
        }
        caps.ConvertToV2();
        result = caps.ToBytes();
        return Errno.NOERRNO;
    }

    /// <summary>Reports whether rootID is root in creds' namespace or an ancestor.</summary>
    private static bool RootIDOwnsCurrentUserns(Credentials creds, KUID rootID)
    {
        if (!rootID.Ok())
        {
            return false;
        }
        for (UserNamespace? ns = creds.UserNamespace; ns is not null; ns = ns.Parent)
        {
            if (ns.MapFromKUID(rootID) == RootUID)
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Applies the root special cases of capability calculation (security/commoncap.c:handle_privileged_root).</summary>
    private static void HandlePrivilegedRoot(Credentials c, ref FilePrivileges f, string filename)
    {
        KUID root = c.UserNamespace.MapToKUID(RootUID);
        if (f.HasCaps && c.RealKUID != root && c.EffectiveKUID == root)
        {
            Log.Warningf($"File {GoQuote(filename)} has both SUID bit and file capabilities set, not raising all capabilities.");
            return;
        }
        if (c.RealKUID == root || c.EffectiveKUID == root)
        {
            c.PermittedCaps = c.BoundingCaps | c.InheritableCaps;
        }
        f.Effective = c.EffectiveKUID == root || f.Effective;
    }

    private static string GoQuote(string s) => "\"" + s.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal) + "\"";

    /// <summary>
    /// Computes the credentials of a task after execve of a file with
    /// privileges f (security/commoncap.c:cap_bprm_creds_from_file).
    /// Returns EPERM if the file needs capabilities the task cannot have.
    /// </summary>
    public static Errno ComputeCredsForExec(Credentials c, FilePrivileges f, string filename, bool noNewPrivs, bool stopPrivGain, bool allowSUID, out Credentials? newCreds, out bool secureExec)
    {
        newCreds = null;
        secureExec = false;
        if (noNewPrivs || !allowSUID)
        {
            f.SetUserID = new KUID(NoID);
            f.SetGroupID = new KGID(NoID);
        }
        if (!f.SetUserID.In(c.UserNamespace).Ok())
        {
            f.SetUserID = new KUID(NoID);
        }
        if (!f.SetGroupID.In(c.UserNamespace).Ok())
        {
            f.SetGroupID = new KGID(NoID);
        }
        if (!RootIDOwnsCurrentUserns(c, f.CapRootID))
        {
            f.HasCaps = false;
            f.Effective = false;
        }

        Credentials newC = c.Fork();
        if (f.SetUserID.Ok())
        {
            newC.EffectiveKUID = f.SetUserID;
        }
        if (f.SetGroupID.Ok())
        {
            newC.EffectiveKGID = f.SetGroupID;
        }

        CapabilitySet ambientCaps = c.AmbientCaps;
        bool fileIsPrivileged = f.SetUserID.Ok() || f.SetGroupID.Ok() || f.HasCaps;
        if (fileIsPrivileged)
        {
            ambientCaps = default;
        }
        newC.PermittedCaps = fileIsPrivileged ? default : ambientCaps;
        if (f.HasCaps)
        {
            newC.PermittedCaps |= (c.InheritableCaps & f.InheritableCaps) | (f.PermittedCaps & c.BoundingCaps);
            if (f.Effective && (newC.PermittedCaps & f.PermittedCaps) != f.PermittedCaps)
            {
                return Errno.EPERM;
            }
        }
        HandlePrivilegedRoot(newC, ref f, filename);

        bool gainedID = newC.EffectiveKUID != c.RealKUID || newC.EffectiveKGID != c.RealKGID;
        bool gainedCaps = !newC.PermittedCaps.IsSubsetOf(c.PermittedCaps);
        if ((gainedID || gainedCaps) && (noNewPrivs || stopPrivGain))
        {
            if (noNewPrivs || !c.HasSelfCapability(Linux.CAP_SETUID))
            {
                newC.EffectiveKUID = c.RealKUID;
                newC.EffectiveKGID = c.RealKGID;
            }
            newC.PermittedCaps &= c.PermittedCaps;
        }
        newC.SavedKUID = newC.EffectiveKUID;
        newC.SavedKGID = newC.EffectiveKGID;
        newC.FilesystemKUID = newC.EffectiveKUID;
        newC.FilesystemKGID = newC.EffectiveKGID;
        newC.EffectiveCaps = f.Effective ? newC.PermittedCaps : ambientCaps;
        newC.AmbientCaps = ambientCaps;
        newC.KeepCaps = false;

        KUID root = c.UserNamespace.MapToKUID(RootUID);
        secureExec = gainedID || (newC.RealKUID != root && (f.Effective || !newC.PermittedCaps.IsSubsetOf(ambientCaps)));
        newCreds = newC;
        return Errno.NOERRNO;
    }
}
