// Port of pkg/sentry/kernel/auth/credentials.go.

using Gvx.Abi;
using Gvx.Errors;

namespace Gvx.Sentry.Kernel.Auth;

/// <summary>
/// A task's credentials (Go: auth.Credentials). Credentials are shared
/// between tasks and must not change once shared; use <see cref="Fork"/>.
/// </summary>
public sealed partial class Credentials
{
    public KUID RealKUID;
    public KUID EffectiveKUID;
    public KUID SavedKUID;
    public KGID RealKGID;
    public KGID EffectiveKGID;
    public KGID SavedKGID;

    /// <summary>The IDs used for filesystem access checks.</summary>
    public KUID FilesystemKUID;
    public KGID FilesystemKGID;

    /// <summary>Supplementary groups.</summary>
    public KGID[] ExtraKGIDs = [];

    public CapabilitySet PermittedCaps;
    public CapabilitySet InheritableCaps;
    public CapabilitySet EffectiveCaps;
    public CapabilitySet BoundingCaps;
    public CapabilitySet AmbientCaps;

    /// <summary>Whether capabilities survive a change of UID away from root (prctl PR_SET_KEEPCAPS).</summary>
    public bool KeepCaps;

    /// <summary>SECBIT_NO_SETUID_FIXUP.</summary>
    public bool NoSetUIDFixup;

    /// <summary>The user namespace the credentials belong to.</summary>
    public UserNamespace UserNamespace = null!;

    /// <summary>The Landlock domain, if any.</summary>
    public ILandlockDomain? LandlockDomain;

    /// <summary>Returns credentials of the nobody user in a new root namespace.</summary>
    public static Credentials NewAnonymousCredentials() => new()
    {
        RealKUID = Auth.NobodyKUID,
        EffectiveKUID = Auth.NobodyKUID,
        SavedKUID = Auth.NobodyKUID,
        FilesystemKUID = Auth.NobodyKUID,
        RealKGID = Auth.NobodyKGID,
        EffectiveKGID = Auth.NobodyKGID,
        SavedKGID = Auth.NobodyKGID,
        FilesystemKGID = Auth.NobodyKGID,
        UserNamespace = UserNamespace.NewRootUserNamespace(),
    };

    /// <summary>Returns root credentials with all capabilities in ns.</summary>
    public static Credentials NewRootCredentials(UserNamespace ns) => new()
    {
        RealKUID = Auth.RootKUID,
        EffectiveKUID = Auth.RootKUID,
        SavedKUID = Auth.RootKUID,
        FilesystemKUID = Auth.RootKUID,
        RealKGID = Auth.RootKGID,
        EffectiveKGID = Auth.RootKGID,
        SavedKGID = Auth.RootKGID,
        FilesystemKGID = Auth.RootKGID,
        PermittedCaps = Auth.AllCapabilities,
        EffectiveCaps = Auth.AllCapabilities,
        BoundingCaps = Auth.AllCapabilities,
        UserNamespace = ns,
    };

    /// <summary>
    /// Returns credentials for kuid and kgid. Without capabilities, root gets
    /// all capabilities and others get none.
    /// </summary>
    public static Credentials NewUserCredentials(KUID kuid, KGID kgid, ReadOnlySpan<KGID> extraKGIDs, TaskCapabilities? capabilities, UserNamespace ns)
    {
        Credentials creds = NewRootCredentials(ns);
        creds.RealKUID = creds.EffectiveKUID = creds.SavedKUID = creds.FilesystemKUID = kuid;
        creds.RealKGID = creds.EffectiveKGID = creds.SavedKGID = creds.FilesystemKGID = kgid;
        creds.ExtraKGIDs = extraKGIDs.ToArray();
        if (capabilities is not null)
        {
            creds.PermittedCaps = capabilities.PermittedCaps;
            creds.EffectiveCaps = capabilities.EffectiveCaps;
            creds.BoundingCaps = capabilities.BoundingCaps;
            creds.InheritableCaps = capabilities.InheritableCaps;
            creds.AmbientCaps = capabilities.AmbientCaps;
        }
        else
        {
            CapabilitySet caps = kuid == Auth.RootKUID ? Auth.AllCapabilities : default;
            creds.PermittedCaps = caps;
            creds.EffectiveCaps = caps;
            creds.BoundingCaps = Auth.AllCapabilities;
        }
        return creds;
    }

    /// <summary>Returns a copy that may be changed. ExtraKGIDs is shared, as in Go.</summary>
    public Credentials Fork() => (Credentials)MemberwiseClone();

    /// <summary>Returns a copy in the child namespace ns with full capabilities there.</summary>
    public Credentials ForkIntoUserNamespace(UserNamespace ns)
    {
        Credentials nc = Fork();
        nc.UserNamespace = ns;
        nc.PermittedCaps = Auth.AllCapabilities;
        nc.InheritableCaps = default;
        nc.EffectiveCaps = Auth.AllCapabilities;
        nc.BoundingCaps = Auth.AllCapabilities;
        nc.AmbientCaps = default;
        nc.KeepCaps = false;
        nc.NoSetUIDFixup = false;
        return nc;
    }

    /// <summary>Reports whether the credentials are in group kgid.</summary>
    public bool InGroup(KGID kgid)
    {
        if (FilesystemKGID == kgid)
        {
            return true;
        }
        foreach (KGID g in ExtraKGIDs)
        {
            if (g == kgid)
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Reports whether the credentials have cp in ns (security/commoncap.c:cap_capable).</summary>
    public bool HasCapabilityIn(Capability cp, UserNamespace ns)
    {
        while (true)
        {
            // In the same namespace, the effective set decides.
            if (UserNamespace == ns)
            {
                return (CapabilitySet.Of(cp) & EffectiveCaps).Value != 0;
            }
            // The owner of a child namespace has every capability in it.
            if (UserNamespace == ns.Parent && EffectiveKUID == ns.Owner)
            {
                return true;
            }
            if (ns.Parent is null)
            {
                return false;
            }
            ns = ns.Parent;
        }
    }

    /// <summary>Reports whether the credentials have cp in their own namespace.</summary>
    public bool HasSelfCapability(Capability cp) => HasCapabilityIn(cp, UserNamespace);

    /// <summary>Reports whether the credentials have cp in the root namespace.</summary>
    public bool HasRootCapability(Capability cp) => HasCapabilityIn(cp, UserNamespace.Root());

    /// <summary>Reports whether the credentials have cp for a file owned by kuid and kgid.</summary>
    public bool HasCapabilityOnFile(Capability cp, KUID kuid, KGID kgid) =>
        HasSelfCapability(cp) && UserNamespace.MapFromKUID(kuid).Ok() && UserNamespace.MapFromKGID(kgid).Ok();

    /// <summary>Checks that the credentials may use uid, as in setuid(2); kuid is NoID on error.</summary>
    public Errno UseUID(UID uid, out KUID kuid)
    {
        kuid = UserNamespace.MapToKUID(uid);
        if (!kuid.Ok())
        {
            kuid = new KUID(Auth.NoID);
            return Errno.EINVAL;
        }
        if (HasSelfCapability(Linux.CAP_SETUID) || kuid == RealKUID || kuid == EffectiveKUID || kuid == SavedKUID)
        {
            return Errno.NOERRNO;
        }
        kuid = new KUID(Auth.NoID);
        return Errno.EPERM;
    }

    /// <summary>Checks that the credentials may use gid, as in setgid(2); kgid is NoID on error.</summary>
    public Errno UseGID(GID gid, out KGID kgid)
    {
        kgid = UserNamespace.MapToKGID(gid);
        if (!kgid.Ok())
        {
            kgid = new KGID(Auth.NoID);
            return Errno.EINVAL;
        }
        if (HasSelfCapability(Linux.CAP_SETGID) || kgid == RealKGID || kgid == EffectiveKGID || kgid == SavedKGID)
        {
            return Errno.NOERRNO;
        }
        kgid = new KGID(Auth.NoID);
        return Errno.EPERM;
    }

    /// <summary>Creates a user namespace whose parent is the credentials' namespace and whose owner is their effective KUID.</summary>
    public Errno NewChildUserNamespace(out UserNamespace? ns) => UserNamespace.NewChild(this, out ns);
}
