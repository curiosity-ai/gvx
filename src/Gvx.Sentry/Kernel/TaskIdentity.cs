// Port of the setters of pkg/sentry/kernel/task_identity.go: the setuid and
// setgid families, filesystem IDs, supplementary groups, capability sets,
// the bounding and ambient sets, and securebits. The accessors live in
// Task.cs.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using DumpabilityKind = Gvx.Sentry.Mm.Dumpability;

namespace Gvx.Sentry.Kernel;

public sealed partial class Task
{
    // Capabilities that can be disabled externally (Go: weakCaps).
    private static readonly CapabilitySet s_weakCaps = CapabilitySet.Of(new Capability(Linux.CAP_NET_RAW));

    /// <summary>The securebits that are privileged (Go: PrivilegedSecureBits).</summary>
    public const ulong PrivilegedSecureBits = Linux.SECBIT_KEEP_CAPS | Linux.SECBIT_NO_SETUID_FIXUP;

    /// <summary>Implements setuid(2) (Go: SetUID). Runs on the task goroutine.</summary>
    public Errno SetUID(UID uid)
    {
        // setuid considers -1 invalid.
        if (!uid.Ok())
        {
            return Errno.EINVAL;
        }
        var creds = Credentials();
        var kuid = creds.UserNamespace.MapToKUID(uid);
        if (!kuid.Ok())
        {
            return Errno.EINVAL;
        }
        // With CAP_SETUID, the real and saved IDs are set too.
        if (creds.HasSelfCapability(new Capability(Linux.CAP_SETUID)))
        {
            SetKUIDsUnchecked(kuid, kuid, kuid);
            return Errno.NOERRNO;
        }
        if (kuid != creds.RealKUID && kuid != creds.SavedKUID)
        {
            return Errno.EPERM;
        }
        SetKUIDsUnchecked(creds.RealKUID, kuid, creds.SavedKUID);
        return Errno.NOERRNO;
    }

    /// <summary>Implements setreuid(2) (Go: SetREUID). Runs on the task goroutine.</summary>
    public Errno SetREUID(UID r, UID e)
    {
        // -1 leaves an ID unchanged.
        var creds = Credentials();
        var newR = creds.RealKUID;
        if (r.Ok())
        {
            newR = creds.UserNamespace.MapToKUID(r);
            if (!newR.Ok())
            {
                return Errno.EINVAL;
            }
        }
        var newE = creds.EffectiveKUID;
        if (e.Ok())
        {
            newE = creds.UserNamespace.MapToKUID(e);
            if (!newE.Ok())
            {
                return Errno.EINVAL;
            }
        }
        if (!creds.HasSelfCapability(new Capability(Linux.CAP_SETUID)))
        {
            if (newE != creds.RealKUID && newE != creds.EffectiveKUID && newE != creds.SavedKUID)
            {
                return Errno.EPERM;
            }
            if (newR != creds.RealKUID && newR != creds.EffectiveKUID)
            {
                return Errno.EPERM;
            }
        }
        // Setting the real ID, or the effective ID to a new value, sets the
        // saved ID to the new effective ID.
        var newS = creds.SavedKUID;
        if (r.Ok() || (e.Ok() && newE != creds.EffectiveKUID))
        {
            newS = newE;
        }
        SetKUIDsUnchecked(newR, newE, newS);
        return Errno.NOERRNO;
    }

    /// <summary>Implements setresuid(2) (Go: SetRESUID). Runs on the task goroutine.</summary>
    public Errno SetRESUID(UID r, UID e, UID s)
    {
        var creds = Credentials();
        var newR = creds.RealKUID;
        if (r.Ok())
        {
            var err = creds.UseUID(r, out newR);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        var newE = creds.EffectiveKUID;
        if (e.Ok())
        {
            var err = creds.UseUID(e, out newE);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        var newS = creds.SavedKUID;
        if (s.Ok())
        {
            var err = creds.UseUID(s, out newS);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        // As Linux >= 6.3, a call that changes nothing returns early and does
        // not reset the filesystem UID.
        if ((!r.Ok() || newR == creds.RealKUID) &&
            (!e.Ok() || (newE == creds.EffectiveKUID && newE == creds.FilesystemKUID)) &&
            (!s.Ok() || newS == creds.SavedKUID))
        {
            return Errno.NOERRNO;
        }
        SetKUIDsUnchecked(newR, newE, newS);
        return Errno.NOERRNO;
    }

    // Sets the real, effective, saved, and filesystem UIDs and applies the
    // capability rules of capabilities(7) (Go: setKUIDsUnchecked).
    private void SetKUIDsUnchecked(KUID newR, KUID newE, KUID newS)
    {
        var oldCreds = Credentials();
        var creds = oldCreds.Fork();
        var root = creds.UserNamespace.MapToKUID(AuthPkg.RootUID);
        KUID oldR = creds.RealKUID, oldE = creds.EffectiveKUID, oldS = creds.SavedKUID;
        creds.RealKUID = newR;
        creds.EffectiveKUID = newE;
        creds.SavedKUID = newS;
        creds.FilesystemKUID = newE;
        if (!creds.NoSetUIDFixup)
        {
            // Rule 1: when every ID leaves 0, clear the permitted and
            // effective sets, unless keep-caps.
            if ((oldR == root || oldE == root || oldS == root) && newR != root && newE != root && newS != root)
            {
                creds.AmbientCaps = default;
                if (!creds.KeepCaps)
                {
                    creds.PermittedCaps = default;
                    creds.EffectiveCaps = default;
                }
            }
            // Rules 2 and 3: the effective set follows the effective UID.
            if (oldE == root && newE != root)
            {
                creds.EffectiveCaps = default;
            }
            else if (oldE != root && newE == root)
            {
                creds.EffectiveCaps = creds.PermittedCaps;
            }
        }
        CommitIDChange(oldCreds, creds);
    }

    // Installs creds after a UID or GID change (Go: commitIDChange).
    private void CommitIDChange(Credentials oldCreds, Credentials creds)
    {
        if (oldCreds.EffectiveKUID != creds.EffectiveKUID ||
            oldCreds.EffectiveKGID != creds.EffectiveKGID ||
            oldCreds.FilesystemKUID != creds.FilesystemKUID ||
            oldCreds.FilesystemKGID != creds.FilesystemKGID)
        {
            // Dumpability resets to suid_dumpable's default (prctl(2)), and
            // the parent death signal clears (kernel/cred.c:commit_creds()).
            MemoryManager()!.SetDumpability(DumpabilityKind.NotDumpable);
            SetParentDeathSignal(default);
        }
        StoreCredentials(creds);
    }

    /// <summary>Implements setfsuid(2); returns the previous filesystem UID (Go: SetFSUID).</summary>
    public UID SetFSUID(UID uid)
    {
        var oldCreds = Credentials();
        var oldFSUID = oldCreds.FilesystemKUID.In(oldCreds.UserNamespace).OrOverflow();
        var kuid = oldCreds.UserNamespace.MapToKUID(uid);
        if (!kuid.Ok() || kuid == oldCreds.FilesystemKUID)
        {
            return oldFSUID;
        }
        if (kuid != oldCreds.RealKUID && kuid != oldCreds.EffectiveKUID && kuid != oldCreds.SavedKUID &&
            !oldCreds.HasSelfCapability(new Capability(Linux.CAP_SETUID)))
        {
            return oldFSUID;
        }
        var creds = oldCreds.Fork();
        creds.FilesystemKUID = kuid;
        // As Linux's cap_task_fix_setuid(LSM_SETID_FS).
        if (!creds.NoSetUIDFixup)
        {
            var root = creds.UserNamespace.MapToKUID(AuthPkg.RootUID);
            if (oldCreds.FilesystemKUID == root && kuid != root)
            {
                creds.EffectiveCaps &= ~AuthPkg.FilesystemCapabilities;
            }
            else if (oldCreds.FilesystemKUID != root && kuid == root)
            {
                creds.EffectiveCaps |= creds.PermittedCaps & AuthPkg.FilesystemCapabilities;
            }
        }
        CommitIDChange(oldCreds, creds);
        return oldFSUID;
    }

    /// <summary>Implements setfsgid(2); returns the previous filesystem GID (Go: SetFSGID).</summary>
    public GID SetFSGID(GID gid)
    {
        var oldCreds = Credentials();
        var oldFSGID = oldCreds.FilesystemKGID.In(oldCreds.UserNamespace).OrOverflow();
        var kgid = oldCreds.UserNamespace.MapToKGID(gid);
        if (!kgid.Ok() || kgid == oldCreds.FilesystemKGID)
        {
            return oldFSGID;
        }
        if (kgid != oldCreds.RealKGID && kgid != oldCreds.EffectiveKGID && kgid != oldCreds.SavedKGID &&
            !oldCreds.HasSelfCapability(new Capability(Linux.CAP_SETGID)))
        {
            return oldFSGID;
        }
        var creds = oldCreds.Fork();
        creds.FilesystemKGID = kgid;
        CommitIDChange(oldCreds, creds);
        return oldFSGID;
    }

    /// <summary>Implements setgid(2) (Go: SetGID). Runs on the task goroutine.</summary>
    public Errno SetGID(GID gid)
    {
        if (!gid.Ok())
        {
            return Errno.EINVAL;
        }
        var creds = Credentials();
        var kgid = creds.UserNamespace.MapToKGID(gid);
        if (!kgid.Ok())
        {
            return Errno.EINVAL;
        }
        if (creds.HasSelfCapability(new Capability(Linux.CAP_SETGID)))
        {
            SetKGIDsUnchecked(kgid, kgid, kgid);
            return Errno.NOERRNO;
        }
        if (kgid != creds.RealKGID && kgid != creds.SavedKGID)
        {
            return Errno.EPERM;
        }
        SetKGIDsUnchecked(creds.RealKGID, kgid, creds.SavedKGID);
        return Errno.NOERRNO;
    }

    /// <summary>Implements setregid(2) (Go: SetREGID). Runs on the task goroutine.</summary>
    public Errno SetREGID(GID r, GID e)
    {
        var creds = Credentials();
        var newR = creds.RealKGID;
        if (r.Ok())
        {
            newR = creds.UserNamespace.MapToKGID(r);
            if (!newR.Ok())
            {
                return Errno.EINVAL;
            }
        }
        var newE = creds.EffectiveKGID;
        if (e.Ok())
        {
            newE = creds.UserNamespace.MapToKGID(e);
            if (!newE.Ok())
            {
                return Errno.EINVAL;
            }
        }
        if (!creds.HasSelfCapability(new Capability(Linux.CAP_SETGID)))
        {
            if (newE != creds.RealKGID && newE != creds.EffectiveKGID && newE != creds.SavedKGID)
            {
                return Errno.EPERM;
            }
            if (newR != creds.RealKGID && newR != creds.EffectiveKGID)
            {
                return Errno.EPERM;
            }
        }
        var newS = creds.SavedKGID;
        if (r.Ok() || (e.Ok() && newE != creds.EffectiveKGID))
        {
            newS = newE;
        }
        SetKGIDsUnchecked(newR, newE, newS);
        return Errno.NOERRNO;
    }

    /// <summary>Implements setresgid(2) (Go: SetRESGID). Runs on the task goroutine.</summary>
    public Errno SetRESGID(GID r, GID e, GID s)
    {
        var creds = Credentials();
        var newR = creds.RealKGID;
        if (r.Ok())
        {
            var err = creds.UseGID(r, out newR);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        var newE = creds.EffectiveKGID;
        if (e.Ok())
        {
            var err = creds.UseGID(e, out newE);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        var newS = creds.SavedKGID;
        if (s.Ok())
        {
            var err = creds.UseGID(s, out newS);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        // See the matching no-op check in SetRESUID.
        if ((!r.Ok() || newR == creds.RealKGID) &&
            (!e.Ok() || (newE == creds.EffectiveKGID && newE == creds.FilesystemKGID)) &&
            (!s.Ok() || newS == creds.SavedKGID))
        {
            return Errno.NOERRNO;
        }
        SetKGIDsUnchecked(newR, newE, newS);
        return Errno.NOERRNO;
    }

    private void SetKGIDsUnchecked(KGID newR, KGID newE, KGID newS)
    {
        var oldCreds = Credentials();
        var creds = oldCreds.Fork();
        creds.RealKGID = newR;
        creds.EffectiveKGID = newE;
        creds.SavedKGID = newS;
        creds.FilesystemKGID = newE;
        CommitIDChange(oldCreds, creds);
    }

    /// <summary>Sets the supplementary groups, in the task's user namespace (Go: SetExtraGIDs).</summary>
    public Errno SetExtraGIDs(ReadOnlySpan<GID> gids)
    {
        lock (Mu)
        {
            var creds = Credentials();
            if (!creds.HasSelfCapability(new Capability(Linux.CAP_SETGID)))
            {
                return Errno.EPERM;
            }
            var kgids = new KGID[gids.Length];
            for (int i = 0; i < gids.Length; i++)
            {
                var kgid = creds.UserNamespace.MapToKGID(gids[i]);
                if (!kgid.Ok())
                {
                    return Errno.EINVAL;
                }
                kgids[i] = kgid;
            }
            creds = creds.Fork();
            creds.ExtraKGIDs = kgids;
            StoreCredentials(creds);
            return Errno.NOERRNO;
        }
    }

    /// <summary>Changes the permitted, inheritable, and effective sets (Go: SetCapabilitySets).</summary>
    public Errno SetCapabilitySets(CapabilitySet permitted, CapabilitySet inheritable, CapabilitySet effective)
    {
        // The permitted set limits the effective set.
        if ((effective & ~permitted).Value != 0)
        {
            return Errno.EPERM;
        }
        var creds = Credentials();
        // Weak capabilities that cannot be set are dropped silently.
        var mask = (s_weakCaps & creds.BoundingCaps) | (AuthPkg.AllCapabilities & ~s_weakCaps);
        permitted &= mask;
        inheritable &= mask;
        effective &= mask;
        if (!creds.HasSelfCapability(new Capability(Linux.CAP_SETPCAP)) && (inheritable & ~(creds.InheritableCaps | creds.PermittedCaps)).Value != 0)
        {
            return Errno.EPERM;
        }
        // A dropped permitted capability cannot come back.
        if ((permitted & ~creds.PermittedCaps).Value != 0)
        {
            return Errno.EPERM;
        }
        // Only bounding capabilities may join the inheritable set.
        if ((inheritable & ~(creds.InheritableCaps | creds.BoundingCaps)).Value != 0)
        {
            return Errno.EPERM;
        }
        creds = creds.Fork();
        creds.PermittedCaps = permitted;
        creds.InheritableCaps = inheritable;
        creds.EffectiveCaps = effective;
        creds.AmbientCaps &= permitted & inheritable;
        StoreCredentials(creds);
        return Errno.NOERRNO;
    }

    /// <summary>Drops cp from the bounding set (Go: DropBoundingCapability).</summary>
    public Errno DropBoundingCapability(Capability cp)
    {
        var creds = Credentials();
        if (!creds.HasSelfCapability(new Capability(Linux.CAP_SETPCAP)))
        {
            return Errno.EPERM;
        }
        creds = creds.Fork();
        creds.BoundingCaps &= ~CapabilitySet.Of(cp);
        StoreCredentials(creds);
        return Errno.NOERRNO;
    }

    /// <summary>Sets PR_SET_KEEPCAPS (Go: SetKeepCaps).</summary>
    public void SetKeepCaps(bool k)
    {
        lock (Mu)
        {
            var creds = Credentials().Fork();
            creds.KeepCaps = k;
            StoreCredentials(creds);
        }
    }

    /// <summary>Sets the securebits (Go: SetSecurebits).</summary>
    public Errno SetSecurebits(ulong arg2)
    {
        const ulong supported = Linux.SECBIT_KEEP_CAPS | Linux.SECBIT_NO_SETUID_FIXUP;
        if ((arg2 & ~supported) != 0)
        {
            return Errno.EPERM;
        }
        if (!HasSelfCapability(new Capability(Linux.CAP_SETPCAP)))
        {
            var c = Credentials();
            ulong oldSec = 0;
            if (c.KeepCaps)
            {
                oldSec |= Linux.SECBIT_KEEP_CAPS;
            }
            if (c.NoSetUIDFixup)
            {
                oldSec |= Linux.SECBIT_NO_SETUID_FIXUP;
            }
            // Linux returns EPERM for an unchanged value from unprivileged callers.
            ulong changed = oldSec ^ arg2;
            if (changed == 0 || (changed & PrivilegedSecureBits) != 0)
            {
                return Errno.EPERM;
            }
        }
        lock (Mu)
        {
            var creds = Credentials().Fork();
            creds.KeepCaps = (arg2 & Linux.SECBIT_KEEP_CAPS) != 0;
            creds.NoSetUIDFixup = (arg2 & Linux.SECBIT_NO_SETUID_FIXUP) != 0;
            StoreCredentials(creds);
        }
        return Errno.NOERRNO;
    }

    /// <summary>Whether cp is in the ambient set (Go: AmbientCapability).</summary>
    public Errno AmbientCapability(Capability cp, out bool set)
    {
        set = false;
        if (!cp.Ok())
        {
            return Errno.EINVAL;
        }
        set = (CapabilitySet.Of(cp) & Credentials().AmbientCaps).Value != 0;
        return Errno.NOERRNO;
    }

    /// <summary>Adds cp to the ambient set (Go: RaiseAmbientCapability).</summary>
    public Errno RaiseAmbientCapability(Capability cp)
    {
        if (!cp.Ok())
        {
            return Errno.EINVAL;
        }
        var creds = Credentials();
        var cs = CapabilitySet.Of(cp);
        // Only capabilities in both the permitted and inheritable sets may
        // become ambient (capabilities(7)).
        if ((cs & creds.PermittedCaps).Value == 0 || (cs & creds.InheritableCaps).Value == 0)
        {
            return Errno.EPERM;
        }
        creds = creds.Fork();
        creds.AmbientCaps |= cs;
        StoreCredentials(creds);
        return Errno.NOERRNO;
    }

    /// <summary>Removes cp from the ambient set (Go: LowerAmbientCapability).</summary>
    public Errno LowerAmbientCapability(Capability cp)
    {
        if (!cp.Ok())
        {
            return Errno.EINVAL;
        }
        var creds = Credentials().Fork();
        creds.AmbientCaps &= ~CapabilitySet.Of(cp);
        StoreCredentials(creds);
        return Errno.NOERRNO;
    }

    /// <summary>Clears the ambient set (Go: ClearAmbientCapabilities).</summary>
    public void ClearAmbientCapabilities()
    {
        var creds = Credentials().Fork();
        creds.AmbientCaps = default;
        StoreCredentials(creds);
    }
}
