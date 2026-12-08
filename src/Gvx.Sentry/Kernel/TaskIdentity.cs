// Port of the credential setters of pkg/sentry/kernel/task_identity.go,
// Credentials.UseUID and UseGID of kernel/auth/credentials.go, and the
// scheduling setters of task_sched.go (SetCPUMask, IO priority, policy).
// Landlock domains are not ported.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Kernel.Sched;
using Gvx.Sentry.Mm;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using DumpabilityKind = Gvx.Sentry.Mm.Dumpability;

namespace Gvx.Sentry.Kernel;

public sealed partial class Task
{
    private static readonly Capability CapSetUID = new(Linux.CAP_SETUID);
    private static readonly Capability CapSetGID = new(Linux.CAP_SETGID);
    private static readonly Capability CapSetPCap = new(Linux.CAP_SETPCAP);
    private static readonly CapabilitySet WeakCaps = CapabilitySet.Of(new Capability(Linux.CAP_NET_RAW));

    /// <summary>The secure bits only CAP_SETPCAP may change (Go: PrivilegedSecureBits).</summary>
    public const ulong PrivilegedSecureBits = Linux.SECBIT_KEEP_CAPS | Linux.SECBIT_NO_SETUID_FIXUP;

    private int _ioprio;
    private uint _scheduler;

    private static Errno UseUID(Credentials c, UID uid, out KUID kuid)
    {
        kuid = c.UserNamespace.MapToKUID(uid);
        if (!kuid.Ok())
        {
            kuid = new KUID(AuthPkg.NoID);
            return Errno.EINVAL;
        }
        if (c.HasSelfCapability(CapSetUID) || kuid == c.RealKUID || kuid == c.EffectiveKUID || kuid == c.SavedKUID)
        {
            return Errno.NOERRNO;
        }
        kuid = new KUID(AuthPkg.NoID);
        return Errno.EPERM;
    }

    private static Errno UseGID(Credentials c, GID gid, out KGID kgid)
    {
        kgid = c.UserNamespace.MapToKGID(gid);
        if (!kgid.Ok())
        {
            kgid = new KGID(AuthPkg.NoID);
            return Errno.EINVAL;
        }
        if (c.HasSelfCapability(CapSetGID) || kgid == c.RealKGID || kgid == c.EffectiveKGID || kgid == c.SavedKGID)
        {
            return Errno.NOERRNO;
        }
        kgid = new KGID(AuthPkg.NoID);
        return Errno.EPERM;
    }

    /// <summary>setuid(2) (Go: SetUID).</summary>
    public Errno SetUID(UID uid)
    {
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
        if (creds.HasSelfCapability(CapSetUID))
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

    /// <summary>setreuid(2) (Go: SetREUID).</summary>
    public Errno SetREUID(UID r, UID e)
    {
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
        if (!creds.HasSelfCapability(CapSetUID))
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
        var newS = creds.SavedKUID;
        if (r.Ok() || (e.Ok() && newE != creds.EffectiveKUID))
        {
            newS = newE;
        }
        SetKUIDsUnchecked(newR, newE, newS);
        return Errno.NOERRNO;
    }

    /// <summary>setresuid(2) (Go: SetRESUID).</summary>
    public Errno SetRESUID(UID r, UID e, UID s)
    {
        var creds = Credentials();
        var newR = creds.RealKUID;
        if (r.Ok())
        {
            var err = UseUID(creds, r, out newR);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        var newE = creds.EffectiveKUID;
        if (e.Ok())
        {
            var err = UseUID(creds, e, out newE);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        var newS = creds.SavedKUID;
        if (s.Ok())
        {
            var err = UseUID(creds, s, out newS);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        if ((!r.Ok() || newR == creds.RealKUID) &&
            (!e.Ok() || (newE == creds.EffectiveKUID && newE == creds.FilesystemKUID)) &&
            (!s.Ok() || newS == creds.SavedKUID))
        {
            return Errno.NOERRNO;
        }
        SetKUIDsUnchecked(newR, newE, newS);
        return Errno.NOERRNO;
    }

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
            if ((oldR == root || oldE == root || oldS == root) && newR != root && newE != root && newS != root)
            {
                creds.AmbientCaps = default;
                if (!creds.KeepCaps)
                {
                    creds.PermittedCaps = default;
                    creds.EffectiveCaps = default;
                }
            }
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

    private void CommitIDChange(Credentials oldCreds, Credentials creds)
    {
        if (oldCreds.EffectiveKUID != creds.EffectiveKUID ||
            oldCreds.EffectiveKGID != creds.EffectiveKGID ||
            oldCreds.FilesystemKUID != creds.FilesystemKUID ||
            oldCreds.FilesystemKGID != creds.FilesystemKGID)
        {
            MemoryManager()!.SetDumpability(DumpabilityKind.NotDumpable);
            SetParentDeathSignal(new Signal(0));
        }
        Volatile.Write(ref _creds, creds);
    }

    /// <summary>setfsuid(2); returns the old filesystem UID (Go: SetFSUID).</summary>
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
            !oldCreds.HasSelfCapability(CapSetUID))
        {
            return oldFSUID;
        }
        var creds = oldCreds.Fork();
        creds.FilesystemKUID = kuid;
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

    /// <summary>setfsgid(2); returns the old filesystem GID (Go: SetFSGID).</summary>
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
            !oldCreds.HasSelfCapability(CapSetGID))
        {
            return oldFSGID;
        }
        var creds = oldCreds.Fork();
        creds.FilesystemKGID = kgid;
        CommitIDChange(oldCreds, creds);
        return oldFSGID;
    }

    /// <summary>setgid(2) (Go: SetGID).</summary>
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
        if (creds.HasSelfCapability(CapSetGID))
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

    /// <summary>setregid(2) (Go: SetREGID).</summary>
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
        if (!creds.HasSelfCapability(CapSetGID))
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

    /// <summary>setresgid(2) (Go: SetRESGID).</summary>
    public Errno SetRESGID(GID r, GID e, GID s)
    {
        var creds = Credentials();
        var newR = creds.RealKGID;
        if (r.Ok())
        {
            var err = UseGID(creds, r, out newR);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        var newE = creds.EffectiveKGID;
        if (e.Ok())
        {
            var err = UseGID(creds, e, out newE);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        var newS = creds.SavedKGID;
        if (s.Ok())
        {
            var err = UseGID(creds, s, out newS);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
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

    /// <summary>setgroups(2) (Go: SetExtraGIDs).</summary>
    public Errno SetExtraGIDs(ReadOnlySpan<GID> gids)
    {
        lock (Mu)
        {
            var creds = Credentials();
            if (!creds.HasSelfCapability(CapSetGID))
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
            Volatile.Write(ref _creds, creds);
            return Errno.NOERRNO;
        }
    }

    /// <summary>capset(2) (Go: SetCapabilitySets).</summary>
    public Errno SetCapabilitySets(CapabilitySet permitted, CapabilitySet inheritable, CapabilitySet effective)
    {
        if ((effective & ~permitted).Value != 0)
        {
            return Errno.EPERM;
        }
        var creds = Credentials();
        var mask = (WeakCaps & creds.BoundingCaps) | (AuthPkg.AllCapabilities & ~WeakCaps);
        permitted &= mask;
        inheritable &= mask;
        effective &= mask;
        if (!creds.HasSelfCapability(CapSetPCap) && (inheritable & ~(creds.InheritableCaps | creds.PermittedCaps)).Value != 0)
        {
            return Errno.EPERM;
        }
        if ((permitted & ~creds.PermittedCaps).Value != 0)
        {
            return Errno.EPERM;
        }
        if ((inheritable & ~(creds.InheritableCaps | creds.BoundingCaps)).Value != 0)
        {
            return Errno.EPERM;
        }
        creds = creds.Fork();
        creds.PermittedCaps = permitted;
        creds.InheritableCaps = inheritable;
        creds.EffectiveCaps = effective;
        creds.AmbientCaps &= permitted & inheritable;
        Volatile.Write(ref _creds, creds);
        return Errno.NOERRNO;
    }

    /// <summary>PR_CAPBSET_DROP (Go: DropBoundingCapability).</summary>
    public Errno DropBoundingCapability(Capability cp)
    {
        var creds = Credentials();
        if (!creds.HasSelfCapability(CapSetPCap))
        {
            return Errno.EPERM;
        }
        creds = creds.Fork();
        creds.BoundingCaps &= ~CapabilitySet.Of(cp);
        Volatile.Write(ref _creds, creds);
        return Errno.NOERRNO;
    }

    /// <summary>PR_SET_KEEPCAPS (Go: SetKeepCaps).</summary>
    public void SetKeepCaps(bool k)
    {
        lock (Mu)
        {
            var creds = Credentials().Fork();
            creds.KeepCaps = k;
            Volatile.Write(ref _creds, creds);
        }
    }

    /// <summary>PR_SET_SECUREBITS (Go: SetSecurebits).</summary>
    public Errno SetSecurebits(ulong arg2)
    {
        const ulong supported = Linux.SECBIT_KEEP_CAPS | Linux.SECBIT_NO_SETUID_FIXUP;
        if ((arg2 & ~supported) != 0)
        {
            return Errno.EPERM;
        }
        if (!HasSelfCapability(CapSetPCap))
        {
            var creds = Credentials();
            ulong oldSec = 0;
            if (creds.KeepCaps)
            {
                oldSec |= Linux.SECBIT_KEEP_CAPS;
            }
            if (creds.NoSetUIDFixup)
            {
                oldSec |= Linux.SECBIT_NO_SETUID_FIXUP;
            }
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
            Volatile.Write(ref _creds, creds);
        }
        return Errno.NOERRNO;
    }

    /// <summary>PR_CAP_AMBIENT_IS_SET (Go: AmbientCapability).</summary>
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

    /// <summary>PR_CAP_AMBIENT_RAISE (Go: RaiseAmbientCapability).</summary>
    public Errno RaiseAmbientCapability(Capability cp)
    {
        if (!cp.Ok())
        {
            return Errno.EINVAL;
        }
        var creds = Credentials();
        var cs = CapabilitySet.Of(cp);
        if ((cs & creds.PermittedCaps).Value == 0 || (cs & creds.InheritableCaps).Value == 0)
        {
            return Errno.EPERM;
        }
        creds = creds.Fork();
        creds.AmbientCaps |= cs;
        Volatile.Write(ref _creds, creds);
        return Errno.NOERRNO;
    }

    /// <summary>PR_CAP_AMBIENT_LOWER (Go: LowerAmbientCapability).</summary>
    public Errno LowerAmbientCapability(Capability cp)
    {
        if (!cp.Ok())
        {
            return Errno.EINVAL;
        }
        var creds = Credentials().Fork();
        creds.AmbientCaps &= ~CapabilitySet.Of(cp);
        Volatile.Write(ref _creds, creds);
        return Errno.NOERRNO;
    }

    /// <summary>PR_CAP_AMBIENT_CLEAR_ALL (Go: ClearAmbientCapabilities).</summary>
    public void ClearAmbientCapabilities()
    {
        var creds = Credentials().Fork();
        creds.AmbientCaps = default;
        Volatile.Write(ref _creds, creds);
    }

    // task_sched.go.

    /// <summary>Sets the allowed CPU mask (Go: SetCPUMask).</summary>
    public Errno SetCPUMask(CPUSet mask)
    {
        if (mask.SizeBytes != CPUSet.Size(K.ApplicationCores()))
        {
            throw new InvalidOperationException($"Invalid CPUSet (expected {CPUSet.Size(K.ApplicationCores())} bytes)");
        }
        mask.ClearAbove(K.ApplicationCores());
        if (mask.NumCPUs() == 0)
        {
            return Errno.EINVAL;
        }
        if (K.Platform.HasCPUNumbers())
        {
            return Errno.NOERRNO;
        }
        var rootTID = Tg.Pidns.Owner.Root.IDOfTask(this);
        lock (Mu)
        {
            _allowedCPUMask = mask;
            _cpu.Store(AssignCPU(mask, rootTID));
        }
        return Errno.NOERRNO;
    }

    /// <summary>Sets the I/O priority (Go: SetIOPrio).</summary>
    public void SetIOPrio(int ioprio)
    {
        lock (Mu)
        {
            _ioprio = ioprio;
        }
    }

    /// <summary>The I/O priority (Go: GetIOPrio).</summary>
    public int GetIOPrio()
    {
        lock (Mu)
        {
            return _ioprio;
        }
    }

    /// <summary>Sets the scheduling policy (Go: SetScheduler).</summary>
    public void SetScheduler(uint scheduler)
    {
        lock (Mu)
        {
            _scheduler = scheduler;
        }
    }

    /// <summary>The scheduling policy (Go: GetScheduler).</summary>
    public uint GetScheduler()
    {
        lock (Mu)
        {
            return _scheduler;
        }
    }
}
