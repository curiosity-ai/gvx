// Port of pkg/sentry/kernel/ipc: ns.go, object.go, and registry.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FileMode = Gvx.Abi.FileMode;
using Lock = System.Threading.Lock;

namespace Gvx.Sentry.Kernel.Ipc;

/// <summary>Context keys of pkg/sentry/kernel/ipc.</summary>
public enum ContextID
{
    /// <summary>The key for the IPC namespace of a task (Go CtxIPCNamespace).</summary>
    CtxIPCNamespace = 0,
}

/// <summary>
/// The fields every SysV IPC object shares (Go ipc.Object). Key and ID are
/// Go's ipc.Key and ipc.ID, both int32.
/// </summary>
public sealed partial class Object
{
    /// <summary>The user namespace that owns the IPC namespace of the object. Immutable.</summary>
    public UserNamespace UserNS;

    /// <summary>The kernel identifier, assigned at registration.</summary>
    public int ID;

    /// <summary>The user-provided key. IPC_RMID on a shared memory segment sets it to IPC_PRIVATE.</summary>
    public int Key;

    public KUID CreatorUID;
    public KGID CreatorGID;
    public KUID OwnerUID;
    public KGID OwnerGID;

    /// <summary>The access permissions.</summary>
    public FileMode Mode;

    /// <summary>Returns a new object owned by owner and created by creator (Go NewObject).</summary>
    public Object(UserNamespace un, int key, Credentials creator, Credentials owner, FileMode mode)
    {
        UserNS = un;
        Key = key;
        CreatorUID = creator.EffectiveKUID;
        CreatorGID = creator.EffectiveKGID;
        OwnerUID = owner.EffectiveKUID;
        OwnerGID = owner.EffectiveKGID;
        Mode = mode;
    }

    /// <summary>Whether creds owns or created the object, or has CAP_SYS_ADMIN over it.</summary>
    public bool CheckOwnership(Credentials creds)
    {
        if (OwnerUID == creds.EffectiveKUID || CreatorUID == creds.EffectiveKUID)
        {
            return true;
        }
        return creds.HasCapabilityIn(Linux.CAP_SYS_ADMIN, UserNS);
    }

    /// <summary>Whether creds may access the object with req.</summary>
    public bool CheckPermissions(Credentials creds, AccessTypes req)
    {
        ushort perms = (ushort)Mode.Permissions();
        if (OwnerUID == creds.EffectiveKUID)
        {
            perms >>= 6;
        }
        else if (creds.InGroup(OwnerGID))
        {
            perms >>= 3;
        }
        if (((ushort)req & perms) == (ushort)req)
        {
            return true;
        }
        return creds.HasCapabilityIn(Linux.CAP_IPC_OWNER, UserNS);
    }

    /// <summary>Applies IPC_SET: the owner and the low nine mode bits (Go Object.Set).</summary>
    public Errno Set(IContext ctx, in IPCPerm perm)
    {
        Credentials creds = AuthPkg.CredentialsFromContext(ctx);
        KUID uid = creds.UserNamespace.MapToKUID(new UID(perm.UID));
        KGID gid = creds.UserNamespace.MapToKGID(new GID(perm.GID));
        if (!uid.Ok() || !gid.Ok())
        {
            return Errno.EINVAL;
        }
        if (!CheckOwnership(creds))
        {
            return Errno.EPERM;
        }
        Mode = (FileMode)(perm.Mode & 0x1ff);
        OwnerUID = uid;
        OwnerGID = gid;
        return Errno.NOERRNO;
    }
}

/// <summary>A SysV IPC mechanism: a semaphore set, message queue, or shared memory segment (Go ipc.Mechanism).</summary>
public interface IMechanism
{
    /// <summary>Locks the mechanism.</summary>
    void Lock();

    /// <summary>Unlocks the mechanism.</summary>
    void Unlock();

    /// <summary>Returns the mechanism's object. Its mutable fields need the mechanism's lock.</summary>
    Object Object();

    /// <summary>Destroys the mechanism. The caller holds its lock.</summary>
    void Destroy();
}

/// <summary>The objects of one mechanism in one IPC namespace (Go ipc.Registry).</summary>
public sealed partial class Registry
{
    /// <summary>Protects the maps and ID allocation (Go Registry.Mu). Callers hold it across lookups and registration.</summary>
    public readonly Lock Mu = new();

    /// <summary>The user namespace that owns the IPC namespace. Immutable.</summary>
    public readonly UserNamespace UserNS;

    private readonly Dictionary<int, IMechanism> _objects = [];
    private readonly Dictionary<int, int> _keysToIDs = [];
    private int _lastIDUsed;

    /// <summary>Returns an empty registry.</summary>
    public Registry(UserNamespace userNS) => UserNS = userNS;

    /// <summary>
    /// Looks up key. Returns the mechanism, or null with NOERRNO when the
    /// caller should create one. The caller holds <see cref="Mu"/>.
    /// </summary>
    public Errno Find(IContext ctx, int key, FileMode mode, bool create, bool exclusive, out IMechanism? mech)
    {
        mech = null;
        if (_keysToIDs.TryGetValue(key, out int id))
        {
            IMechanism m = _objects[id];
            m.Lock();
            try
            {
                Object obj = m.Object();
                Credentials creds = AuthPkg.CredentialsFromContext(ctx);
                if (!obj.CheckPermissions(creds, (AccessTypes)(mode & Linux.ModeOtherAll)))
                {
                    return Errno.EACCES;
                }
                if (create && exclusive)
                {
                    return Errno.EEXIST;
                }
                mech = m;
                return Errno.NOERRNO;
            }
            finally
            {
                m.Unlock();
            }
        }
        return create ? Errno.NOERRNO : Errno.ENOENT;
    }

    /// <summary>Assigns m an ID and adds it. The caller holds <see cref="Mu"/>.</summary>
    public Errno Register(IMechanism m)
    {
        Errno err = NewID(out int id);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Object obj = m.Object();
        obj.ID = id;
        _objects[id] = m;
        _keysToIDs[obj.Key] = id;
        return Errno.NOERRNO;
    }

    private Errno NewID(out int id)
    {
        for (id = _lastIDUsed + 1; id != _lastIDUsed; id++)
        {
            if (id < 0)
            {
                id = 0;
                continue;
            }
            if (!_objects.ContainsKey(id))
            {
                _lastIDUsed = id;
                return Errno.NOERRNO;
            }
        }
        Log.Warningf($"ids exhausted, they may be leaking");
        id = 0;
        return Errno.ENOSPC;
    }

    /// <summary>Removes and destroys the mechanism with id if creds owns it. The caller holds <see cref="Mu"/>.</summary>
    public Errno Remove(int id, Credentials creds)
    {
        if (!_objects.TryGetValue(id, out IMechanism? mech))
        {
            return Errno.EINVAL;
        }
        mech.Lock();
        try
        {
            Object obj = mech.Object();
            if (!obj.CheckOwnership(creds))
            {
                return Errno.EPERM;
            }
            _objects.Remove(obj.ID);
            _keysToIDs.Remove(obj.Key);
            mech.Destroy();
            return Errno.NOERRNO;
        }
        finally
        {
            mech.Unlock();
        }
    }

    /// <summary>Calls f on every mechanism. The caller holds <see cref="Mu"/>.</summary>
    public void ForAllObjects(Action<IMechanism> f)
    {
        foreach (IMechanism o in _objects.Values)
        {
            f(o);
        }
    }

    /// <summary>Returns the mechanisms. The caller holds <see cref="Mu"/>.</summary>
    public Dictionary<int, IMechanism>.ValueCollection Objects => _objects.Values;

    /// <summary>Returns the mechanism with id, or null. The caller holds <see cref="Mu"/>.</summary>
    public IMechanism? FindByID(int id) => _objects.GetValueOrDefault(id);

    /// <summary>Removes the key association. The caller holds <see cref="Mu"/>.</summary>
    public void DissociateKey(int key) => _keysToIDs.Remove(key);

    /// <summary>Removes the ID association. The caller holds <see cref="Mu"/>.</summary>
    public void DissociateID(int id) => _objects.Remove(id);

    /// <summary>Returns the number of mechanisms. The caller holds <see cref="Mu"/>.</summary>
    public int ObjectCount() => _objects.Count;

    /// <summary>Returns the last allocated ID. The caller holds <see cref="Mu"/>.</summary>
    public int LastIDUsed() => _lastIDUsed;
}
