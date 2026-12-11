// Port of pkg/sentry/kernel/shm: shm.go, shm_refs.go, context.go, and
// rmid_xplat.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Vfs;
using AtomicInt32 = Gvx.AtomicBitops.Int32;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FileMode = Gvx.Abi.FileMode;
using IpcObject = Gvx.Sentry.Kernel.Ipc.Object;
using IpcRegistry = Gvx.Sentry.Kernel.Ipc.Registry;
using KtimePkg = Gvx.Sentry.Ktime.Ktime;
using KTime = Gvx.Sentry.Ktime.Time;
using Lock = System.Threading.Lock;
using MemoryKind = Gvx.Sentry.Usage.MemoryKind;

namespace Gvx.Sentry.Kernel.Shm;

/// <summary>Context keys of pkg/sentry/kernel/shm.</summary>
public enum ContextID
{
    /// <summary>The key for the device ID of the shm segments (Go CtxDeviceID), a uint.</summary>
    CtxDeviceID = 0,
}

/// <summary>The shared memory segments of one IPC namespace (Go shm.Registry).</summary>
public sealed partial class Registry
{
    private static readonly object s_devIDKey = ContextID.CtxDeviceID;

    private readonly UserNamespace _userNS;
    internal readonly IpcRegistry Reg;

    // Pages of all segments. Guarded by Reg.Mu.
    private ulong _totalPages;
    private AtomicInt32 _rmidForced;

    /// <summary>Returns an empty registry.</summary>
    public Registry(UserNamespace userNS)
    {
        _userNS = userNS;
        Reg = new IpcRegistry(userNS);
    }

    /// <summary>Returns the segment with id and takes a reference on it, or null.</summary>
    public Shm? FindByID(int id)
    {
        lock (Reg.Mu)
        {
            var s = (Shm?)Reg.FindByID(id);
            if (s is not null && s.TryIncRef())
            {
                return s;
            }
            return null;
        }
    }

    internal void DissociateKey(Shm s)
    {
        lock (Reg.Mu)
        {
            lock (s.Mu)
            {
                if (s.Obj.Key != Linux.IPC_PRIVATE)
                {
                    Reg.DissociateKey(s.Obj.Key);
                    s.Obj.Key = Linux.IPC_PRIVATE;
                }
            }
        }
    }

    /// <summary>
    /// Returns the segment for key, creating it if allowed (shmget). The
    /// caller owns a reference on the result.
    /// </summary>
    public Errno FindOrCreate(IContext ctx, int pid, int key, ulong size, FileMode mode, bool @private, bool create, bool exclusive, out Shm? shm)
    {
        shm = null;
        if ((create || @private) && (size < Linux.SHMMIN || size > Linux.SHMMAX))
        {
            return Errno.EINVAL;
        }
        lock (Reg.Mu)
        {
            if (Reg.ObjectCount() >= Linux.SHMMNI)
            {
                return Errno.ENOSPC;
            }
            if (!@private)
            {
                Errno err = Reg.Find(ctx, key, mode, create, exclusive, out Ipc.IMechanism? m);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (m is not null)
                {
                    var found = (Shm)m;
                    if (size > found.Size)
                    {
                        return Errno.EINVAL;
                    }
                    found.IncRef();
                    shm = found;
                    return Errno.NOERRNO;
                }
            }

            Addr aligned = new Addr(size).RoundUp(out bool ok);
            if (!ok)
            {
                return Errno.EINVAL;
            }
            ulong numPages = aligned.Value >> HostArch.PageShift;
            if (_totalPages + numPages > Linux.SHMALL)
            {
                return Errno.ENOSPC;
            }

            Errno nerr = NewShmLocked(ctx, pid, key, AuthPkg.CredentialsFromContext(ctx), mode, size, out Shm? s);
            if (nerr != Errno.NOERRNO)
            {
                return nerr;
            }
            s!.IncRef();
            shm = s;
            return Errno.NOERRNO;
        }
    }

    private Errno NewShmLocked(IContext ctx, int pid, int key, Credentials creator, FileMode mode, ulong size, out Shm? shm)
    {
        shm = null;
        MemoryFile mf = MemoryFile.MemoryFileFromContext(ctx) ??
            throw new InvalidOperationException($"context.Context {ctx.GetType().Name} lacks non-nil value for key pgalloc.contextID");
        if (ctx.Value(s_devIDKey) is not uint devID)
        {
            throw new InvalidOperationException($"context.Context {ctx.GetType().Name} lacks value for key shm.contextID");
        }

        ulong effectiveSize = new Addr(size).MustRoundUp().Value;
        Errno err = mf.Allocate(effectiveSize, new AllocOpts { Kind = MemoryKind.Anonymous, MemCgID = MemoryFile.MemoryCgroupIDFromContext(ctx) }, out FileRange fr);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        var s = new Shm(mf, this, devID, size, effectiveSize, fr, new IpcObject(Reg.UserNS, key, creator, creator, mode), pid, KtimePkg.NowFromContext(ctx));
        err = Reg.Register(s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        _totalPages += effectiveSize >> HostArch.PageShift;
        shm = s;
        return Errno.NOERRNO;
    }

    /// <summary>Returns the limits for IPC_INFO.</summary>
    public ShmParams IPCInfo() => new()
    {
        ShmMax = Linux.SHMMAX,
        ShmMin = Linux.SHMMIN,
        ShmMni = Linux.SHMMNI,
        ShmSeg = Linux.SHMSEG,
        ShmAll = Linux.SHMALL,
    };

    /// <summary>Returns the usage for SHM_INFO.</summary>
    public ShmInfo ShmInfo()
    {
        lock (Reg.Mu)
        {
            return new ShmInfo
            {
                UsedIDs = Reg.LastIDUsed(),
                ShmTot = _totalPages,
                ShmRss = _totalPages,
                ShmSwp = 0,
            };
        }
    }

    internal void Remove(Shm s)
    {
        lock (Reg.Mu)
        {
            lock (s.Mu)
            {
                if (s.Obj.Key != Linux.IPC_PRIVATE)
                {
                    throw new InvalidOperationException($"Attempted to remove {s.DebugLocked()} from the registry whose key is still associated");
                }
                Reg.DissociateID(s.Obj.ID);
                _totalPages -= s.EffectiveSize() >> HostArch.PageShift;
            }
        }
    }

    /// <summary>Drops the registry's reference on every segment not already marked for destruction.</summary>
    public void Release(IContext ctx)
    {
        var toRelease = new List<Shm>();
        lock (Reg.Mu)
        {
            foreach (Ipc.IMechanism o in Reg.Objects)
            {
                var s = (Shm)o;
                lock (s.Mu)
                {
                    if (!s.PendingDestruction)
                    {
                        toRelease.Add(s);
                    }
                }
            }
        }
        foreach (Shm s in toRelease)
        {
            DissociateKey(s);
            s.DecRef(ctx);
        }
    }

    /// <summary>The IPC_RMID-forced setting (Go RmidForced).</summary>
    public int RmidForced() => _rmidForced.Load();

    /// <summary>Sets the IPC_RMID-forced setting.</summary>
    public void SetRmidForced(int v) => _rmidForced.Store(v);
}

/// <summary>Options of shmat (Go shm.AttachOpts).</summary>
public record struct AttachOpts(bool Execute, bool Readonly, bool Remap);

/// <summary>A SysV shared memory segment (Go shm.Shm).</summary>
public sealed partial class Shm : Ipc.IMechanism, IMappable, IMappingIdentity, ICheckedObject
{
    private AtomicRefCount _refs;
    private readonly MemoryFile _mf;
    private readonly Registry _registry;
    private readonly uint _devID;

    /// <summary>The requested size in bytes.</summary>
    internal readonly ulong Size;
    private readonly ulong _effectiveSize;
    private readonly FileRange _fr;

    internal readonly Lock Mu = new();
    internal readonly IpcObject Obj;
    private KTime _attachTime;
    private KTime _detachTime;
    private KTime _changeTime;
    private readonly int _creatorPID;
    private int _lastAttachDetachPID;
    internal bool PendingDestruction;

    internal Shm(MemoryFile mf, Registry registry, uint devID, ulong size, ulong effectiveSize, FileRange fr, IpcObject obj, int creatorPID, KTime changeTime)
    {
        _mf = mf;
        _registry = registry;
        _devID = devID;
        Size = size;
        _effectiveSize = effectiveSize;
        _fr = fr;
        Obj = obj;
        _creatorPID = creatorPID;
        _changeTime = changeTime;
        _refs.InitRefs(this);
    }

    /// <summary>The segment's ID.</summary>
    public int ID() => Obj.ID;

    /// <inheritdoc/>
    public IpcObject Object() => Obj;

    /// <inheritdoc/>
    public void Destroy()
    {
        // Segments are destroyed when their last reference is dropped.
    }

    /// <inheritdoc/>
    public void Lock() => Mu.Enter();

    /// <inheritdoc/>
    public void Unlock() => Mu.Exit();

    internal string DebugLocked() =>
        $"Shm{{id: {Obj.ID}, key: {Obj.Key}, size: {Size} bytes, refs: {ReadRefs()}, destroyed: {(PendingDestruction ? "true" : "false")}}}";

    /// <summary>The reference count.</summary>
    public long ReadRefs() => _refs.ReadRefs();

    /// <inheritdoc/>
    public void IncRef() => _refs.IncRef(this, logging: true);

    /// <summary>Takes a reference if one is still held.</summary>
    public bool TryIncRef() => _refs.TryIncRef(this, logging: true);

    /// <inheritdoc/>
    public void DecRef(IContext ctx)
    {
        if (_refs.DecRef(this, logging: true))
        {
            _mf.DecRef(_fr);
            _registry.Remove(this);
        }
    }

    /// <inheritdoc/>
    public string RefType() => "shm.Shm";

    /// <inheritdoc/>
    public string LeakMessage() => AtomicRefCount.LeakMessage(this, ReadRefs());

    /// <inheritdoc/>
    public bool LogRefs() => true;

    /// <inheritdoc/>
    public string MappedName(IContext ctx)
    {
        lock (Mu)
        {
            // Go's %08d counts the sign in the width.
            long k = Obj.Key;
            return k < 0 ? $"SYSV-{(-k).ToString(System.Globalization.CultureInfo.InvariantCulture).PadLeft(7, '0')}" : $"SYSV{k:D8}";
        }
    }

    /// <inheritdoc/>
    public ulong DeviceID() => _devID;

    /// <inheritdoc/>
    public ulong InodeID() => (ulong)(long)Obj.ID;

    /// <inheritdoc/>
    public Errno Msync(IContext ctx, MappableRange mr) => Errno.NOERRNO;

    /// <inheritdoc/>
    public Errno AddMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        lock (Mu)
        {
            _attachTime = KtimePkg.NowFromContext(ctx);
            if (AuthPkg.ThreadGroupIDFromContext(ctx, out int pid))
            {
                _lastAttachDetachPID = pid;
            }
            else
            {
                Log.Warningf($"Adding mapping to {DebugLocked()} but couldn't get the current pid; not updating the last attach pid");
            }
            return Errno.NOERRNO;
        }
    }

    /// <inheritdoc/>
    public void RemoveMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        lock (Mu)
        {
            if (KtimePkg.RealtimeClockFromContext(ctx) is { } clock)
            {
                _detachTime = clock.Now();
            }
            if (AuthPkg.ThreadGroupIDFromContext(ctx, out int pid))
            {
                _lastAttachDetachPID = pid;
            }
            else
            {
                Log.Debugf($"Couldn't obtain pid when removing mapping to {DebugLocked()}, not updating the last detach pid.");
            }
        }
    }

    /// <inheritdoc/>
    public Errno CopyMapping(IContext ctx, IMappingSpace ms, AddrRange srcAR, AddrRange dstAR, ulong offset, bool writable) => Errno.NOERRNO;

    /// <inheritdoc/>
    public Errno Translate(IContext ctx, MappableRange required, MappableRange optional, AccessType at, out Translation[] ts, out bool busError)
    {
        Errno err = Errno.NOERRNO;
        busError = false;
        if (required.End > _fr.Length())
        {
            err = Errno.EFAULT;
            busError = true;
        }
        MappableRange source = optional.Intersect(new MappableRange(0, _fr.Length()));
        if (source.Length() != 0)
        {
            ts = [new Translation(source, _mf, _fr.Start + source.Start, AccessType.AnyAccess)];
            return err;
        }
        ts = [];
        return err;
    }

    /// <inheritdoc/>
    public bool MayUseHugepages() => false;

    /// <inheritdoc/>
    public Errno InvalidateUnsavable(IContext ctx) => Errno.NOERRNO;

    /// <summary>Checks permissions and returns mmap options for shmat.</summary>
    public Errno ConfigureAttach(IContext ctx, Addr addr, AttachOpts opts, out MMapOpts? mopts)
    {
        lock (Mu)
        {
            mopts = null;
            if (PendingDestruction && ReadRefs() == 0)
            {
                return Errno.EIDRM;
            }
            Credentials creds = AuthPkg.CredentialsFromContext(ctx);
            AccessTypes ats = AccessTypes.MayRead;
            if (!opts.Readonly)
            {
                ats |= AccessTypes.MayWrite;
            }
            if (opts.Execute)
            {
                ats |= AccessTypes.MayExec;
            }
            if (!Obj.CheckPermissions(creds, ats))
            {
                return Errno.EACCES;
            }
            AccessType maxPerms = AccessType.AnyAccess;
            if (opts.Readonly)
            {
                maxPerms = maxPerms with { Write = false };
            }
            mopts = new MMapOpts
            {
                Length = Size,
                Offset = 0,
                Addr = addr,
                Fixed = opts.Remap,
                Perms = new AccessType(true, !opts.Readonly, opts.Execute),
                MaxPerms = maxPerms,
                Mappable = this,
                MappingIdentity = this,
            };
            return Errno.NOERRNO;
        }
    }

    /// <summary>The page-aligned size.</summary>
    public ulong EffectiveSize() => _effectiveSize;

    /// <summary>Returns IPC_STAT data.</summary>
    public Errno IPCStat(IContext ctx, out ShmidDS ds)
    {
        lock (Mu)
        {
            ds = default;
            Credentials creds = AuthPkg.CredentialsFromContext(ctx);
            if (!Obj.CheckPermissions(creds, AccessTypes.MayRead))
            {
                return Errno.EACCES;
            }
            ushort mode = 0;
            if (PendingDestruction)
            {
                mode |= Linux.SHM_DEST;
            }
            ulong nattach = (ulong)ReadRefs() - 1;
            if (!PendingDestruction)
            {
                nattach--;
            }
            ds.ShmPerm = new IPCPerm
            {
                Key = (uint)Obj.Key,
                UID = creds.UserNamespace.MapFromKUID(Obj.OwnerUID).Value,
                GID = creds.UserNamespace.MapFromKGID(Obj.OwnerGID).Value,
                CUID = creds.UserNamespace.MapFromKUID(Obj.CreatorUID).Value,
                CGID = creds.UserNamespace.MapFromKGID(Obj.CreatorGID).Value,
                Mode = (ushort)(mode | (ushort)Obj.Mode),
                Seq = 0,
            };
            ds.ShmSegsz = Size;
            ds.ShmAtime = _attachTime.TimeT();
            ds.ShmDtime = _detachTime.TimeT();
            ds.ShmCtime = _changeTime.TimeT();
            ds.ShmCpid = _creatorPID;
            ds.ShmLpid = _lastAttachDetachPID;
            ds.ShmNattach = nattach;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Applies IPC_SET.</summary>
    public Errno Set(IContext ctx, in ShmidDS ds)
    {
        lock (Mu)
        {
            Errno err = Obj.Set(ctx, ds.ShmPerm);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            _changeTime = KtimePkg.NowFromContext(ctx);
            return Errno.NOERRNO;
        }
    }

    /// <summary>Marks the segment for destruction (IPC_RMID) and drops the registry's reference.</summary>
    public Errno MarkDestroyed(IContext ctx)
    {
        Credentials creds = AuthPkg.CredentialsFromContext(ctx);
        lock (Mu)
        {
            if (!Obj.CheckOwnership(creds))
            {
                return Errno.EPERM;
            }
            if (PendingDestruction)
            {
                return Errno.NOERRNO;
            }
            PendingDestruction = true;
        }
        _registry.DissociateKey(this);
        DecRef(ctx);
        return Errno.NOERRNO;
    }
}
