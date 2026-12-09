// The load side of pkg/sentry/vfs's stateify code (vfs_state_autogen.go and
// the load* and afterLoad methods of save_restore.go and lock.go): the
// state model to live objects.

using Gvx.Errors;
using Gvx.Sentry.StateModel;
using Gvx.State;
using L = Gvx.Sentry.StateModel.ModelLoader;
using M = Gvx.Sentry.StateModel.Sentry.Vfs;
using UserNamespace = Gvx.Sentry.Kernel.Auth.UserNamespace;

namespace Gvx.Sentry.Vfs;

public sealed partial class VirtualFilesystem
{
    /// <summary>Fills this VirtualFilesystem from m, which the kernel's model holds inline.</summary>
    internal void FromModel(ModelLoader l, M.VirtualFilesystem m)
    {
        if (m.mounts.Array is null)
        {
            // vfs.Init was never called.
            return;
        }
        _initialized = true;
        // Go: loadMounts, once every mount's key is loaded.
        M.Mount?[] mounts = m.mounts.Span.ToArray();
        l.Late(() =>
        {
            foreach (M.Mount? mm in mounts)
            {
                Mounts.Insert(Mount.Load(l, mm)!);
            }
        });
        if (m.mountpoints is not null)
        {
            foreach ((M.Dentry d, Dictionary<M.Mount, GoEmpty>? set) in m.mountpoints)
            {
                Dictionary<M.Mount, GoEmpty>? s = set;
                l.Late(() => _mountpoints[Dentry.Load(l, d)!] = L.Set(s, x => Mount.Load(l, x)!) ?? new(ReferenceEqualityComparer.Instance));
            }
        }
        Interlocked.Exchange(ref LastMountID, (long)m.lastMountID.value);
        Interlocked.Exchange(ref LastMountNamespaceID, (long)m.lastMountNamespaceID.value);
        Volatile.Write(ref MountMax, m.MountMax.value);
        Interlocked.Exchange(ref _numFiles, m.numFiles.value);
        _anonMount = Mount.Load(l, m.anonMount)!;
        if (m.devices is not null)
        {
            foreach ((M.DevTuple k, M.RegisteredDevice? v) in m.devices)
            {
                _devices[new DevTuple((DeviceKind)k.kind, k.major, k.minor)] = RegisteredDevice.Load(l, v)!;
            }
        }
        if (m.dynCharDevMajorUsed is not null)
        {
            foreach (uint major in m.dynCharDevMajorUsed.Keys)
            {
                _dynCharDevMajorUsed.Add(major);
            }
        }
        if (m.dynCharDevMajorShared is not null)
        {
            foreach ((uint k, uint v) in m.dynCharDevMajorShared)
            {
                _dynCharDevMajorShared[(SharedDynamicCharDevMajorKey)k] = v;
            }
        }
        _anonBlockDevMinorNext = m.anonBlockDevMinorNext;
        if (m.anonBlockDevMinor is not null)
        {
            foreach (uint minor in m.anonBlockDevMinor.Keys)
            {
                _anonBlockDevMinor.Add(minor);
            }
        }
        if (m.fsTypes is not null)
        {
            foreach ((ByteString k, M.RegisteredFilesystemType? v) in m.fsTypes)
            {
                _fsTypes[L.Str(k)] = RegisteredFilesystemType.Load(l, v)!;
            }
        }
        if (m.filesystems is not null)
        {
            foreach (M.Filesystem f in m.filesystems.Keys)
            {
                M.Filesystem fm = f;
                l.Late(() => Filesystems[Filesystem.Load(l, fm)!] = 0);
            }
        }
        _groupIDBitmap = Bitmap.FromState(m.groupIDBitmap.numOnes, m.groupIDBitmap.bitBlock.Array ?? [], m.groupIDBitmap.bitBlock.Length);
        if (m.mountPromises is { Count: > 0 })
        {
            throw new StateException("mount promises are not restored by the port");
        }
        if (m.toDecRef is { Count: > 0 })
        {
            throw new StateException("deferred reference drops are not restored by the port");
        }
        Volatile.Write(ref RenameStateField, m.renameState.value);
    }

    /// <summary>
    /// Completes the restore of every filesystem that needs it (Go:
    /// CompleteRestore).
    /// </summary>
    public Errno CompleteRestore(IContext ctx)
    {
        foreach (Filesystem fs in GetFilesystems())
        {
            try
            {
                if (fs.Impl() is IFilesystemImplSaveRestoreExtension ext)
                {
                    Errno err = ext.CompleteRestore(ctx);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                }
            }
            finally
            {
                fs.DecRef(ctx);
            }
        }
        return Errno.NOERRNO;
    }
}

public sealed partial class VirtualFilesystem
{
    /// <summary>
    /// Lets every filesystem that needs it resume after a save (Go:
    /// BeforeResume, pkg/sentry/vfs/save_restore.go).
    /// </summary>
    public void BeforeResume(IContext ctx)
    {
        foreach (Filesystem fs in GetFilesystems())
        {
            try
            {
                if (fs.Impl() is IFilesystemImplBeforeResume ext)
                {
                    ext.BeforeResume(ctx);
                }
            }
            finally
            {
                fs.DecRef(ctx);
            }
        }
    }
}

/// <summary>A filesystem implementation that resumes after a save (Go: FilesystemImplSaveRestoreExtension.BeforeResume).</summary>
public interface IFilesystemImplBeforeResume
{
    /// <summary>Runs before the kernel resumes after a save (Go: BeforeResume).</summary>
    void BeforeResume(IContext ctx);
}

/// <summary>A filesystem implementation that prepares for a save (Go: FilesystemImplSaveRestoreExtension.PrepareSave).</summary>
public interface IFilesystemImplPrepareSave
{
    /// <summary>Prepares the filesystem for a save (Go: PrepareSave).</summary>
    void PrepareSave(IContext ctx);
}

/// <summary>The restore side of Go's vfs.FilesystemImplSaveRestoreExtension.</summary>
public interface IFilesystemImplSaveRestoreExtension
{
    /// <summary>Completes the restore of the filesystem (Go: CompleteRestore).</summary>
    Errno CompleteRestore(IContext ctx);
}

internal sealed partial class RegisteredDevice
{
    internal static RegisteredDevice? Load(ModelLoader l, M.RegisteredDevice? m) =>
        l.Obj(m, m => new RegisteredDevice((IDevice)ModelLoad.Iface(l, m.dev)!, new RegisterDeviceOptions
        {
            GroupName = L.Str(m.opts.GroupName),
            Pathname = L.Str(m.opts.Pathname),
            FilePerms = m.opts.FilePerms,
        }), static (_, _) => { });
}

internal sealed partial class RegisteredFilesystemType
{
    internal static RegisteredFilesystemType? Load(ModelLoader l, M.RegisteredFilesystemType? m) =>
        l.Obj(m, m => new RegisteredFilesystemType((IFilesystemType)ModelLoad.Iface(l, m.fsType)!, new RegisterFilesystemTypeOptions
        {
            AllowUserMount = m.opts.AllowUserMount,
            AllowUserList = m.opts.AllowUserList,
            RequiresDevice = m.opts.RequiresDevice,
        }), static (_, _) => { });
}

public sealed partial class Mount
{
    private Mount(ModelLoader l, M.Mount m)
    {
        Vfs = null!;
        Fs = null!;
        ID = m.ID;
        Internal = m.@internal;
        LandlockUnnameable = m.landlockUnnameable;
        SharedNext = this;
        SharedPrev = this;
        l.Add(m.sharedEntry, this);
    }

    internal static Mount? Load(ModelLoader l, M.Mount? m) => l.Obj(m, m => new Mount(l, m), (mnt, m) => mnt.Fill(l, m));

    private void Fill(ModelLoader l, M.Mount m)
    {
        Vfs = l.Inline<VirtualFilesystem>(m.vfs!);
        Fs = Gvx.Sentry.Vfs.Filesystem.Load(l, m.fs)!;
        RootDentry = Dentry.Load(l, m.root);
        Flags = new MountFlags { NoExec = m.flags.NoExec, NoATime = m.flags.NoATime, NoDev = m.flags.NoDev, NoSUID = m.flags.NoSUID };
        // Go: loadKey.
        SetKey(new VirtualDentry(Load(l, m.key.mount), Dentry.Load(l, m.key.dentry)));
        Ns = MountNamespace.Load(l, m.ns);
        RefCount = m.refs.value;
        Children = L.Set(m.children, c => Load(l, c)!);
        IsShared = m.isShared;
        M.MountEntry? next = m.sharedEntry.next, prev = m.sharedEntry.prev;
        l.Late(() =>
        {
            if (next is not null)
            {
                SharedNext = Load(l, next.container)!;
            }
            if (prev is not null)
            {
                SharedPrev = Load(l, prev.container)!;
            }
        });
        if (m.followerList.head is not null || m.followerEntry.next is not null || m.followerEntry.prev is not null)
        {
            throw new StateException("mount follower lists are not restored by the port");
        }
        Leader = Load(l, m.leader);
        GroupID = m.groupID;
        Umounted = m.umounted;
        Locked = m.locked;
        LockedFlags = new MountLockFlags { ReadOnly = m.lockedFlags.readOnly, NoExec = m.lockedFlags.noExec, NoDev = m.lockedFlags.noDev, NoSUID = m.lockedFlags.noSUID };
        Interlocked.Exchange(ref _writers, m.writers.value);
        // Go: afterLoad.
        if (RefCount != 0)
        {
            Refs.Refs.Register(this);
        }
    }
}

public sealed partial class MountNamespace
{
    private MountNamespace(ModelLoader l, M.MountNamespace m)
    {
        Owner = null!;
        _vfs = null!;
        ID = m.ID;
        Anon = m.anon;
    }

    internal static MountNamespace? Load(ModelLoader l, M.MountNamespace? m) => l.Obj(m, m => new MountNamespace(l, m), (ns, m) =>
    {
        ns.Refs = (Refs.ITryRefCounter)ModelLoad.Iface(l, m.Refs)!;
        ns.Owner = Kernel.Auth.UserNamespace.Load(l, m.Owner)!;
        ns._vfs = m.vfs is null ? null! : l.Inline<VirtualFilesystem>(m.vfs);
        ns.RootMount = Mount.Load(l, m.root);
        if (m.mountpoints is not null)
        {
            foreach ((M.Dentry d, uint n) in m.mountpoints)
            {
                ns.Mountpoints[Dentry.Load(l, d)!] = n;
            }
        }
        ns.Mounts = m.mounts;
        ns.Pending = m.pending;
        ns.OriginatorID = m.originatorID;
        ns.Poller.FromModel(l, m.Poller);
    });
}

public sealed partial class Filesystem
{
    /// <summary>The live Filesystem of a model, which its implementation holds inline.</summary>
    internal static Filesystem? Load(ModelLoader l, M.Filesystem? m)
    {
        if (m is null)
        {
            return null;
        }
        if (l.TryGet(m, out Filesystem fs))
        {
            return fs;
        }
        ModelLoad.Iface(l, m.impl);
        return l.Inline<Filesystem>(m);
    }

    /// <summary>Fills this Filesystem from m, the model its implementation's model holds inline.</summary>
    internal void FromModel(ModelLoader l, M.Filesystem m)
    {
        _refs.LoadRefs(this, m.FilesystemRefs.refCount.value);
        _vfs = m.vfs is null ? null! : l.Inline<VirtualFilesystem>(m.vfs);
        _fsType = (IFilesystemType)ModelLoad.Iface(l, m.fsType)!;
        _impl = (IFilesystemImpl)ModelLoad.Iface(l, m.impl)!;
    }
}

public sealed partial class Dentry
{
    /// <summary>The live Dentry of a model, which its implementation holds inline.</summary>
    internal static Dentry? Load(ModelLoader l, M.Dentry? m)
    {
        if (m is null)
        {
            return null;
        }
        if (l.TryGet(m, out Dentry d))
        {
            return d;
        }
        ModelLoad.Iface(l, m.impl);
        return l.Inline<Dentry>(m);
    }

    /// <summary>Fills this Dentry from m, the model its implementation's model holds inline.</summary>
    internal void FromModel(ModelLoader l, M.Dentry m)
    {
        Dead = m.dead;
        _evictable = m.evictable;
        Volatile.Write(ref Mounts, m.mounts.value);
        _impl = (IDentryImpl)ModelLoad.Iface(l, m.impl)!;
    }
}

public sealed partial class FileDescription
{
    /// <summary>The live FileDescription of a model, which its implementation holds inline.</summary>
    internal static FileDescription? Load(ModelLoader l, M.FileDescription? m)
    {
        if (m is null)
        {
            return null;
        }
        if (l.TryGet(m, out FileDescription fd))
        {
            return fd;
        }
        ModelLoad.Iface(l, m.impl);
        return l.Inline<FileDescription>(m);
    }

    /// <summary>Fills this FileDescription from m, the model its implementation's model holds inline.</summary>
    internal void FromModel(ModelLoader l, M.FileDescription m)
    {
        _refs.LoadRefs(this, m.FileDescriptionRefs.refCount.value);
        _creds = Kernel.Auth.Credentials.Load(l, m.creds)!;
        _statusFlags = m.statusFlags.value;
        _fmodeFlags = m.fmodeFlags;
        if (m.asyncHandler is not null)
        {
            throw new StateException("async I/O handlers are not restored by the port");
        }
        if (m.epolls is { Count: > 0 })
        {
            throw new StateException("epoll interests are not restored by the port");
        }
        _vd = new VirtualDentry(Gvx.Sentry.Vfs.Mount.Load(l, m.vd.mount), Gvx.Sentry.Vfs.Dentry.Load(l, m.vd.dentry));
        _opts = new FileDescriptionOptions
        {
            AllowDirectIO = m.opts.AllowDirectIO,
            DenyPRead = m.opts.DenyPRead,
            DenyPWrite = m.opts.DenyPWrite,
            UseDentryMetadata = m.opts.UseDentryMetadata,
            DenySpliceIn = m.opts.DenySpliceIn,
            SpecialFile = m.opts.SpecialFile,
        };
        _usedLockBSD = (int)m.usedLockBSD.value;
        _impl = (FileDescriptionImpl)ModelLoad.Iface(l, m.impl)!;
    }
}

public sealed partial class FileLocks
{
    internal static FileLocks? Load(ModelLoader l, M.FileLocks? m) => l.Obj(m, _ => new FileLocks(), (fl, m) =>
    {
        if (m.locks is not null)
        {
            throw new StateException("file locks are not restored by the port");
        }
    });
}

public sealed partial class Watches
{
    /// <summary>Checks that the model holds no watches, which the port does not restore.</summary>
    internal static void CheckModel(M.Watches m)
    {
        if (m.ws is { Count: > 0 })
        {
            throw new StateException("inotify watches are not restored by the port");
        }
    }
}

public sealed partial class WriteCount
{
    internal void FromModel(M.WriteCount m) => Volatile.Write(ref _execs, m.execs.value);
}

public sealed partial class DynamicBytesPoller
{
    /// <summary>Loads m, which its holder's model holds inline; pollable FDs point to it.</summary>
    internal void FromModel(ModelLoader l, M.DynamicBytesPoller m)
    {
        l.Add(m, this);
        Volatile.Write(ref _seq, m.seq.value);
    }
}

internal sealed partial class AnonDentry
{
    internal M.AnonDentry ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.AnonDentry m))
        {
            return m;
        }
        m = s.Add(this, new M.AnonDentry());
        Vfsd.FillModel(s, m.vfsd);
        m.name = ModelSaver.S(Name);
        m.watches = _watches.ToModel(s);
        return m;
    }

    internal static AnonDentry? Load(ModelLoader l, M.AnonDentry? m) => l.Obj(m, m =>
    {
        var d = new AnonDentry(L.Str(m.name));
        l.Add(m.vfsd, d.Vfsd);
        Gvx.Sentry.Vfs.Watches.CheckModel(m.watches);
        return d;
    }, (d, m) => d.Vfsd.FromModel(l, m.vfsd));
}
