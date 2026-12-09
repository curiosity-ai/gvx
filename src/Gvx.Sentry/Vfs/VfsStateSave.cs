// The save side of pkg/sentry/vfs's stateify code (vfs_state_autogen.go
// and the save* methods of save_restore.go and lock.go): live objects to
// the state model.

using Gvx.Sentry.StateModel;
using Gvx.State;
using M = Gvx.Sentry.StateModel.Sentry.Vfs;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Vfs;

public sealed partial class VirtualFilesystem
{
    /// <summary>Fills m, the model of this VirtualFilesystem, which the kernel's model holds inline.</summary>
    internal void FillModel(ModelSaver s, M.VirtualFilesystem m)
    {
        if (!_initialized)
        {
            return;
        }
        var mounts = new List<M.Mount?>();
        foreach (Mount mnt in Mounts.Range())
        {
            mounts.Add(mnt.ToModel(s));
        }
        m.mounts = mounts.ToArray();
        m.mountpoints = [];
        foreach ((Dentry d, Dictionary<Mount, byte> set) in _mountpoints)
        {
            m.mountpoints[d.ToModel(s)] = S.Set(set.Keys, x => x.ToModel(s));
        }
        m.lastMountID = S.U64((ulong)Interlocked.Read(ref LastMountID));
        m.lastMountNamespaceID = S.U64((ulong)Interlocked.Read(ref LastMountNamespaceID));
        m.MountMax.value = Volatile.Read(ref MountMax);
        m.numFiles = S.I64(Interlocked.Read(ref _numFiles));
        m.anonMount = _anonMount?.ToModel(s);
        m.devices = [];
        foreach ((DevTuple k, RegisteredDevice v) in _devices)
        {
            m.devices[new M.DevTuple { kind = (uint)k.Kind, major = k.Major, minor = k.Minor }] = v.ToModel(s);
        }
        m.dynCharDevMajorUsed = S.Set(_dynCharDevMajorUsed, x => x);
        m.dynCharDevMajorShared = [];
        foreach ((SharedDynamicCharDevMajorKey k, uint v) in _dynCharDevMajorShared)
        {
            m.dynCharDevMajorShared[(uint)k] = v;
        }
        m.anonBlockDevMinorNext = _anonBlockDevMinorNext;
        m.anonBlockDevMinor = S.Set(_anonBlockDevMinor, x => x);
        m.fsTypes = [];
        foreach ((string k, RegisteredFilesystemType v) in _fsTypes)
        {
            m.fsTypes[S.S(k)] = v.ToModel(s);
        }
        m.filesystems = S.Set(Filesystems.Keys, f => f.ToModel(s));
        (uint ones, ulong[] blocks, int len) = _groupIDBitmap.SaveState();
        m.groupIDBitmap = new StateModel.Bitmap.Bitmap { numOnes = ones, bitBlock = new GoSlice<ulong>(blocks, len) };
        m.mountPromises = [];
        if (!_mountPromises.IsEmpty)
        {
            throw new StateException("mount promises are pending; the port cannot save them");
        }
        m.toDecRef = [];
        if (_toDecRef is { Count: > 0 })
        {
            throw new StateException("deferred reference drops are pending; the port cannot save them");
        }
        m.renameState = S.U64(Volatile.Read(ref RenameStateField));
    }
}

internal sealed partial class RegisteredDevice
{
    internal M.RegisteredDevice ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.RegisteredDevice m))
        {
            return m;
        }
        m = s.Add(this, new M.RegisteredDevice());
        // Go registers memdev, ttydev, tundev, and fuse devices by value.
        m.dev = Dev is Devices.Memdev.NullDevice or Devices.Memdev.ZeroDevice or Devices.Memdev.FullDevice or Devices.Memdev.RandomDevice
            or Devices.Memdev.KmsgDevice or Devices.Ttydev.TtyDevice or Devices.Tundev.TunDevice or Fsimpl.Fuse.FuseDevice
            ? s.IfaceByValue(Dev)
            : s.Iface(Dev);
        m.opts = new M.RegisterDeviceOptions { GroupName = S.S(Opts.GroupName), Pathname = S.S(Opts.Pathname), FilePerms = Opts.FilePerms };
        return m;
    }
}

internal sealed partial class RegisteredFilesystemType
{
    internal M.RegisteredFilesystemType ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.RegisteredFilesystemType m))
        {
            return m;
        }
        m = s.Add(this, new M.RegisteredFilesystemType());
        // Unless the registration says, Go registers devpts, procfs,
        // devtmpfs, sysfs, cgroupfs, cgroup2fs, gofer, overlay, erofs, and fuse by
        // pointer and the other types by value.
        m.fsType = Opts.GoByPointer ?? FsType is Fsimpl.Erofs.FilesystemType or Fsimpl.Fuse.FilesystemType or Fsimpl.Devpts.FilesystemType or Fsimpl.Proc.FilesystemType or Fsimpl.Devtmpfs.FilesystemType or Fsimpl.Sys.FilesystemType or Fsimpl.Cgroupfs.FilesystemType or Fsimpl.Cgroup2fs.FilesystemType or Fsimpl.Gofer.FilesystemType or Fsimpl.Overlay.FilesystemType ? s.FsTypePointer(FsType) : s.IfaceByValue(FsType);
        m.opts = new M.RegisterFilesystemTypeOptions { AllowUserMount = Opts.AllowUserMount, AllowUserList = Opts.AllowUserList, RequiresDevice = Opts.RequiresDevice };
        return m;
    }
}

public sealed partial class Mount
{
    internal M.Mount ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Mount m))
        {
            return m;
        }
        m = s.Add(this, new M.Mount());
        m.vfs = s.TryGet(Vfs, out M.VirtualFilesystem v) ? v : throw new StateException("the VirtualFilesystem of a mount is not the kernel's");
        m.fs = Fs.ToModel(s);
        m.root = RootDentry?.ToModel(s);
        m.ID = ID;
        m.flags = new M.MountFlags { NoExec = Flags.NoExec, NoATime = Flags.NoATime, NoDev = Flags.NoDev, NoSUID = Flags.NoSUID };
        m.key = new M.VirtualDentry { mount = ParentRaw?.ToModel(s), dentry = PointRaw?.ToModel(s) };
        m.ns = Ns?.ToModel(s);
        m.refs = S.I64(Interlocked.Read(ref RefCount));
        m.children = S.Set(Children?.Keys, c => c.ToModel(s));
        m.isShared = IsShared;
        m.sharedEntry.container = m;
        m.sharedEntry.next = SharedNext.ToModel(s).sharedEntry;
        m.sharedEntry.prev = SharedPrev.ToModel(s).sharedEntry;
        m.followerList = new M.FollowerList { head = FollowerList.Front()?.ToModel(s), tail = FollowerList.Back()?.ToModel(s) };
        m.followerEntry = new M.FollowerEntry { next = FollowerEntry.Next?.ToModel(s), prev = FollowerEntry.Prev?.ToModel(s) };
        m.leader = Leader?.ToModel(s);
        m.groupID = GroupID;
        m.umounted = Umounted;
        m.locked = Locked;
        m.@internal = Internal;
        m.landlockUnnameable = LandlockUnnameable;
        m.lockedFlags = new M.MountLockFlags { readOnly = LockedFlags.ReadOnly, noExec = LockedFlags.NoExec, noDev = LockedFlags.NoDev, noSUID = LockedFlags.NoSUID };
        m.writers = S.I64(Interlocked.Read(ref _writers));
        return m;
    }
}

public sealed partial class MountNamespace
{
    internal M.MountNamespace ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.MountNamespace m))
        {
            return m;
        }
        m = s.Add(this, new M.MountNamespace());
        m.ID = ID;
        m.Refs = s.Iface(Refs);
        m.Owner = Owner.ToModel(s);
        m.vfs = s.TryGet(_vfs, out M.VirtualFilesystem v) ? v : null;
        m.root = RootMount?.ToModel(s);
        m.mountpoints = [];
        foreach ((Dentry d, uint n) in Mountpoints)
        {
            m.mountpoints[d.ToModel(s)] = n;
        }
        m.mounts = Mounts;
        m.pending = Pending;
        m.anon = Anon;
        m.originatorID = OriginatorID;
        m.Poller = Poller.ToModel(s);
        return m;
    }
}

public sealed partial class Filesystem
{
    /// <summary>The model of this Filesystem: the vfsfs field of its implementation's model.</summary>
    internal M.Filesystem ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Filesystem m))
        {
            return m;
        }
        m = s.FilesystemImplModel(_impl);
        if (!s.TryGet(this, out M.Filesystem _))
        {
            s.Add(this, m);
        }
        return m;
    }

    /// <summary>Fills m, the model of this Filesystem, which its implementation's model holds inline.</summary>
    internal void FillModel(ModelSaver s, M.Filesystem m)
    {
        s.Add(this, m);
        m.FilesystemRefs = new M.FilesystemRefs { refCount = S.I64(_refs.ReadRefs()) };
        m.vfs = s.TryGet(_vfs, out M.VirtualFilesystem v) ? v : null;
        m.fsType = s.Iface(_fsType);
        m.impl = s.Iface(_impl);
    }
}

public sealed partial class Dentry
{
    /// <summary>The model of this Dentry: the vfsd field of its implementation's model.</summary>
    internal M.Dentry ToModel(ModelSaver s) => s.TryGet(this, out M.Dentry m) ? m : s.DentryImplModel(_impl);

    /// <summary>Fills m, the model of this Dentry, which its implementation's model holds inline.</summary>
    internal void FillModel(ModelSaver s, M.Dentry m)
    {
        s.Add(this, m);
        m.dead = Dead;
        m.evictable = _evictable;
        m.mounts = S.U32(Volatile.Read(ref Mounts));
        m.impl = s.Iface(_impl);
    }
}

public sealed partial class FileDescription
{
    /// <summary>The model of this FileDescription: the vfsfd field of its implementation's model.</summary>
    internal M.FileDescription ToModel(ModelSaver s) => s.TryGet(this, out M.FileDescription m) ? m : s.FileDescriptionImplModel(_impl);

    /// <summary>Fills m, the model of this FileDescription, which its implementation's model holds inline.</summary>
    internal void FillModel(ModelSaver s, M.FileDescription m)
    {
        s.Add(this, m);
        m.FileDescriptionRefs = new M.FileDescriptionRefs { refCount = S.I64(_refs.ReadRefs()) };
        m.creds = _creds.ToModel(s);
        m.statusFlags = S.U32(_statusFlags);
        m.fmodeFlags = _fmodeFlags;
        if (_asyncHandler is not null)
        {
            throw new StateException("async I/O handlers are not saved by the port");
        }
        lock (EpollMu)
        {
            m.epolls = Epolls is null ? null : S.Set(Epolls.Keys, e => e.ToModel(s));
        }
        m.vd = _vd.ToModel(s);
        m.opts = new M.FileDescriptionOptions
        {
            AllowDirectIO = _opts.AllowDirectIO,
            DenyPRead = _opts.DenyPRead,
            DenyPWrite = _opts.DenyPWrite,
            UseDentryMetadata = _opts.UseDentryMetadata,
            DenySpliceIn = _opts.DenySpliceIn,
            SpecialFile = _opts.SpecialFile,
        };
        m.usedLockBSD = S.U32((uint)_usedLockBSD);
        m.impl = s.Iface(_impl);
    }
}

public sealed partial class WriteCount
{
    internal M.WriteCount ToModel() => new() { execs = S.I32(Volatile.Read(ref _execs)) };
}

public sealed partial class DynamicBytesPoller
{
    /// <summary>The model, which its holder's model holds inline; pollable FDs point to it.</summary>
    internal M.DynamicBytesPoller ToModel(ModelSaver s) =>
        s.TryGet(this, out M.DynamicBytesPoller m) ? m : s.Add(this, ToModelValue());

    internal M.DynamicBytesPoller ToModelValue() => new() { queue = new(), seq = S.U64(Volatile.Read(ref _seq)) };
}

internal static class VfsModelExtensions
{
    internal static M.VirtualDentry ToModel(this VirtualDentry vd, ModelSaver s) =>
        new() { mount = vd.MountOrNull?.ToModel(s), dentry = vd.DentryOrNull?.ToModel(s) };
}
