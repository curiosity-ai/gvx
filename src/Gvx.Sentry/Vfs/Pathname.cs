// Port of pkg/sentry/vfs/pathname.go, mount_promise.go, device.go,
// device_xplat.go, and write_count.go.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sync;
using Gvx.Waiter;

namespace Gvx.Sentry.Vfs;

public sealed partial class VirtualFilesystem
{
    [ThreadStatic]
    private static Fspath.Builder[]? t_builders;

    [ThreadStatic]
    private static int t_buildersUsed;

    // GetBuilder returns a per-thread builder; calls nest at most a few deep.
    private static ref Fspath.Builder GetBuilder(out int slot)
    {
        Fspath.Builder[] bs = t_builders ??= new Fspath.Builder[4];
        slot = t_buildersUsed++;
        if (slot >= bs.Length)
        {
            Array.Resize(ref t_builders, bs.Length * 2);
            bs = t_builders;
        }
        bs[slot].Reset();
        return ref bs[slot];
    }

    private static void PutBuilder() => t_buildersUsed--;

    /// <summary>
    /// Returns the path of vd relative to vfsroot, with " (deleted)" appended
    /// if the file was deleted (Linux d_path).
    /// </summary>
    public Errno PathnameWithDeleted(IContext ctx, VirtualDentry vfsroot, VirtualDentry vd, out ByteString path)
    {
        path = default;
        ref Fspath.Builder b = ref GetBuilder(out _);
        bool haveRef = false;
        try
        {
            Dentry origD = vd.Dentry;
            while (true)
            {
                Errno err = vd.Mount.Fs.Impl().PrependPath(ctx, vfsroot, vd, ref b);
                if (err == Errno.NOERRNO)
                {
                    if (ReferenceEquals(vd.Mount, vfsroot.MountOrNull) && ReferenceEquals(vd.Mount.RootDentry, vfsroot.DentryOrNull))
                    {
                        break;
                    }
                    VirtualDentry nextVD = GetMountpointAt(ctx, vd.Mount, vfsroot, null);
                    if (!nextVD.Ok())
                    {
                        break;
                    }
                    if (haveRef)
                    {
                        vd.DecRef(ctx);
                    }
                    vd = nextVD;
                    haveRef = true;
                }
                else if (err == Vfs.PrependPathSyntheticError)
                {
                    path = b.ToByteString();
                    return Errno.NOERRNO;
                }
                else if (err is Vfs.PrependPathAtVFSRootError or Vfs.PrependPathAtNonMountRootError)
                {
                    break;
                }
                else
                {
                    return err;
                }
            }
            b.PrependByte((byte)'/');
            if (origD.IsDead())
            {
                b.AppendString(" (deleted)"u8);
            }
            path = b.ToByteString();
            return Errno.NOERRNO;
        }
        finally
        {
            if (haveRef)
            {
                vd.DecRef(ctx);
            }
            PutBuilder();
        }
    }

    /// <summary>Returns the path of vd relative to vfsroot, or an empty path if vd is not reachable.</summary>
    public Errno PathnameReachable(IContext ctx, VirtualDentry vfsroot, VirtualDentry vd, out ByteString path)
    {
        path = default;
        ref Fspath.Builder b = ref GetBuilder(out _);
        bool haveRef = false;
        try
        {
            while (true)
            {
                Errno err = vd.Mount.Fs.Impl().PrependPath(ctx, vfsroot, vd, ref b);
                if (err == Errno.NOERRNO)
                {
                    if (ReferenceEquals(vd.Mount, vfsroot.MountOrNull) && ReferenceEquals(vd.Mount.RootDentry, vfsroot.DentryOrNull))
                    {
                        break;
                    }
                    VirtualDentry nextVD = GetMountpointAt(ctx, vd.Mount, vfsroot, null);
                    if (!nextVD.Ok())
                    {
                        return Errno.NOERRNO;
                    }
                    if (haveRef)
                    {
                        vd.DecRef(ctx);
                    }
                    vd = nextVD;
                    haveRef = true;
                }
                else if (err == Vfs.PrependPathAtVFSRootError)
                {
                    break;
                }
                else if (err is Vfs.PrependPathAtNonMountRootError or Vfs.PrependPathSyntheticError)
                {
                    return Errno.NOERRNO;
                }
                else
                {
                    return err;
                }
            }
            b.PrependByte((byte)'/');
            path = b.ToByteString();
            return Errno.NOERRNO;
        }
        finally
        {
            if (haveRef)
            {
                vd.DecRef(ctx);
            }
            PutBuilder();
        }
    }

    /// <summary>Returns the path of vd from the root of its filesystem, ignoring mounts.</summary>
    public Errno PathnameInFilesystem(IContext ctx, VirtualDentry vd, out ByteString path)
    {
        path = default;
        ref Fspath.Builder b = ref GetBuilder(out _);
        try
        {
            if (vd.Dentry.IsDead())
            {
                b.PrependString("//deleted"u8);
            }
            Errno err = vd.Mount.Fs.Impl().PrependPath(ctx, default, new VirtualDentry(null, vd.Dentry), ref b);
            if (err != Errno.NOERRNO && err != Vfs.PrependPathAtNonMountRootError)
            {
                return err;
            }
            b.PrependByte((byte)'/');
            path = b.ToByteString();
            return Errno.NOERRNO;
        }
        finally
        {
            PutBuilder();
        }
    }

    /// <summary>Returns the path of vd for getcwd(2), prefixed "(unreachable)" if vd is outside vfsroot.</summary>
    public Errno PathnameForGetcwd(IContext ctx, VirtualDentry vfsroot, VirtualDentry vd, out ByteString path)
    {
        path = default;
        if (vd.Dentry.IsDead())
        {
            return Errno.ENOENT;
        }
        ref Fspath.Builder b = ref GetBuilder(out _);
        bool haveRef = false;
        try
        {
            bool unreachable = false;
            while (true)
            {
                Errno err = vd.Mount.Fs.Impl().PrependPath(ctx, vfsroot, vd, ref b);
                if (err == Errno.NOERRNO)
                {
                    if (ReferenceEquals(vd.Mount, vfsroot.MountOrNull) && ReferenceEquals(vd.Mount.RootDentry, vfsroot.DentryOrNull))
                    {
                        break;
                    }
                    VirtualDentry nextVD = GetMountpointAt(ctx, vd.Mount, vfsroot, null);
                    if (!nextVD.Ok())
                    {
                        unreachable = true;
                        break;
                    }
                    if (haveRef)
                    {
                        vd.DecRef(ctx);
                    }
                    vd = nextVD;
                    haveRef = true;
                }
                else if (err == Vfs.PrependPathAtVFSRootError)
                {
                    break;
                }
                else if (err is Vfs.PrependPathAtNonMountRootError or Vfs.PrependPathSyntheticError)
                {
                    unreachable = true;
                    break;
                }
                else
                {
                    return err;
                }
            }
            b.PrependByte((byte)'/');
            if (unreachable)
            {
                b.PrependString("(unreachable)"u8);
            }
            path = b.ToByteString();
            return Errno.NOERRNO;
        }
        finally
        {
            if (haveRef)
            {
                vd.DecRef(ctx);
            }
            PutBuilder();
        }
    }

    // Mount promises (mount_promise.go).

    // Promises are never removed, so a flag skips lookups until the first one.
    private bool _haveMountPromises;

    internal MountPromise? GetMountPromise(VirtualDentry vd) => _mountPromises.GetValueOrDefault(vd);

    /// <summary>Registers a mount promise for vd. Throws with Go's message if one exists.</summary>
    public void RegisterMountPromise(VirtualDentry vd, MountPromiseOptions opts)
    {
        if (_mountPromises.TryAdd(vd, new MountPromise(opts)))
        {
            Volatile.Write(ref _haveMountPromises, true);
        }
        else
        {
            throw new InvalidOperationException($"mount promise already registered for {vd}");
        }
    }

    private Errno MaybeBlockOnMountPromise(IContext ctx, ResolvingPath rp)
    {
        if (!Volatile.Read(ref _haveMountPromises))
        {
            return Errno.NOERRNO;
        }
        VirtualDentry vd = rp.StartVD;
        MountPromise? mp = GetMountPromise(vd);
        if (mp is null)
        {
            return Errno.NOERRNO;
        }
        if (mp.Resolved)
        {
            UpdateResolvingPathForMountPromise(ctx, rp);
            return Errno.NOERRNO;
        }
        Entry e = Entry.NewChannelEntry(EventMask.EventOut, out Notification ch);
        mp.Wq.EventRegister(e);
        try
        {
            string path = "";
            if (mp.Resolved)
            {
                ch.Notify();
            }
            else
            {
                VirtualDentry root = Vfs.RootFromContext(ctx);
                try
                {
                    Errno err = PathnameReachable(ctx, root, vd, out ByteString p);
                    if (err != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException($"could not reach {Encoding.UTF8.GetString(rp.Component)} from root");
                    }
                    path = p.ToString();
                }
                finally
                {
                    if (root.Ok())
                    {
                        root.DecRef(ctx);
                    }
                }
                if (path.Length == 0)
                {
                    Log.Warningf($"Attempting to block for a mount promise on an empty path.");
                    return Errno.NOERRNO;
                }
                Eventchannel.Eventchannel.Emit(new Gvx.Sentry.Vfs.Proto.SentryMountPromiseBlockEvent { Path = path });
            }
            long timeout = mp.Opts.Timeout;
            while (true)
            {
                if (timeout > 0)
                {
                    if (ch.Receive((int)Math.Min(int.MaxValue, Math.Max(1, timeout / 1_000_000))))
                    {
                        UpdateResolvingPathForMountPromise(ctx, rp);
                        return Errno.NOERRNO;
                    }
                    switch (mp.Opts.TimeoutAction)
                    {
                        case MountPromiseTimeoutAction.ReturnError:
                            return Errno.ETIMEDOUT;
                        case MountPromiseTimeoutAction.LogWarningAndReturnError:
                            Log.Traceback($"Mount promise for {path} timed out");
                            return Errno.ETIMEDOUT;
                        case MountPromiseTimeoutAction.LogWarningAndWait:
                            Log.Traceback($"Mount promise for {path} timeout expired");
                            timeout = 0;
                            continue;
                        case MountPromiseTimeoutAction.Panic:
                            throw new InvalidOperationException($"mount promise for {path} timed out, unable to proceed");
                    }
                    return Errno.NOERRNO;
                }
                ch.Receive();
                UpdateResolvingPathForMountPromise(ctx, rp);
                return Errno.NOERRNO;
            }
        }
        finally
        {
            mp.Wq.EventUnregister(e);
        }
    }

    private void UpdateResolvingPathForMountPromise(IContext ctx, ResolvingPath rp)
    {
        Mount newMnt = GetMountAt(ctx, rp.Mount(), rp.Start())!;
        rp.SetMountForPromise(newMnt);
    }

    private void MaybeResolveMountPromise(VirtualDentry vd)
    {
        if (!Volatile.Read(ref _haveMountPromises))
        {
            return;
        }
        MountPromise? mp = GetMountPromise(vd);
        if (mp is not null)
        {
            mp.Resolved = true;
            mp.Wq.Notify(EventMask.EventOut);
        }
    }

    // Devices (device.go).

    /// <summary>Registers dev as the device with the given number. Throws with Go's message if taken.</summary>
    public void RegisterDevice(DeviceKind kind, uint major, uint minor, IDevice dev, in RegisterDeviceOptions opts)
    {
        var tup = new DevTuple(kind, major, minor);
        _devicesMu.EnterWriteLock();
        try
        {
            if (_devices.TryGetValue(tup, out RegisteredDevice? existing))
            {
                throw new InvalidOperationException($"{kind.String()} device number ({major}, {minor}) is already registered to device type {existing.Dev.GetType()}");
            }
            _devices[tup] = new RegisteredDevice(dev, opts);
        }
        finally
        {
            _devicesMu.ExitWriteLock();
        }
    }

    /// <summary>Removes a registered device.</summary>
    public void UnregisterDevice(DeviceKind kind, uint major, uint minor)
    {
        _devicesMu.EnterWriteLock();
        _devices.Remove(new DevTuple(kind, major, minor));
        _devicesMu.ExitWriteLock();
    }

    /// <summary>Calls cb for each registered device until it returns an error.</summary>
    public Errno ForEachDevice(Func<string, DeviceKind, uint, uint, ushort, Errno> cb)
    {
        _devicesMu.EnterWriteLock();
        try
        {
            foreach (var (tup, dev) in _devices)
            {
                Errno err = cb(dev.Opts.Pathname, tup.Kind, tup.Major, tup.Minor, dev.Opts.FilePerms);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            return Errno.NOERRNO;
        }
        finally
        {
            _devicesMu.ExitWriteLock();
        }
    }

    /// <summary>Reports whether a device is registered with the given number.</summary>
    public bool IsDeviceRegistered(DeviceKind kind, uint major, uint minor)
    {
        _devicesMu.EnterReadLock();
        try
        {
            return _devices.ContainsKey(new DevTuple(kind, major, minor));
        }
        finally
        {
            _devicesMu.ExitReadLock();
        }
    }

    /// <summary>Returns the registered device, or null.</summary>
    public IDevice? GetRegisteredDevice(DeviceKind kind, uint major, uint minor)
    {
        _devicesMu.EnterReadLock();
        try
        {
            return _devices.TryGetValue(new DevTuple(kind, major, minor), out RegisteredDevice? rd) ? rd.Dev : null;
        }
        finally
        {
            _devicesMu.ExitReadLock();
        }
    }

    /// <summary>Opens the device special file d, which has the given device number.</summary>
    public Errno OpenDeviceSpecialFile(IContext ctx, Mount mnt, Dentry d, DeviceKind kind, uint major, uint minor, in OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        _devicesMu.EnterReadLock();
        try
        {
            if (!_devices.TryGetValue(new DevTuple(kind, major, minor), out RegisteredDevice? rd))
            {
                return Errno.ENXIO;
            }
            return rd.Dev.Open(ctx, mnt, d, opts, out fd);
        }
        finally
        {
            _devicesMu.ExitReadLock();
        }
    }

    /// <summary>Allocates a dynamic character device major number.</summary>
    public Errno GetDynamicCharDevMajor(out uint major)
    {
        lock (_dynCharDevMajorMu)
        {
            return GetDynamicCharDevMajorLocked(out major);
        }
    }

    private Errno GetDynamicCharDevMajorLocked(out uint major)
    {
        for (major = 254; major >= 234; major--)
        {
            if (_dynCharDevMajorUsed.Add(major))
            {
                return Errno.NOERRNO;
            }
        }
        for (major = 511; major >= 384; major--)
        {
            if (_dynCharDevMajorUsed.Add(major))
            {
                return Errno.NOERRNO;
            }
        }
        major = 0;
        return Errno.EBUSY;
    }

    /// <summary>Returns the dynamic major number shared by all callers with key.</summary>
    public Errno GetSharedDynamicCharDevMajor(SharedDynamicCharDevMajorKey key, out uint major)
    {
        lock (_dynCharDevMajorMu)
        {
            if (_dynCharDevMajorShared.TryGetValue(key, out major))
            {
                return Errno.NOERRNO;
            }
            Errno err = GetDynamicCharDevMajorLocked(out major);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            _dynCharDevMajorShared[key] = major;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Frees a dynamic major number.</summary>
    public void PutDynamicCharDevMajor(uint major)
    {
        lock (_dynCharDevMajorMu)
        {
            _dynCharDevMajorUsed.Remove(major);
        }
    }

    /// <summary>Allocates a minor number for an anonymous block device.</summary>
    public Errno GetAnonBlockDevMinor(out uint minor)
    {
        lock (_anonBlockDevMinorMu)
        {
            const uint maxDevMinor = (1 << 20) - 1;
            for (minor = _anonBlockDevMinorNext; minor < maxDevMinor; minor++)
            {
                if (_anonBlockDevMinor.Add(minor))
                {
                    _anonBlockDevMinorNext = minor + 1;
                    return Errno.NOERRNO;
                }
            }
            minor = 0;
            return Errno.EMFILE;
        }
    }

    /// <summary>Frees an anonymous block device minor number.</summary>
    public void PutAnonBlockDevMinor(uint minor)
    {
        lock (_anonBlockDevMinorMu)
        {
            _anonBlockDevMinor.Remove(minor);
            if (minor < _anonBlockDevMinorNext)
            {
                _anonBlockDevMinorNext = minor;
            }
        }
    }

    /// <summary>Writes /proc/devices content.</summary>
    public Errno GenerateProcDevices(StringBuilder buf)
    {
        var blockDevsByMajor = new Dictionary<uint, Dictionary<string, uint>>();
        var charDevsByMajor = new Dictionary<uint, Dictionary<string, uint>>();
        _devicesMu.EnterWriteLock();
        try
        {
            foreach (var (tup, rd) in _devices)
            {
                if (rd.Opts.GroupName.Length == 0)
                {
                    continue;
                }
                Dictionary<uint, Dictionary<string, uint>> m = tup.Kind == DeviceKind.BlockDevice ? blockDevsByMajor : charDevsByMajor;
                if (!m.TryGetValue(tup.Major, out var rdg))
                {
                    rdg = [];
                    m[tup.Major] = rdg;
                }
                if (!rdg.TryGetValue(rd.Opts.GroupName, out uint minor) || tup.Minor < minor)
                {
                    rdg[rd.Opts.GroupName] = tup.Minor;
                }
            }
        }
        finally
        {
            _devicesMu.ExitWriteLock();
        }
        buf.Append("Character devices:\n");
        GenerateDevs(charDevsByMajor, buf);
        buf.Append("\nBlock devices:\n");
        GenerateDevs(blockDevsByMajor, buf);
        return Errno.NOERRNO;

        static void GenerateDevs(Dictionary<uint, Dictionary<string, uint>> devsByMajor, StringBuilder buf)
        {
            var majors = devsByMajor.Keys.ToList();
            majors.Sort();
            foreach (uint major in majors)
            {
                var minors = devsByMajor[major].Select(kv => (Lowest: kv.Value, Name: kv.Key)).ToList();
                minors.Sort((a, b) => a.Lowest != b.Lowest ? a.Lowest.CompareTo(b.Lowest) : string.CompareOrdinal(a.Name, b.Name));
                foreach (var (_, name) in minors)
                {
                    buf.Append(major.ToString(System.Globalization.CultureInfo.InvariantCulture).PadLeft(3)).Append(' ').Append(name).Append('\n');
                }
            }
        }
    }
}

/// <summary>Options for a mount promise (Go MountPromiseOptions). Timeout is in nanoseconds.</summary>
public struct MountPromiseOptions
{
    public long Timeout;
    public MountPromiseTimeoutAction TimeoutAction;
}

/// <summary>What to do when a mount promise times out (Go MountPromiseTimeoutAction).</summary>
public enum MountPromiseTimeoutAction : byte
{
    ReturnError,
    LogWarningAndReturnError,
    LogWarningAndWait,
    Panic,
}

/// <summary>A mount that will appear at a dentry later (Go mountPromise).</summary>
internal sealed class MountPromise(MountPromiseOptions opts)
{
    public readonly Queue Wq = new();
    private int _resolved;
    public readonly MountPromiseOptions Opts = opts;

    public bool Resolved
    {
        get => Volatile.Read(ref _resolved) != 0;
        set => Volatile.Write(ref _resolved, value ? 1 : 0);
    }
}

/// <summary>The kind of a device (Go DeviceKind).</summary>
public enum DeviceKind : uint
{
    BlockDevice,
    CharDevice,
}

/// <summary>Methods of <see cref="DeviceKind"/>.</summary>
public static class DeviceKindExtensions
{
    /// <summary>Go String().</summary>
    public static string String(this DeviceKind kind) => kind switch
    {
        DeviceKind.BlockDevice => "block",
        DeviceKind.CharDevice => "character",
        _ => $"invalid device kind {(uint)kind}",
    };
}

internal readonly record struct DevTuple(DeviceKind Kind, uint Major, uint Minor);

/// <summary>A device special file implementation (Go vfs.Device).</summary>
public interface IDevice
{
    /// <summary>Opens the device file d at mnt.</summary>
    Errno Open(IContext ctx, Mount mnt, Dentry d, OpenOptions opts, out FileDescription? fd);
}

internal sealed partial class RegisteredDevice(IDevice dev, RegisterDeviceOptions opts)
{
    public readonly IDevice Dev = dev;
    public readonly RegisterDeviceOptions Opts = opts;
}

/// <summary>Options for RegisterDevice (Go RegisterDeviceOptions).</summary>
public struct RegisterDeviceOptions
{
    public string GroupName;
    public string Pathname;
    public ushort FilePerms;

    public RegisterDeviceOptions()
    {
        GroupName = "";
        Pathname = "";
    }
}

/// <summary>Keys for shared dynamic character device majors (Go SharedDynamicCharDevMajorKey).</summary>
public enum SharedDynamicCharDevMajorKey : uint
{
    CheckpointDeviceMajorKey,
    FSCheckpointDeviceMajorKey,
}

/// <summary>Counts executions that deny writes to a file (Go vfs.WriteCount).</summary>
public sealed partial class WriteCount
{
    private int _execs;

    internal void DenyWrite() => Interlocked.Increment(ref _execs);

    internal void AllowWrite() => Interlocked.Decrement(ref _execs);

    /// <summary>Returns ETXTBSY if the file is being executed.</summary>
    public Errno CheckWrite() => Volatile.Read(ref _execs) > 0 ? Errno.ETXTBSY : Errno.NOERRNO;
}

/// <summary>Dentries that track write denial (Go WriteCounter).</summary>
public interface IWriteCounter
{
    WriteCount WriteCount();
}
